//! F11a: planned key rotation (PROTOCOL 6). Library-level checks drive `apply_statement` and the
//! verifier with an injected clock (no sleeping); route-level checks use the real clock; the
//! end-to-end test drives `shelf peer rotate-key` between two live servers on 127.0.0.1.
//! Temp dirs only; no outward network.

mod common;

use std::{
    fs,
    io::Cursor,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{http::StatusCode, Router};
use common::send;
use serde_json::{json, Value};
use shelf::{
    config::hash_token,
    error::Kind,
    peer::{
        cli::{run_with, Env},
        client::PeerClient,
        identity::{kid_of, Identity},
        registry::Registry,
        rotate::{apply_statement, build_statement, Seqs, MAX_SKEW_SECS, OVERLAP_SECS},
        sig::{self, Msg},
        verify::{Verified, Verifier},
    },
    util,
};

static N: AtomicU32 = AtomicU32::new(0);
const ADMIN: &str = "admin-token-for-rotate-tests-0123456789";
const ME: &str = "me.example";
const BRO: &str = "bob.example";
const PATH: &str = "/v1/peer/rotate";
const T0: u64 = 1_765_600_000;

fn id(n: u8) -> Identity {
    Identity::from_seed([n; 32])
}

fn registry(key: &Identity) -> Registry {
    let mut r = Registry::default();
    r.add_pending(BRO, &key.public_b64(), None, &[], T0 - 500).unwrap();
    r.approve(BRO, "admin", T0 - 400).unwrap();
    r
}

fn request(key: &Identity, body: &[u8], created: u64, nonce: &str) -> Msg {
    let h = sig::sign_shelf_request(key.signing_key(), BRO, "POST", ME, PATH, None, body, None, created, nonce).unwrap();
    Msg::new("POST", ME, PATH, None)
        .with_header("content-digest", &h.content_digest)
        .with_header("signature-input", &h.signed.signature_input)
        .with_header("signature", &h.signed.signature)
}

fn verifier() -> Verifier {
    Verifier::new(T0 - 1000)
}

/// Verify a statement request signed by `signer` and return the `Verified` for `apply_statement`.
fn verified(reg: &Registry, signer: &Identity, stmt: &Value, now: u64, nonce: &str) -> Verified {
    let body = serde_json::to_vec(stmt).unwrap();
    verifier().verify(reg, &request(signer, &body, now, nonce), &body, now, false).unwrap()
}

fn apply(reg: &mut Registry, seqs: &mut Seqs, signer: &Identity, stmt: &Value, now: u64, nonce: &str) -> Result<Value, shelf::error::ShelfError> {
    let v = verified(reg, signer, stmt, now, nonce);
    apply_statement(reg, seqs, &v, stmt, now)
}

fn reason(e: &shelf::error::ShelfError) -> String {
    e.details.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str).unwrap_or("").to_string()
}

// ---- library level, injected clock ---------------------------------------------------------------------

#[test]
fn the_old_key_works_inside_the_overlap_and_fails_after() {
    let (old, new) = (id(1), id(2));
    let mut reg = registry(&old);
    let mut seqs = Seqs::default();
    let stmt = build_statement(BRO, &old, &new, 1, T0);
    let out = apply(&mut reg, &mut seqs, &old, &stmt, T0, "n1").unwrap();
    assert_eq!(out["old_key_valid_until"], T0 + OVERLAP_SECS);
    assert_eq!(reg.peer(BRO).unwrap().public, new.public_b64());
    assert_eq!(seqs.last[BRO], 1);

    let body = b"{}";
    // The new key is the current one at any time.
    let t_late = T0 + OVERLAP_SECS + 1;
    for (t, n) in [(T0 + 1, "a"), (t_late, "b")] {
        verifier().verify(&reg, &request(&new, body, t, n), body, t, false).unwrap();
    }
    // The old key: fine one hour in and at the last second of the window ...
    for (t, n) in [(T0 + 3600, "c"), (T0 + OVERLAP_SECS, "d")] {
        let v = verifier().verify(&reg, &request(&old, body, t, n), body, t, false).unwrap();
        assert_eq!(v.kid, kid_of(&old.public_bytes()));
    }
    // ... and refused with key_mismatch one second after.
    let e = verifier().verify(&reg, &request(&old, body, t_late, "e"), body, t_late, false).unwrap_err();
    assert_eq!(e.kind, Kind::KeyMismatch, "{e:?}");
}

#[test]
fn a_lower_or_equal_seq_is_refused_and_the_same_statement_again_is_a_no_op() {
    let (k1, k2, k3, k4) = (id(1), id(2), id(3), id(4));
    let mut reg = registry(&k1);
    let mut seqs = Seqs::default();
    apply(&mut reg, &mut seqs, &k1, &build_statement(BRO, &k1, &k2, 5, T0), T0, "n1").unwrap();
    // A statement with a lower seq (signed correctly by the current key k2).
    for seq in [4u64, 5, 0] {
        let e = apply(&mut reg, &mut seqs, &k2, &build_statement(BRO, &k2, &k3, seq, T0 + 10), T0 + 10, &format!("s{seq}")).unwrap_err();
        assert_eq!(e.kind, Kind::Conflict, "seq {seq}: {e:?}");
        assert_eq!(reason(&e), "seq_not_increasing");
    }
    assert_eq!(reg.peer(BRO).unwrap().public, k2.public_b64(), "nothing changed");
    // The very statement that was applied, sent again (lost answer): idempotent ok, still k2.
    let again = build_statement(BRO, &k1, &k2, 5, T0);
    let out = apply(&mut reg, &mut seqs, &k1, &again, T0 + 20, "n2").unwrap();
    assert_eq!(out["already"], true);
    assert_eq!(reg.peer(BRO).unwrap().key_history.len(), 1);
    // A higher seq goes through.
    apply(&mut reg, &mut seqs, &k2, &build_statement(BRO, &k2, &k4, 6, T0 + 30), T0 + 30, "n3").unwrap();
    assert_eq!(reg.peer(BRO).unwrap().public, k4.public_b64());
}

#[test]
fn a_statement_that_is_not_signed_by_both_keys_is_refused() {
    let (old, new, other) = (id(1), id(2), id(9));
    let mut reg = registry(&old);
    let mut seqs = Seqs::default();
    let good = build_statement(BRO, &old, &new, 1, T0);
    let mut cases: Vec<(&str, Value)> = Vec::new();
    // Unsigned: signature fields missing, and present but empty or garbage.
    let mut unsigned = good.clone();
    unsigned.as_object_mut().unwrap().remove("signature");
    cases.push(("no signature", unsigned));
    let mut garbage = good.clone();
    garbage["signature"] = json!("AAAA");
    cases.push(("garbage signature", garbage));
    // Signed by someone else's key instead of the old one.
    let mut forged = build_statement(BRO, &other, &new, 1, T0);
    forged["old_kid"] = good["old_kid"].clone();
    cases.push(("signature by another key", forged));
    // The new key did not sign (names a key the sender does not hold).
    let mut no_proof = build_statement(BRO, &old, &new, 1, T0);
    no_proof["new_key_proof"] = build_statement(BRO, &old, &other, 1, T0)["new_key_proof"].clone();
    cases.push(("wrong new_key_proof", no_proof));
    // A field changed after signing.
    let mut tampered = good.clone();
    tampered["seq"] = json!(2);
    cases.push(("tampered seq", tampered));
    let mut swapped = good.clone();
    swapped["new_public"] = json!(other.public_b64());
    cases.push(("swapped new_public", swapped));
    for (name, stmt) in cases {
        let e = apply(&mut reg, &mut seqs, &old, &stmt, T0, name).unwrap_err();
        assert!(matches!(e.kind, Kind::BadSignature | Kind::BadRequest), "{name}: {e:?}");
        assert_eq!(reg.peer(BRO).unwrap().public, old.public_b64(), "{name}: key must not change");
        assert!(seqs.last.is_empty(), "{name}");
    }
}

#[test]
fn only_the_current_key_may_rotate_and_the_clock_must_agree() {
    let (k1, k2, k3) = (id(1), id(2), id(3));
    let mut reg = registry(&k1);
    let mut seqs = Seqs::default();
    apply(&mut reg, &mut seqs, &k1, &build_statement(BRO, &k1, &k2, 1, T0), T0, "n1").unwrap();
    // k1 is inside its overlap window: it may talk, but it may not rotate again.
    let e = apply(&mut reg, &mut seqs, &k1, &build_statement(BRO, &k1, &k3, 2, T0 + 5), T0 + 5, "n2").unwrap_err();
    assert_eq!(e.kind, Kind::KeyMismatch, "{e:?}");
    // The statement names a stale old_kid although the request is signed by the current key.
    let e = apply(&mut reg, &mut seqs, &k2, &build_statement(BRO, &k1, &k3, 2, T0 + 5), T0 + 5, "n3").unwrap_err();
    assert_eq!(e.kind, Kind::KeyMismatch, "{e:?}");
    // valid_from far from the receiver's clock.
    for vf in [T0 + 10 + MAX_SKEW_SECS + 1, T0 + 10 - MAX_SKEW_SECS - 1] {
        let e = apply(&mut reg, &mut seqs, &k2, &build_statement(BRO, &k2, &k3, 2, vf), T0 + 10, &format!("v{vf}")).unwrap_err();
        assert_eq!(e.kind, Kind::Expired, "{e:?}");
    }
    // A statement for another server name than the signer.
    let e = apply(&mut reg, &mut seqs, &k2, &build_statement("other.example", &k2, &k3, 2, T0 + 10), T0 + 10, "n4").unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest, "{e:?}");
    assert_eq!(reg.peer(BRO).unwrap().public, k2.public_b64());
    // Within the skew it goes through.
    apply(&mut reg, &mut seqs, &k2, &build_statement(BRO, &k2, &k3, 2, T0 + 10 + MAX_SKEW_SECS), T0 + 10, "n5").unwrap();
}

// ---- servers -------------------------------------------------------------------------------------------

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shelf-rotate-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

struct Srv {
    dir: PathBuf,
    host: String,
    app: Router,
    listener: Option<tokio::net::TcpListener>,
}

/// A server whose port is reserved first, so registries can name real `127.0.0.1:port` hosts.
async fn reserve(label: &str) -> Srv {
    let dir = tmp(label);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    Srv { dir, host, app: Router::new(), listener: Some(listener) }
}

impl Srv {
    fn configure(&mut self) {
        fs::write(
            self.dir.join("shelf.toml"),
            format!("[peer]\nallow_http_loopback = true\n\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n", hash_token(ADMIN)),
        )
        .unwrap();
    }
    fn pair_with(&self, other: &Srv) {
        let now = util::now_secs();
        let mut reg = Registry::load(&self.dir).unwrap();
        let key = Identity::load_or_create(&other.dir).unwrap().public_b64();
        reg.add_pending(&other.host, &key, None, &[], now - 100).unwrap();
        reg.approve(&other.host, "test", now - 90).unwrap();
        reg.save(&self.dir).unwrap();
    }
    /// Build the app and start serving (the listener stays bound the whole time).
    fn start(&mut self) {
        self.app = shelf::http::app(&self.dir).unwrap();
        let app = self.app.clone();
        let listener = self.listener.take().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
    }
    fn key(&self) -> Identity {
        Identity::load_or_create(&self.dir).unwrap()
    }
    fn registry(&self) -> Registry {
        Registry::load(&self.dir).unwrap()
    }
    async fn cli(&self, args: &[&str]) -> (i32, String, String) {
        let mut a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        a.extend(["--url".to_string(), format!("http://{}", self.host)]);
        tokio::task::spawn_blocking(move || {
            let env = Env { url: None, token: Some(ADMIN.to_string()) };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&a, &env, &mut Cursor::new(Vec::new()), &mut out, &mut err);
            (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        })
        .await
        .unwrap()
    }
}

/// A (rotates) and B (receives), paired both ways and listening.
async fn pair() -> (Srv, Srv) {
    let (mut a, mut b) = (reserve("a").await, reserve("b").await);
    a.configure();
    b.configure();
    a.key();
    b.key();
    a.pair_with(&b);
    b.pair_with(&a);
    a.start();
    b.start();
    (a, b)
}

// ---- route level, real clock -------------------------------------------------------------------------------

async fn post_signed(app: &Router, authority: &str, signer_host: &str, key: &Identity, body: &[u8]) -> (StatusCode, Value) {
    let h = sig::sign_shelf_request(key.signing_key(), signer_host, "POST", authority, PATH, None, body, None, util::now_secs(), &util::b64url(&util::random_bytes::<12>())).unwrap();
    let headers = [
        ("host", authority.to_string()),
        ("content-type", "application/json".to_string()),
        ("content-digest", h.content_digest),
        ("signature-input", h.signed.signature_input),
        ("signature", h.signed.signature),
    ];
    let r = send(app, "POST", PATH, &headers, std::str::from_utf8(body).unwrap()).await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_route_refuses_unsigned_lower_seq_and_wrong_key_requests() {
    let mut b = reserve("route").await;
    b.configure();
    // The signed authority must be this server's own name (SR5 #4), so name it.
    let toml = fs::read_to_string(b.dir.join("shelf.toml")).unwrap();
    fs::write(b.dir.join("shelf.toml"), toml.replacen("[peer]\n", "[peer]\nhost = \"b.example\"\n", 1)).unwrap();
    let a_key = id(21);
    let mut reg = Registry::default();
    let now = util::now_secs();
    reg.add_pending("a.example", &a_key.public_b64(), None, &[], now - 100).unwrap();
    reg.approve("a.example", "test", now - 90).unwrap();
    reg.save(&b.dir).unwrap();
    b.start();
    let (app, auth) = (b.app.clone(), "b.example");
    let new1 = id(22);
    let stmt = |seq: u64, old: &Identity, new: &Identity| serde_json::to_vec(&build_statement("a.example", old, new, seq, util::now_secs())).unwrap();

    // Unsigned: no signature headers at all.
    let plain = send(&app, "POST", PATH, &[("host", auth.to_string()), ("content-type", "application/json".into())], std::str::from_utf8(&stmt(1, &a_key, &new1)).unwrap()).await;
    assert_eq!(plain.status, StatusCode::UNAUTHORIZED, "{}", plain.body);
    assert!(plain.body.contains("bad_signature"), "{}", plain.body);

    // Wrong key: signed as a.example by a key that is not a.example's.
    let stranger = id(99);
    let (s, v) = post_signed(&app, auth, "a.example", &stranger, &stmt(1, &stranger, &new1)).await;
    assert_eq!(v["error"]["code"], "key_mismatch", "{s} {v}");
    assert_eq!(b.registry().peer("a.example").unwrap().public, a_key.public_b64());

    // A good statement is accepted; the same seq with another new key and a lower seq are not.
    let (s, v) = post_signed(&app, auth, "a.example", &a_key, &stmt(7, &a_key, &new1)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(b.registry().peer("a.example").unwrap().public, new1.public_b64());
    assert_eq!(Seqs::load(&b.dir).unwrap().last["a.example"], 7);
    let new2 = id(23);
    for seq in [7u64, 3] {
        let (s, v) = post_signed(&app, auth, "a.example", &new1, &stmt(seq, &new1, &new2)).await;
        assert_eq!(s, StatusCode::CONFLICT, "seq {seq}: {v}");
        assert_eq!(v["error"]["code"], "conflict", "{v}");
        assert_eq!(v["error"]["details"]["reason"], "seq_not_increasing", "{v}");
    }
    assert_eq!(b.registry().peer("a.example").unwrap().public, new1.public_b64());
    // The old key may still make ordinary calls in the overlap but may not rotate.
    let (s, v) = post_signed(&app, auth, "a.example", &a_key, &stmt(8, &a_key, &new2)).await;
    assert_eq!(v["error"]["code"], "key_mismatch", "{s} {v}");
}

// ---- end to end ------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn rotate_key_replaces_the_key_and_the_peer_accepts_both_during_the_overlap() {
    let (a, b) = pair().await;
    let old = a.key();
    let (code, out, err) = a.cli(&["rotate-key"]).await;
    assert_eq!(code, 0, "{out} / {err}");
    assert!(out.contains("Key rotated") && out.contains(&b.host), "{out}");
    let new = a.key();
    assert_ne!(new.public_b64(), old.public_b64());
    assert!(out.contains(&new.fingerprint()), "{out}");
    // B now pins the new key and keeps the old one for 24 hours.
    let reg = b.registry();
    let p = reg.peer(&a.host).unwrap();
    assert_eq!(p.public, new.public_b64());
    assert_eq!(p.key_history.len(), 1);
    assert_eq!(p.key_history[0].public, old.public_b64());
    assert!(p.key_history[0].valid_until >= util::now_secs() + OVERLAP_SECS - 60);
    assert_eq!(Seqs::load(&b.dir).unwrap().last[&a.host], 1);
    // No pending key is left behind.
    let rot = fs::read_to_string(a.dir.join("keys/rotation.toml")).unwrap();
    assert!(rot.contains("seq = 1") && !rot.contains("pending_seed"), "{rot}");

    // Both keys are accepted by B inside the overlap (real clock).
    let user = format!("root@{}", a.host);
    for who in [&new, &old] {
        let c = PeerClient::new(who.clone(), &a.host, true);
        c.call(&b.host, "grants", &user, &json!({})).await.unwrap_or_else(|e| panic!("{:?}: {e:?}", who.kid()));
    }
    // A second rotation uses seq 2 and the key pinned by the first.
    let (code, out, err) = a.cli(&["rotate-key"]).await;
    assert_eq!(code, 0, "{out} / {err}");
    assert_eq!(Seqs::load(&b.dir).unwrap().last[&a.host], 2);
    assert_eq!(b.registry().peer(&a.host).unwrap().public, a.key().public_b64());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_peer_stops_the_rotation_until_it_is_forced() {
    let (a, b) = pair().await;
    // A third peer that never listens: reserve a port and release it.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap().to_string();
    drop(l);
    {
        let mut reg = a.registry();
        let now = util::now_secs();
        reg.add_pending(&dead, &id(77).public_b64(), Some("dead"), &[], now - 100).unwrap();
        reg.approve(&dead, "test", now - 90).unwrap();
        reg.save(&a.dir).unwrap();
    }
    let old = a.key();
    let (code, out, _) = a.cli(&["rotate-key"]).await;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(&dead) && out.contains("failed") && out.contains("--force"), "{out}");
    assert_eq!(a.key().public_b64(), old.public_b64(), "the key file is unchanged");
    assert!(fs::read_to_string(a.dir.join("keys/rotation.toml")).unwrap().contains("pending_seed"));
    // B was told; it accepts the old key (overlap) and the announced one.
    let pending_new = b.registry().peer(&a.host).unwrap().public.clone();
    assert_ne!(pending_new, old.public_b64());

    // A retry reuses the same pending key and seq, and --force commits it.
    let (code, out, err) = a.cli(&["rotate-key", "--force"]).await;
    assert_eq!(code, 0, "{out} / {err}");
    assert!(out.contains("paired again"), "{out}");
    assert_eq!(a.key().public_b64(), pending_new);
    assert_eq!(Seqs::load(&b.dir).unwrap().last[&a.host], 1);
    // Usage: rotate-key takes only --force.
    let (code, _, err) = a.cli(&["rotate-key", "now"]).await;
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("rotate-key"), "{err}");
}

// ---- F11b: peer revoke ---------------------------------------------------------------------------------------------

const T_SAM: &str = "sam-token-for-revoke-tests-0123456789";

async fn call(app: &Router, op: &str, body: Value) -> (u16, Value) {
    let r = send(app, "POST", &format!("/api/{op}"), &[("authorization", format!("Bearer {T_SAM}")), ("content-type", "application/json".into())], &body.to_string()).await;
    (r.status.as_u16(), serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

/// OWNER (`bob` for the grantee, grants `sam` read on projects/demo) and GRANTEE (mount
/// `@bob`, plus `@dead` pointing at a port nobody listens on). `serve_grantee` false leaves the
/// grantee's port closed (its router still answers in-process), so a revoke notice cannot reach it.
async fn fed(serve_grantee: bool) -> (Srv, Srv, String) {
    let (mut o, mut g) = (reserve("owner").await, reserve("grantee").await);
    let dl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = dl.local_addr().unwrap().to_string();
    drop(dl);
    let now = util::now_secs();
    fs::create_dir_all(o.dir.join("notes/projects/demo")).unwrap();
    fs::write(o.dir.join("notes/projects/demo/a.md"), "# A\nowner note\n").unwrap();
    let admin = format!("[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n", hash_token(ADMIN));
    fs::write(o.dir.join("shelf.toml"), format!("[peer]\nallow_http_loopback = true\nhost = \"{}\"\n\n{admin}", o.host)).unwrap();
    fs::write(
        g.dir.join("shelf.toml"),
        format!(
            "[peer]\nallow_http_loopback = true\nhost = \"{}\"\n\n{admin}\n[[users]]\nname = \"sam\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"sam\"\nuser = \"sam\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n",
            g.host,
            hash_token(T_SAM)
        ),
    )
    .unwrap();
    let (okey, gkey) = (o.key().public_b64(), g.key().public_b64());
    let mut reg = Registry::default();
    reg.add_pending(&g.host, &gkey, Some("grantee"), &[], now - 100).unwrap();
    reg.approve(&g.host, "test", now - 90).unwrap();
    reg.save(&o.dir).unwrap();
    let mut grants = shelf::peer::ops::PeerGrants::load(&o.dir).unwrap();
    grants.add(&format!("sam@{}", g.host), "projects/demo", shelf::config::Access::Read, "root", now, None).unwrap();
    grants.add(&format!("kim@{}", g.host), "projects/demo", shelf::config::Access::Read, "root", now, None).unwrap();
    grants.save(&o.dir).unwrap();
    let mut reg = Registry::default();
    reg.add_pending(&o.host, &okey, Some("bob"), &[], now - 100).unwrap();
    reg.approve(&o.host, "test", now - 90).unwrap();
    reg.add_pending(&dead, &id(55).public_b64(), Some("dead"), &[], now - 100).unwrap();
    reg.approve(&dead, "test", now - 90).unwrap();
    reg.save(&g.dir).unwrap();
    o.start();
    if serve_grantee {
        g.start();
    } else {
        g.app = shelf::http::app(&g.dir).unwrap();
        g.listener = None;
    }
    (o, g, dead)
}

fn status_of(v: &Value, alias: &str) -> (String, String) {
    let rows = v["mounts"].as_array().unwrap_or_else(|| panic!("no mounts in {v}"));
    let r = rows.iter().find(|r| r["alias"] == alias).unwrap_or_else(|| panic!("no {alias} in {v}"));
    (r["status"].as_str().unwrap_or("").to_string(), r["status_reason"].as_str().unwrap_or("").to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_marks_both_sides_and_every_later_call_is_forbidden_peer_revoked() {
    let (o, g, dead) = fed(true).await;
    // Before: the mount works.
    let (s, v) = call(&g.app, "read", json!({ "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(&g.app, "list", json!({ "folder": "" })).await;
    assert_eq!(status_of(&v, "bob").0, "active");

    let (code, out, err) = o.cli(&["revoke", &g.host, "--yes"]).await;
    assert_eq!(code, 0, "{out} / {err}");
    assert!(out.contains("2 grants ended") && out.contains("The peer was told"), "{out}");

    // Owner side: peer revoked, every grant to its users ended.
    assert_eq!(o.registry().peer(&g.host).unwrap().status.as_str(), "revoked");
    let grants = shelf::peer::ops::PeerGrants::load(&o.dir).unwrap();
    assert_eq!(grants.grants.len(), 2);
    assert!(grants.grants.iter().all(|x| x.revoked_at.is_some()));
    // Grantee side: it was told, so the mount is revoked without asking the owner again.
    assert_eq!(g.registry().peer(&o.host).unwrap().status.as_str(), "revoked");
    let forwarded = shelf::peer::mounts::forwarded_calls(&g.dir);
    let (s, v) = call(&g.app, "read", json!({ "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(v["error"]["details"]["reason"], "peer_revoked", "{v}");
    assert_eq!(shelf::peer::mounts::forwarded_calls(&g.dir), forwarded, "nothing is forwarded to a revoked peer");
    let (_, v) = call(&g.app, "list", json!({ "folder": "" })).await;
    assert_eq!(status_of(&v, "bob"), ("revoked".into(), "peer_revoked".into()));
    // An unreachable owner is shown, not hidden.
    assert_eq!(status_of(&v, "dead").0, "unreachable");
    // Any call from the revoked host to the owner is forbidden with peer_revoked.
    let c = PeerClient::new(g.key(), &g.host, true);
    for op in ["grants", "read", "whoami"] {
        let e = c.call(&o.host, op, &format!("sam@{}", g.host), &json!({ "path": "projects/demo/a.md" })).await.unwrap_err();
        assert_eq!(e.kind, Kind::Forbidden, "{op}: {e:?}");
        assert_eq!(reason(&e), "peer_revoked", "{op}");
    }
    // Revoking twice is refused.
    let (code, _, err) = o.cli(&["revoke", &g.host, "--yes"]).await;
    assert_eq!(code, 1, "{err}");
    let _ = dead;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_grantee_is_not_told_and_finds_out_on_its_next_call() {
    let (o, g, _dead) = fed(false).await;
    let (code, out, err) = o.cli(&["revoke", &g.host, "--yes"]).await;
    assert_eq!(code, 0, "{out} / {err}");
    assert!(out.contains("could not be told") && out.contains("peer_unreachable"), "{out}");
    // The owner side is done regardless.
    assert_eq!(o.registry().peer(&g.host).unwrap().status.as_str(), "revoked");
    assert!(shelf::peer::ops::PeerGrants::load(&o.dir).unwrap().grants.iter().all(|x| x.revoked_at.is_some()));
    // The grantee still thinks the mount is active, forwards, and gets the owner's refusal.
    assert_eq!(g.registry().peer(&o.host).unwrap().status.as_str(), "active");
    let before = shelf::peer::mounts::forwarded_calls(&g.dir);
    let (s, v) = call(&g.app, "read", json!({ "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(v["error"]["details"]["reason"], "peer_revoked", "{v}");
    assert_eq!(shelf::peer::mounts::forwarded_calls(&g.dir), before + 1);
    // The listing shows the mount as revoked, not as a healthy one.
    let (_, v) = call(&g.app, "list", json!({ "folder": "" })).await;
    assert_eq!(status_of(&v, "bob").0, "revoked");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_notice_needs_a_signature_from_an_active_peer() {
    let (o, g, _dead) = fed(true).await;
    // Unsigned, or signed by a stranger claiming to be the owner: nothing changes.
    let body = serde_json::to_string(&json!({ "type": "peer-revoke", "server": o.host })).unwrap();
    let plain = send(&g.app, "POST", "/v1/peer/revoke", &[("host", g.host.clone()), ("content-type", "application/json".into())], &body).await;
    assert_eq!(plain.status, StatusCode::UNAUTHORIZED, "{}", plain.body);
    let h = sig::sign_shelf_request(id(98).signing_key(), &o.host, "POST", &g.host, "/v1/peer/revoke", None, body.as_bytes(), None, util::now_secs(), "stranger-nonce-1").unwrap();
    let headers = [
        ("host", g.host.clone()),
        ("content-type", "application/json".to_string()),
        ("content-digest", h.content_digest),
        ("signature-input", h.signed.signature_input),
        ("signature", h.signed.signature),
    ];
    let forged = send(&g.app, "POST", "/v1/peer/revoke", &headers, &body).await;
    assert!(forged.body.contains("key_mismatch"), "{}", forged.body);
    assert_eq!(g.registry().peer(&o.host).unwrap().status.as_str(), "active");
}
