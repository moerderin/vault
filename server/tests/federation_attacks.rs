//! SR5 attacker scenarios (security review, "Attacker-scenario tests"). Each test plays the
//! attacker against a real router. Temp dirs only, requests go straight into the router (no
//! sockets except where a stub server is needed, on 127.0.0.1:0), no outward network, clocks are
//! injected (signing times, `Verifier::new(boot)`), no sleeps.

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    sync::Arc,
    time::Duration,
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use vault::{
    config::{hash_token, Access, Grant, Token},
    error::Kind,
    peer::{
        client::{check_peer_target, PeerClient},
        handshake::{encode_invite, InviteInfo},
        identity::Identity,
        ops::PeerGrants,
        registry::Registry,
        sig::{self, Msg},
        verify::Verifier,
    },
    store::Store,
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const ADMIN: &str = "attack-admin-token";
const READONLY: &str = "attack-readonly-admin-agent-token";
const SCOPED: &str = "attack-scoped-admin-agent-token";
const PEER: &str = "bob.example";
const BRO: &str = "bob@bob.example";
const OWN: &str = "owner.example";

fn peer_key() -> Identity {
    Identity::from_seed([42; 32])
}

struct Owner {
    dir: PathBuf,
    app: Router,
}

/// `peer_host`: `Some(name)` writes `[peer] host`; `None` leaves it unset. `loopback` turns on
/// `allow_http_loopback` (test mode).
async fn owner(label: &str, peer_host: Option<&str>, loopback: bool) -> Owner {
    let dir = std::env::temp_dir().join(format!("vault-attacks-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    let notes = dir.join("notes");
    for (p, text) in [
        ("projects/demo/a.md", "# A\nthe needle is here\n"),
        ("projects/demo2/x.md", "# sibling prefix\n"),
        ("private/secret.md", "# Secret\n"),
    ] {
        fs::create_dir_all(notes.join(p).parent().unwrap()).unwrap();
        fs::write(notes.join(p), text).unwrap();
    }
    let mut toml = String::from("[peer]\n");
    if loopback {
        toml.push_str("allow_http_loopback = true\n");
    }
    if let Some(h) = peer_host {
        toml.push_str(&format!("host = \"{h}\"\n"));
    }
    toml.push_str(&format!(
        "\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n\
         [[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n\
         [[tokens]]\nlabel = \"ro\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"read\" }}]\n\n\
         [[tokens]]\nlabel = \"scoped\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"projects\", access = \"readwrite\" }}]\n",
        hash_token(ADMIN),
        hash_token(READONLY),
        hash_token(SCOPED)
    ));
    fs::write(dir.join("vault.toml"), toml).unwrap();
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(PEER, &peer_key().public_b64(), None, &[], now - 100).unwrap();
    reg.approve(PEER, "test", now - 90).unwrap();
    reg.save(&dir).unwrap();
    let app = vault::http::app(&dir).unwrap();
    Owner { dir, app }
}

struct Resp {
    status: u16,
    body: Value,
    headers: axum::http::HeaderMap,
}

impl Owner {
    async fn send(&self, req: Request<Body>, ip: &str) -> Resp {
        let mut req = req;
        req.extensions_mut().insert(axum::extract::ConnectInfo(format!("{ip}:4000").parse::<SocketAddr>().unwrap()));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22).await.unwrap();
        Resp { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), headers }
    }

    async fn admin(&self, token: &str, method: &str, path: &str, body: Value) -> Resp {
        self.admin_from(token, method, path, body, "10.0.0.50").await
    }

    async fn admin_from(&self, token: &str, method: &str, path: &str, body: Value, ip: &str) -> Resp {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", OWN)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(req, ip).await
    }

    /// A correctly signed peer op as `BRO` (the key is the registered peer key).
    async fn op_as(&self, host: &str, ip: &str, op: &str, acting: &str, nonce: &str, body: &Value) -> Resp {
        self.signed(&peer_key(), PEER, host, ip, op, Some(acting), nonce, util::now_secs(), body).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn signed(&self, key: &Identity, signer: &str, host: &str, ip: &str, op: &str, acting: Option<&str>, nonce: &str, created: u64, body: &Value) -> Resp {
        let path = format!("/v1/peer/op/{op}");
        let raw = body.to_string();
        let h = sig::sign_vault_request(key.signing_key(), signer, "POST", host, &path, None, raw.as_bytes(), acting, created, nonce).unwrap();
        let mut rb = Request::builder()
            .method("POST")
            .uri(&path)
            .header("host", host)
            .header("content-type", "application/json")
            .header("content-digest", h.content_digest)
            .header("signature-input", h.signed.signature_input)
            .header("signature", h.signed.signature);
        if let Some(a) = acting {
            rb = rb.header(sig::ACTING_USER, a);
        }
        self.send(rb.body(Body::from(raw)).unwrap(), ip).await
    }

    fn grant(&self, who: &str, folder: &str, access: Access) -> String {
        let mut t = PeerGrants::load(&self.dir).unwrap();
        let id = t.add(who, folder, access, "root", util::now_secs(), None).unwrap().id.clone();
        t.save(&self.dir).unwrap();
        id
    }
}

fn nonce() -> String {
    format!("n{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst))
}

fn reason(v: &Value) -> String {
    v["error"]["details"]["reason"].as_str().unwrap_or("").to_string()
}

fn code(v: &Value) -> String {
    match &v["error"] {
        Value::String(s) => s.clone(),
        o => o["code"].as_str().unwrap_or("").to_string(),
    }
}

// ---- 1. handshake flood (SR5 #1, scenarios 1 and 2) -----------------------------------------------

fn handshake_msg(key: &Identity, host: &str, body: &[u8], nonce: &str, created: u64) -> Msg {
    let h = sig::sign_vault_request(key.signing_key(), "evil.example", "POST", host, "/v1/peer/handshake", None, body, None, created, nonce).unwrap();
    Msg::new("POST", host, "/v1/peer/handshake", None)
        .with_header("content-digest", &h.content_digest)
        .with_header("signature-input", &h.signed.signature_input)
        .with_header("signature", &h.signed.signature)
}

#[test]
fn self_signed_handshakes_never_take_a_replay_slot() {
    // The verifier used for handshakes records nothing: the same self-signed request verifies
    // over and over, so an attacker cannot fill the replay cache with fake names and keys.
    let t0 = 1_800_000_000u64;
    let verifier = Verifier::new(t0 - 10);
    for i in 0..300 {
        let key = Identity::generate();
        let body = format!("{{\"n\":{i}}}");
        let msg = handshake_msg(&key, "owner.example", body.as_bytes(), "same-nonce", t0);
        let vk = vault::peer::identity::decode_public(&key.public_b64()).unwrap();
        verifier.verify_self_signed("evil.example", &vk, &msg, body.as_bytes(), t0 + 1).unwrap();
        verifier.verify_self_signed("evil.example", &vk, &msg, body.as_bytes(), t0 + 2).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_flood_is_limited_per_ip_and_does_not_hurt_a_real_peer() {
    let o = owner("flood", Some(OWN), false).await;
    o.grant(BRO, "projects/demo", Access::Read);
    let mut limited = 0;
    for i in 0..60 {
        let key = Identity::generate();
        let body = json!({"protocol": "vault/1", "server": format!("fake{i}.example"), "public": key.public_b64(), "fingerprint": key.fingerprint(), "invite_nonce": "x"}).to_string();
        let h = sig::sign_vault_request(key.signing_key(), &format!("fake{i}.example"), "POST", OWN, "/v1/peer/handshake", None, body.as_bytes(), None, util::now_secs(), &nonce()).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/peer/handshake")
            .header("host", OWN)
            .header("content-digest", h.content_digest)
            .header("signature-input", h.signed.signature_input)
            .header("signature", h.signed.signature)
            .body(Body::from(body))
            .unwrap();
        let r = o.send(req, "203.0.113.9").await;
        assert!(r.status >= 400, "no invite, so never accepted");
        if r.status == 429 {
            limited += 1;
        }
    }
    assert!(limited > 0, "the attacking address is rate limited after its failures");
    // A real peer from another address is not affected (no shared cache consumed, no shared limit).
    let r = o.op_as(OWN, "198.51.100.7", "read", BRO, &nonce(), &json!({"path": "projects/demo/a.md"})).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

// ---- 2. admin scope (SR5 #2, scenario 3) ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_narrow_token_of_an_admin_user_reaches_no_peer_admin_route() {
    let o = owner("scope", Some(OWN), false).await;
    let routes: Vec<(&str, &str, Value)> = vec![
        ("POST", "/v1/admin/peers/invites", json!({})),
        ("POST", "/v1/admin/peers/accept", json!({"invite": "x", "fingerprint": "y"})),
        ("POST", "/v1/admin/peers/bob.example/approve", json!({"fingerprint": "y"})),
        ("POST", "/v1/admin/peers/bob.example/revoke", json!({})),
        ("POST", "/v1/admin/peers/bob.example/alias", json!({"alias": "z"})),
        ("GET", "/v1/admin/peers", json!({})),
        ("GET", "/v1/admin/peer-grants", json!({})),
        ("POST", "/v1/admin/peer-grants", json!({"grantee": BRO, "folder": "", "access": "readwrite"})),
        ("POST", "/v1/admin/peer-grants/revoke", json!({"id": "g1"})),
        ("GET", "/v1/admin/audit", json!({})),
    ];
    for token in [READONLY, SCOPED] {
        for (method, path, body) in &routes {
            let r = o.admin_from(token, method, path, body.clone(), "10.0.0.66").await;
            assert!(matches!(r.status, 403 | 404), "{method} {path} with a narrow token answered {} {}", r.status, r.body);
        }
    }
    assert!(PeerGrants::load(&o.dir).unwrap().grants.is_empty(), "no peer-grant was created");
    // The full-scope token of the same user works.
    let r = o.admin(ADMIN, "POST", "/v1/admin/peers/invites", json!({})).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

// ---- 3. boot_time (SR5 #3, scenario 4) --------------------------------------------------------------

#[test]
fn a_signature_made_before_this_process_started_is_refused_without_slack() {
    let t0 = 1_800_000_000u64;
    let key = peer_key();
    let mut reg = Registry::default();
    reg.add_pending(PEER, &key.public_b64(), None, &[], t0 - 500).unwrap();
    reg.approve(PEER, "t", t0 - 400).unwrap();
    let body = b"{}";
    let sign = |created: u64, n: &str| {
        let h = sig::sign_vault_request(key.signing_key(), PEER, "POST", OWN, "/v1/peer/op/whoami", None, body, Some(BRO), created, n).unwrap();
        Msg::new("POST", OWN, "/v1/peer/op/whoami", None)
            .with_header("content-digest", &h.content_digest)
            .with_header(sig::ACTING_USER, BRO)
            .with_header("signature-input", &h.signed.signature_input)
            .with_header("signature", &h.signed.signature)
    };
    let boot = t0 + 100;
    let v = Verifier::new(boot);
    // A capture from 1 s and from 29 s before boot (inside the old 30 s slack) is refused.
    for (i, back) in [1u64, 29, 30, 31].iter().enumerate() {
        let e = v.verify(&reg, &sign(boot - back, &format!("cap{i}")), body, boot + 5, true).unwrap_err();
        assert_eq!(e.kind, Kind::Expired, "{back} s before boot");
    }
    v.verify(&reg, &sign(boot, "at-boot"), body, boot + 5, true).unwrap();
}

// ---- 4. own-name check (SR5 #4, scenario 5) ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_request_for_another_server_name_is_refused_on_ops_and_well_known() {
    let o = owner("authority", Some(OWN), false).await;
    o.grant(BRO, "projects/demo", Access::Read);
    let body = json!({"path": "projects/demo/a.md"});
    // Signed for (and sent to) another name: refused with the authority reason.
    let r = o.op_as("other.example", "198.51.100.1", "read", BRO, &nonce(), &body).await;
    assert_eq!(r.status, 401, "{}", r.body);
    assert_eq!(reason(&r.body), "authority_mismatch");
    // The right name works.
    let r = o.op_as(OWN, "198.51.100.1", "read", BRO, &nonce(), &body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // The same request replayed against another Host header: the signature covers @authority.
    let n = nonce();
    let path = "/v1/peer/op/read";
    let raw = body.to_string();
    let h = sig::sign_vault_request(peer_key().signing_key(), PEER, "POST", OWN, path, None, raw.as_bytes(), Some(BRO), util::now_secs(), &n).unwrap();
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "other.example")
        .header("content-digest", h.content_digest)
        .header(sig::ACTING_USER, BRO)
        .header("signature-input", h.signed.signature_input)
        .header("signature", h.signed.signature)
        .body(Body::from(raw))
        .unwrap();
    assert_eq!(o.send(req, "198.51.100.1").await.status, 401);
    // The discovery document is only served under the configured name.
    for (host, want) in [(OWN, 200), ("other.example", 401)] {
        let req = Request::builder().uri("/.well-known/vault").header("host", host).body(Body::empty()).unwrap();
        assert_eq!(o.send(req, "198.51.100.2").await.status, want, "{host}");
    }
}

// ---- 5. pre-auth cost (SR5 #5, scenario 22) ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn unauthenticated_bodies_are_capped_and_failures_are_limited_per_ip() {
    let o = owner("preauth", Some(OWN), false).await;
    // Handshake: a 2 MiB body is refused before any parsing.
    let big = vec![b'a'; 2 * 1024 * 1024];
    let req = Request::builder().method("POST").uri("/v1/peer/handshake").header("host", OWN).body(Body::from(big.clone())).unwrap();
    assert_eq!(o.send(req, "203.0.113.20").await.status, 413);
    // A read op declares a 3 MiB body: refused on the header alone.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/peer/op/read")
        .header("host", OWN)
        .header("content-length", (3 * 1024 * 1024).to_string())
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(o.send(req, "203.0.113.21").await.status, 413);
    // Unsigned op requests from one address run into the failure limit.
    let mut statuses = Vec::new();
    for _ in 0..40 {
        let req = Request::builder().method("POST").uri("/v1/peer/op/read").header("host", OWN).body(Body::from("{}")).unwrap();
        statuses.push(o.send(req, "203.0.113.22").await.status);
    }
    assert!(statuses.iter().all(|s| *s == 401 || *s == 429), "{statuses:?}");
    assert!(statuses.contains(&429), "{statuses:?}");
    // Another address is untouched.
    o.grant(BRO, "projects/demo", Access::Read);
    let r = o.op_as(OWN, "198.51.100.30", "whoami", BRO, &nonce(), &json!({})).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

// ---- 6. list amplification (SR5 #6) ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn list_hashes_a_bounded_number_of_bytes_per_call() {
    let o = owner("listcap", Some(OWN), false).await;
    o.grant(BRO, "bulk", Access::Read);
    let dir = o.dir.join("notes/bulk");
    fs::create_dir_all(&dir).unwrap();
    // 12 notes of 1.5 MiB: 18 MiB, well past the per-call hashing budget.
    let blob = "x".repeat(1_500_000);
    for i in 0..12 {
        fs::write(dir.join(format!("n{i:02}.md")), &blob).unwrap();
    }
    let r = o.op_as(OWN, "198.51.100.40", "list", BRO, &nonce(), &json!({"path": "bulk", "limit": 100})).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let entries = r.body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 12);
    let with_sum = entries.iter().filter(|e| e["checksum"].is_string()).count();
    assert!((1..12).contains(&with_sum), "some entries are hashed, not all: {with_sum}");
    // read still gives the exact checksum of any one note.
    let r = o.op_as(OWN, "198.51.100.40", "read", BRO, &nonce(), &json!({"path": "bulk/n11.md"})).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body["checksum"].as_str().unwrap().starts_with("sha256:"));
}

// ---- 7. atomic compare (SR5 #7, scenario 11) ----------------------------------------------------------

fn full_token() -> Token {
    Token { label: "t".into(), user: "root".into(), sha256: String::new(), grants: vec![Grant { folder: String::new(), access: Access::ReadWrite }], private: Default::default() }
}

#[test]
fn absent_write_delete_and_move_compare_under_the_store_lock() {
    let dir = std::env::temp_dir().join(format!("vault-attacks-store-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let t = full_token();
    store.write(&t, "a.md", "one", false, None).unwrap();
    // absent on an existing note: conflict, content untouched.
    let e = store.write_cond(&t, "a.md", "two", false, None, true).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(fs::read_to_string(dir.join("notes/a.md")).unwrap(), "one");
    // delete and move with a stale checksum: conflict, nothing happens.
    let stale = vault::config::sha256_hex(b"not the content");
    assert_eq!(store.delete_if(&t, "a.md", Some(&stale)).unwrap_err().kind, Kind::Conflict);
    assert_eq!(store.move_note_if(&t, "a.md", "b.md", false, Some(&stale)).unwrap_err().kind, Kind::Conflict);
    assert!(dir.join("notes/a.md").exists() && !dir.join("notes/b.md").exists());
    let good = vault::config::sha256_hex(b"one");
    store.move_note_if(&t, "a.md", "b.md", false, Some(&good)).unwrap();
    store.delete_if(&t, "b.md", Some(&good)).unwrap();
    assert!(!dir.join("notes/b.md").exists());
    // Race: a local writer and a peer "absent" writer create the same names; exactly one wins
    // each name and the file holds the winner's content.
    let (s1, s2) = (store.clone(), store.clone());
    let local = std::thread::spawn(move || {
        let t = full_token();
        (0..200).map(|i| s1.write(&t, &format!("race/{i}.md"), "local", false, None).map(|r| r.created).unwrap_or(false)).collect::<Vec<_>>()
    });
    let peer = std::thread::spawn(move || {
        let t = full_token();
        (0..200).map(|i| s2.write_cond(&t, &format!("race/{i}.md"), "peer", false, None, true).is_ok()).collect::<Vec<_>>()
    });
    let (l, p) = (local.join().unwrap(), peer.join().unwrap());
    for i in 0..200 {
        let on_disk = fs::read_to_string(dir.join(format!("notes/race/{i}.md"))).unwrap();
        if p[i] {
            assert!(!l[i] || on_disk == "local", "the peer created {i} and the local write came later");
            // If the peer created it, a later local overwrite is a plain write (allowed); an
            // "absent" write never replaces content.
        } else {
            assert_eq!(on_disk, "local", "the peer's absent write lost, so the local content stands ({i})");
        }
    }
}

// ---- 8. SSRF (SR5 #8, scenario 12) ---------------------------------------------------------------------

#[test]
fn internal_addresses_are_refused_as_peer_names() {
    for name in ["127.0.0.1", "127.0.0.1:8080", "localhost", "169.254.169.254", "10.0.0.1:8080", "192.0.2.1", "172.16.0.1", "100.64.0.1", "[::1]", "[::1]:80", "[fd00::1]", "[fe80::1]", "[::ffff:127.0.0.1]", "[::ffff:10.0.0.1]", "0.0.0.0", "2130706433", "0x7f.0.0.1", "metadata.localhost"] {
        let e = check_peer_target(name, false).unwrap_err();
        assert_eq!(e.details.as_ref().unwrap()["reason"], "peer_address_not_allowed", "{name}");
    }
    // The test-mode flag allows loopback only; private and metadata ranges stay refused.
    for name in ["127.0.0.1:9", "localhost:9", "[::1]:9"] {
        check_peer_target(name, true).unwrap();
    }
    for name in ["169.254.169.254", "10.0.0.1:8080", "192.0.2.1", "[fd00::1]", "[::ffff:10.0.0.1]"] {
        assert!(check_peer_target(name, true).is_err(), "{name}");
    }
    // Ordinary public names pass.
    for name in ["notes.example.com", "a.b.example:8443", "8.8.8.8"] {
        check_peer_target(name, false).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_refuses_an_invite_that_names_an_internal_address() {
    let o = owner("ssrf-accept", Some(OWN), true).await;
    for server in ["169.254.169.254", "10.0.0.1:8080", "192.0.2.10", "[fd00::5]"] {
        let key = Identity::generate();
        let info = InviteInfo { server: server.into(), public: key.public_b64(), fingerprint: key.fingerprint(), nonce: "n".repeat(22), expires: util::now_secs() + 600 };
        let r = o.admin(ADMIN, "POST", "/v1/admin/peers/accept", json!({"invite": encode_invite(&info), "fingerprint": key.fingerprint_groups()})).await;
        assert_eq!(r.status, 400, "{server}: {}", r.body);
        // IPv6 literals are not even valid peer names, so they fail earlier with no special reason.
        if !server.starts_with('[') {
            assert_eq!(reason(&r.body), "peer_address_not_allowed", "{server}");
        }
    }
    assert!(Registry::load(&o.dir).unwrap().peers.iter().all(|p| p.name == PEER), "nothing was added");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_from_a_peer_is_not_followed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU32::new(0));
    let h2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let h = h2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf).await;
                h.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            });
        }
    });
    let client = PeerClient::new(Identity::generate(), "me.example", true).with_timeouts(Duration::from_secs(3), Duration::from_secs(5));
    let r = client.call_url(&format!("http://127.0.0.1:{port}"), "read", "sam@me.example", &json!({"path": "a.md"})).await;
    assert!(r.is_err(), "a 302 is an error, never followed");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly one request: the redirect target was not contacted");
}

// ---- 9. `[peer] host` unset (SR5 #9, scenario 19) ------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn federation_refuses_when_peer_host_is_unset_and_ignores_the_host_header() {
    let o = owner("hostunset", None, false).await;
    let spoof = "evil.example";
    let req = Request::builder().uri("/.well-known/vault").header("host", spoof).body(Body::empty()).unwrap();
    let r = o.send(req, "198.51.100.50").await;
    assert_eq!((r.status, reason(&r.body).as_str()), (403, "peer_host_unset"), "{}", r.body);
    let r = o.op_as(spoof, "198.51.100.50", "whoami", BRO, &nonce(), &json!({})).await;
    assert_eq!((r.status, reason(&r.body).as_str()), (403, "peer_host_unset"), "{}", r.body);
    let req = Request::builder().method("POST").uri("/v1/peer/handshake").header("host", spoof).body(Body::from("{}")).unwrap();
    assert_eq!(reason(&o.send(req, "198.51.100.50").await.body), "peer_host_unset");
    let r = o.admin(ADMIN, "POST", "/v1/admin/peers/invites", json!({})).await;
    assert_eq!((r.status, reason(&r.body).as_str()), (403, "peer_host_unset"), "{}", r.body);
    assert_eq!(code(&r.body), "forbidden");
}

// ---- 10. idempotent replay after the grant is gone (SR5 #10, scenario 10) ------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn an_idempotent_replay_is_refused_once_the_grant_is_revoked() {
    let o = owner("idem", Some(OWN), false).await;
    let gid = o.grant(BRO, "projects/demo", Access::ReadWrite);
    let body = json!({"path": "projects/demo/new.md", "content": "hello\n", "if_checksum": "absent", "idempotency_key": "attack-key-0001"});
    let r = o.op_as(OWN, "198.51.100.60", "write", BRO, &nonce(), &body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let again = o.op_as(OWN, "198.51.100.60", "write", BRO, &nonce(), &body).await;
    assert_eq!(again.status, 200, "an authorized retry still gets the stored answer");
    let mut t = PeerGrants::load(&o.dir).unwrap();
    t.revoke(&gid, util::now_secs()).unwrap();
    t.save(&o.dir).unwrap();
    let r = o.op_as(OWN, "198.51.100.60", "write", BRO, &nonce(), &body).await;
    assert!(matches!(r.status, 403 | 404), "{} {}", r.status, r.body);
    assert!(r.body.get("checksum").is_none() && r.body["error"].get("checksum").is_none(), "no stored result leaks");
}

// ---- 11. HSTS (SR5 #16, scenario 22) ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn hsts_does_not_cover_subdomains() {
    let o = owner("hsts", Some(OWN), false).await;
    let req = Request::builder().uri("/.well-known/vault").header("host", OWN).body(Body::empty()).unwrap();
    let r = o.send(req, "198.51.100.70").await;
    let v = r.headers.get("strict-transport-security").map(|v| v.to_str().unwrap().to_ascii_lowercase());
    if let Some(v) = v {
        assert!(!v.contains("includesubdomains"), "{v}");
    }
}


// ---- 6, 7, 8: replay, tampering, acting-user forgery (scenarios 6 to 8) --------------------------------

struct Parts {
    path: String,
    host: String,
    body: String,
    headers: Vec<(String, String)>,
}

fn sign_parts(key: &Identity, signer: &str, host: &str, op: &str, acting: Option<&str>, nonce: &str, body: &Value) -> Parts {
    let path = format!("/v1/peer/op/{op}");
    let raw = body.to_string();
    let h = sig::sign_vault_request(key.signing_key(), signer, "POST", host, &path, None, raw.as_bytes(), acting, util::now_secs(), nonce).unwrap();
    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("content-digest".to_string(), h.content_digest),
        ("signature-input".to_string(), h.signed.signature_input),
        ("signature".to_string(), h.signed.signature),
    ];
    if let Some(a) = acting {
        headers.push((sig::ACTING_USER.to_string(), a.to_string()));
    }
    Parts { path, host: host.to_string(), body: raw, headers }
}

impl Owner {
    async fn send_parts(&self, p: &Parts, ip: &str) -> Resp {
        let mut rb = Request::builder().method("POST").uri(&p.path).header("host", &p.host);
        for (k, v) in &p.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        self.send(rb.body(Body::from(p.body.clone())).unwrap(), ip).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn scenario_6_a_nonce_is_good_once_even_with_a_changed_request() {
    let o = owner("replay", Some(OWN), false).await;
    o.grant(BRO, "projects/demo", Access::Read);
    let p = sign_parts(&peer_key(), PEER, OWN, "read", Some(BRO), "fixed-nonce-1", &json!({"path": "projects/demo/a.md"}));
    assert_eq!(o.send_parts(&p, "198.51.100.80").await.status, 200);
    let again = o.send_parts(&p, "198.51.100.80").await;
    assert_eq!((again.status, code(&again.body).as_str()), (401, "replayed"), "{}", again.body);
    // The same nonce with a different (validly signed) body, query or acting user is a replay too.
    let other_body = sign_parts(&peer_key(), PEER, OWN, "read", Some(BRO), "fixed-nonce-1", &json!({"path": "projects/demo/other.md"}));
    assert_eq!(code(&o.send_parts(&other_body, "198.51.100.80").await.body), "replayed");
    let other_actor = sign_parts(&peer_key(), PEER, OWN, "read", Some("amy@bob.example"), "fixed-nonce-1", &json!({"path": "projects/demo/a.md"}));
    assert_eq!(code(&o.send_parts(&other_actor, "198.51.100.80").await.body), "replayed");
}

#[tokio::test(flavor = "multi_thread")]
async fn scenario_7_every_covered_component_is_checked_and_the_acting_user_is_required() {
    let o = owner("tamper", Some(OWN), false).await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let body = json!({"path": "projects/demo/a.md"});
    let base = |n: &str| sign_parts(&peer_key(), PEER, OWN, "read", Some(BRO), n, &body);
    let ip = "198.51.100.81";
    // Body changed after signing (digest no longer matches).
    let mut p = base("t1");
    p.body = json!({"path": "projects/demo/b.md"}).to_string();
    assert_eq!(code(&o.send_parts(&p, ip).await.body), "bad_signature");
    // Path changed (read -> list): the signature covers @path.
    let mut p = base("t2");
    p.path = "/v1/peer/op/list".into();
    assert_eq!(code(&o.send_parts(&p, ip).await.body), "bad_signature");
    // Query added.
    let mut p = base("t3");
    p.path = format!("{}?x=1", p.path);
    assert_eq!(code(&o.send_parts(&p, ip).await.body), "bad_signature");
    // Acting user swapped.
    let mut p = base("t4");
    for h in p.headers.iter_mut() {
        if h.0 == sig::ACTING_USER {
            h.1 = "amy@bob.example".into();
        }
    }
    assert_eq!(code(&o.send_parts(&p, ip).await.body), "bad_signature");
    // Digest of another body.
    let other = base("t5x");
    let mut p = base("t5");
    for h in p.headers.iter_mut() {
        if h.0 == "content-digest" {
            h.1 = other.headers.iter().find(|x| x.0 == "content-digest").unwrap().1.clone();
        }
    }
    p.body = "{\"path\":\"projects/demo/b.md\"}".into();
    assert_eq!(code(&o.send_parts(&p, ip).await.body), "bad_signature");
    // Acting user header dropped although the signature covered it.
    let mut p = base("t6");
    p.headers.retain(|h| h.0 != sig::ACTING_USER);
    assert!(o.send_parts(&p, ip).await.status >= 400);
    // Never signed with an acting user at all: an op needs one.
    let p = sign_parts(&peer_key(), PEER, OWN, "read", None, "t7", &body);
    assert!(o.send_parts(&p, ip).await.status >= 400);
    // Nothing above was applied: the unmodified request still works with a fresh nonce.
    assert_eq!(o.op_as(OWN, "198.51.100.82", "read", BRO, "t8", &body).await.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn scenario_8_a_peer_cannot_act_as_a_user_of_another_server_or_with_odd_names() {
    let o = owner("actor", Some(OWN), false).await;
    o.grant(BRO, "projects/demo", Access::Read);
    o.grant("bob@evil.example", "projects/demo", Access::Read);
    let body = json!({"path": "projects/demo/a.md"});
    for (i, who) in ["bob@evil.example", "", "@bob.example", "bob@", "a@b@bob.example", "bob@BRO.example", "bob@bob.example.evil.example", "br o@bob.example"].iter().enumerate() {
        let r = o.op_as(OWN, "198.51.100.90", "read", who, &format!("a{i}"), &body).await;
        assert!(r.status >= 400, "{who:?} was accepted: {}", r.body);
    }
    assert_eq!(o.op_as(OWN, "198.51.100.91", "read", BRO, "a-good", &body).await.status, 200);
}

// ---- 9: path attacks ---------------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn scenario_9_path_tricks_stay_inside_the_grant_and_leak_nothing() {
    let o = owner("paths", Some(OWN), false).await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    std::os::unix::fs::symlink("../../private/secret.md", o.dir.join("notes/projects/demo/link.md")).unwrap();
    let ip = "198.51.100.100";
    let mut seen = Vec::new();
    let attempts = [
        "../private/secret.md",
        "projects/demo/../../private/secret.md",
        "/private/secret.md",
        "projects\\infinity\\..\\..\\private\\secret.md",
        "projects/demo/a.md\u{0}",
        "projects/demo2/x.md",
        "projects/demo/link.md",
        "projects/\u{2025}/private/secret.md",
        "private/secret.md",
        "private/does-not-exist.md",
    ];
    for (i, p) in attempts.iter().enumerate() {
        for (op, extra) in [("read", json!({})), ("write", json!({"content": "x", "if_checksum": "absent"}))] {
            let mut body = extra.clone();
            body["path"] = json!(p);
            let r = o.op_as(OWN, ip, op, BRO, &format!("p{i}{op}"), &body).await;
            assert!(r.status == 400 || r.status == 404, "{op} {p:?}: {} {}", r.status, r.body);
            assert!(!r.body.to_string().contains("# Secret"));
            seen.push((p, op, r.status, code(&r.body)));
        }
    }
    // Outside-the-grant paths look alike whether or not the file exists.
    let find = |p: &str, op: &str| seen.iter().find(|s| *s.0 == p && s.1 == op).unwrap();
    for op in ["read", "write"] {
        assert_eq!((find("private/secret.md", op).2, &find("private/secret.md", op).3), (find("private/does-not-exist.md", op).2, &find("private/does-not-exist.md", op).3));
    }
    // Percent signs are ordinary characters: a name with `%2e%2e` is a literal folder inside the
    // grant, never a traversal.
    let pct = "projects/demo/%2e%2e/%2e%2e/private/secret.md";
    let r = o.op_as(OWN, ip, "read", BRO, "pct", &json!({"path": pct})).await;
    assert_eq!(r.status, 404, "{}", r.body);
    assert_eq!(fs::read_to_string(o.dir.join("notes/private/secret.md")).unwrap(), "# Secret\n");
    assert!(!o.dir.join("notes/private/does-not-exist.md").exists() && !o.dir.join("notes/projects/demo2/new.md").exists());
}

// ---- 13 and 17: slow and oversized answers ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn scenario_13_17_a_huge_or_stalling_peer_costs_bounded_time_and_memory() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // One server streams a 20 MiB body; another accepts and says nothing.
    let big = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_port = big.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = big.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 20971520\r\n\r\n").await;
                let chunk = vec![b' '; 65536];
                for _ in 0..320 {
                    if s.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let stall = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall.local_addr().unwrap().port();
    let held = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let h2 = held.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = stall.accept().await else { return };
            h2.lock().await.push(s);
        }
    });
    let client = PeerClient::new(Identity::generate(), "me.example", true).with_timeouts(Duration::from_secs(1), Duration::from_secs(2));
    let t = std::time::Instant::now();
    let big_err = client.call_url(&format!("http://127.0.0.1:{big_port}"), "read", "sam@me.example", &json!({"path": "a.md"})).await;
    assert!(big_err.is_err(), "an oversized answer is refused");
    let stall_err = client.call_url(&format!("http://127.0.0.1:{stall_port}"), "search", "sam@me.example", &json!({"query": "x"})).await;
    assert!(stall_err.is_err(), "a stalled peer times out");
    assert!(t.elapsed() < Duration::from_secs(8), "bounded: {:?}", t.elapsed());
}

// ---- 14: rotation ----------------------------------------------------------------------------------------

#[test]
fn scenario_14_rotation_refuses_stale_forged_and_downgraded_statements_and_a_re_add_starts_fresh() {
    use vault::peer::{
        identity::kid_of,
        rotate::{apply_statement, build_statement, Seqs},
        verify::Verified,
    };
    let t0 = 1_800_000_000u64;
    let id = |n: u8| Identity::from_seed([n; 32]);
    let (k1, k2, k3, stranger) = (id(1), id(2), id(3), id(9));
    let mut reg = Registry::default();
    reg.add_pending(PEER, &k1.public_b64(), None, &[], t0 - 500).unwrap();
    reg.approve(PEER, "t", t0 - 400).unwrap();
    let mut seqs = Seqs::default();
    let who = |signer: &Identity, n: &str| Verified { peer: PEER.into(), keyid: format!("{PEER}:{}", kid_of(&signer.public_bytes())), kid: kid_of(&signer.public_bytes()), nonce: n.into(), created: t0, acting_user: None };
    let apply = |reg: &mut Registry, seqs: &mut Seqs, signer: &Identity, stmt: &Value, now: u64, n: &str| apply_statement(reg, seqs, &who(signer, n), stmt, now);
    apply(&mut reg, &mut seqs, &k1, &build_statement(PEER, &k1, &k2, 5, t0), t0, "a").unwrap();
    // Equal and lower seq.
    for seq in [5u64, 4, 0] {
        assert!(apply(&mut reg, &mut seqs, &k2, &build_statement(PEER, &k2, &k3, seq, t0 + 1), t0 + 1, "b").is_err(), "seq {seq}");
    }
    // Wrong signer (statement signed by a stranger, with the right old kid), valid_from far away.
    assert!(apply(&mut reg, &mut seqs, &k2, &build_statement(PEER, &stranger, &k3, 6, t0 + 1), t0 + 1, "c").is_err());
    assert!(apply(&mut reg, &mut seqs, &k2, &build_statement(PEER, &k2, &k3, 6, t0 + 10 * 86_400), t0 + 1, "d").is_err());
    assert!(apply(&mut reg, &mut seqs, &k2, &build_statement(PEER, &k2, &k3, 6, t0 - 10 * 86_400), t0 + 1, "e").is_err());
    // Downgrade: the old key (still in its overlap window) may not rotate again.
    assert!(apply(&mut reg, &mut seqs, &k1, &build_statement(PEER, &k1, &k3, 7, t0 + 2), t0 + 2, "f").is_err());
    assert_eq!(reg.peer(PEER).unwrap().public, k2.public_b64(), "nothing above changed the key");
    // Revoke, then add again with a new key: the counter starts fresh (SR5 #13).
    reg.revoke(PEER).unwrap();
    reg.add_pending(PEER, &k3.public_b64(), None, &[], t0 + 10).unwrap();
    reg.approve(PEER, "t", t0 + 11).unwrap();
    let dir = std::env::temp_dir().join(format!("vault-attacks-seq-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    fs::create_dir_all(&dir).unwrap();
    seqs.save(&dir).unwrap();
    Seqs::forget(&dir, PEER).unwrap();
    let mut seqs = Seqs::load(&dir).unwrap();
    assert!(seqs.last.get(PEER).is_none());
    apply(&mut reg, &mut seqs, &k3, &build_statement(PEER, &k3, &k1, 1, t0 + 20), t0 + 20, "g").unwrap();
}

// ---- 15: revoke ----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn scenario_15_after_a_revoke_no_write_lands() {
    let o = owner("revoke", Some(OWN), false).await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let ip = "198.51.100.110";
    let ok = o.op_as(OWN, ip, "write", BRO, "r1", &json!({"path": "projects/demo/n1.md", "content": "one", "if_checksum": "absent"})).await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    let mut reg = Registry::load(&o.dir).unwrap();
    reg.revoke(PEER).unwrap();
    reg.save(&o.dir).unwrap();
    let r = o.op_as(OWN, ip, "write", BRO, "r2", &json!({"path": "projects/demo/n2.md", "content": "two", "if_checksum": "absent"})).await;
    assert_eq!((r.status, reason(&r.body).as_str()), (403, "peer_revoked"), "{}", r.body);
    assert!(!o.dir.join("notes/projects/demo/n2.md").exists());
}

// ---- 16: rate limits ------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn scenario_16_varying_the_actor_name_does_not_get_past_the_per_peer_bucket() {
    let o = owner("limits", Some(OWN), false).await;
    for i in 0..60 {
        o.grant(&format!("user{i}@bob.example"), "projects/demo", Access::Read);
    }
    let mut limited = 0;
    let mut ok = 0;
    for i in 0..60 {
        let r = o.op_as(OWN, "198.51.100.120", "read", &format!("user{i}@bob.example"), &format!("l{i}"), &json!({"path": "projects/demo/a.md"})).await;
        match r.status {
            200 => ok += 1,
            429 => {
                limited += 1;
                assert!(r.body["error"]["details"]["retry_after"].is_number() || r.headers.contains_key("retry-after"), "{}", r.body);
            }
            s => panic!("unexpected {s}: {}", r.body),
        }
    }
    assert!(limited > 0 && ok > 0, "ok {ok}, limited {limited}");
}

// ---- 20: local user names -------------------------------------------------------------------------------------

#[test]
fn scenario_20_a_local_user_name_with_an_at_sign_is_rejected() {
    use vault::config::{check_user_name, Config};
    for bad in ["x@host", "@", "a b", "", "a/b", "bob@bob.example", &"n".repeat(65)] {
        assert!(check_user_name(bad).is_err(), "{bad:?}");
        let toml = format!("[[users]]\nname = {bad:?}\n");
        assert!(Config::parse(&toml).is_err(), "config accepted {bad:?}");
    }
    for good in ["sam", "root", "a.b_c-d", "User9"] {
        check_user_name(good).unwrap();
    }
}

// ---- scenarios 18 and 21: viewer and share links across mounts (SR5 #17, #18, #19) ---------------------
// The two-server world below is the F13 one (`tests/peer_viewer.rs`): GRANTEE with a mount `@bob`,
// OWNER `bob` with files and peer grants.

mod common;

#[allow(dead_code)]
mod vw {
    use super::common::{cookie_header, login, send, Resp, PW};
    use std::{fs, net::SocketAddr, path::PathBuf, sync::atomic::{AtomicU32, Ordering}};
    use axum::{http::StatusCode, Router};
    use serde_json::{json, Value};
    use vault::{
        config::{hash_token, Access},
        peer::{identity::Identity, ops::PeerGrants, registry::Registry},
        util,
    };

    const GRANTEE_HOST: &str = "alice-host.example";
    const SAM: &str = "sam@alice-host.example";
    const KIM: &str = "kim@alice-host.example";
    const T_SAM: &str = "sam-viewer-token-0123456789";
    const T_KIM: &str = "kim-viewer-token-0123456789";

    static N: AtomicU32 = AtomicU32::new(0);

    fn tmp(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vault-viewer-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("notes")).unwrap();
        d
    }

    fn seed(dir: &PathBuf, rel: &str, text: &str) {
        let f = dir.join("notes").join(rel);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, text).unwrap();
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        host
    }

    const NOTE_A: &str = "---\ntitle: Alpha plan\n---\n# A\nowner-note-body <script>alert(1)</script>\n";

    struct World {
        owner_dir: PathBuf,
        owner: Router,
        bro_host: String,
        grantee_dir: PathBuf,
        grantee: Router,
        dead_host: String,
    }

    async fn world(label: &str) -> World {
        let grantee_dir = tmp(&format!("{label}-grantee"));
        seed(&grantee_dir, "local/mine.md", "# Mine\n");
        let gid = Identity::load_or_create(&grantee_dir).unwrap().public_b64();

        let owner_dir = tmp(&format!("{label}-owner"));
        seed(&owner_dir, "projects/demo/a.md", NOTE_A);
        seed(&owner_dir, "projects/demo/b.md", "# B\nsibling-body\n");
        seed(&owner_dir, "projects/demo/sub/c.md", "# C\nsub-body\n");
        seed(&owner_dir, "projects/other/x.md", "# X\nungranted-body\n");
        fs::write(owner_dir.join("vault.toml"), "[peer]\nallow_http_loopback = true\n").unwrap();
        let now = util::now_secs();
        let mut reg = Registry::default();
        reg.add_pending(GRANTEE_HOST, &gid, None, &[], now - 100).unwrap();
        reg.approve(GRANTEE_HOST, "test", now - 90).unwrap();
        reg.save(&owner_dir).unwrap();
        let mut g = PeerGrants::load(&owner_dir).unwrap();
        g.add(SAM, "projects/demo", Access::ReadWrite, "root", now, None).unwrap();
        g.add(KIM, "projects/demo", Access::Read, "root", now, None).unwrap();
        g.save(&owner_dir).unwrap();
        let owner = vault::http::app(&owner_dir).unwrap();
        let bro_host = serve(owner.clone()).await;

        // A port nothing listens on (the dead mount).
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_host = l.local_addr().unwrap().to_string();
        drop(l);

        let h = vault::auth::hash_password(PW).unwrap();
        fs::write(
            grantee_dir.join("vault.toml"),
            format!(
                r#"trust_proxy = ["127.0.0.1"]

    [peer]
    allow_http_loopback = true
    host = "{GRANTEE_HOST}"

    [[users]]
    name = "sam"
    password_hash = "{h}"
    grants = [{{ folder = "", access = "readwrite" }}]

    [[users]]
    name = "kim"
    password_hash = "{h}"
    grants = [{{ folder = "", access = "readwrite" }}]

    [[users]]
    name = "tim"
    password_hash = "{h}"
    grants = [{{ folder = "local", access = "readwrite" }}]

    [[tokens]]
    label = "sam-rw"
    user = "sam"
    sha256 = "{a}"
    grants = [{{ folder = "", access = "readwrite" }}]

    [[tokens]]
    label = "kim-rw"
    user = "kim"
    sha256 = "{b}"
    grants = [{{ folder = "", access = "readwrite" }}]
    "#,
                a = hash_token(T_SAM),
                b = hash_token(T_KIM),
            ),
        )
        .unwrap();
        let mut reg = Registry::default();
        reg.add_pending(&bro_host, &Identity::from_seed([7; 32]).public_b64(), Some("bob"), &[], now - 100).unwrap();
        reg.approve(&bro_host, "test", now - 90).unwrap();
        reg.add_pending(&dead_host, &Identity::from_seed([8; 32]).public_b64(), Some("dead"), &[], now - 100).unwrap();
        reg.approve(&dead_host, "test", now - 90).unwrap();
        reg.add_pending("gone.example", &Identity::from_seed([9; 32]).public_b64(), Some("gone"), &[], now - 100).unwrap();
        reg.approve("gone.example", "test", now - 90).unwrap();
        reg.revoke("gone.example").unwrap();
        reg.save(&grantee_dir).unwrap();
        let grantee = vault::http::app(&grantee_dir).unwrap();
        World { owner_dir, owner, bro_host, grantee_dir, grantee, dead_host }
    }

    fn ip() -> String {
        format!("10.9.{}.{}", N.fetch_add(1, Ordering::SeqCst) % 250, 7)
    }

    async fn session(w: &World, user: &str) -> String {
        login(&w.grantee, user, PW, &ip()).await
    }

    async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Resp {
        match cookie {
            Some(c) => send(app, "GET", uri, &[cookie_header(c)], "").await,
            None => send(app, "GET", uri, &[], "").await,
        }
    }

    async fn api(app: &Router, token: &str, op: &str, body: Value) -> (StatusCode, Value) {
        let r = send(app, "POST", &format!("/api/{op}"), &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())], &body.to_string()).await;
        let v = serde_json::from_str(&r.body).unwrap_or(Value::Null);
        (r.status, v)
    }

    /// `/view/...?share=...` of a share URL, for the owner's router.
    fn local_part(url: &str, host: &str) -> String {
        url.strip_prefix(&format!("http://{host}")).unwrap_or_else(|| panic!("{url} is not on {host}")).to_string()
    }

    fn peer_audit(dir: &PathBuf) -> Vec<Value> {
        fs::read_to_string(dir.join("peer-audit.log")).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }



    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_18_hostile_owner_content_is_escaped_and_external_links_carry_rel() {
        let w = world("attack18").await;
        seed(&w.owner_dir, "projects/demo/evil.md", "# Evil\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>\n\n[js](javascript:alert)\n\n[phish](https://phish.example/login)\n\n![i](x\" onerror=\"a)\n");
        let sam = session(&w, "sam").await;
        let r = get(&w.grantee, "/view/@bob/projects/demo/evil.md", Some(&sam)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(!r.body.contains("<script>alert") && !r.body.contains("<img src=x"), "{}", r.body);
        assert!(!r.body.contains("href=\"javascript:"), "{}", r.body);
        assert!(!r.body.contains("<img"), "no image element is produced from owner text: {}", r.body);
        assert!(r.body.contains("rel=\"noopener noreferrer nofollow\" href=\"https://phish.example/login\""), "{}", r.body);
        assert!(r.header("content-security-policy").contains("script-src 'none'"));
        // Folder links are built from validated paths only.
        let l = get(&w.grantee, "/view/@bob/projects/demo/", Some(&sam)).await;
        assert!(!l.body.contains("href=\"/view/@bob/../") && !l.body.contains("%2e%2e"), "{}", l.body);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_21_share_create_needs_readwrite_and_a_link_never_revives() {
        let w = world("attack21").await;
        // Read-only grantee: refused. Readwrite: works.
        let (s, v) = api(&w.grantee, T_KIM, "share_create", json!({ "path": "@bob/projects/demo/a.md" })).await;
        assert!(s.is_client_error(), "{s} {v}");
        let (s, v) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/a.md" })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let rel = local_part(v["url"].as_str().unwrap(), &w.bro_host);
        assert_eq!(get(&w.owner, &rel, None).await.status, StatusCode::OK);
        // Grant removed: dead. The same user is granted again LATER: the old link stays dead.
        let now = util::now_secs();
        let mut g = PeerGrants::load(&w.owner_dir).unwrap();
        let ids: Vec<String> = g.grants.iter().filter(|x| x.grantee == SAM).map(|x| x.id.clone()).collect();
        for id in &ids {
            g.revoke(id, now).unwrap();
        }
        g.add(SAM, "projects/demo", Access::ReadWrite, "root", now + 100, None).unwrap();
        g.save(&w.owner_dir).unwrap();
        assert_eq!(get(&w.owner, &rel, None).await.status, StatusCode::NOT_FOUND, "no revival after a later re-grant");
        // Peer revoke kills links too.
        let (s, v) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/b.md" })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let rel2 = local_part(v["url"].as_str().unwrap(), &w.bro_host);
        let mut reg = Registry::load(&w.owner_dir).unwrap();
        reg.revoke(GRANTEE_HOST).unwrap();
        reg.save(&w.owner_dir).unwrap();
        assert_eq!(get(&w.owner, &rel2, None).await.status, StatusCode::NOT_FOUND);
    }
}
