//! F6a: pairing (PROTOCOL section 2) between in-process servers. Each server is a real router
//! served on 127.0.0.1:0 with `peer.allow_http_loopback = true`; admin calls go through
//! `oneshot` with an explicit Host header, peer-to-peer calls travel over loopback HTTP.
//! Temp dirs only.

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use vault::{
    config::hash_token,
    peer::{
        handshake::{decode_invite, encode_invite},
        identity::Identity,
        registry::{PeerStatus, Registry},
        sig,
    },
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const ADMIN: &str = "admin-token-for-pairing-tests";
const USER: &str = "plain-user-token-for-pairing-tests";

struct Srv {
    dir: PathBuf,
    app: Router,
    /// `127.0.0.1:<port>`: the server name peers use.
    host: String,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

async fn srv(label: &str) -> Srv {
    let dir = std::env::temp_dir().join(format!("vault-pairing-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(
        dir.join("vault.toml"),
        format!(
            "[peer]\nallow_http_loopback = true\n\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[users]]\nname = \"sam\"\n\n\
             [[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"sam\"\nuser = \"sam\"\nsha256 = \"{}\"\n",
            hash_token(ADMIN),
            hash_token(USER)
        ),
    )
    .unwrap();
    let app = vault::http::app(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let serve = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, serve.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Srv { dir, app, host }
}

impl Srv {
    async fn call(&self, method: &str, path: &str, token: Option<&str>, body: Value) -> (u16, Value) {
        let mut rb = Request::builder().method(method).uri(path).header("host", &self.host).header("content-type", "application/json");
        if let Some(t) = token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let resp = self.app.clone().oneshot(rb.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn admin(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        self.call(method, path, Some(ADMIN), body).await
    }

    async fn invite(&self) -> (String, String) {
        let (s, v) = self.admin("POST", "/v1/admin/peers/invites", json!({})).await;
        assert_eq!(s, 200, "{v}");
        (v["invite"].as_str().unwrap().to_string(), v["fingerprint"].as_str().unwrap().to_string())
    }

    /// This server's own fingerprint in groups (created on first use).
    fn my_fingerprint(&self) -> String {
        Identity::load_or_create(&self.dir).unwrap().fingerprint_groups()
    }

    fn registry(&self) -> Registry {
        Registry::load(&self.dir).unwrap()
    }

    fn assert_nothing_active(&self) {
        assert!(self.registry().peers.iter().all(|p| p.status != PeerStatus::Active), "{:?}", self.registry().peers);
    }

    /// A signed peer call straight to this server, as `signer_host` with `key`.
    async fn peer_post(&self, path: &str, key: &Identity, signer_host: &str, body: &Value) -> (u16, Value) {
        let raw = body.to_string();
        let nonce = format!("t{}", N.fetch_add(1, Ordering::SeqCst));
        let h = sig::sign_vault_request(key.signing_key(), signer_host, "POST", &self.host, path, None, raw.as_bytes(), None, now(), &nonce).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("host", &self.host)
            .header("content-type", "application/json")
            .header("content-digest", h.content_digest)
            .header("signature-input", h.signed.signature_input)
            .header("signature", h.signed.signature)
            .body(Body::from(raw))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

fn code(v: &Value) -> String {
    match &v["error"] {
        Value::String(s) => s.clone(),
        o => o["code"].as_str().unwrap_or("").to_string(),
    }
}

fn reason(v: &Value) -> String {
    v["error"]["details"]["reason"].as_str().unwrap_or("").to_string()
}

fn tamper(fp: &str) -> String {
    let mut c: Vec<char> = fp.chars().collect();
    let i = c.iter().position(|ch| ch.is_ascii_hexdigit()).unwrap();
    c[i] = if c[i] == '0' { '1' } else { '0' };
    c.into_iter().collect()
}

/// Pair `b` into `a`'s invite up to the pending stage on both sides.
async fn pair_pending(a: &Srv, b: &Srv) {
    let (invite, fp_a) = a.invite().await;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "pending");
}

#[tokio::test(flavor = "multi_thread")]
async fn happy_path_ends_active_on_both_sides() {
    let a = srv("a").await;
    let b = srv("b").await;
    pair_pending(&a, &b).await;
    // Pending on both sides, nothing active yet.
    let ra = a.registry();
    let rb = b.registry();
    assert_eq!(ra.peer(&b.host).unwrap().status, PeerStatus::Pending);
    assert_eq!(rb.peer(&a.host).unwrap().status, PeerStatus::Pending);
    assert!(ra.invites.is_empty(), "the invite is used up");
    // A's admin approves after comparing B's fingerprint.
    let (s, v) = a.admin("POST", &format!("/v1/admin/peers/{}/approve", b.host), json!({"fingerprint": b.my_fingerprint(), "alias": "bob"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "active");
    let ra = a.registry();
    let rb = b.registry();
    assert_eq!(ra.peer(&b.host).unwrap().status, PeerStatus::Active);
    assert_eq!(ra.peer(&b.host).unwrap().alias, "bob");
    assert_eq!(ra.peer(&b.host).unwrap().approved_by.as_deref(), Some("root"));
    assert_eq!(rb.peer(&a.host).unwrap().status, PeerStatus::Active);
    // Pinned keys are the real ones; no private key in either registry file.
    let ida = Identity::load_or_create(&a.dir).unwrap();
    assert_eq!(rb.peer(&a.host).unwrap().public, ida.public_b64());
    let seed = fs::read_to_string(vault::peer::identity::key_path(&a.dir)).unwrap();
    assert!(!fs::read_to_string(vault::peer::registry::registry_path(&b.dir)).unwrap().contains(seed.trim()));
    // The list endpoint shows it.
    let (s, v) = a.admin("GET", "/v1/admin/peers", json!({})).await;
    assert_eq!(s, 200);
    assert_eq!(v["peers"][0]["status"], "active");
    assert_eq!(v["pending_invites"], 0);
    // Approving again is refused; a repeated `established` is harmless.
    let (s, v) = a.admin("POST", &format!("/v1/admin/peers/{}/approve", b.host), json!({"fingerprint": b.my_fingerprint()})).await;
    assert_eq!(s, 409, "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_fingerprint_at_accept_aborts_before_any_network_call_and_keeps_the_invite() {
    let a = srv("a").await;
    let b = srv("b").await;
    let (invite, fp_a) = a.invite().await;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": tamper(&fp_a)})).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(reason(&v), "fingerprint_mismatch");
    assert!(a.registry().peers.is_empty() && b.registry().peers.is_empty());
    assert_eq!(a.registry().invites.len(), 1, "A never heard of the attempt");
    a.assert_nothing_active();
    b.assert_nothing_active();
    // The right fingerprint still works afterwards.
    let (s, _) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a})).await;
    assert_eq!(s, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_fingerprint_at_approve_leaves_both_sides_pending() {
    let a = srv("a").await;
    let b = srv("b").await;
    pair_pending(&a, &b).await;
    let (s, v) = a.admin("POST", &format!("/v1/admin/peers/{}/approve", b.host), json!({"fingerprint": tamper(&b.my_fingerprint())})).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(reason(&v), "fingerprint_mismatch");
    a.assert_nothing_active();
    b.assert_nothing_active();
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Pending);
}

#[tokio::test(flavor = "multi_thread")]
async fn reused_invite_nonce_is_refused_and_leaves_nothing_active() {
    let a = srv("a").await;
    let b = srv("b").await;
    let c = srv("c").await;
    let (invite, fp_a) = a.invite().await;
    let (s, _) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a})).await;
    assert_eq!(s, 200);
    let (s, v) = c.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a})).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(code(&v), "forbidden");
    assert!(c.registry().peers.is_empty(), "C recorded nothing");
    assert!(a.registry().peer(&c.host).is_none());
    a.assert_nothing_active();
    b.assert_nothing_active();
    c.assert_nothing_active();
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_invite_is_refused_by_both_sides() {
    let a = srv("a").await;
    let b = srv("b").await;
    // A side: the stored record is expired although the invite string claims otherwise.
    let ida = Identity::load_or_create(&a.dir).unwrap();
    let mut reg = a.registry();
    let nonce = reg.create_invite_with(now() - 2 * 3600, vault::peer::registry::InviteExpiry::OneHour);
    // create_invite_with prunes on creation only; the record stays until used or pruned.
    reg.save(&a.dir).unwrap();
    let forged = vault::peer::handshake::InviteInfo {
        server: a.host.clone(),
        public: ida.public_b64(),
        fingerprint: ida.fingerprint(),
        nonce,
        expires: now() + 3600,
    };
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": encode_invite(&forged), "fingerprint": ida.fingerprint_groups()})).await;
    assert_eq!(s, 403, "{v}");
    assert!(b.registry().peers.is_empty() && a.registry().peers.is_empty());
    // B side: an invite string whose own `expires` has passed never leaves B.
    let past = vault::peer::handshake::InviteInfo { expires: now() - 5, ..forged };
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": encode_invite(&past), "fingerprint": ida.fingerprint_groups()})).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(reason(&v), "invite_expired");
    a.assert_nothing_active();
    b.assert_nothing_active();
}

#[tokio::test(flavor = "multi_thread")]
async fn swapped_key_in_the_invite_is_caught_and_nothing_becomes_active() {
    let a = srv("a").await;
    let b = srv("b").await;
    let (invite, _) = a.invite().await;
    let mut info = decode_invite(&invite).unwrap();
    let evil = Identity::generate();
    info.public = evil.public_b64();
    info.fingerprint = evil.fingerprint();
    // The admin faithfully confirms the (swapped) fingerprint printed in the forged invite.
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": encode_invite(&info), "fingerprint": evil.fingerprint_groups()})).await;
    assert_eq!(s, 401, "{v}");
    assert_eq!(code(&v), "key_mismatch");
    assert!(b.registry().peers.is_empty(), "B keeps no record of the server with the other key");
    a.assert_nothing_active();
    b.assert_nothing_active();
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_with_a_swapped_public_key_in_the_body_fails_and_keeps_the_invite() {
    let a = srv("a").await;
    let (invite, _) = a.invite().await;
    let info = decode_invite(&invite).unwrap();
    let signer = Identity::generate();
    let other = Identity::generate();
    let body = json!({"protocol": "vault/1", "server": "127.0.0.1:1", "public": other.public_b64(), "fingerprint": other.fingerprint(), "invite_nonce": info.nonce});
    let (s, v) = a.peer_post("/v1/peer/handshake", &signer, "127.0.0.1:1", &body).await;
    assert_eq!(s, 401, "{v}");
    assert_eq!(code(&v), "key_mismatch");
    // Signed with the body's key but announcing someone else's fingerprint.
    let body = json!({"protocol": "vault/1", "server": "127.0.0.1:1", "public": signer.public_b64(), "fingerprint": other.fingerprint(), "invite_nonce": info.nonce});
    let (s, v) = a.peer_post("/v1/peer/handshake", &signer, "127.0.0.1:1", &body).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(reason(&v), "fingerprint_mismatch");
    assert!(a.registry().peers.is_empty());
    assert_eq!(a.registry().invites.len(), 1, "a failed handshake does not use up the invite");
    a.assert_nothing_active();
}

#[tokio::test(flavor = "multi_thread")]
async fn unsigned_or_unknown_peer_calls_are_refused() {
    let a = srv("a").await;
    // No signature at all.
    let k0 = Identity::generate();
    let body = json!({"protocol": "vault/1", "server": "127.0.0.1:3", "public": k0.public_b64(), "fingerprint": k0.fingerprint(), "invite_nonce": "x"});
    let (s, v) = a.call("POST", "/v1/peer/handshake", None, body).await;
    assert_eq!(s, 401, "{v}");
    assert_eq!(code(&v), "bad_signature");
    // `established` from a server nobody invited.
    let k = Identity::generate();
    let (s, v) = a.peer_post("/v1/peer/established", &k, "127.0.0.1:2", &json!({"protocol": "vault/1", "server": "127.0.0.1:2"})).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(reason(&v), "peer_unknown");
    a.assert_nothing_active();
}

#[tokio::test(flavor = "multi_thread")]
async fn established_signed_with_another_key_cannot_activate_a_pending_peer() {
    let a = srv("a").await;
    let b = srv("b").await;
    pair_pending(&a, &b).await;
    // An impostor claims to be A's server on B.
    let evil = Identity::generate();
    let (s, v) = b.peer_post("/v1/peer/established", &evil, &a.host, &json!({"protocol": "vault/1", "server": a.host})).await;
    assert_eq!(s, 401, "{v}");
    assert_eq!(code(&v), "key_mismatch");
    assert_eq!(b.registry().peer(&a.host).unwrap().status, PeerStatus::Pending);
    b.assert_nothing_active();
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_endpoints_need_an_admin_token() {
    let a = srv("a").await;
    let (s, _) = a.call("POST", "/v1/admin/peers/invites", None, json!({})).await;
    assert_eq!(s, 401);
    let (s, v) = a.call("POST", "/v1/admin/peers/invites", Some(USER), json!({})).await;
    assert_eq!(s, 403, "{v}");
    let (s, _) = a.call("GET", "/v1/admin/peers", Some("nope"), json!({})).await;
    assert_eq!(s, 401);
    assert!(a.registry().invites.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn alias_that_names_a_local_user_is_refused_before_contacting_the_peer() {
    let a = srv("a").await;
    let b = srv("b").await;
    let (invite, fp_a) = a.invite().await;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a, "alias": "sam"})).await;
    assert_eq!(s, 409, "{v}");
    assert_eq!(a.registry().invites.len(), 1);
    assert!(b.registry().peers.is_empty());
    // Invalid expiry names list the valid ones.
    let (s, v) = a.admin("POST", "/v1/admin/peers/invites", json!({"expires": "forever"})).await;
    assert_eq!(s, 400);
    assert!(v["message"].as_str().unwrap().contains("1h, 6h, 24h"), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_peer_gives_a_typed_error_and_no_record() {
    let a = srv("a").await;
    let b = srv("b").await;
    let (invite, fp_a) = a.invite().await;
    let mut info = decode_invite(&invite).unwrap();
    // Point the invite at a port nobody listens on (bind and drop to find one).
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string();
    info.server = dead;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": encode_invite(&info), "fingerprint": fp_a})).await;
    assert_eq!(s, 502, "{v}");
    assert_eq!(code(&v), "peer_unreachable");
    assert_eq!(v["error"]["details"]["cause"], "refused");
    assert!(b.registry().peers.is_empty());
}

#[test]
fn invite_strings_round_trip_and_reject_garbage() {
    let id = Identity::generate();
    let info = vault::peer::handshake::InviteInfo {
        server: "host-b.example".into(),
        public: id.public_b64(),
        fingerprint: id.fingerprint(),
        nonce: "abc".into(),
        expires: 123,
    };
    assert_eq!(decode_invite(&encode_invite(&info)).unwrap(), info);
    for bad in ["", "vault-invite-v1.", "vault-invite-v1.!!!", "nonsense", "vault-invite-v2.e30"] {
        assert!(decode_invite(bad).is_err(), "{bad}");
    }
    // A fingerprint that is not the key's hash is refused.
    let mut forged = info.clone();
    forged.fingerprint = Identity::generate().fingerprint();
    assert!(decode_invite(&encode_invite(&forged)).is_err());
}
