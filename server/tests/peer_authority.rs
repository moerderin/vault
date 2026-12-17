//! D3: the signed authority of a pairing request is bound to the server's OWN name (`[peer] host`),
//! so a captured `established` or `handshake` request cannot be replayed to a third server.
//! Servers are real routers on 127.0.0.1:0; requests go through `oneshot` with chosen Host
//! headers. Temp dirs only.

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use vault::{
    config::{hash_token, Config},
    peer::{
        identity::Identity,
        registry::{PeerStatus, Registry},
        sig,
    },
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const ADMIN: &str = "admin-token-for-authority-tests-012345";
/// The signer ("server A"): known to B and C as a pending peer with this key.
const A: &str = "a.example";

struct Srv {
    dir: PathBuf,
    app: Router,
    host: String,
}

fn a_key() -> Identity {
    Identity::from_seed([7; 32])
}

/// A server whose `[peer] host` is its own address (`configured`), or unset. A pending record for
/// A is already in its registry.
async fn srv(label: &str, configured: bool) -> Srv {
    let dir = std::env::temp_dir().join(format!("vault-authority-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let peer_host = if configured { format!("host = \"{host}\"\n") } else { String::new() };
    fs::write(
        dir.join("vault.toml"),
        format!(
            "[peer]\nallow_http_loopback = true\n{peer_host}\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n",
            hash_token(ADMIN)
        ),
    )
    .unwrap();
    let mut reg = Registry::default();
    reg.add_pending(A, &a_key().public_b64(), None, &[], util::now_secs() - 10).unwrap();
    reg.save(&dir).unwrap();
    let app = vault::http::app(&dir).unwrap();
    let serve = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, serve.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
    });
    Srv { dir, app, host }
}

impl Srv {
    fn status_of_a(&self) -> PeerStatus {
        Registry::load(&self.dir).unwrap().peer(A).unwrap().status
    }

    async fn send(&self, req: Request<Body>) -> (u16, Value) {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

/// A signed pairing request, as A would send it to `signed_for` (the authority it signs).
fn signed(path: &str, body: &Value, signed_for: &str, nonce: &str) -> (Vec<(String, String)>, String) {
    let raw = body.to_string();
    let h = sig::sign_vault_request(a_key().signing_key(), A, "POST", signed_for, path, None, raw.as_bytes(), None, util::now_secs(), nonce).unwrap();
    (
        vec![
            ("content-digest".into(), h.content_digest),
            ("signature-input".into(), h.signed.signature_input),
            ("signature".into(), h.signed.signature),
        ],
        raw,
    )
}

/// Deliver a captured request to `to`, with the Host header the attacker chooses.
async fn deliver(to: &Srv, path: &str, headers: &[(String, String)], raw: &str, host: &str) -> (u16, Value) {
    let mut rb = Request::builder().method("POST").uri(path).header("host", host).header("content-type", "application/json");
    for (k, v) in headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    to.send(rb.body(Body::from(raw.to_string())).unwrap()).await
}

fn reason(v: &Value) -> &str {
    v["error"]["details"]["reason"].as_str().unwrap_or("")
}

#[tokio::test(flavor = "multi_thread")]
async fn established_captured_for_one_server_is_refused_by_a_third() {
    let b = srv("b", true).await;
    let c = srv("c", true).await;
    let body = json!({"protocol": "vault/1", "server": A});
    // A signs `established` for B.
    let (headers, raw) = signed("/v1/peer/established", &body, &b.host, "est-nonce-1");
    // The attacker replays it to C, setting Host to B's name so the signature verifies.
    let (s, v) = deliver(&c, "/v1/peer/established", &headers, &raw, &b.host).await;
    assert_eq!(s, 401, "{v}");
    assert_eq!(v["error"]["code"], "bad_signature", "{v}");
    assert_eq!(reason(&v), "authority_mismatch", "{v}");
    assert_eq!(c.status_of_a(), PeerStatus::Pending, "C never activated A");
    // With C's own Host the signature (made for B) does not verify either.
    let (s, v) = deliver(&c, "/v1/peer/established", &headers, &raw, &c.host).await;
    assert!(s == 401 || s == 403, "{s} {v}");
    assert_eq!(c.status_of_a(), PeerStatus::Pending);
    // Control: the intended server accepts the very same request, and then A is active there.
    let (s, v) = deliver(&b, "/v1/peer/established", &headers, &raw, &b.host).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(b.status_of_a(), PeerStatus::Active);
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_captured_for_one_server_is_refused_by_a_third_before_the_invite_is_touched() {
    let b = srv("b", true).await;
    let c = srv("c", true).await;
    // C holds an open invite; the replayed handshake names its nonce.
    let mut reg = Registry::load(&c.dir).unwrap();
    let nonce = reg.create_invite_with(util::now_secs(), vault::peer::registry::InviteExpiry::TwentyFourHours);
    reg.save(&c.dir).unwrap();
    let k = a_key();
    let body = json!({"protocol": "vault/1", "server": A, "public": k.public_b64(), "fingerprint": k.fingerprint(), "invite_nonce": nonce});
    let (headers, raw) = signed("/v1/peer/handshake", &body, &b.host, "hs-nonce-1");
    let (s, v) = deliver(&c, "/v1/peer/handshake", &headers, &raw, &b.host).await;
    assert_eq!((s, reason(&v)), (401, "authority_mismatch"), "{v}");
    assert_eq!(Registry::load(&c.dir).unwrap().invites.len(), 1, "the invite was not consumed");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_peer_host_the_host_header_is_trusted_documented_limit() {
    // No `[peer] host`: the server cannot know its own name, so the replay works. This is why the
    // setting exists; the test pins the documented fallback.
    let b = srv("b", false).await;
    let c = srv("c", false).await;
    let (headers, raw) = signed("/v1/peer/established", &json!({"protocol": "vault/1", "server": A}), &b.host, "est-nonce-2");
    let (s, v) = deliver(&c, "/v1/peer/established", &headers, &raw, &b.host).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(c.status_of_a(), PeerStatus::Active);
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_host_setting_is_validated_round_trips_and_names_the_server() {
    assert!(Config::parse("[peer]\nhost = \"Not A Host\"\n").is_err());
    let c = Config::parse("[peer]\nhost = \"Host-B.Example\"\n").unwrap();
    assert_eq!(c.peer_host.as_deref(), Some("host-b.example"));
    assert!(!c.allow_http_loopback);
    let p = std::env::temp_dir().join(format!("vault-authority-cfg-{}.toml", std::process::id()));
    c.save(&p).unwrap();
    assert_eq!(Config::load(&p).unwrap().peer_host.as_deref(), Some("host-b.example"));
    let _ = fs::remove_file(&p);
    assert!(Config::parse("").unwrap().peer_host.is_none());

    // The invite carries the configured name whatever Host the admin call arrived with, and a
    // conflicting `server` in the body is refused.
    let s = srv("s", true).await;
    let call = |body: Value| {
        let req = Request::builder()
            .method("POST")
            .uri("/v1/admin/peers/invites")
            .header("host", "something-else.example")
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        s.send(req)
    };
    let (st, v) = call(json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["server"], s.host.as_str());
    let (st, _) = call(json!({"server": "other.example"})).await;
    assert_eq!(st, 400);
}
