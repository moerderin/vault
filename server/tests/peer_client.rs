//! F8: outbound peer client against local stub servers (plain loopback http, loopback TLS with an
//! rcgen self-signed certificate, and a socket that dies mid-request). No outward network.

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};
use shelf::{
    error::{Kind, ShelfError},
    peer::{
        client::{classify_error, tls_config_with_roots, PeerCall, PeerClient, BUDGET, PER_PEER_TIMEOUT},
        identity::Identity,
        registry::Registry,
        sig::Msg,
        verify::Verifier,
    },
    util,
};
use tokio::{io::AsyncReadExt, net::TcpListener};
use tower::ServiceExt;

const ME: &str = "client.example";
const USER: &str = "bob@client.example";

struct Stub {
    verifier: Verifier,
    registry: Registry,
    hits: AtomicUsize,
}

fn client_identity() -> Identity {
    Identity::from_seed([7; 32])
}

fn stub_state() -> Arc<Stub> {
    let mut registry = Registry::default();
    registry.add_pending(ME, &client_identity().public_b64(), None, &[], util::now_secs() - 100).unwrap();
    registry.approve(ME, "test", util::now_secs() - 90).unwrap();
    Arc::new(Stub { verifier: Verifier::new(util::now_secs() - 100), registry, hits: AtomicUsize::new(0) })
}

/// The owner side of the stub: verifies the signature with the F4 pipeline and answers by op.
async fn op(State(st): State<Arc<Stub>>, Path(op): Path<String>, headers: HeaderMap, uri: Uri, body: Bytes) -> Response {
    st.hits.fetch_add(1, Ordering::SeqCst);
    let authority = headers.get("host").unwrap().to_str().unwrap().to_ascii_lowercase();
    let mut msg = Msg::new("POST", &authority, uri.path(), uri.query());
    for (k, v) in &headers {
        msg.headers.push((k.as_str().to_string(), v.to_str().unwrap().to_string()));
    }
    let verified = match st.verifier.verify(&st.registry, &msg, &body, util::now_secs(), true) {
        Ok(v) => v,
        Err(e) => return shelf::http::error_response(e),
    };
    match op.as_str() {
        "read" => Json(json!({"ok": true, "acting": verified.acting_user, "echo": serde_json::from_slice::<Value>(&body).unwrap()})).into_response(),
        "list" | "write" => {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Json(json!({"late": true})).into_response()
        }
        "search" => (
            StatusCode::FORBIDDEN,
            Json(json!({"error": {"code": "forbidden", "message": "needs readwrite", "retryable": false, "outcome": "not_applied", "details": {"required": "readwrite"}}})),
        )
            .into_response(),
        "edit" => (StatusCode::CONFLICT, Json(json!({"error": {"code": "conflict", "message": "checksum mismatch", "retryable": false, "outcome": "not_applied", "details": {"current_checksum": "sha256:abc"}}}))).into_response(),
        "grants" => (StatusCode::NOT_FOUND, Json(json!({"error": "not_found", "message": "no such path"}))).into_response(),
        _ => (StatusCode::OK, "this is not json").into_response(),
    }
}

fn stub_router(st: Arc<Stub>) -> Router {
    Router::new().route("/v1/peer/op/{op}", post(op)).with_state(st)
}

async fn plain_stub() -> (String, Arc<Stub>) {
    let st = stub_state();
    let app = stub_router(st.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = l.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    (host, st)
}

/// Reads a bit of the request, then drops the socket without answering.
async fn killer_stub() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            drop(s);
        }
    });
    host
}

async fn dead_host() -> String {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string()
}

fn client(allow_http: bool) -> PeerClient {
    PeerClient::new(client_identity(), ME, allow_http).with_timeouts(Duration::from_millis(400), Duration::from_millis(800))
}

fn cause(e: &ShelfError) -> String {
    e.details.as_ref().and_then(|d| d.get("cause")).and_then(|c| c.as_str()).unwrap_or("").to_string()
}

#[test]
fn defaults_are_3_seconds_per_peer_and_5_for_the_budget() {
    assert_eq!(PER_PEER_TIMEOUT, Duration::from_secs(3));
    assert_eq!(BUDGET, Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_call_passes_the_owners_verification_pipeline() {
    let (host, st) = plain_stub().await;
    let out = client(true).call(&host, "read", USER, &json!({"path": "a.md"})).await.unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["acting"], USER);
    assert_eq!(out["echo"]["path"], "a.md");
    assert_eq!(st.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_is_refused_unless_loopback_and_flagged_and_nothing_is_sent() {
    let (host, st) = plain_stub().await;
    // Flag off: explicit http URL to loopback is refused without a connection.
    let e = client(false).call_url(&format!("http://{host}"), "read", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert_eq!(e.details.as_ref().unwrap()["reason"], "invalid_peer_url");
    // Flag off: the derived URL is https to a loopback address, which the SSRF policy refuses
    // before any connection (SR5 #8).
    let e = client(false).call(&host, "read", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert_eq!(e.details.as_ref().unwrap()["reason"], "peer_address_not_allowed");
    // Internal addresses are refused even over https, with the flag on or off.
    for target in ["https://10.1.2.3", "https://169.254.169.254", "https://192.0.2.5:8443", "https://[::1]", "https://[fd00::1]", "https://localhost", "https://2130706433", "https://0x7f.1"] {
        for flag in [false, true] {
            let r = client(flag).call_url(target, "read", USER, &json!({})).await;
            if flag && (target.contains("localhost") || target.contains("[::1]")) {
                continue; // loopback is what the flag is for
            }
            let e = r.unwrap_err();
            assert_eq!(e.details.as_ref().unwrap()["reason"], "peer_address_not_allowed", "{target} flag={flag}: {e:?}");
        }
    }
    // Flag on, non-loopback host: refused.
    let e = client(true).call_url("http://example.com", "read", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.details.as_ref().unwrap()["reason"], "invalid_peer_url", "{e:?}");
    let e = client(true).call_url("http://10.1.2.3:8080", "read", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.details.as_ref().unwrap()["reason"], "invalid_peer_url");
    // Other schemes and credentials in the URL are refused too.
    for bad in ["ftp://example.com", "example.com", "https://user@example.com", "https://"] {
        let e = client(true).call_url(bad, "read", USER, &json!({})).await.unwrap_err();
        assert_eq!(e.details.as_ref().unwrap()["reason"], "invalid_peer_url", "{bad}");
    }
    assert_eq!(st.hits.load(Ordering::SeqCst), 0, "the stub was never reached");
    // base_url: http only for loopback with the flag.
    assert_eq!(client(true).base_url("127.0.0.1:99"), "http://127.0.0.1:99");
    assert_eq!(client(true).base_url("host-b.example"), "https://host-b.example");
    assert_eq!(client(false).base_url("127.0.0.1:99"), "https://127.0.0.1:99");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_operation_and_foreign_acting_user_are_refused_before_sending() {
    let (host, st) = plain_stub().await;
    let e = client(true).call(&host, "format-disk", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert!(e.message.contains("valid options: whoami, grants, list, read"), "{}", e.message);
    let e = client(true).call(&host, "read", "bob@other.example", &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert_eq!(st.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_refused_is_cause_refused_and_not_applied_even_for_writes() {
    let host = dead_host().await;
    for op in ["read", "write"] {
        let e = client(true).call(&host, op, USER, &json!({})).await.unwrap_err();
        assert_eq!(e.kind, Kind::PeerUnreachable);
        assert_eq!(cause(&e), "refused", "{op}: {e:?}");
        assert_eq!(e.outcome(), "not_applied", "{op}");
        assert_eq!(e.peer.as_deref(), Some(host.as_str()));
        assert_eq!(e.status(), 502);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_peer_times_out_and_a_write_that_may_have_landed_is_unknown() {
    let (host, _) = plain_stub().await;
    let t = Instant::now();
    let e = client(true).call(&host, "list", USER, &json!({})).await.unwrap_err();
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert_eq!(cause(&e), "timeout");
    assert_eq!(e.outcome(), "not_applied", "a read has no effect");
    let e = client(true).call(&host, "write", USER, &json!({"path": "a.md", "content": "x"})).await.unwrap_err();
    assert_eq!(cause(&e), "timeout");
    assert_eq!(e.outcome(), "unknown");
    assert!(e.to_json()["error"]["outcome"] == "unknown");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_killed_mid_flight_reports_outcome_unknown() {
    let host = killer_stub().await;
    let e = client(true).call(&host, "write", USER, &json!({"path": "a.md", "content": "x".repeat(2000)})).await.unwrap_err();
    assert_eq!(e.kind, Kind::PeerUnreachable);
    assert_eq!(e.outcome(), "unknown", "{e:?}");
    assert!(shelf::peer::client::CAUSES.contains(&cause(&e).as_str()));
    // Same break on a read: nothing could have changed.
    let e = client(true).call(&host, "read", USER, &json!({"path": "a.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::PeerUnreachable);
    assert_eq!(e.outcome(), "not_applied");
    // Shares count as changes.
    let e = client(true).call(&host, "share.create", USER, &json!({"path": "a.md"})).await.unwrap_err();
    assert_eq!(e.outcome(), "unknown");
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_errors_reach_the_caller_unchanged_with_peer_set() {
    let (host, _) = plain_stub().await;
    let c = client(true);
    let e = c.call(&host, "search", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert_eq!(e.peer.as_deref(), Some(host.as_str()));
    assert_eq!(e.details.as_ref().unwrap()["required"], "readwrite");
    assert_eq!(e.outcome(), "not_applied");
    let e = c.call(&host, "edit", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(e.details.as_ref().unwrap()["current_checksum"], "sha256:abc");
    let e = c.call(&host, "grants", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    assert_eq!(e.peer.as_deref(), Some(host.as_str()));
    // A 200 that is not JSON is an error, never a success.
    let e = c.call(&host, "move", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.peer.as_deref(), Some(host.as_str()));
    assert_eq!(e.outcome(), "unknown");
    // A rejected signature (this server not registered at the owner) is the owner's typed error.
    let stranger = PeerClient::new(Identity::generate(), ME, true);
    let e = stranger.call(&host, "read", USER, &json!({})).await.unwrap_err();
    assert_eq!(e.kind, Kind::KeyMismatch);
    assert_eq!(e.peer.as_deref(), Some(host.as_str()));
}

fn self_signed() -> (rcgen::CertifiedKey, rustls::pki_types::CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    let der = ck.cert.der().clone();
    (ck, der)
}

async fn tls_stub(ck: &rcgen::CertifiedKey) -> (String, Arc<Stub>) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der())))
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let st = stub_state();
    let app = stub_router(st.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    async move { Ok::<_, Infallible>(app.oneshot(req.map(Body::new)).await.unwrap()) }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), svc).await;
            });
        }
    });
    (host, st)
}

#[tokio::test(flavor = "multi_thread")]
async fn https_works_with_a_trusted_certificate_and_fails_with_cause_tls_otherwise() {
    let (ck, der) = self_signed();
    let (host, st) = tls_stub(&ck).await;
    // (The loopback flag is on only so the 127.0.0.1 stub passes the address policy; the URL is https.)
    // Trusting the self-signed certificate: a normal signed call over TLS (https is used even
    // though the flag is off).
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let trusting = PeerClient::new(client_identity(), ME, true).with_tls_config(tls_config_with_roots(roots)).with_timeouts(Duration::from_secs(3), Duration::from_secs(5));
    let out = trusting.call_url(&format!("https://{host}"), "read", USER, &json!({"path": "a.md"})).await.unwrap();
    assert_eq!(out["acting"], USER);
    assert_eq!(st.hits.load(Ordering::SeqCst), 1);
    // Default (public) roots do not know this certificate: cause tls, nothing sent, even for a write.
    let strict = PeerClient::new(client_identity(), ME, true).with_timeouts(Duration::from_secs(3), Duration::from_secs(5));
    for op in ["read", "write"] {
        let e = strict.call_url(&format!("https://{host}"), op, USER, &json!({})).await.unwrap_err();
        assert_eq!(e.kind, Kind::PeerUnreachable);
        assert_eq!(cause(&e), "tls", "{op}: {e:?}");
        assert_eq!(e.outcome(), "not_applied");
    }
    assert_eq!(st.hits.load(Ordering::SeqCst), 1, "no request crossed the failed TLS connection");
}

#[test]
fn error_text_is_classified_into_the_four_causes() {
    #[derive(Debug)]
    struct E(&'static str);
    impl std::fmt::Display for E {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for E {}
    assert_eq!(classify_error(&E("dns error: failed to lookup address information: Name or service not known")), "dns");
    assert_eq!(classify_error(&E("invalid peer certificate: UnknownIssuer")), "tls");
    assert_eq!(classify_error(&E("connect timed out")), "timeout");
    assert_eq!(classify_error(&std::io::Error::from(std::io::ErrorKind::ConnectionRefused)), "refused");
    assert_eq!(classify_error(&std::io::Error::from(std::io::ErrorKind::TimedOut)), "timeout");
    assert_eq!(classify_error(&std::io::Error::other(rustls::Error::General("bad".into()))), "tls");
    assert_eq!(classify_error(&E("connection reset by peer")), "refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn fan_out_keeps_order_and_the_budget_bounds_the_slowest_peer() {
    let (fast, _) = plain_stub().await;
    let (slow, _) = plain_stub().await;
    let dead = dead_host().await;
    // Per peer 5 s but a 500 ms budget: the budget is what ends the slow call.
    let c = Arc::new(PeerClient::new(client_identity(), ME, true).with_timeouts(Duration::from_secs(5), Duration::from_millis(500)));
    let call = |peer: &str, op: &str| PeerCall { peer: peer.to_string(), op: op.to_string(), acting_user: USER.to_string(), body: json!({"path": "a.md"}) };
    let t = Instant::now();
    let out = c.call_many(vec![call(&slow, "list"), call(&fast, "read"), call(&dead, "read"), call(&slow, "write")]).await;
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    assert_eq!(out.len(), 4);
    let e0 = out[0].as_ref().unwrap_err();
    assert_eq!((cause(e0), e0.outcome()), ("timeout".to_string(), "not_applied"));
    assert_eq!(out[1].as_ref().unwrap()["ok"], true);
    assert_eq!(cause(out[2].as_ref().unwrap_err()), "refused");
    let e3 = out[3].as_ref().unwrap_err();
    assert_eq!((cause(e3), e3.outcome()), ("timeout".to_string(), "unknown"));
    assert_eq!(e3.peer.as_deref(), Some(slow.as_str()));
}

#[tokio::test(flavor = "multi_thread")]
async fn fan_out_per_peer_timeout_applies_inside_the_budget() {
    let (slow, _) = plain_stub().await;
    let (fast, _) = plain_stub().await;
    let c = Arc::new(PeerClient::new(client_identity(), ME, true).with_timeouts(Duration::from_millis(300), Duration::from_secs(5)));
    let call = |peer: &str, op: &str| PeerCall { peer: peer.to_string(), op: op.to_string(), acting_user: USER.to_string(), body: json!({}) };
    let t = Instant::now();
    let out = c.call_many(vec![call(&slow, "list"), call(&fast, "read")]).await;
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    assert_eq!(cause(out[0].as_ref().unwrap_err()), "timeout");
    assert!(out[1].is_ok());
}
