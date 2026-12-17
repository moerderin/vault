//! F7c: owner-side audit entries for peer calls (PROTOCOL 13) and rate-limit wiring (F5).
//!
//! The owner is a real router served on 127.0.0.1:0 (loopback http, `allow_http_loopback`). The
//! grantee is a `PeerClient` with its own key, as the grantee's server would use it. Temp dirs
//! only, no outward network.

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use vault::{
    config::Access,
    error::{Kind, VaultError},
    peer::{client::PeerClient, identity::Identity, ops::PeerGrants, registry::Registry, sig},
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const PEER: &str = "bob.example";
const BRO: &str = "bob@bob.example";
const AMY: &str = "amy@bob.example";
const ADMIN: &str = "admin-token-for-audit-tests-0123456789";
const USER: &str = "plain-user-token-for-audit-tests-0123456789";

struct Owner {
    dir: PathBuf,
    /// `127.0.0.1:<port>`
    host: String,
    url: String,
    app: Router,
    client: PeerClient,
}

fn grantee_identity() -> Identity {
    Identity::from_seed([42; 32])
}

fn sha(bytes: &[u8]) -> String {
    format!("sha256:{}", Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>())
}

async fn owner(label: &str) -> Owner {
    let dir = std::env::temp_dir().join(format!("vault-ops-audit-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    let notes = dir.join("notes");
    for (p, text) in [
        ("projects/demo/a.md", "# A\nthe needle is here\nsecond line\n"),
        ("projects/demo/sub/b.md", "# B\nanother needle\n"),
        ("projects/other/c.md", "# C\nneedle in a folder nobody granted\n"),
        ("private/secret.md", "# Secret\nneedle in private\n"),
    ] {
        fs::create_dir_all(notes.join(p).parent().unwrap()).unwrap();
        fs::write(notes.join(p), text).unwrap();
    }
    fs::write(
        dir.join("vault.toml"),
        format!(
            "[peer]\nallow_http_loopback = true\n\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[users]]\nname = \"sam\"\n\n\
             [[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"sam\"\nuser = \"sam\"\nsha256 = \"{}\"\n",
            vault::config::hash_token(ADMIN),
            vault::config::hash_token(USER)
        ),
    )
    .unwrap();
    // The grantee's server is a known, active peer.
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(PEER, &grantee_identity().public_b64(), None, &[], now - 100).unwrap();
    reg.approve(PEER, "test", now - 90).unwrap();
    reg.save(&dir).unwrap();
    let app = vault::http::app(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let serve = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, serve.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let client = PeerClient::new(grantee_identity(), PEER, true).with_timeouts(Duration::from_secs(5), Duration::from_secs(8));
    Owner { dir, url: format!("http://{host}"), host, app, client }
}

impl Owner {
    fn grant(&self, who: &str, folder: &str, access: Access) -> String {
        let mut t = PeerGrants::load(&self.dir).unwrap();
        let id = t.add(who, folder, access, "root", util::now_secs(), None).unwrap().id.clone();
        t.save(&self.dir).unwrap();
        id
    }

    async fn call(&self, who: &str, op: &str, body: Value) -> Result<Value, VaultError> {
        self.client.call_url(&self.url, op, who, &body).await
    }

    /// `GET /v1/admin/audit<query>` with a bearer token (or none). Returns (status, body).
    async fn audit(&self, query: &str, token: Option<&str>) -> (u16, Value) {
        let mut rb = Request::builder().method("GET").uri(format!("/v1/admin/audit{query}")).header("host", &self.host);
        if let Some(t) = token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let resp = self.app.clone().oneshot(rb.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 8 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn entries(&self, query: &str) -> Vec<Value> {
        let (s, v) = self.audit(query, Some(ADMIN)).await;
        assert_eq!(s, 200, "{v}");
        v["entries"].as_array().unwrap().clone()
    }

    /// A hand-signed request (acting user, nonce and key chosen by the test), for the cases the
    /// client refuses to build. Returns (status, body).
    async fn raw(&self, op: &str, acting: &str, nonce: &str, body: &Value) -> (u16, Value) {
        let path = format!("/v1/peer/op/{op}");
        let raw = body.to_string();
        let h = sig::sign_vault_request(grantee_identity().signing_key(), PEER, "POST", &self.host, &path, None, raw.as_bytes(), Some(acting), util::now_secs(), nonce).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(&path)
            .header("host", &self.host)
            .header("content-type", "application/json")
            .header("content-digest", h.content_digest)
            .header(sig::ACTING_USER, acting)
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


fn keyid() -> String {
    sig::keyid_for(PEER, &grantee_identity().public_bytes())
}

fn find<'a>(entries: &'a [Value], op: &str, result: &str) -> &'a Value {
    entries.iter().find(|e| e["op"] == op && e["result"] == result).unwrap_or_else(|| panic!("no {op}/{result} entry in {entries:#?}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn ok_and_denied_calls_are_audited_with_peer_actor_keyid_nonce_result_outcome() {
    let o = owner("fields").await;
    let gid = o.grant(BRO, "projects/demo", Access::Read);
    // ok read, denied (outside grant), denied (read-only write), conflict is covered below.
    o.call(BRO, "read", json!({"path": "projects/demo/a.md"})).await.unwrap();
    o.call(BRO, "read", json!({"path": "private/secret.md"})).await.unwrap_err();
    o.call(BRO, "append", json!({"path": "projects/demo/a.md", "content": "x"})).await.unwrap_err();
    // A hand-signed call with a nonce the test chose.
    let (s, _) = o.raw("whoami", BRO, "audit-nonce-whoami-1", &json!({})).await;
    assert_eq!(s, 200);
    let e = o.entries("?via=peer").await;
    assert_eq!(e.len(), 4, "{e:#?}");

    let ok = find(&e, "read", "ok");
    assert_eq!(ok["path"], "projects/demo/a.md");
    assert_eq!(ok["peer"], PEER);
    assert_eq!(ok["via"], format!("peer:{PEER}"));
    assert_eq!(ok["actor"], BRO);
    assert_eq!(ok["keyid"], keyid());
    assert_eq!(ok["outcome"], "applied");
    assert_eq!(ok["grant_id"], gid);
    assert!(ok["request_nonce"].as_str().unwrap().len() >= 16);
    assert!(ok["checksum_after"].as_str().unwrap().starts_with("sha256:"));
    assert!(ok["bytes"].as_u64().unwrap() > 0);
    assert_eq!(ok["id"].as_str().unwrap().len(), 26, "ULID");
    assert!(ok["ts"].as_str().unwrap().ends_with('Z'));
    assert_eq!(ok["peer_addr"].as_str().unwrap().split('.').next(), Some("127"));

    // Denied calls are logged too: no grant id, an error code, not applied.
    let nf = find(&e, "read", "not_found");
    assert_eq!(nf["path"], "private/secret.md");
    assert_eq!(nf["actor"], BRO);
    assert_eq!(nf["keyid"], keyid());
    assert_eq!(nf["outcome"], "not_applied");
    assert!(nf["grant_id"].is_null());
    let fb = find(&e, "append", "forbidden");
    assert_eq!(fb["outcome"], "not_applied");
    assert!(fb["grant_id"].is_null());

    // The nonce is the one the signature carried.
    let who = find(&e, "whoami", "ok");
    assert_eq!(who["request_nonce"], "audit-nonce-whoami-1");
    // Every nonce is different.
    let mut nonces: Vec<&str> = e.iter().map(|x| x["request_nonce"].as_str().unwrap()).collect();
    nonces.sort();
    nonces.dedup();
    assert_eq!(nonces.len(), 4);
    // Newest first.
    assert_eq!(e[0]["op"], "whoami");
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_record_checksums_and_move_paths_but_never_note_bodies() {
    let o = owner("bodies").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let marker = "TOP-SECRET-MARKER-9f3a";
    o.call(BRO, "write", json!({"path": "projects/demo/n.md", "content": format!("{marker} one\n"), "if_checksum": "absent", "idempotency_key": "audit-key-0001"})).await.unwrap();
    let after_write = sha(format!("{marker} one\n").as_bytes());
    o.call(BRO, "edit", json!({"path": "projects/demo/n.md", "checksum": after_write, "old_text": "one", "new_text": format!("{marker} two")})).await.unwrap();
    o.call(BRO, "append", json!({"path": "projects/demo/n.md", "content": format!("{marker} three\n")})).await.unwrap();
    o.call(BRO, "move", json!({"from": "projects/demo/n.md", "to": "projects/demo/m.md"})).await.unwrap();
    o.call(BRO, "delete", json!({"path": "projects/demo/m.md"})).await.unwrap();
    // A conflict.
    o.call(BRO, "write", json!({"path": "projects/demo/a.md", "content": marker, "if_checksum": "absent"})).await.unwrap_err();

    let e = o.entries("?via=peer&limit=50").await;
    let w = find(&e, "write", "ok");
    assert_eq!(w["idempotency_key"], "audit-key-0001");
    assert!(w["checksum_before"].is_null());
    assert_eq!(w["checksum_after"], after_write);
    assert_eq!(w["outcome"], "applied");
    let ed = find(&e, "edit", "ok");
    assert_eq!(ed["checksum_before"], after_write);
    assert_ne!(ed["checksum_after"], ed["checksum_before"]);
    let mv = find(&e, "move", "ok");
    assert_eq!(mv["path"], "projects/demo/n.md");
    assert_eq!(mv["path_to"], "projects/demo/m.md");
    let del = find(&e, "delete", "ok");
    assert_eq!(del["path"], "projects/demo/m.md");
    let cf = find(&e, "write", "conflict");
    assert_eq!(cf["outcome"], "not_applied");
    assert!(cf["checksum_before"].as_str().unwrap().starts_with("sha256:"));

    // No file the server writes holds the note text, and neither does the endpoint output.
    for name in ["peer-audit.log", "audit.log", "peer-idempotency.json"] {
        if let Ok(text) = fs::read_to_string(o.dir.join(name)) {
            assert!(!text.contains(marker), "{name} holds note text");
        }
    }
    assert!(!serde_json::to_string(&e).unwrap().contains(marker));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idempotent_replay_is_logged_as_applying_nothing() {
    let o = owner("replay").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let body = json!({"path": "projects/demo/r.md", "content": "x\n", "create": true, "idempotency_key": "replay-key-0001"});
    o.call(BRO, "append", body.clone()).await.unwrap();
    o.call(BRO, "append", body).await.unwrap();
    let e = o.entries("?via=peer").await;
    let appends: Vec<&Value> = e.iter().filter(|x| x["op"] == "append").collect();
    assert_eq!(appends.len(), 2);
    // Newest first: the replay, then the original.
    assert_eq!(appends[0]["idempotent_replay"], true);
    assert_eq!(appends[0]["outcome"], "not_applied");
    assert_eq!(appends[1]["idempotent_replay"], false);
    assert_eq!(appends[1]["outcome"], "applied");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_31st_write_in_a_minute_is_rate_limited_with_retry_after() {
    let o = owner("limit").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let p = "projects/demo/limit.md";
    // The limiter runs on the real clock (the bucket refills one token per 2 s), so on a loaded
    // machine the 31st call can find a refilled token. Write until the first refusal instead of
    // assuming exactly 30 calls fit: at least 30 must succeed, and the refusal must come
    // within a few more (each 2 s of slowness buys one extra token).
    let mut written = 0usize;
    let mut first = None;
    for i in 0..40 {
        let body = json!({"path": p, "content": "x\n", "create": true});
        match o.call(BRO, "append", body).await {
            Ok(_) => written += 1,
            Err(e) => {
                assert!(i >= 30, "refused too early at write {i}: {e:?}");
                first = Some(e);
                break;
            }
        }
    }
    let e = first.expect("a write is refused within 40 calls");
    assert_eq!(e.kind, Kind::RateLimited, "{e:?}");
    assert!(e.retry_after().unwrap() >= 1);
    assert_eq!(e.outcome(), "not_applied");
    assert!(e.is_retryable());
    // Nothing was written by the refused call.
    assert_eq!(fs::read_to_string(o.dir.join("notes").join(p)).unwrap().lines().count(), written);
    // The wire answer is 429 with Retry-After. A refill between the two calls would let one
    // through (counted as a write); the next one is refused again.
    let mut limited = 1usize;
    for n in 0..3 {
        let (s, v) = o.raw("append", BRO, &format!("limit-raw-{n}"), &json!({"path": p, "content": "x\n"})).await;
        if s == 200 {
            written += 1;
            continue;
        }
        assert_eq!(s, 429, "{v}");
        assert_eq!(v["error"]["code"], "rate_limited");
        assert!(v["error"]["details"]["retry_after"].as_u64().unwrap() >= 1);
        limited += 1;
        break;
    }
    assert_eq!(limited, 2, "the raw call was refused");
    // Reads have their own bucket and still work; another user of the same peer still writes.
    o.call(BRO, "read", json!({"path": p})).await.unwrap();
    o.grant(AMY, "projects/demo", Access::ReadWrite);
    o.call(AMY, "append", json!({"path": "projects/demo/amy.md", "content": "hi\n", "create": true})).await.unwrap();
    // The refusals are in the audit log.
    let a = o.entries("?via=peer&limit=200").await;
    let limited: Vec<&Value> = a.iter().filter(|x| x["result"] == "rate_limited").collect();
    assert_eq!(limited.len(), 2, "{limited:#?}");
    assert!(limited.iter().all(|x| x["outcome"] == "not_applied" && x["actor"] == BRO && x["keyid"] == keyid().as_str()));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_verification_is_logged_as_an_auth_failure() {
    let o = owner("auth").await;
    let (s1, _) = o.raw("whoami", BRO, "auth-nonce-1", &json!({})).await;
    assert_eq!(s1, 200);
    let (s2, _) = o.raw("whoami", BRO, "auth-nonce-1", &json!({})).await;
    assert_eq!(s2, 401);
    let (s3, _) = o.raw("whoami", "bob@elsewhere.example", "auth-nonce-2", &json!({})).await;
    assert_eq!(s3, 403);
    let e = o.entries("?via=peer").await;
    let replayed = e.iter().find(|x| x["result"] == "replayed").expect("replay logged");
    assert_eq!(replayed["action"], "auth");
    assert_eq!(replayed["via"], format!("peer:{PEER}"));
    assert_eq!(replayed["path"], "/v1/peer/op/whoami");
    assert!(e.iter().any(|x| x["result"] == "forbidden" && x["action"] == "auth"));
    // The verified call is in the table too.
    assert!(e.iter().any(|x| x["op"] == "whoami" && x["result"] == "ok"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_endpoint_is_admin_only_and_names_its_options() {
    let o = owner("endpoint").await;
    o.grant(BRO, "projects/demo", Access::Read);
    o.call(BRO, "read", json!({"path": "projects/demo/a.md"})).await.unwrap();
    o.call(BRO, "list", json!({"path": "projects/demo"})).await.unwrap();
    // No token and a plain user's token both see the same 404 as an unknown path.
    assert_eq!(o.audit("", None).await.0, 404);
    assert_eq!(o.audit("", Some(USER)).await.0, 404);
    assert_eq!(o.audit("", Some("not-a-token")).await.0, 404);
    // `limit`, `peer` and `via` work.
    assert_eq!(o.entries("?limit=1").await.len(), 1);
    assert_eq!(o.entries(&format!("?peer={PEER}")).await.len(), 2);
    assert_eq!(o.entries("?peer=nobody.example").await.len(), 0);
    assert_eq!(o.entries("?via=local").await.len(), 0);
    assert_eq!(o.entries("?via=all").await.len(), 2);
    // Anything else is refused with the valid choices listed.
    let (s, v) = o.audit("?via=everything", Some(ADMIN)).await;
    assert_eq!(s, 400);
    let m = v["message"].as_str().unwrap_or_default();
    assert!(m.contains("all") && m.contains("peer") && m.contains("local"), "{v}");
    assert_eq!(o.audit("?limit=0", Some(ADMIN)).await.0, 400);
    assert_eq!(o.audit("?limit=5000", Some(ADMIN)).await.0, 400);
    let (s, v) = o.audit("?colour=red", Some(ADMIN)).await;
    assert_eq!(s, 400);
    assert!(v["message"].as_str().unwrap().contains("limit"), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_peer_audit_log_is_private_to_the_server() {
    use std::os::unix::fs::PermissionsExt;
    let o = owner("mode").await;
    o.call(BRO, "whoami", json!({})).await.unwrap();
    let mode = fs::metadata(o.dir.join("peer-audit.log")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}
