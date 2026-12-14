//! F7a: owner-side read operations `/v1/peer/op/{whoami,grants,list,read,search}`.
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
use shelf::{
    config::Access,
    error::{Kind, ShelfError},
    peer::{client::PeerClient, identity::Identity, ops::PeerGrants, registry::Registry, sig},
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const PEER: &str = "bob.example";
const BRO: &str = "bob@bob.example";
const AMY: &str = "amy@bob.example";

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
    let dir = std::env::temp_dir().join(format!("shelf-ops-read-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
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
    fs::write(dir.join("shelf.toml"), "[peer]\nallow_http_loopback = true\n").unwrap();
    // The grantee's server is a known, active peer.
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(PEER, &grantee_identity().public_b64(), None, &[], now - 100).unwrap();
    reg.approve(PEER, "test", now - 90).unwrap();
    reg.save(&dir).unwrap();
    let app = shelf::http::app(&dir).unwrap();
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

    async fn call(&self, who: &str, op: &str, body: Value) -> Result<Value, ShelfError> {
        self.client.call_url(&self.url, op, who, &body).await
    }

    /// A hand-signed request (acting user, nonce and key chosen by the test), for the cases the
    /// client refuses to build. Returns (status, body).
    async fn raw(&self, op: &str, acting: &str, nonce: &str, body: &Value) -> (u16, Value) {
        let path = format!("/v1/peer/op/{op}");
        let raw = body.to_string();
        let h = sig::sign_shelf_request(grantee_identity().signing_key(), PEER, "POST", &self.host, &path, None, raw.as_bytes(), Some(acting), util::now_secs(), nonce).unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn whoami_names_the_acting_user_and_the_owner() {
    let o = owner("whoami").await;
    let v = o.call(BRO, "whoami", json!({})).await.unwrap();
    assert_eq!(v["user"], BRO);
    assert_eq!(v["server"], o.host);
    assert_eq!(v["protocol"], "shelf/1");
}

#[tokio::test(flavor = "multi_thread")]
async fn grants_returns_only_the_acting_users_own_grants() {
    let o = owner("grants").await;
    let id = o.grant(BRO, "projects/demo", Access::Read);
    o.grant(AMY, "projects/other", Access::ReadWrite);
    let v = o.call(BRO, "grants", json!({})).await.unwrap();
    let list = v["grants"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{v}");
    assert_eq!(list[0]["folder"], "projects/demo/");
    assert_eq!(list[0]["access"], "read");
    assert_eq!(list[0]["id"], id);
    let none = o.call("zed@bob.example", "grants", json!({})).await.unwrap();
    assert_eq!(none["grants"].as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn granted_read_returns_content_and_checksum() {
    let o = owner("read").await;
    o.grant(BRO, "projects/demo", Access::Read);
    let v = o.call(BRO, "read", json!({"path": "projects/demo/a.md"})).await.unwrap();
    let on_disk = fs::read(o.dir.join("notes/projects/demo/a.md")).unwrap();
    assert_eq!(v["content"], String::from_utf8(on_disk.clone()).unwrap());
    assert_eq!(v["checksum"], sha(&on_disk));
    assert_eq!(v["size"], on_disk.len());
    assert_eq!(v["path"], "projects/demo/a.md");
    assert!(v["mtime"].as_str().unwrap().ends_with('Z'));
    // A path without the extension is normalized the way local calls do it.
    let v2 = o.call(BRO, "read", json!({"path": "projects/demo/sub//b"})).await.unwrap();
    assert_eq!(v2["path"], "projects/demo/sub/b.md");
}

#[tokio::test(flavor = "multi_thread")]
async fn ungranted_paths_are_not_found_never_forbidden() {
    let o = owner("outside").await;
    o.grant(BRO, "projects/demo", Access::Read);
    // Exists but is not granted, versus does not exist at all: the same answer.
    let existing = o.call(BRO, "read", json!({"path": "private/secret.md"})).await.unwrap_err();
    let missing = o.call(BRO, "read", json!({"path": "private/nothing-here.md"})).await.unwrap_err();
    let sibling = o.call(BRO, "read", json!({"path": "projects/other/c.md"})).await.unwrap_err();
    for e in [&existing, &missing, &sibling] {
        assert_eq!(e.kind, Kind::NotFound, "{e:?}");
        assert_eq!(e.code(), "not_found");
    }
    // The grant folder name as a prefix of another folder does not count.
    fs::create_dir_all(o.dir.join("notes/projects/demo-two")).unwrap();
    fs::write(o.dir.join("notes/projects/demo-two/x.md"), "x").unwrap();
    let e = o.call(BRO, "read", json!({"path": "projects/demo-two/x.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    // Listing and searching outside the grant are not_found as well.
    assert_eq!(o.call(BRO, "list", json!({"path": "private"})).await.unwrap_err().kind, Kind::NotFound);
    assert_eq!(o.call(BRO, "search", json!({"query": "needle", "scope": "private"})).await.unwrap_err().kind, Kind::NotFound);
    // Dot-dot is refused as a bad request before any grant logic.
    let e = o.call(BRO, "read", json!({"path": "projects/demo/../../private/secret.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    // A user without any grant sees nothing anywhere.
    assert_eq!(o.call(AMY, "read", json!({"path": "projects/demo/a.md"})).await.unwrap_err().kind, Kind::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_symlink_out_of_the_grant_is_not_found() {
    let o = owner("symlink").await;
    o.grant(BRO, "projects/demo", Access::Read);
    std::os::unix::fs::symlink(o.dir.join("notes/private/secret.md"), o.dir.join("notes/projects/demo/link.md")).unwrap();
    let e = o.call(BRO, "read", json!({"path": "projects/demo/link.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound, "{e:?}");
    assert!(!e.message.contains("Secret"));
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_and_expired_grants_fail_on_the_very_next_call() {
    let o = owner("revoke").await;
    let id = o.grant(BRO, "projects/demo", Access::Read);
    assert!(o.call(BRO, "read", json!({"path": "projects/demo/a.md"})).await.is_ok());
    // Revoke on disk: no restart, no cache.
    let mut t = PeerGrants::load(&o.dir).unwrap();
    t.revoke(&id, util::now_secs()).unwrap();
    t.save(&o.dir).unwrap();
    let e = o.call(BRO, "read", json!({"path": "projects/demo/a.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    assert_eq!(o.call(BRO, "grants", json!({})).await.unwrap()["grants"].as_array().unwrap().len(), 0);
    // A new grant works at once.
    o.grant(BRO, "projects/demo/sub", Access::Read);
    assert!(o.call(BRO, "read", json!({"path": "projects/demo/sub/b.md"})).await.is_ok());
    assert_eq!(o.call(BRO, "read", json!({"path": "projects/demo/a.md"})).await.unwrap_err().kind, Kind::NotFound);
    // An expired grant is as good as none.
    let mut t = PeerGrants::load(&o.dir).unwrap();
    t.add(BRO, "projects/other", Access::Read, "root", util::now_secs() - 100, Some(util::now_secs() - 1)).unwrap();
    t.save(&o.dir).unwrap();
    assert_eq!(o.call(BRO, "read", json!({"path": "projects/other/c.md"})).await.unwrap_err().kind, Kind::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_grants_file_grants_nothing() {
    let o = owner("damaged").await;
    o.grant(BRO, "projects/demo", Access::Read);
    fs::write(o.dir.join("peer-grants.toml"), "this is = not [valid toml").unwrap();
    let e = o.call(BRO, "read", json!({"path": "projects/demo/a.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Internal);
}

#[tokio::test(flavor = "multi_thread")]
async fn overlapping_grants_are_both_listed() {
    let o = owner("specific").await;
    o.grant(BRO, "projects", Access::ReadWrite);
    o.grant(BRO, "projects/demo", Access::Read);
    let v = o.call(BRO, "grants", json!({})).await.unwrap();
    assert_eq!(v["grants"].as_array().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn list_pages_recurses_and_hides_ungranted_folders() {
    let o = owner("list").await;
    o.grant(BRO, "projects/demo", Access::Read);
    let v = o.call(BRO, "list", json!({"path": "projects/demo"})).await.unwrap();
    let e = v["entries"].as_array().unwrap();
    let paths: Vec<&str> = e.iter().map(|x| x["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["projects/demo/a.md", "projects/demo/sub"]);
    assert_eq!(e[0]["kind"], "file");
    assert_eq!(e[0]["checksum"], sha(&fs::read(o.dir.join("notes/projects/demo/a.md")).unwrap()));
    assert_eq!(e[1]["kind"], "dir");
    assert!(e[1]["checksum"].is_null());
    assert!(v["next_cursor"].is_null());
    // Depth 2 includes the nested file.
    let deep = o.call(BRO, "list", json!({"path": "projects/demo/", "depth": 2})).await.unwrap();
    let dp: Vec<&str> = deep["entries"].as_array().unwrap().iter().map(|x| x["path"].as_str().unwrap()).collect();
    assert_eq!(dp, ["projects/demo/a.md", "projects/demo/sub", "projects/demo/sub/b.md"]);
    // Pages of one, following the cursor to the end.
    let mut seen = Vec::new();
    let mut cursor = Value::Null;
    for _ in 0..5 {
        let p = o.call(BRO, "list", json!({"path": "projects/demo", "depth": 2, "limit": 1, "cursor": cursor})).await.unwrap();
        seen.extend(p["entries"].as_array().unwrap().iter().map(|x| x["path"].as_str().unwrap().to_string()));
        cursor = p["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert_eq!(seen, dp);
    // The root shows only the way down to the grant, nothing else.
    let root = o.call(BRO, "list", json!({})).await.unwrap();
    let rp: Vec<&str> = root["entries"].as_array().unwrap().iter().map(|x| x["path"].as_str().unwrap()).collect();
    assert_eq!(rp, ["projects"]);
    let projects = o.call(BRO, "list", json!({"path": "projects"})).await.unwrap();
    let pp: Vec<&str> = projects["entries"].as_array().unwrap().iter().map(|x| x["path"].as_str().unwrap()).collect();
    assert_eq!(pp, ["projects/demo"]);
    // Out-of-range options are rejected, not clamped.
    assert_eq!(o.call(BRO, "list", json!({"path": "projects/demo", "depth": 99})).await.unwrap_err().kind, Kind::BadRequest);
    assert_eq!(o.call(BRO, "list", json!({"path": "projects/demo", "limit": 0})).await.unwrap_err().kind, Kind::BadRequest);
    assert_eq!(o.call(BRO, "list", json!({"path": "projects/demo", "cursor": "%%%"})).await.unwrap_err().kind, Kind::BadRequest);
}

#[tokio::test(flavor = "multi_thread")]
async fn search_covers_only_granted_folders_and_pages() {
    let o = owner("search").await;
    o.grant(BRO, "projects/demo", Access::Read);
    let v = o.call(BRO, "search", json!({"query": "needle"})).await.unwrap();
    let r = v["results"].as_array().unwrap();
    let paths: Vec<&str> = r.iter().map(|x| x["path"].as_str().unwrap()).collect();
    assert_eq!(paths.len(), 2, "{v}");
    assert!(paths.iter().all(|p| p.starts_with("projects/demo/")), "{paths:?}");
    assert!(r[0]["line"].as_u64().unwrap() >= 1);
    assert!(r[0]["snippet"].as_str().unwrap().contains("needle"));
    assert!(r[0]["score"].as_f64().unwrap() >= r[1]["score"].as_f64().unwrap());
    assert!(r[0]["checksum"].as_str().unwrap().starts_with("sha256:"));
    assert!(r[0]["mtime"].as_str().unwrap().ends_with('Z'));
    // Scoped search, then paging with limit 1.
    let scoped = o.call(BRO, "search", json!({"query": "needle", "scope": "projects/demo/sub/"})).await.unwrap();
    assert_eq!(scoped["results"].as_array().unwrap().len(), 1);
    let p1 = o.call(BRO, "search", json!({"query": "needle", "limit": 1})).await.unwrap();
    assert_eq!(p1["results"].as_array().unwrap().len(), 1);
    let cursor = p1["next_cursor"].clone();
    assert!(cursor.is_string());
    let p2 = o.call(BRO, "search", json!({"query": "needle", "limit": 1, "cursor": cursor})).await.unwrap();
    assert_eq!(p2["results"].as_array().unwrap().len(), 1);
    assert!(p2["next_cursor"].is_null());
    assert_ne!(p1["results"][0]["path"], p2["results"][0]["path"]);
    // A user with no grants gets no results, not an error that hints at content.
    let none = o.call(AMY, "search", json!({"query": "needle"})).await.unwrap();
    assert_eq!(none["results"].as_array().unwrap().len(), 0);
    // Limit above 100 and an empty query are refused.
    assert_eq!(o.call(BRO, "search", json!({"query": "needle", "limit": 101})).await.unwrap_err().kind, Kind::BadRequest);
    assert_eq!(o.call(BRO, "search", json!({"query": "  "})).await.unwrap_err().kind, Kind::BadRequest);
}

#[tokio::test(flavor = "multi_thread")]
async fn verification_failures_and_unknown_operations() {
    let o = owner("verify").await;
    o.grant(BRO, "projects/demo", Access::Read);
    // A peer may only act for its own users (F4 step 7).
    let (s, v) = o.raw("whoami", "bob@elsewhere.example", "n-foreign", &json!({})).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(v["error"]["code"], "forbidden");
    assert_eq!(v["error"]["details"]["reason"], "acting_user_foreign_host");
    // The same nonce twice is a replay.
    let (s1, _) = o.raw("whoami", BRO, "n-replay", &json!({})).await;
    assert_eq!(s1, 200);
    let (s2, v2) = o.raw("whoami", BRO, "n-replay", &json!({})).await;
    assert_eq!(s2, 401);
    assert_eq!(v2["error"]["code"], "replayed");
    // Unsigned calls never reach an operation.
    let resp = o
        .app
        .clone()
        .oneshot(Request::builder().method("POST").uri("/v1/peer/op/whoami").header("host", &o.host).body(Body::from("{}")).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    // An unknown operation lists the valid ones.
    let (s, v) = o.raw("frobnicate", BRO, "n-unknown", &json!({})).await;
    assert_eq!(s, 400);
    let msg = v["error"]["message"].as_str().unwrap();
    for name in ["whoami", "grants", "list", "read", "search"] {
        assert!(msg.contains(name), "{msg}");
    }
    // A non-object body is refused.
    let (s, _) = o.raw("read", BRO, "n-shape", &json!([1, 2])).await;
    assert_eq!(s, 400);
}

#[test]
fn unconditional_write_option_rejects_unknown_values_with_the_list() {
    use shelf::peer::ops::UnconditionalWrite;
    assert_eq!(UnconditionalWrite::parse("allow").unwrap(), UnconditionalWrite::Allow);
    let e = UnconditionalWrite::parse("sometimes").unwrap_err();
    assert!(e.message.contains("allow") && e.message.contains("deny"), "{}", e.message);
    let dir = std::env::temp_dir().join(format!("shelf-ops-read-opt-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("peer-grants.toml"), "unconditional_write = \"sometimes\"\n").unwrap();
    assert!(PeerGrants::load(&dir).is_err());
}
