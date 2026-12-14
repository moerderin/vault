//! F10b: search fan-out wired to the local index and live peers (PROTOCOL 10, 11).
//!
//! Three in-process servers on 127.0.0.1: the GRANTEE (local notes, agent token), a live OWNER
//! (`bob`) and a second owner (`carl`) whose port is reserved but not listening at first (the
//! "dead" peer), brought up later to prove the next page retries it. Temp dirs only, no outward
//! network.

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{
    body::Body,
    http::{header, Request},
    Router,
};
use serde_json::{json, Value};
use shelf::{
    config::{hash_token, Access},
    peer::{identity::Identity, mounts, ops::PeerGrants, registry::Registry},
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const GRANTEE_HOST: &str = "alice-host.example";
const SAM: &str = "sam@alice-host.example";
const T_ALL: &str = "root-read-token-0123456789";
const T_SCOPED: &str = "scoped-token-read-infinity-0123456789";

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shelf-fanout-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

fn seed(dir: &PathBuf, files: &[(&str, &str)]) {
    for (p, text) in files {
        let f = dir.join("notes").join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, text).unwrap();
    }
}

/// An owner data dir that knows the grantee's key and grants `sam` read on `projects/demo`.
fn owner_dir(label: &str, grantee_pub: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = tmp(label);
    seed(&dir, files);
    fs::write(dir.join("shelf.toml"), "[peer]\nallow_http_loopback = true\n").unwrap();
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(GRANTEE_HOST, grantee_pub, None, &[], now - 100).unwrap();
    reg.approve(GRANTEE_HOST, "test", now - 90).unwrap();
    reg.save(&dir).unwrap();
    let mut g = PeerGrants::load(&dir).unwrap();
    g.add(SAM, "projects/demo", Access::Read, "root", now, None).unwrap();
    g.save(&dir).unwrap();
    dir
}

async fn serve_on(addr: &str, app: Router) -> String {
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    host
}

struct World {
    grantee_dir: PathBuf,
    grantee: Router,
    bro_host: String,
    /// `127.0.0.1:<port>` where `carl` will listen later.
    carl_addr: String,
    carl_app: Router,
}

async fn world(label: &str) -> World {
    let grantee_dir = tmp(&format!("{label}-grantee"));
    seed(&grantee_dir, &[("local/mine.md", "# Mine\nthe needle at home\n")]);
    let gid = Identity::load_or_create(&grantee_dir).unwrap().public_b64();
    let bob = owner_dir(&format!("{label}-bob"), &gid, &[("projects/demo/a.md", "# A\nneedle in bob one\n"), ("projects/demo/b.md", "# B\nneedle in bob two\n"), ("projects/other/x.md", "needle outside the grant\n")]);
    let bro_host = serve_on("127.0.0.1:0", shelf::http::app(&bob).unwrap()).await;
    let carl = owner_dir(&format!("{label}-carl"), &gid, &[("projects/demo/c.md", "# C\nneedle at carl\n")]);
    let carl_app = shelf::http::app(&carl).unwrap();
    // Reserve a port and release it: nothing listens there yet.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let carl_addr = l.local_addr().unwrap().to_string();
    drop(l);

    fs::write(
        grantee_dir.join("shelf.toml"),
        format!(
            r#"[peer]
allow_http_loopback = true
host = "{GRANTEE_HOST}"

[[users]]
name = "sam"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "all"
user = "sam"
sha256 = "{a}"
grants = [{{ folder = "", access = "read" }}]

[[tokens]]
label = "scoped"
user = "sam"
sha256 = "{b}"
grants = [{{ folder = "@bob/projects/demo", access = "read" }}]
"#,
            a = hash_token(T_ALL),
            b = hash_token(T_SCOPED),
        ),
    )
    .unwrap();
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(&bro_host, &Identity::from_seed([7; 32]).public_b64(), Some("bob"), &[], now - 100).unwrap();
    reg.approve(&bro_host, "test", now - 90).unwrap();
    reg.add_pending(&carl_addr, &Identity::from_seed([8; 32]).public_b64(), Some("carl"), &[], now - 100).unwrap();
    reg.approve(&carl_addr, "test", now - 90).unwrap();
    reg.save(&grantee_dir).unwrap();
    let grantee = shelf::http::app(&grantee_dir).unwrap();
    World { grantee_dir, grantee, bro_host, carl_addr, carl_app }
}

async fn call(app: &Router, token: &str, op: &str, body: Value) -> (u16, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/{op}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn paths(v: &Value) -> Vec<String> {
    v["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap().to_string()).collect()
}

fn row<'a>(v: &'a Value, source_prefix: &str) -> &'a Value {
    v["sources"].as_array().unwrap().iter().find(|s| s["source"].as_str().unwrap().starts_with(source_prefix)).unwrap_or_else(|| panic!("no source {source_prefix} in {v}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn one_live_and_one_dead_peer_give_partial_results_and_the_next_page_retries() {
    let w = world("live-dead").await;
    let (s, v) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");

    // Results from local and the live peer, with provenance; the grant limits what bob returns.
    let p = paths(&v);
    assert!(p.contains(&"local/mine.md".to_string()), "{p:?}");
    assert!(p.contains(&"@bob/projects/demo/a.md".to_string()), "{p:?}");
    assert!(p.contains(&"@bob/projects/demo/b.md".to_string()), "{p:?}");
    assert!(!p.iter().any(|x| x.contains("other") || x.contains("carl")), "{p:?}");
    let local = v["results"].as_array().unwrap().iter().find(|r| r["path"] == "local/mine.md").unwrap();
    assert_eq!((local["source"].as_str(), local["untrusted"].as_bool()), (Some("local"), Some(false)));
    assert!(local.get("remote_path").is_none());
    assert_eq!(local["server"], GRANTEE_HOST);
    let bob = v["results"].as_array().unwrap().iter().find(|r| r["path"] == "@bob/projects/demo/a.md").unwrap();
    assert_eq!(bob["source"], format!("bob@{}", w.bro_host));
    assert_eq!(bob["server"], w.bro_host);
    assert_eq!(bob["untrusted"], true);
    assert_eq!(bob["remote_path"], "projects/demo/a.md");
    assert!(bob["checksum"].as_str().unwrap().starts_with("sha256:"));

    // The dead peer is reported, not skipped.
    assert_eq!(v["partial"], true, "{v}");
    let dead = row(&v, "carl@");
    assert_eq!(dead["status"], "peer_unreachable");
    assert_eq!(dead["cause"], "refused");
    assert_eq!(dead["mount"], "@carl/");
    assert_eq!(row(&v, "local")["status"], "ok");
    assert_eq!(row(&v, "bob@")["status"], "ok");
    assert_eq!(row(&v, "bob@")["count"], 2);
    let next = v["next_cursor"].as_str().expect("a failed source keeps the cursor so the next page retries").to_string();

    // carl comes up; the next page (same cursor) asks it again and now has its result.
    let before = mounts::forwarded_calls(&w.grantee_dir);
    serve_on(&w.carl_addr, w.carl_app.clone()).await;
    let (s, v2) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle", "cursor": next })).await;
    assert_eq!(s, 200, "{v2}");
    assert!(mounts::forwarded_calls(&w.grantee_dir) > before, "the dead peer must be asked again");
    assert_eq!(row(&v2, "carl@")["status"], "ok", "{v2}");
    assert_eq!(row(&v2, "carl@")["count"], 1, "{v2}");
    assert_eq!(v2["partial"], false, "{v2}");
    // The page is the window after the first one; carl's hit ranks inside the first window, so a
    // client that wants it restarts without a cursor (documented in ASSUMPTIONS F10b).
    let (_, v3) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle" })).await;
    assert!(paths(&v3).contains(&"@carl/projects/demo/c.md".to_string()), "{v3}");
}

#[tokio::test(flavor = "multi_thread")]
async fn paging_walks_every_result_once() {
    let w = world("paging").await;
    serve_on(&w.carl_addr, w.carl_app.clone()).await;
    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let mut body = json!({ "q": "needle", "limit": 1 });
        if let Some(c) = &cursor {
            body["cursor"] = json!(c);
        }
        let (s, v) = call(&w.grantee, T_ALL, "search", body).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["partial"], false, "{v}");
        seen.extend(paths(&v));
        match v["next_cursor"].as_str() {
            Some(c) if !paths(&v).is_empty() => cursor = Some(c.to_string()),
            _ => break,
        }
    }
    seen.sort();
    let mut want = vec!["@bob/projects/demo/a.md", "@bob/projects/demo/b.md", "@carl/projects/demo/c.md", "local/mine.md"];
    want.sort();
    assert_eq!(seen, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mount_scope_goes_to_that_peer_only() {
    let w = world("scope").await;
    let before = mounts::forwarded_calls(&w.grantee_dir);
    let (s, v) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle", "folder": "@bob/projects/demo" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(mounts::forwarded_calls(&w.grantee_dir), before + 1, "exactly one peer is called");
    assert_eq!(v["sources"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["partial"], false);
    assert_eq!(paths(&v), ["@bob/projects/demo/a.md", "@bob/projects/demo/b.md"]);

    // A scoped token cannot search outside its root: refused before any call.
    let before = mounts::forwarded_calls(&w.grantee_dir);
    let (s, v) = call(&w.grantee, T_SCOPED, "search", json!({ "q": "needle", "folder": "@bob/projects/other" })).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(mounts::forwarded_calls(&w.grantee_dir), before);
    // A scoped token without a folder fans out only to the peer its scope touches (no local, no carl).
    let (s, v) = call(&w.grantee, T_SCOPED, "search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(paths(&v), ["@bob/projects/demo/a.md", "@bob/projects/demo/b.md"]);
    assert!(v["sources"].as_array().unwrap().iter().all(|s| s["source"] != "carl"), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn local_scope_and_servers_without_peers_keep_the_plain_answer() {
    let w = world("plain").await;
    let before = mounts::forwarded_calls(&w.grantee_dir);
    let (s, v) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle", "folder": "local" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v.get("sources").is_none(), "a local folder search is the old shape: {v}");
    assert_eq!(v["hits"][0]["path"], "local/mine.md");
    assert_eq!(mounts::forwarded_calls(&w.grantee_dir), before);

    // Same server with an empty registry: no fan-out.
    Registry::default().save(&w.grantee_dir).unwrap();
    let (s, v) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v.get("sources").is_none(), "{v}");
    assert_eq!(v["hits"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_peer_is_reported_and_not_called() {
    let w = world("revoked").await;
    let mut reg = Registry::load(&w.grantee_dir).unwrap();
    reg.revoke(&w.carl_addr).unwrap();
    reg.save(&w.grantee_dir).unwrap();
    let (s, v) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    let r = row(&v, "carl@");
    assert_eq!((r["status"].as_str(), r["cause"].as_str()), (Some("forbidden"), Some("peer_revoked")), "{v}");
    assert_eq!(v["partial"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_limit_and_cursor_are_refused_with_the_valid_range() {
    let w = world("bad").await;
    let (s, v) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle", "limit": 500 })).await;
    assert_eq!(s, 400, "{v}");
    assert!(v["message"].as_str().unwrap().contains("between 1 and 100"), "{v}");
    let (s, _) = call(&w.grantee, T_ALL, "search", json!({ "q": "needle", "cursor": "not-a-cursor" })).await;
    assert_eq!(s, 400);
}
