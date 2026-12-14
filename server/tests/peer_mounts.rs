//! F9: `@alias/path` mounts for local agents (PROTOCOL 5, 6, 8, 16.2).
//!
//! Two in-process servers on 127.0.0.1:0: the OWNER (real router, notes on disk, a peer grant for
//! `sam@alice-host.example`) and the GRANTEE (real router, agent tokens, the owner as peer `bob`).
//! Temp dirs only, no outward network, never a live vault.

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
pub const GRANTEE_HOST: &str = "alice-host.example";
pub const SAM: &str = "sam@alice-host.example";
const T_SCOPED: &str = "scoped-token-read-infinity-0123456789";
const T_RW: &str = "rw-token-infinity-0123456789";
const T_ALL: &str = "root-read-token-0123456789";

struct Pair {
    owner_dir: PathBuf,
    owner_host: String,
    grantee_dir: PathBuf,
    grantee: Router,
}

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shelf-mounts-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    host
}

/// `grant_access`: what the owner grants `sam@alice-host.example` on `projects/demo/`.
async fn pair(label: &str, grant_access: Access) -> Pair {
    let owner_dir = tmp(&format!("{label}-owner"));
    let grantee_dir = tmp(&format!("{label}-grantee"));
    for (p, text) in [
        ("projects/demo/a.md", "# A\nthe needle is here\n"),
        ("projects/other/c.md", "# C\nneedle in a folder nobody granted\n"),
    ] {
        let f = owner_dir.join("notes").join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, text).unwrap();
    }
    fs::write(owner_dir.join("shelf.toml"), "[peer]\nallow_http_loopback = true\n").unwrap();
    // The owner knows the grantee's server (by the key its data dir will load) and grants a folder.
    let now = util::now_secs();
    let grantee_id = Identity::load_or_create(&grantee_dir).unwrap();
    let mut reg = Registry::default();
    reg.add_pending(GRANTEE_HOST, &grantee_id.public_b64(), None, &[], now - 100).unwrap();
    reg.approve(GRANTEE_HOST, "test", now - 90).unwrap();
    reg.save(&owner_dir).unwrap();
    let mut g = PeerGrants::load(&owner_dir).unwrap();
    g.add(SAM, "projects/demo", grant_access, "root", now, None).unwrap();
    g.save(&owner_dir).unwrap();
    let owner_host = serve(shelf::http::app(&owner_dir).unwrap()).await;

    // The grantee: user sam, three agent tokens, the owner as active peer `bob`.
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
label = "scoped"
user = "sam"
sha256 = "{a}"
grants = [{{ folder = "@bob/projects/demo", access = "read" }}]

[[tokens]]
label = "rw"
user = "sam"
sha256 = "{b}"
grants = [{{ folder = "@bob/projects/demo", access = "readwrite" }}]

[[tokens]]
label = "all"
user = "sam"
sha256 = "{c}"
grants = [{{ folder = "", access = "read" }}]
"#,
            a = hash_token(T_SCOPED),
            b = hash_token(T_RW),
            c = hash_token(T_ALL),
        ),
    )
    .unwrap();
    let mut reg = Registry::default();
    reg.add_pending(&owner_host, &Identity::from_seed([7; 32]).public_b64(), Some("bob"), &[], now - 100).unwrap();
    reg.approve(&owner_host, "test", now - 90).unwrap();
    // A peer nobody listens to, and one that was revoked.
    reg.add_pending("127.0.0.1:1", &Identity::from_seed([8; 32]).public_b64(), Some("dead"), &[], now - 100).unwrap();
    reg.approve("127.0.0.1:1", "test", now - 90).unwrap();
    reg.add_pending("old.example", &Identity::from_seed([9; 32]).public_b64(), Some("old"), &[], now - 100).unwrap();
    reg.approve("old.example", "test", now - 90).unwrap();
    reg.revoke("old.example").unwrap();
    reg.save(&grantee_dir).unwrap();
    let grantee = shelf::http::app(&grantee_dir).unwrap();
    Pair { owner_dir, owner_host, grantee_dir, grantee }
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

fn code(v: &Value) -> String {
    match &v["error"] {
        Value::String(s) => s.clone(),
        e => e["code"].as_str().unwrap_or("").to_string(),
    }
}

#[test]
fn resolve_parses_only_the_alias_form() {
    let m = mounts::resolve("@bob/projects/x.md").unwrap();
    assert_eq!((m.alias.as_str(), m.remote_path.as_str()), ("bob", "projects/x.md"));
    assert_eq!(mounts::resolve("@bob").unwrap().remote_path, "");
    assert!(mounts::resolve("projects/x.md").is_none());
    assert!(mounts::resolve("@Bad/x").is_none());
    assert!(mounts::resolve("@/x").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn scoped_token_reads_inside_and_is_refused_outside_before_any_network_call() {
    let p = pair("scope", Access::Read).await;
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), 0);

    let (s, v) = call(&p.grantee, T_SCOPED, "read", json!({ "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["content"].as_str().unwrap().contains("the needle is here"), "{v}");
    assert_eq!(v["path"], "@bob/projects/demo/a.md");
    assert_eq!(v["remote_path"], "projects/demo/a.md");
    assert_eq!(v["source"], format!("bob@{}", p.owner_host));
    assert_eq!(v["server"], p.owner_host);
    assert_eq!(v["untrusted"], true);
    assert!(v["checksum"].as_str().unwrap().starts_with("sha256:"));
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), 1);

    // Outside the token's root: refused locally, the call counter does not move.
    for path in ["@bob/projects/other/c.md", "@bob", "@bob/private/x.md"] {
        let (s, v) = call(&p.grantee, T_SCOPED, "read", json!({ "path": path })).await;
        assert_eq!(s, 403, "{path}: {v}");
        assert_eq!(code(&v), "forbidden", "{path}: {v}");
    }
    // `..` cannot climb out of the scope.
    let (s, v) = call(&p.grantee, T_SCOPED, "read", json!({ "path": "@bob/projects/demo/../other/c.md" })).await;
    assert_eq!(s, 400, "{v}");
    // The scoped token is read-only: a write is refused locally.
    let (s, v) = call(&p.grantee, T_SCOPED, "write", json!({ "path": "@bob/projects/demo/n.md", "content": "x" })).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), 1, "no refused call may reach the network");
    assert!(!p.owner_dir.join("notes/projects/demo/n.md").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_errors_come_back_unchanged_with_peer_set() {
    let p = pair("owner-err", Access::Read).await;
    // The token allows a write, the OWNER's grant is read-only: its `forbidden` reaches the agent.
    let (s, v) = call(&p.grantee, T_RW, "write", json!({ "path": "@bob/projects/demo/n.md", "content": "x" })).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(code(&v), "forbidden", "{v}");
    assert_eq!(v["error"]["peer"], p.owner_host, "{v}");
    assert_eq!(v["error"]["details"]["required"], "readwrite", "{v}");
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), 1);
    // A path the owner does not grant is `not_found` there (not `forbidden`), also unchanged.
    let (s, v) = call(&p.grantee, T_ALL, "read", json!({ "path": "@bob/projects/other/c.md" })).await;
    assert_eq!(s, 404, "{v}");
    assert_eq!(v["error"]["peer"], p.owner_host, "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn list_search_write_edit_move_delete_forward_with_the_prefix_rewritten() {
    let p = pair("ops", Access::ReadWrite).await;
    let (s, v) = call(&p.grantee, T_RW, "list", json!({ "folder": "@bob/projects/demo" })).await;
    assert_eq!(s, 200, "{v}");
    let paths: Vec<&str> = v["entries"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["@bob/projects/demo/a.md"], "{v}");
    assert_eq!(v["entries"][0]["untrusted"], true);

    let (s, v) = call(&p.grantee, T_RW, "search", json!({ "q": "needle", "folder": "@bob/projects/demo" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["results"][0]["path"], "@bob/projects/demo/a.md");
    assert_eq!(v["results"][0]["remote_path"], "projects/demo/a.md");

    // New note (checksum defaults to `absent`), author stamped by the owner from the acting user.
    let (s, v) = call(&p.grantee, T_RW, "write", json!({ "path": "@bob/projects/demo/n.md", "content": "# N\nfresh\n" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["author"], SAM);
    assert_eq!(fs::read_to_string(p.owner_dir.join("notes/projects/demo/n.md")).unwrap(), "# N\nfresh\n");
    assert!(!p.grantee_dir.join("notes/@bob").exists(), "nothing is copied into the local tree");
    // Writing it again without a checksum conflicts.
    let (s, v) = call(&p.grantee, T_RW, "write", json!({ "path": "@bob/projects/demo/n.md", "content": "again" })).await;
    assert_eq!(s, 409, "{v}");

    let sum = v["error"]["details"]["current_checksum"].as_str().unwrap().to_string();
    let (s, v) = call(&p.grantee, T_RW, "edit", json!({ "path": "@bob/projects/demo/n.md", "old": "fresh", "new": "edited", "checksum": sum })).await;
    assert_eq!(s, 200, "{v}");
    assert!(fs::read_to_string(p.owner_dir.join("notes/projects/demo/n.md")).unwrap().contains("edited"));
    // Edit without a checksum is refused with the reason.
    let (s, v) = call(&p.grantee, T_RW, "edit", json!({ "path": "@bob/projects/demo/n.md", "old": "edited", "new": "x" })).await;
    assert_eq!(s, 400, "{v}");

    let (s, v) = call(&p.grantee, T_RW, "move", json!({ "path": "@bob/projects/demo/n.md", "to": "@bob/projects/demo/m.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["to"], "@bob/projects/demo/m.md");
    assert!(p.owner_dir.join("notes/projects/demo/m.md").exists());
    // A move across the mount boundary is refused, in both directions, without a network call.
    let before = mounts::forwarded_calls(&p.grantee_dir);
    let (s, v) = call(&p.grantee, T_RW, "move", json!({ "path": "@bob/projects/demo/m.md", "to": "local/m.md" })).await;
    assert_eq!((s, v["error"]["details"]["reason"].as_str()), (400, Some("cross_server")), "{v}");
    let (s, v) = call(&p.grantee, T_ALL, "move", json!({ "path": "local/m.md", "to": "@bob/projects/demo/m.md" })).await;
    assert!(s == 400 || s == 403, "{v}");
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), before);

    let (s, v) = call(&p.grantee, T_RW, "delete", json!({ "path": "@bob/projects/demo/m.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(!p.owner_dir.join("notes/projects/demo/m.md").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_alias_revoked_peer_and_unsupported_ops_are_clear_errors() {
    let p = pair("errs", Access::Read).await;
    let before = mounts::forwarded_calls(&p.grantee_dir);
    let (s, v) = call(&p.grantee, T_ALL, "read", json!({ "path": "@nobody/x.md" })).await;
    assert_eq!((s, code(&v).as_str()), (404, "not_found"), "{v}");
    let (s, v) = call(&p.grantee, T_ALL, "read", json!({ "path": "@old/x.md" })).await;
    assert_eq!(s, 403, "{v}");
    assert_eq!(v["error"]["details"]["reason"], "peer_revoked", "{v}");
    // An operation that does not exist on mounts lists the valid ones.
    let (s, v) = call(&p.grantee, T_ALL, "backlinks", json!({ "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, 400, "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains("valid options: list, read, search, write, edit, delete, move"), "{msg}");
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), before, "none of these may reach the network");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dead_peer_is_peer_unreachable_with_a_cause() {
    let p = pair("dead", Access::Read).await;
    let (s, v) = call(&p.grantee, T_ALL, "read", json!({ "path": "@dead/x.md" })).await;
    assert_eq!(s, 502, "{v}");
    assert_eq!(code(&v), "peer_unreachable", "{v}");
    assert_eq!(v["error"]["details"]["cause"], "refused", "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn root_listing_shows_every_mount_with_its_status() {
    let p = pair("root", Access::Read).await;
    let (s, v) = call(&p.grantee, T_ALL, "list", json!({ "folder": "" })).await;
    assert_eq!(s, 200, "{v}");
    let rows = v["mounts"].as_array().unwrap_or_else(|| panic!("no mounts in {v}"));
    let by = |alias: &str| rows.iter().find(|r| r["alias"] == alias).unwrap_or_else(|| panic!("no {alias} in {v}")).clone();
    let bob = by("bob");
    assert_eq!(bob["status"], "active");
    assert_eq!(bob["mount"], "@bob/");
    assert_eq!(bob["granted"][0]["path"], "@bob/projects/demo/");
    assert_eq!(bob["granted"][0]["access"], "read");
    let dead = by("dead");
    assert_eq!(dead["status"], "unreachable");
    assert_eq!(dead["status_reason"], "refused");
    assert!(dead["status_since"].is_u64());
    let old = by("old");
    assert_eq!(old["status"], "revoked");
    assert_eq!(old["status_reason"], "peer_revoked");
    // A scoped token sees only the mount its scope touches.
    let (_, v) = call(&p.grantee, T_SCOPED, "list", json!({ "folder": "" })).await;
    let rows = v["mounts"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{v}");
    assert_eq!(rows[0]["alias"], "bob");
}
