//! Y1 item 6: `find` (recursive, glob/prefix/type/frontmatter, paged, grant-scoped).

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

async fn api(app: &axum::Router, token: &str, op: &str, body: Value) -> (StatusCode, Value) {
    let r = send(app, "POST", &format!("/api/{op}"), &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())], &body.to_string()).await;
    let v = serde_json::from_str(&r.body).unwrap_or(Value::Null);
    (r.status, v)
}

fn paths(v: &Value) -> Vec<String> {
    v["entries"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap().to_string()).collect()
}

fn fixture(name: &str) -> (std::path::PathBuf, axum::Router) {
    let dir = web_setup(name);
    seed(&dir, "projects/2026-plan.md", "---\nstatus: open\ntype: todo\ntags: [a, b]\n---\nbody\n");
    seed(&dir, "projects/2026-done.md", "---\nstatus: done\ntype: todo\n---\nbody\n");
    seed(&dir, "projects/sub/deep/note.md", "---\nstatus: open\n---\nx\n");
    seed(&dir, "projects/sub/readme.md", "no frontmatter\n");
    seed(&dir, "projects/sub/data.txt", "not a note\n");
    seed(&dir, "projects/.hidden/x.md", "x");
    seed(&dir, "secret/s2.md", "---\nstatus: open\n---\nclassified\n");
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

#[tokio::test]
async fn find_is_recursive_sorted_and_typed() {
    let (_d, app) = fixture("y1_find_basic");
    let (st, v) = api(&app, ALICE, "find", json!({})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        paths(&v),
        ["projects", "projects/2026-done.md", "projects/2026-plan.md", "projects/a.md", "projects/sub", "projects/sub/deep", "projects/sub/deep/note.md", "projects/sub/readme.md"]
    );
    assert!(v["next_cursor"].is_null() && v["scan_truncated"] == false);
    let (_, v) = api(&app, ALICE, "find", json!({ "type": "note" })).await;
    assert!(paths(&v).iter().all(|p| p.ends_with(".md")) && paths(&v).len() == 5);
    let (_, v) = api(&app, ALICE, "find", json!({ "type": "folder" })).await;
    assert_eq!(paths(&v), ["projects", "projects/sub", "projects/sub/deep"]);
    assert_eq!(v["entries"][1]["type"], "folder");
    // folder narrows the start, paths stay root-relative
    let (_, v) = api(&app, ALICE, "find", json!({ "folder": "projects/sub", "type": "note" })).await;
    assert_eq!(paths(&v), ["projects/sub/deep/note.md", "projects/sub/readme.md"]);
    // Hidden folders and non-notes never show.
    let (_, v) = api(&app, ALICE, "find", json!({})).await;
    assert!(!v.to_string().contains("hidden") && !v.to_string().contains("data.txt"));
}

#[tokio::test]
async fn find_type_is_an_explicit_option() {
    let (_d, app) = fixture("y1_find_opts");
    let (st, v) = api(&app, ALICE, "find", json!({ "type": "file" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let m = v.to_string();
    assert!(m.contains("note, folder, all"), "{m}");
    let (st, _) = api(&app, ALICE, "find", json!({ "limit": 0 })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, v) = api(&app, ALICE, "find", json!({ "cursor": "!!!" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    let (st, _) = api(&app, ALICE, "find", json!({ "fm": "status=open" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn find_by_glob_and_prefix() {
    let (_d, app) = fixture("y1_find_glob");
    let (_, v) = api(&app, ALICE, "find", json!({ "glob": "2026-*" })).await; // name only, any depth
    assert_eq!(paths(&v), ["projects/2026-done.md", "projects/2026-plan.md"]);
    let (_, v) = api(&app, ALICE, "find", json!({ "glob": "projects/*/*.md" })).await;
    assert_eq!(paths(&v), ["projects/sub/readme.md"]);
    let (_, v) = api(&app, ALICE, "find", json!({ "glob": "projects/**/*.md" })).await;
    assert_eq!(paths(&v).len(), 5);
    let (_, v) = api(&app, ALICE, "find", json!({ "glob": "**/note.md" })).await;
    assert_eq!(paths(&v), ["projects/sub/deep/note.md"]);
    let (_, v) = api(&app, ALICE, "find", json!({ "prefix": "projects/2026" })).await;
    assert_eq!(paths(&v), ["projects/2026-done.md", "projects/2026-plan.md"]);
    let (_, v) = api(&app, ALICE, "find", json!({ "prefix": "projects/sub", "glob": "*.md", "type": "note" })).await;
    assert_eq!(paths(&v), ["projects/sub/deep/note.md", "projects/sub/readme.md"]);
    let (st, _) = api(&app, ALICE, "find", json!({ "glob": "x".repeat(300) })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn find_by_frontmatter() {
    let (_d, app) = fixture("y1_find_fm");
    let (_, v) = api(&app, ALICE, "find", json!({ "fm": { "status": "open" } })).await;
    assert_eq!(paths(&v), ["projects/2026-plan.md", "projects/sub/deep/note.md"]);
    assert_eq!(v["entries"][0]["frontmatter"]["type"], "todo", "frontmatter is included with fm");
    // list form, two filters, and a bracketed list value
    let (_, v) = api(&app, ALICE, "find", json!({ "fm": ["status=open", "type=todo"] })).await;
    assert_eq!(paths(&v), ["projects/2026-plan.md"]);
    let (_, v) = api(&app, ALICE, "find", json!({ "fm": { "tags": "b" } })).await;
    assert_eq!(paths(&v), ["projects/2026-plan.md"]);
    // key only
    let (_, v) = api(&app, ALICE, "find", json!({ "fm": { "type": null } })).await;
    assert_eq!(paths(&v).len(), 2);
    let (_, v) = api(&app, ALICE, "find", json!({ "fm": ["tags"] })).await;
    assert_eq!(paths(&v), ["projects/2026-plan.md"]);
    // folders have no frontmatter; no match for a missing value
    let (_, v) = api(&app, ALICE, "find", json!({ "fm": { "status": "nope" } })).await;
    assert!(paths(&v).is_empty());
    let (_, v) = api(&app, ALICE, "find", json!({ "type": "folder", "fm": { "status": "open" } })).await;
    assert!(paths(&v).is_empty());
    // with_frontmatter without a filter
    let (_, v) = api(&app, ALICE, "find", json!({ "type": "note", "with_frontmatter": true, "prefix": "projects/a" })).await;
    assert_eq!(v["entries"][0]["frontmatter"], json!({}));
}

#[tokio::test]
async fn find_pages_with_a_cursor() {
    let dir = web_setup("y1_find_page");
    for i in 0..25 {
        seed(&dir, &format!("projects/n{i:02}.md"), "x");
    }
    let app = vault::http::app(&dir).unwrap();
    let mut seen = Vec::new();
    let mut cursor = Value::Null;
    let mut pages = 0;
    loop {
        let (st, v) = api(&app, ALICE, "find", json!({ "limit": 10, "cursor": cursor, "glob": "n*" })).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        pages += 1;
        seen.extend(paths(&v));
        match v["next_cursor"].as_str() {
            Some(c) => cursor = json!(c),
            None => break,
        }
        assert!(pages < 10);
    }
    assert_eq!(pages, 3);
    assert_eq!(seen.len(), 25);
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, seen);
    // limit is capped, not refused
    let (st, v) = api(&app, ALICE, "find", json!({ "limit": 100000 })).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["count"], 27); // 25 + a.md + the projects folder
}

#[tokio::test]
async fn find_is_grant_scoped() {
    let (_d, app) = fixture("y1_find_grants");
    // Alice has projects/ only: nothing from secret/ or shared/, even with a matching filter.
    let (_, v) = api(&app, ALICE, "find", json!({ "fm": { "status": "open" } })).await;
    assert!(!v.to_string().contains("secret"));
    let (st, _) = api(&app, ALICE, "find", json!({ "folder": "secret" })).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, v) = api(&app, ALICE, "find", json!({ "folder": "projects/../secret" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    // Bob (read on shared/) sees only shared/; read-only is enough.
    let (st, v) = api(&app, BOB, "find", json!({ "glob": "**" })).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(paths(&v), ["shared", "shared/b.md"]);
    // Not authenticated.
    let (st, _) = api(&app, "wrong-token-000000000000000000000000", "find", json!({})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn find_works_over_mcp_and_is_documented() {
    let (_d, app) = fixture("y1_find_mcp");
    let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "find", "arguments": { "type": "note", "glob": "2026-*" } } });
    let r = send(&app, "POST", "/mcp", &[("authorization", format!("Bearer {ALICE}")), ("content-type", "application/json".into())], &call.to_string()).await;
    assert_eq!(r.status, StatusCode::OK);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("2026-plan.md"));
    let docs = send(&app, "GET", "/agents.md", &[], "").await.body;
    assert!(docs.contains("### `find`") && docs.contains("with_frontmatter"));
    let tools = vault::mcp::tool_defs();
    let find = tools.as_array().unwrap().iter().find(|t| t["name"] == "find").unwrap();
    assert_eq!(find["inputSchema"]["properties"]["type"]["enum"], json!(["note", "folder", "all"]));
}
