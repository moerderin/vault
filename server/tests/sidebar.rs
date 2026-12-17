//! Viewer sidebar: a collapsible folder tree built from the same grant-filtered listing the
//! folder pages use. Session pages only; never on share links or `?raw=1`.
mod common;

use axum::http::StatusCode;
use common::{cookie_header, login, send, web_setup, ALICE, PW};

fn add_user(dir: &std::path::Path, name: &str, folder: &str) {
    let h = vault::auth::hash_password(PW).unwrap();
    let p = dir.join("vault.toml");
    let t = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, format!("{t}\n[[users]]\nname = \"{name}\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"{folder}\", access = \"read\" }}]\n")).unwrap();
}

fn side(body: &str) -> &str {
    body.split("<nav class=\"side\"").nth(1).map(|s| s.split("</nav>").next().unwrap()).unwrap_or("")
}

#[tokio::test]
async fn tree_shows_only_granted_folders_and_marks_the_current_note() {
    let dir = web_setup("side_grants");
    common::seed(&dir, "projects/sub/n.md", "# N\n");
    common::seed(&dir, "projects/other/o.md", "# O\n");
    common::seed(&dir, "projects/deep/d.md", "# D\n");
    add_user(&dir, "dave", "projects/deep");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.6.0.1").await;
    let r = send(&app, "GET", "/view/projects/sub/n.md", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let s = side(&r.body);
    assert!(s.contains("projects/") && s.contains("sub/") && s.contains(">a.md<"), "{s}");
    assert!(!s.contains("secret") && !s.contains("shared"), "{s}");
    assert!(s.contains("href=\"/view/projects/sub/n.md\" class=\"cur\" aria-current=\"page\""), "{s}");
    assert!(s.contains("<details open><summary><a href=\"/view/projects/\""), "ancestor open: {s}");
    assert!(s.contains("<details><summary><a href=\"/view/projects/other/\""), "sibling closed: {s}");
    assert!(r.header("content-security-policy").contains("script-src 'none'"));

    // A grant on a deeper folder shows the path to it and nothing beside it.
    let dave = login(&app, "dave", PW, "10.6.0.2").await;
    let r = send(&app, "GET", "/view/projects/deep/d.md", &[cookie_header(&dave)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let s = side(&r.body);
    assert!(s.contains("deep/") && s.contains(">d.md<"), "{s}");
    assert!(!s.contains("other") && !s.contains("sub/") && !s.contains(">a.md<") && !s.contains("secret") && !s.contains("shared"), "{s}");

    // Bob (read on shared only).
    let bob = login(&app, "bob", PW, "10.6.0.3").await;
    let r = send(&app, "GET", "/view/", &[cookie_header(&bob)], "").await;
    let s = side(&r.body);
    assert!(s.contains("shared/") && !s.contains("projects") && !s.contains("secret"), "{s}");
}

#[tokio::test]
async fn names_are_escaped_and_nothing_is_shown_without_grants() {
    let dir = web_setup("side_escape");
    common::seed(&dir, "projects/<i>x&\"y.md", "# X\n");
    common::seed(&dir, "projects/<b>dir/z.md", "# Z\n");
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.6.0.4").await;
    let r = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&alice)], "").await;
    let s = side(&r.body);
    assert!(!s.contains("<i>") && !s.contains("<b>"), "{s}");
    assert!(s.contains("&lt;i&gt;x&amp;&quot;y.md") && s.contains("&lt;b&gt;dir/"), "{s}");
    let carol = login(&app, "carol", PW, "10.6.0.5").await;
    let r = send(&app, "GET", "/view/", &[cookie_header(&carol)], "").await;
    assert!(!r.body.contains("class=\"side\""), "{}", r.body);
}

#[tokio::test]
async fn share_pages_and_raw_have_no_tree() {
    let dir = web_setup("side_share");
    let app = vault::http::app(&dir).unwrap();
    let r = send(
        &app,
        "POST",
        "/api/share_create",
        &[("authorization", format!("Bearer {ALICE}")), ("content-type", "application/json".into())],
        r#"{"path":"projects/a.md"}"#,
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    let url = v["url"].as_str().unwrap().to_string();
    let r = send(&app, "GET", &url, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("alpha body") && !r.body.contains("class=\"side\"") && !r.body.contains("layout"), "{}", r.body);

    let alice = login(&app, "alice", PW, "10.6.0.6").await;
    let r = send(&app, "GET", "/view/projects/a.md?raw=1", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "# Alpha\n\nalpha body needle-alpha\n");
    assert!(r.header("content-type").starts_with("text/plain"));
}

#[tokio::test]
async fn the_tree_is_capped_and_links_to_the_folder_page() {
    let dir = web_setup("side_cap");
    for i in 0..2100 {
        common::seed(&dir, &format!("projects/big/f{i:04}.md"), "x\n");
    }
    let app = vault::http::app(&dir).unwrap();
    let alice = login(&app, "alice", PW, "10.6.0.7").await;
    let r = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let s = side(&r.body);
    let entries = s.matches("<li>").count();
    assert!(entries <= vault::view::SIDEBAR_MAX_ENTRIES, "{entries}");
    assert!(s.contains("href=\"/view/projects/big/\">more...</a>"), "no more link");
}
