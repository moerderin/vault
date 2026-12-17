mod common;

use axum::http::StatusCode;
use common::{cookie_header, send, web_setup, ALICE, BOB};
use serde_json::Value;

fn bearer(t: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {t}"))
}

async fn api(app: &axum::Router, token: &str, op: &str, body: &str) -> (StatusCode, Value) {
    let r = send(
        app,
        "POST",
        &format!("/api/{op}"),
        &[bearer(token), ("content-type", "application/json".into())],
        body,
    )
    .await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

/// Create a share with alice's token and return (id, relative url).
async fn create(app: &axum::Router, path: &str) -> (String, String) {
    let (s, v) = api(app, ALICE, "share_create", &format!(r#"{{"path":"{path}"}}"#)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (v["id"].as_str().unwrap().to_string(), v["url"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn note_share_reads_only_that_note_without_login() {
    let dir = web_setup("share_note");
    common::seed(&dir, "projects/w.md", "Links [[a]] and [[secret/s]].\n");
    let app = vault::http::app(&dir).unwrap();
    let (_, url) = create(&app, "projects/a.md").await;
    assert!(url.starts_with("/view/projects/a.md?share=shl_"), "{url}");

    let r = send(&app, "GET", &url, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("alpha body"));
    assert!(!r.body.contains("Linked from"), "no backlinks through a share");

    let raw = send(&app, "GET", &format!("{url}&raw=1"), &[], "").await;
    assert_eq!(raw.status, StatusCode::OK);
    assert_eq!(raw.header("content-type"), "text/plain; charset=utf-8");
    assert!(raw.body.contains("alpha body"));

    // Nothing else: other notes, the root, search and the API are closed.
    let other = send(&app, "GET", "/view/shared/b.md?share=shl_nope", &[], "").await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    let secret = url.split("?share=").nth(1).unwrap();
    let other = send(&app, "GET", &format!("/view/shared/b.md?share={secret}"), &[], "").await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    assert!(!other.body.contains("bee body"));
    let root = send(&app, "GET", &format!("/view/?share={secret}"), &[], "").await;
    assert_eq!(root.status, StatusCode::NOT_FOUND);
    let search = send(&app, "GET", &format!("/search?q=alpha&share={secret}"), &[], "").await;
    assert!(!search.body.contains("alpha body"), "search must not run for a share");
    let api_try = send(&app, "POST", "/api/read", &[bearer(secret), ("content-type", "application/json".into())], r#"{"path":"projects/a.md"}"#).await;
    assert_eq!(api_try.status, StatusCode::UNAUTHORIZED);

    // A wikilink out of scope is plain text, not a link.
    let w = send(&app, "GET", &format!("/view/projects/w.md?share={secret}"), &[], "").await;
    assert_eq!(w.status, StatusCode::NOT_FOUND, "w.md is not the shared note");
}

#[tokio::test]
async fn wikilinks_out_of_share_scope_stay_plain() {
    let dir = web_setup("share_wiki");
    common::seed(&dir, "projects/w.md", "Links [[a]] and [[s]].\n");
    let app = vault::http::app(&dir).unwrap();
    let (_, url) = create(&app, "projects/w.md").await;
    let r = send(&app, "GET", &url, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("wiki-missing"), "{}", r.body);
    assert!(!r.body.contains("href=\"/view/projects/a.md"), "{}", r.body);
}

#[tokio::test]
async fn folder_share_is_limited_to_its_subtree() {
    let dir = web_setup("share_folder");
    let app = vault::http::app(&dir).unwrap();
    let (_, url) = create(&app, "projects").await;
    assert!(url.starts_with("/view/projects?share="), "{url}");
    let secret = url.split("?share=").nth(1).unwrap().to_string();
    let list = send(&app, "GET", &format!("/view/projects/?share={secret}"), &[], "").await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert!(list.body.contains("a.md"));
    let note = send(&app, "GET", &format!("/view/projects/a.md?share={secret}"), &[], "").await;
    assert_eq!(note.status, StatusCode::OK);
    let outside = send(&app, "GET", &format!("/view/shared/b.md?share={secret}"), &[], "").await;
    assert_eq!(outside.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn revoke_is_immediate_and_only_the_creator_can_revoke() {
    let dir = web_setup("share_revoke");
    let app = vault::http::app(&dir).unwrap();
    let (id, url) = create(&app, "projects/a.md").await;
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);

    // Bob (another user) cannot revoke alice's link.
    let (s, _) = api(&app, BOB, "share_revoke", &format!(r#"{{"id":"{id}"}}"#)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);

    let (s, v) = api(&app, ALICE, "share_revoke", &format!(r#"{{"id":"{id}"}}"#)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
    let (_, list) = api(&app, ALICE, "share_list", "{}").await;
    assert_eq!(list["shares"][0]["state"], "revoked");
}

#[tokio::test]
async fn expired_share_is_refused() {
    let dir = web_setup("share_expired");
    let app = vault::http::app(&dir).unwrap();
    let (_, url) = create(&app, "projects/a.md").await;
    // Push the expiry into the past by editing the stored record.
    let path = dir.join("shares.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    let edited: String = text
        .lines()
        .map(|l| if l.starts_with("expires_at") { "expires_at = 1".to_string() } else { l.to_string() })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&path, edited).unwrap();
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn read_only_principals_cannot_create_links_and_bounds_are_checked() {
    let dir = web_setup("share_rules");
    let app = vault::http::app(&dir).unwrap();
    let (s, _) = api(&app, BOB, "share_create", r#"{"path":"shared/b.md"}"#).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Alice cannot share a note she has no grant on.
    let (s, _) = api(&app, ALICE, "share_create", r#"{"path":"shared/b.md"}"#).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = api(&app, ALICE, "share_create", r#"{"path":"projects/a.md","expires_in_days":0}"#).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // The old 90-day maximum is gone.
    let (s, _) = api(&app, ALICE, "share_create", r#"{"path":"projects/a.md","expires_in_days":3650}"#).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, ALICE, "share_create", r#"{"path":"projects/a.md","expires_in_days":5,"never":true}"#).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = api(&app, ALICE, "share_create", r#"{"path":"projects/a.md","expires_in_days":90}"#).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["expires_at"].as_str().unwrap().ends_with('Z'));
    let (s, v) = api(&app, ALICE, "share_create", r#"{"path":"projects/a.md"}"#).await;
    assert_eq!(s, StatusCode::OK);
    let exp = chrono_free_days(v["expires_at"].as_str().unwrap());
    assert!(exp > 13 && exp < 15, "default is 14 days, got {exp}");
}

/// Whole days from now to an RFC 3339 `expires_at` produced by the server (test helper).
fn chrono_free_days(ts: &str) -> i64 {
    let now = vault::util::now_secs() as i64;
    let y: i64 = ts[0..4].parse().unwrap();
    let mo: i64 = ts[5..7].parse().unwrap();
    let d: i64 = ts[8..10].parse().unwrap();
    let h: i64 = ts[11..13].parse().unwrap();
    let mi: i64 = ts[14..16].parse().unwrap();
    let s: i64 = ts[17..19].parse().unwrap();
    // Days from civil (Howard Hinnant).
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let exp = days * 86_400 + h * 3600 + mi * 60 + s;
    (exp - now) / 86_400
}

#[tokio::test]
async fn shares_are_stored_hashed_and_audited() {
    let dir = web_setup("share_audit");
    let app = vault::http::app(&dir).unwrap();
    let (_, url) = create(&app, "projects/a.md").await;
    let secret = url.split("?share=").nth(1).unwrap().to_string();
    send(&app, "GET", &url, &[], "").await;

    let stored = std::fs::read_to_string(dir.join("shares.toml")).unwrap();
    assert!(!stored.contains(&secret), "secret must not be stored");
    assert!(stored.contains("secret_sha256"));

    let audit = std::fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(audit.contains("\"action\":\"share_create\""), "{audit}");
    assert!(audit.contains("\"action\":\"share.use\""), "{audit}");
    assert!(!audit.contains(&secret), "secret must not be logged");
    assert!(audit.contains("\"via\":\"share:shl_"), "{audit}");
}

#[tokio::test]
async fn share_tools_work_over_mcp() {
    let dir = web_setup("share_mcp");
    let app = vault::http::app(&dir).unwrap();
    let call = |body: String| {
        let app = app.clone();
        async move {
            send(&app, "POST", "/mcp", &[bearer(ALICE), ("content-type", "application/json".into())], &body).await
        }
    };
    let r = call(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"share_create","arguments":{"path":"projects/a.md"}}}"#.into()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("share?") || r.body.contains("?share=shl_"), "{}", r.body);
    assert!(r.body.contains("isError\":false"), "{}", r.body);
    let r = call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"share_list","arguments":{}}}"#.into()).await;
    assert!(r.body.contains("projects/a.md"), "{}", r.body);
    let r = call(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"share_create","arguments":{"path":"shared/b.md"}}}"#.into()).await;
    assert!(r.body.contains("isError\":true"), "{}", r.body);
    let _ = cookie_header("x");
}

#[tokio::test]
async fn writes_and_token_failures_are_audited() {
    let dir = web_setup("audit_writes");
    let app = vault::http::app(&dir).unwrap();
    let (s, _) = api(&app, ALICE, "write", r#"{"path":"projects/new.md","content":"hello audit"}"#).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, BOB, "write", r#"{"path":"shared/new.md","content":"nope"}"#).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = api(&app, "vault_at_not-a-token", "whoami", "{}").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let audit = std::fs::read_to_string(dir.join("audit.log")).unwrap();
    let lines: Vec<serde_json::Value> = audit.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let ok = lines.iter().find(|l| l["action"] == "write" && l["result"] == "ok").expect("write ok");
    assert_eq!(ok["path"], "projects/new.md");
    assert_eq!(ok["actor"], "alice");
    assert_eq!(ok["via"], "token:alice-rw");
    let denied = lines.iter().find(|l| l["action"] == "write" && l["result"] == "forbidden").expect("write denied");
    assert_eq!(denied["actor"], "bob");
    assert!(lines.iter().any(|l| l["action"] == "auth" && l["result"] == "unauthorized"));
    assert!(!audit.contains("hello audit"), "note bodies are never logged");
    assert!(!audit.contains("vault_at_not-a-token"), "presented tokens are never logged");
}

#[tokio::test]
async fn odd_multibyte_wikilink_targets_do_not_panic() {
    let dir = web_setup("odd_wikilink");
    common::seed(&dir, "projects/odd.md", "Odd [[€é]] link and [[a.mé]].\n");
    let app = vault::http::app(&dir).unwrap();
    let alice = common::login(&app, "alice", common::PW, "10.9.0.1").await;
    let r = send(&app, "GET", "/view/projects/odd.md", &[cookie_header(&alice)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let (s, _) = api(&app, ALICE, "read", r#"{"path":"projects/odd.md"}"#).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn never_expiring_link_survives_a_ten_year_clock_jump_and_can_still_be_revoked() {
    let dir = web_setup("share_never");
    let app = vault::http::app(&dir).unwrap();
    let (s, v) = api(&app, ALICE, "share_create", r#"{"path":"projects/a.md","never":true}"#).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["expires_at"].is_null() && v["never_expires"] == true, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    let url = v["url"].as_str().unwrap().to_string();
    let secret = url.split("?share=").nth(1).unwrap();

    // Simulated clock: ask the lookup what it says ten years from now.
    let shares = vault::share::load(&dir).unwrap();
    let now = vault::util::now_secs();
    let ten_years = now + 10 * 365 * 86_400;
    assert!(vault::share::find_active(&shares, secret, ten_years).is_some(), "never-expiring link must stay valid");
    // A default link does not.
    let (_, dv) = api(&app, ALICE, "share_create", r#"{"path":"projects/a.md"}"#).await;
    let dsecret = dv["url"].as_str().unwrap().split("?share=").nth(1).unwrap().to_string();
    let shares = vault::share::load(&dir).unwrap();
    assert!(vault::share::find_active(&shares, &dsecret, ten_years).is_none());
    assert!(vault::share::find_active(&shares, &dsecret, now + 13 * 86_400).is_some());
    assert!(vault::share::find_active(&shares, &dsecret, now + 15 * 86_400).is_none(), "default is 14 days");

    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);
    let (_, list) = api(&app, ALICE, "share_list", "{}").await;
    assert_eq!(list["shares"][0]["state"], "active");
    assert!(list["shares"][0]["expires_at"].is_null());

    // Audit says so.
    let log = std::fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(log.contains("never expires"), "{log}");

    // Revocation still works at once.
    let (s, _) = api(&app, ALICE, "share_revoke", &format!(r#"{{"id":"{id}"}}"#)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
    let shares = vault::share::load(&dir).unwrap();
    assert!(vault::share::find_active(&shares, secret, now + 1).is_none());
}
