//! Self-service tokens on `/account` (`POST /account/tokens`, `/account/tokens/revoke`).
mod common;

use axum::{http::StatusCode, Router};
use common::{login, send, web_setup, Resp, CSRF, PW};
use serde_json::json;

fn add_user(dir: &std::path::Path, name: &str, grants: &str) {
    let h = shelf::auth::hash_password(PW).unwrap();
    let p = dir.join("shelf.toml");
    let t = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, format!("{t}\n[[users]]\nname = \"{name}\"\npassword_hash = \"{h}\"\ngrants = [{grants}]\n")).unwrap();
}

fn hdrs(session: &str, ip: &str) -> Vec<(&'static str, String)> {
    vec![
        ("content-type", "application/x-www-form-urlencoded".to_string()),
        ("cookie", format!("shelf_csrf={CSRF}; {session}")),
        ("x-forwarded-for", ip.to_string()),
    ]
}

fn create_body(label: &str, folders: &[&str], access: &str, expiry: &str, password: &str) -> String {
    let mut s = format!("csrf={CSRF}&label={label}&access={access}&expiry={expiry}&password={password}");
    for f in folders {
        s.push_str(&format!("&folder={f}"));
    }
    s
}

async fn create(app: &Router, session: &str, ip: &str, body: &str) -> Resp {
    send(app, "POST", "/account/tokens", &hdrs(session, ip), body).await
}

fn token_in(r: &Resp) -> String {
    let i = r.body.find("shelf_at_").unwrap_or_else(|| panic!("no token in {}", r.body));
    r.body[i..].split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).next().unwrap().to_string()
}

async fn api(app: &Router, token: &str, op: &str, body: serde_json::Value) -> Resp {
    send(app, "POST", &format!("/api/{op}"), &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())], &body.to_string()).await
}

#[tokio::test]
async fn create_needs_session_csrf_and_password() {
    let dir = web_setup("wt_gate");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.20.0.1").await;
    let ok_body = create_body("laptop", &["projects"], "read", "30d", PW);
    // No session: sent to login, nothing stored.
    let r = send(&app, "POST", "/account/tokens", &[("content-type", "application/x-www-form-urlencoded".into()), ("cookie", format!("shelf_csrf={CSRF}"))], &ok_body).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.header("location").starts_with("/login"));
    // Wrong CSRF.
    let r = create(&app, &a, "10.20.0.1", &ok_body.replace(&format!("csrf={CSRF}"), "csrf=wrong")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Wrong or missing password.
    let r = create(&app, &a, "10.20.0.1", &create_body("laptop", &["projects"], "read", "30d", "nope-nope-nope")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = create(&app, &a, "10.20.0.1", &create_body("laptop", &["projects"], "read", "30d", "")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A bearer token is not a session.
    let r = send(&app, "POST", "/account/tokens", &[("authorization", format!("Bearer {}", common::ALICE)), ("content-type", "application/x-www-form-urlencoded".into()), ("cookie", format!("shelf_csrf={CSRF}"))], &ok_body).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let cfg = shelf::config::Config::load(&dir.join("shelf.toml")).unwrap();
    assert_eq!(cfg.tokens.len(), 2, "only the two fixture tokens exist");
    // Right password works.
    let r = create(&app, &a, "10.20.0.1", &ok_body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn token_shown_once_works_over_api_and_mcp_and_stays_in_scope() {
    let dir = web_setup("wt_scope");
    add_user(&dir, "wtdave", r#"{ folder = "projects", access = "readwrite" }, { folder = "shared", access = "read" }"#);
    let app = shelf::http::app(&dir).unwrap();
    let s = login(&app, "wtdave", PW, "10.21.0.1").await;
    let r = create(&app, &s, "10.21.0.1", &create_body("agent%2Bone", &["projects"], "read", "90d", PW)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "plus sign is not a label character: {}", r.body);
    let r = create(&app, &s, "10.21.0.1", &create_body("agent%20one", &["projects"], "read", "90d", PW)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.header("cache-control").contains("no-store"));
    assert!(!r.header("location").contains("shelf_at_"));
    let token = token_in(&r);
    assert!(r.body.contains("Copy it now"));

    // Works in its scope, read only, refused outside.
    let ok = api(&app, &token, "read", json!({"path": "projects/a.md"})).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    let w = api(&app, &token, "write", json!({"path": "projects/new.md", "content": "x"})).await;
    assert_ne!(w.status, StatusCode::OK, "read-only token cannot write: {}", w.body);
    let out = api(&app, &token, "read", json!({"path": "shared/b.md"})).await;
    assert_ne!(out.status, StatusCode::OK, "outside the token's folders: {}", out.body);
    let out = api(&app, &token, "read", json!({"path": "secret/s.md"})).await;
    assert_ne!(out.status, StatusCode::OK);
    // Same over MCP.
    let m = send(&app, "POST", "/mcp", &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into()), ("accept", "application/json, text/event-stream".into())],
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"projects/a.md"}}}).to_string()).await;
    assert!(m.body.contains("alpha body"), "{}", m.body);
    let m = send(&app, "POST", "/mcp", &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into()), ("accept", "application/json, text/event-stream".into())],
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"shared/b.md"}}}).to_string()).await;
    assert!(!m.body.contains("bee body"), "{}", m.body);

    // Stored: only a hash, under a web/ label, with created and expiry; the CLI lists it.
    let text = std::fs::read_to_string(dir.join("shelf.toml")).unwrap();
    assert!(!text.contains(&token));
    let cfg = shelf::config::Config::load(&dir.join("shelf.toml")).unwrap();
    let t = cfg.tokens.iter().find(|t| t.label == "web/wtdave/agent one").expect("stored under web/<user>/<label>");
    assert_eq!(t.user, "wtdave");
    assert!(cfg.token_created.contains_key(&t.label));
    let exp = cfg.token_expiry[&t.label];
    assert!(exp > shelf::config::now_secs() + 89 * 86_400 && exp < shelf::config::now_secs() + 91 * 86_400);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_shelf")).args(["list-tokens", "--user", "wtdave", "--data"]).arg(&dir).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("web/wtdave/agent one"));

    // Listing never shows the token, hash or other users' tokens; no-expiry option works.
    let page = send(&app, "GET", "/account", &[common::cookie_header(&s)], "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("agent one") && page.body.contains("(read)"));
    assert!(!page.body.contains(&token) && !page.body.contains(&t.sha256) && !page.body.contains("alice-rw"));
    let r = create(&app, &s, "10.21.0.1", &create_body("forever", &["shared"], "read", "never", PW)).await;
    assert_eq!(r.status, StatusCode::OK);
    let cfg = shelf::config::Config::load(&dir.join("shelf.toml")).unwrap();
    assert!(!cfg.token_expiry.contains_key("web/wtdave/forever"));
    // Unknown expiry is refused with the list of options.
    let r = create(&app, &s, "10.21.0.1", &create_body("odd", &["shared"], "read", "42d", PW)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("7d") && r.body.contains("never"));
    // Duplicate label for the same user.
    let r = create(&app, &s, "10.21.0.1", &create_body("forever", &["shared"], "read", "never", PW)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Logs and audit never hold the token; the create is recorded without it.
    let audit = std::fs::read_to_string(dir.join("audit.log")).unwrap_or_default();
    let sec = std::fs::read_to_string(dir.join("security.log")).unwrap_or_default();
    assert!(!audit.contains(&token) && !sec.contains(&token) && !audit.contains(PW));
    assert!(audit.contains("token.create") && audit.contains("web/wtdave/agent one"), "{audit}");
}

#[tokio::test]
async fn scope_cannot_exceed_the_users_grants() {
    let dir = web_setup("wt_exceed");
    let app = shelf::http::app(&dir).unwrap();
    // bob: read on shared only.
    let b = login(&app, "bob", PW, "10.22.0.1").await;
    for (folders, access) in [(vec!["shared"], "readwrite"), (vec!["projects"], "read"), (vec!["/"], "read"), (vec!["shared", "secret"], "read"), (vec!["shared/../secret"], "read")] {
        let r = create(&app, &b, "10.22.0.1", &create_body("x", &folders, access, "7d", PW)).await;
        assert!(r.status == StatusCode::FORBIDDEN || r.status == StatusCode::BAD_REQUEST, "{folders:?} {access}: {} {}", r.status, r.body);
        assert!(!r.body.contains("shelf_at_"));
    }
    // A subfolder of an own grant is allowed.
    let r = create(&app, &b, "10.22.0.1", &create_body("sub", &["shared/deeper"], "read", "7d", PW)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // carol has no grants: no form, nothing allowed.
    let c = login(&app, "carol", PW, "10.22.0.2").await;
    let page = send(&app, "GET", "/account", &[common::cookie_header(&c)], "").await;
    assert!(page.body.contains("nothing a token could open") && !page.body.contains("name=\"folder\""));
    let r = create(&app, &c, "10.22.0.2", &create_body("x", &["projects"], "read", "7d", PW)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let cfg = shelf::config::Config::load(&dir.join("shelf.toml")).unwrap();
    assert_eq!(cfg.tokens.len(), 3);
}

#[tokio::test]
async fn limited_user_sees_only_his_folders_in_the_picker() {
    let dir = web_setup("wt_picker");
    add_user(&dir, "wtnick", r#"{ folder = "shared/nick", access = "readwrite" }"#);
    let app = shelf::http::app(&dir).unwrap();
    let n = login(&app, "wtnick", PW, "10.23.0.1").await;
    let page = send(&app, "GET", "/account", &[common::cookie_header(&n)], "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("<h2>Tokens</h2>") && page.body.contains("value=\"shared/nick\""), "{}", page.body);
    assert!(!page.body.contains("projects/") && !page.body.contains("secret/") && !page.body.contains("value=\"shared\""), "{}", page.body);
    assert_eq!(page.body.matches("name=\"folder\"").count(), 1);
    for o in ["7 days", "30 days", "90 days (default)", "1 year", "Never expires"] {
        assert!(page.body.contains(o), "{o}");
    }
    assert!(page.body.contains("<option value=\"90d\" selected>"));
    assert!(page.body.contains("<nav class=\"side\""), "sidebar layout kept");
    assert!(page.header("content-security-policy").contains("script-src 'none'") && !page.body.contains("<script"));
    // Anonymous and share visitors get no tokens section.
    let anon = send(&app, "GET", "/account", &[], "").await;
    assert_eq!(anon.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn revoke_needs_csrf_only_and_only_own_tokens() {
    let dir = web_setup("wt_revoke");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.24.0.1").await;
    let b = login(&app, "bob", PW, "10.24.0.2").await;
    let r = create(&app, &a, "10.24.0.1", &create_body("tmp", &["projects"], "read", "7d", PW)).await;
    let token = token_in(&r);
    assert_eq!(api(&app, &token, "read", json!({"path": "projects/a.md"})).await.status, StatusCode::OK);
    let rev = |label: &str, csrf: &str| format!("csrf={csrf}&label={label}");
    // Wrong CSRF and no session change nothing.
    assert_eq!(send(&app, "POST", "/account/tokens/revoke", &hdrs(&a, "10.24.0.1"), &rev("web%2Falice%2Ftmp", "bad")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "POST", "/account/tokens/revoke", &[("content-type", "application/x-www-form-urlencoded".into()), ("cookie", format!("shelf_csrf={CSRF}"))], &rev("web%2Falice%2Ftmp", CSRF)).await.status, StatusCode::SEE_OTHER);
    // Another user cannot revoke it (or learn it exists).
    let r = send(&app, "POST", "/account/tokens/revoke", &hdrs(&b, "10.24.0.2"), &rev("web%2Falice%2Ftmp", CSRF)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(api(&app, &token, "read", json!({"path": "projects/a.md"})).await.status, StatusCode::OK);
    // The owner can, with no password; the token stops working at once.
    let r = send(&app, "POST", "/account/tokens/revoke", &hdrs(&a, "10.24.0.1"), &rev("web%2Falice%2Ftmp", CSRF)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header("location"), "/account?revoked=1");
    assert_ne!(api(&app, &token, "read", json!({"path": "projects/a.md"})).await.status, StatusCode::OK);
    let cfg = shelf::config::Config::load(&dir.join("shelf.toml")).unwrap();
    assert!(cfg.tokens.iter().all(|t| t.label != "web/alice/tmp") && !cfg.token_expiry.contains_key("web/alice/tmp"));
    // Own CLI-made token can be revoked from the page too; the CLI can revoke web tokens.
    let r = create(&app, &a, "10.24.0.1", &create_body("viacli", &["projects"], "read", "7d", PW)).await;
    assert_eq!(r.status, StatusCode::OK);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_shelf")).args(["revoke-token", "web/alice/viacli", "--data"]).arg(&dir).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let r = send(&app, "POST", "/account/tokens/revoke", &hdrs(&a, "10.24.0.1"), &rev("alice-rw", CSRF)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_ne!(api(&app, common::ALICE, "read", json!({"path": "projects/a.md"})).await.status, StatusCode::OK);
    let audit = std::fs::read_to_string(dir.join("audit.log")).unwrap_or_default();
    assert!(audit.contains("token.revoke") && !audit.contains(&token));
}

#[tokio::test]
async fn cap_and_rate_limit() {
    // Cap: 20 unexpired tokens per user (CLI-made ones count; expired ones do not).
    let dir = web_setup("wt_cap");
    add_user(&dir, "wtcap", r#"{ folder = "projects", access = "read" }"#);
    let mut t = std::fs::read_to_string(dir.join("shelf.toml")).unwrap();
    for i in 0..20 {
        let exp = if i == 0 { "expires_at = 1\n" } else { "" };
        t.push_str(&format!("\n[[tokens]]\nlabel = \"seed{i}\"\nuser = \"wtcap\"\nsha256 = \"{}\"\n{exp}grants = [{{ folder = \"projects\", access = \"read\" }}]\n", shelf::config::hash_token(&format!("seed-token-number-{i:04}-xxxxxxxxxxxxxxxx"))));
    }
    std::fs::write(dir.join("shelf.toml"), t).unwrap();
    let app = shelf::http::app(&dir).unwrap();
    let s = login(&app, "wtcap", PW, "10.25.0.1").await;
    let r = create(&app, &s, "10.25.0.1", &create_body("one", &["projects"], "read", "7d", PW)).await;
    assert_eq!(r.status, StatusCode::OK, "19 unexpired + this one = 20: {}", r.body);
    let r = create(&app, &s, "10.25.0.1", &create_body("two", &["projects"], "read", "7d", PW)).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains("revoke one"));

    // Rate: 10 creations per hour per user.
    let dir = web_setup("wt_rate");
    add_user(&dir, "wtrate", r#"{ folder = "projects", access = "read" }"#);
    let app = shelf::http::app(&dir).unwrap();
    let s = login(&app, "wtrate", PW, "10.26.0.1").await;
    for i in 0..10 {
        let r = create(&app, &s, "10.26.0.1", &create_body(&format!("r{i}"), &["projects"], "read", "7d", PW)).await;
        assert_eq!(r.status, StatusCode::OK, "{i}: {}", r.body);
        if i == 4 {
            // Revoke some so the cap is not what stops us later.
            let _ = send(&app, "POST", "/account/tokens/revoke", &hdrs(&s, "10.26.0.1"), &format!("csrf={CSRF}&label=web%2Fwtrate%2Fr0")).await;
        }
    }
    let r = create(&app, &s, "10.26.0.1", &create_body("r10", &["projects"], "read", "7d", PW)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert!(!r.body.contains("shelf_at_"));
}

#[tokio::test]
async fn wrong_password_guesses_are_throttled() {
    let dir = web_setup("wt_throttle");
    let app = shelf::http::app(&dir).unwrap();
    let s = login(&app, "bob", PW, "10.27.0.1").await;
    let mut last = StatusCode::OK;
    for _ in 0..8 {
        last = create(&app, &s, "10.27.0.1", &create_body("g", &["shared"], "read", "7d", "wrong-wrong-wrong")).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // Even the right password is held back for now.
    let r = create(&app, &s, "10.27.0.1", &create_body("g", &["shared"], "read", "7d", PW)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}
