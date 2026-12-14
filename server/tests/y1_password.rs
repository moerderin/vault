//! Y1 item 5: a logged-in user changes their own password (`POST /account/password`, `/account`).

mod common;

use axum::http::StatusCode;
use common::*;

const NEW: &str = "a-brand-new-passphrase";

fn json_headers(pair: &str, ip: &str) -> Vec<(&'static str, String)> {
    vec![
        ("content-type", "application/json".to_string()),
        ("cookie", pair.to_string()),
        ("x-forwarded-for", ip.to_string()),
    ]
}

fn change_body(cur: &str, new: &str) -> String {
    serde_json::json!({ "current_password": cur, "new_password": new }).to_string()
}

fn stored_hash(dir: &std::path::Path, user: &str) -> String {
    let cfg = shelf::config::Config::load(&dir.join("shelf.toml")).unwrap();
    cfg.user(user).unwrap().password_hash.clone().unwrap()
}

#[tokio::test]
async fn change_ends_other_sessions_and_keeps_this_one() {
    let dir = web_setup("y1_pw_change");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.1.0.1").await;
    let b = login(&app, "alice", PW, "10.1.0.2").await;
    let bob = login(&app, "bob", PW, "10.1.0.3").await;
    let bob_hash = stored_hash(&dir, "bob");
    let old = stored_hash(&dir, "alice");

    let r = send(&app, "POST", "/account/password", &json_headers(&a, "10.1.0.1"), &change_body(PW, NEW)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let new = stored_hash(&dir, "alice");
    assert_ne!(new, old);
    assert!(new.starts_with("$argon2id$") && shelf::auth::verify_password(&new, NEW));
    assert_eq!(stored_hash(&dir, "bob"), bob_hash, "other users are untouched");

    // The session that made the change lives on; the other one is gone; bob's is untouched.
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&a)], "").await.status, StatusCode::OK);
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&b)], "").await.status, StatusCode::SEE_OTHER);
    assert_eq!(send(&app, "GET", "/view/shared/b.md", &[cookie_header(&bob)], "").await.status, StatusCode::OK);
    // The change also survives a restart of the session table.
    let app2 = shelf::http::app(&dir).unwrap();
    assert_eq!(send(&app2, "GET", "/view/projects/a.md", &[cookie_header(&a)], "").await.status, StatusCode::OK);
    assert_eq!(send(&app2, "GET", "/view/projects/a.md", &[cookie_header(&b)], "").await.status, StatusCode::SEE_OTHER);

    // Old password no longer logs in, new one does; the agent token is unaffected.
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.1.0.9".into())]), &format!("username=alice&password={PW}&csrf={CSRF}")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    login(&app, "alice", NEW, "10.1.0.9").await;
    let r = send(&app, "POST", "/api/whoami", &[("authorization", format!("Bearer {ALICE}"))], "{}").await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn wrong_current_password_and_missing_login_change_nothing() {
    let dir = web_setup("y1_pw_wrong");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.2.0.1").await;
    let before = stored_hash(&dir, "alice");
    let r = send(&app, "POST", "/account/password", &json_headers(&a, "10.2.0.1"), &change_body("not-the-password", NEW)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(stored_hash(&dir, "alice"), before);
    // No session: JSON gets 401, a form is sent to the login page.
    let r = send(&app, "POST", "/account/password", &[("content-type", "application/json".into())], &change_body(PW, NEW)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(&app, "POST", "/account/password", &form_headers(vec![]), &format!("current_password={PW}&new_password={NEW}&csrf={CSRF}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.header("location").starts_with("/login"));
    assert_eq!(stored_hash(&dir, "alice"), before);
    // A bearer token is not a session.
    let r = send(&app, "POST", "/account/password", &[("content-type", "application/json".into()), ("authorization", format!("Bearer {ALICE}"))], &change_body(PW, NEW)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn new_password_rules() {
    let dir = web_setup("y1_pw_rules");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.3.0.1").await;
    let before = stored_hash(&dir, "alice");
    for (new, needle) in [("short", "at least 8"), (PW, "differ"), (&"x".repeat(600)[..], "at most")] {
        let r = send(&app, "POST", "/account/password", &json_headers(&a, "10.3.0.1"), &change_body(PW, new)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{new}: {}", r.body);
        assert!(r.body.contains(needle), "{}", r.body);
    }
    assert_eq!(stored_hash(&dir, "alice"), before);
}

#[tokio::test]
async fn guessing_the_current_password_is_throttled() {
    let dir = web_setup("y1_pw_rate");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.4.0.1").await;
    for _ in 0..5 {
        let r = send(&app, "POST", "/account/password", &json_headers(&a, "10.4.0.1"), &change_body("guess-guess-guess", NEW)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    // Now even the right password is refused for a while.
    let r = send(&app, "POST", "/account/password", &json_headers(&a, "10.4.0.1"), &change_body(PW, NEW)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert!(!r.header("retry-after").is_empty());
    assert!(shelf::auth::verify_password(&stored_hash(&dir, "alice"), PW));
    // Login for the same user is a separate counter and still works.
    login(&app, "alice", PW, "10.4.0.2").await;
}

#[tokio::test]
async fn account_page_and_form_flow() {
    let dir = web_setup("y1_pw_form");
    let app = shelf::http::app(&dir).unwrap();
    // The page needs a login.
    let r = send(&app, "GET", "/account", &[], "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let a = login(&app, "alice", PW, "10.5.0.1").await;
    let r = send(&app, "GET", "/account", &[cookie_header(&a)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("action=\"/account/password\"") && r.body.contains("name=\"csrf\"") && r.body.contains("new_password"));
    assert!(r.body.contains("autocomplete=\"new-password\"") && !r.body.contains(PW));
    // The nav links to it from other pages.
    let v = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&a)], "").await;
    assert!(v.body.contains("href=\"/account\""));

    let hdr = |ip: &str| vec![
        ("content-type", "application/x-www-form-urlencoded".to_string()),
        ("cookie", format!("shelf_csrf={CSRF}; {a}")),
        ("x-forwarded-for", ip.to_string()),
    ];
    // Missing CSRF: refused, nothing changed.
    let before = stored_hash(&dir, "alice");
    let r = send(&app, "POST", "/account/password", &hdr("10.5.0.1"), &format!("current_password={PW}&new_password={NEW}&confirm_password={NEW}&csrf=forged")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(stored_hash(&dir, "alice"), before);
    // Confirmation mismatch: the form is shown again with the message.
    let r = send(&app, "POST", "/account/password", &hdr("10.5.0.1"), &format!("current_password={PW}&new_password={NEW}&confirm_password=other-one&csrf={CSRF}")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("confirmation differ") && r.body.contains("new_password"), "{}", r.body);
    // Wrong current password.
    let r = send(&app, "POST", "/account/password", &hdr("10.5.0.1"), &format!("current_password=nope-nope-nope&new_password={NEW}&confirm_password={NEW}&csrf={CSRF}")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("not right"), "{}", r.body);
    // Success: redirect to the page with a confirmation.
    let r = send(&app, "POST", "/account/password", &hdr("10.5.0.2"), &format!("current_password={PW}&new_password={NEW}&confirm_password={NEW}&csrf={CSRF}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.header("location"), "/account?changed=1");
    let r = send(&app, "GET", "/account?changed=1", &[cookie_header(&a)], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Password changed."));
    login(&app, "alice", NEW, "10.5.0.3").await;
}

#[tokio::test]
async fn the_change_is_in_the_audit_log_without_secrets() {
    let dir = web_setup("y1_pw_audit");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.6.0.1").await;
    let r = send(&app, "POST", "/account/password", &json_headers(&a, "10.6.0.1"), &change_body(PW, NEW)).await;
    assert_eq!(r.status, StatusCode::OK);
    let mut all = String::new();
    for ent in std::fs::read_dir(&dir).unwrap() {
        let p = ent.unwrap().path();
        if p.is_file() && p.file_name().unwrap().to_string_lossy().contains("audit") {
            all.push_str(&std::fs::read_to_string(p).unwrap());
        }
    }
    assert!(all.contains("password.change"), "{all}");
    assert!(!all.contains(NEW) && !all.contains(PW));
}
