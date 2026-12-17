mod common;

use std::{fs, io::Write, process::Stdio};

use axum::http::StatusCode;
use common::{cookie_header, form_headers, login, send, session_pair, web_setup, CSRF, PW};
use vault::config::{Access, Config};

fn audit_lines(dir: &std::path::Path) -> Vec<serde_json::Value> {
    fs::read_to_string(dir.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
        .collect()
}

#[tokio::test]
async fn form_login_sets_hardened_cookie_and_redirects() {
    let dir = web_setup("auth_cookie");
    let app = vault::http::app(&dir).unwrap();
    let body = format!("username=alice&password={PW}&csrf={CSRF}&next=/view/projects/");
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header("location"), "/view/projects/");
    let cookie = r
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with("vault_session="))
        .expect("session cookie");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(cookie.contains("Max-Age=1209600"), "14 days: {cookie}");
    assert!(!cookie.contains("Secure"), "no https header, no Secure flag: {cookie}");

    // Behind an https proxy the cookie is also Secure.
    let body = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(
        &app,
        "POST",
        "/login",
        &form_headers(vec![("x-forwarded-proto", "https".to_string())]),
        &body,
    )
    .await;
    let cookie = r.set_cookies().into_iter().find(|c| c.starts_with("vault_session=")).unwrap();
    assert!(cookie.contains("Secure"), "{cookie}");
}

#[tokio::test]
async fn wrong_password_and_unknown_user_are_rejected_the_same_way() {
    let dir = web_setup("auth_wrong");
    let app = vault::http::app(&dir).unwrap();
    for user in ["alice", "nobody"] {
        let body = format!("username={user}&password=not-the-password&csrf={CSRF}");
        let r = send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{user}");
        assert!(session_pair(&r).is_none());
        assert!(r.body.contains("Invalid username or password"));
    }
}

#[tokio::test]
async fn json_login_works_and_wrong_json_is_401() {
    let dir = web_setup("auth_json");
    let app = vault::http::app(&dir).unwrap();
    let json_h = |_: ()| vec![("content-type", "application/json".to_string())];
    let ok = send(
        &app,
        "POST",
        "/login",
        &json_h(()),
        &format!(r#"{{"username":"bob","password":"{PW}"}}"#),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(session_pair(&ok).is_some());
    assert!(ok.body.contains("\"user\":\"bob\""));

    let bad = send(&app, "POST", "/login", &json_h(()), r#"{"username":"bob","password":"x"}"#).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert!(bad.body.contains("\"error\":\"unauthorized\""));
}

#[tokio::test]
async fn login_gives_a_new_session_id_no_fixation() {
    let dir = web_setup("auth_fixation");
    let app = vault::http::app(&dir).unwrap();
    let old = login(&app, "alice", PW, "10.0.0.1").await;

    // Logging in again while holding the old cookie must issue a different id,
    // and the old id must stop working.
    let body = format!("username=alice&password={PW}&csrf={CSRF}");
    let headers = vec![
        ("content-type", "application/x-www-form-urlencoded".to_string()),
        ("cookie", format!("{old}; vault_csrf={CSRF}")),
        ("x-forwarded-for", "10.0.0.1".to_string()),
    ];
    let r = send(&app, "POST", "/login", &headers, &body).await;
    let new = session_pair(&r).expect("new session");
    assert_ne!(new, old, "session id must change on login");

    let dead = send(&app, "GET", "/view/projects/", &[cookie_header(&old)], "").await;
    assert_eq!(dead.status, StatusCode::SEE_OTHER, "old session must be dead");
    let live = send(&app, "GET", "/view/projects/", &[cookie_header(&new)], "").await;
    assert_eq!(live.status, StatusCode::OK);
}

#[tokio::test]
async fn logout_ends_the_session() {
    let dir = web_setup("auth_logout");
    let app = vault::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.0.0.2").await;
    let cookies = format!("{sess}; vault_csrf={CSRF}");

    // Without the CSRF token the logout is refused and the session stays.
    let refused = send(
        &app,
        "POST",
        "/logout",
        &[("content-type", "application/x-www-form-urlencoded".into()), ("cookie", cookies.clone())],
        "csrf=",
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let still = send(&app, "GET", "/view/projects/", &[cookie_header(&sess)], "").await;
    assert_eq!(still.status, StatusCode::OK);

    let out = send(
        &app,
        "POST",
        "/logout",
        &[("content-type", "application/x-www-form-urlencoded".into()), ("cookie", cookies)],
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert!(out.set_cookies().iter().any(|c| c.starts_with("vault_session=;") || c.contains("Max-Age=0")));
    let gone = send(&app, "GET", "/view/projects/", &[cookie_header(&sess)], "").await;
    assert_eq!(gone.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn form_post_without_matching_csrf_is_forbidden() {
    let dir = web_setup("auth_csrf");
    let app = vault::http::app(&dir).unwrap();
    // No CSRF cookie at all.
    let body = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(
        &app,
        "POST",
        "/login",
        &[("content-type", "application/x-www-form-urlencoded".into())],
        &body,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(session_pair(&r).is_none());

    // Cookie present but the form field is different.
    let body = format!("username=alice&password={PW}&csrf=forged");
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(session_pair(&r).is_none());
}

#[tokio::test]
async fn login_per_user_delay_refuses_even_the_right_password_for_a_while() {
    let dir = web_setup("auth_rate_user");
    let app = vault::http::app(&dir).unwrap();
    for _ in 0..5 {
        let body = format!("username=alice&password=wrong-guess&csrf={CSRF}");
        let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.1.0.1".into())]), &body).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let body = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.1.0.1".into())]), &body).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "the delay applies to the failing address");
    assert_eq!(r.header("retry-after"), "1", "first delay is 1 s, not a 15 minute lock");
    // SR6 #3: the owner on another address is not locked out by someone else's guesses.
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.1.0.2".into())]), &body).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "another address is not delayed");

    // Other users are not affected.
    let other = format!("username=bob&password={PW}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.1.0.3".into())]), &other).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn login_rate_limit_per_ip_blocks_guessing_across_names() {
    let dir = web_setup("auth_rate_ip");
    let app = vault::http::app(&dir).unwrap();
    for i in 0..20 {
        let body = format!("username=ghost{i}&password=wrong-guess&csrf={CSRF}");
        let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.2.0.9".into())]), &body).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let body = format!("username=ghost99&password=wrong-guess&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.2.0.9".into())]), &body).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);

    // Another address is still allowed to try.
    let body = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.2.0.10".into())]), &body).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn login_attempts_and_failures_are_audited_without_passwords() {
    let dir = web_setup("auth_audit");
    let app = vault::http::app(&dir).unwrap();
    let body = format!("username=alice&password=wrong-guess-xyz&csrf={CSRF}");
    send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.3.0.1".into())]), &body).await;
    login(&app, "alice", PW, "10.3.0.1").await;

    let lines = audit_lines(&dir);
    let failed = lines
        .iter()
        .find(|l| l["action"] == "login" && l["result"] == "failed")
        .expect("failed login audited");
    assert_eq!(failed["actor"], "alice");
    assert_eq!(failed["ip"], "10.3.0.1");
    assert!(lines.iter().any(|l| l["action"] == "login" && l["result"] == "ok"));
    assert!(lines.iter().all(|l| l["ts"].as_str().is_some_and(|t| t.ends_with('Z'))));
    let raw = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(!raw.contains("wrong-guess-xyz"), "password must never be logged");
    assert!(!raw.contains(PW), "password must never be logged");
}

#[tokio::test]
async fn token_cannot_exceed_its_users_grants() {
    // bob's user grant is shared/ read only; his token claims projects/ readwrite.
    let text = format!(
        r#"
[[users]]
name = "bob"
grants = [{{ folder = "shared", access = "read" }}]

[[tokens]]
label = "bob-wide"
user = "bob"
sha256 = "{}"
grants = [{{ folder = "projects", access = "readwrite" }}, {{ folder = "shared", access = "readwrite" }}]
"#,
        vault::config::hash_token("bob-wide-token")
    );
    let cfg = Config::parse(&text).unwrap();
    let token = cfg.tokens[0].clone();
    // Effective grants (what the server enforces) come from the intersection.
    let user = cfg.user("bob").unwrap();
    let eff = vault::config::intersect(&token.grants, &user.grants);
    assert!(eff.iter().all(|g| g.folder != "projects"), "{eff:?}");
    assert!(eff.iter().all(|g| g.access == Access::Read), "{eff:?}");
    assert!(eff.iter().any(|g| g.folder == "shared"));
    // Creation (CLI) refuses the wider grant; see cli_add_user_and_token below.
    assert!(!vault::config::allows(&user.grants, &vault::config::Grant {
        folder: "projects".into(),
        access: Access::Read
    }));
}

fn run_vault(args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_vault"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(e) = child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
        // child may exit before reading stdin: tolerate BrokenPipe, assert on exit status/output below
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn cli_add_user_and_token_store_hashes_and_refuse_widening() {
    let dir = common::test_root().join("cli_users");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();
    let pw = "dana-passphrase-42";

    let (ok, _, _) = run_vault(&["add-user", "dana", "--data", d], &format!("{pw}\n"));
    assert!(ok);
    // Reject a second add and a short password.
    let (ok, _, _) = run_vault(&["add-user", "dana", "--data", d], &format!("{pw}\n"));
    assert!(!ok);
    let (ok, _, _) = run_vault(&["add-user", "eve", "--data", d], "short\n");
    assert!(!ok);

    let (ok, _, _) = run_vault(&["grant", "dana", "projects", "read", "--data", d], "");
    assert!(ok);
    // A token may not exceed its user: readwrite on projects is refused.
    let (ok, _, err) = run_vault(&["add-token", "dana", "wide", "--grant", "projects:readwrite", "--data", d], "");
    assert!(!ok, "{err}");
    let (ok, out, _) = run_vault(&["add-token", "dana", "narrow", "--grant", "projects:read", "--data", d], "");
    assert!(ok);
    let token = out.split_whitespace().find(|w| w.starts_with("vault_at_")).unwrap().to_string();

    let stored = fs::read_to_string(dir.join("vault.toml")).unwrap();
    assert!(!stored.contains(pw), "plaintext password must not be stored");
    assert!(!stored.contains(&token), "plaintext token must not be stored");
    assert!(stored.contains("$argon2id$"));

    // The token works, and the password logs in through the server.
    let app = vault::http::app(&dir).unwrap();
    let r = send(
        &app,
        "POST",
        "/api/whoami",
        &[("authorization", format!("Bearer {token}"))],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("\"user\": \"dana\"") || r.body.contains("\"user\":\"dana\""));
    let body = format!("username=dana&password={pw}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    // set-password replaces the hash.
    let (ok, _, _) = run_vault(&["set-password", "dana", "--data", d], "a-new-password-99\n");
    assert!(ok);
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "the old password is no longer valid");
}

#[test]
fn cli_add_user_refuses_a_name_differing_only_in_case() {
    let dir = common::test_root().join("cli_users_case");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();
    let pw = "dana-passphrase-42";
    let (ok, _, _) = run_vault(&["add-user", "sam", "--data", d], &format!("{pw}\n"));
    assert!(ok);
    let (ok, _, e) = run_vault(&["add-user", "Alice", "--data", d], &format!("{pw}\n"));
    assert!(!ok && e.contains("already exists"), "{e}");
    let (ok, _, _) = run_vault(&["add-user", "sam2", "--data", d], &format!("{pw}\n"));
    assert!(ok);
    let t = fs::read_to_string(dir.join("vault.toml")).unwrap();
    assert!(!t.contains("name = \"Alice\""));
}
