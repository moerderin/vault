//! X2a + PH1: Phase 2 review fixes (security review findings) and auth hardening.
mod common;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, Instant},
};

use axum::{http::StatusCode, Router};
use common::{cookie_header, form_headers, login, open, seed, send, send_from, session_pair, token, web_setup, ALICE, BOB, CSRF, PW};
use serde_json::Value;
use shelf::{
    audit,
    config::{hash_token, sha256_hex, Config},
    share,
};

fn bearer(t: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {t}"))
}

async fn api(app: &Router, token: &str, op: &str, body: &str) -> (StatusCode, Value) {
    let r = send(app, "POST", &format!("/api/{op}"), &[bearer(token), ("content-type", "application/json".into())], body).await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

async fn share_url(app: &Router, body: &str) -> String {
    let (s, v) = api(app, ALICE, "share_create", body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["url"].as_str().unwrap().to_string()
}

fn cfg_path(dir: &Path) -> std::path::PathBuf {
    dir.join("shelf.toml")
}

/// Replace the `n`th (0-based) occurrence of `pat` in the config file.
fn edit_nth(dir: &Path, pat: &str, with: &str, n: usize) {
    let text = fs::read_to_string(cfg_path(dir)).unwrap();
    let idx = text.match_indices(pat).nth(n).unwrap_or_else(|| panic!("no occurrence {n} of {pat}")).0;
    let out = format!("{}{}{}", &text[..idx], with, &text[idx + pat.len()..]);
    fs::write(cfg_path(dir), out).unwrap();
}

fn prepend_cfg(dir: &Path, lines: &str) {
    let text = fs::read_to_string(cfg_path(dir)).unwrap();
    fs::write(cfg_path(dir), format!("{lines}\n{text}")).unwrap();
}

fn audit_lines(dir: &Path) -> Vec<Value> {
    fs::read_to_string(dir.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
        .collect()
}

const RW_PROJECTS: &str = r#"grants = [{ folder = "projects", access = "readwrite" }]"#;

// ---- Finding 1: share links die with the creator's grants or token ---------------------------

#[tokio::test]
async fn share_dies_when_the_creator_loses_the_grant_even_if_it_never_expires() {
    for never in [false, true] {
        let dir = web_setup(&format!("x2a_share_grants_{never}"));
        let app = shelf::http::app(&dir).unwrap();
        let body = if never { r#"{"path":"projects/a.md","never":true}"# } else { r#"{"path":"projects/a.md"}"# };
        let url = share_url(&app, body).await;
        assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);
        // Shrinking to read keeps the link (read is all a link needs).
        edit_nth(&dir, RW_PROJECTS, r#"grants = [{ folder = "projects", access = "read" }]"#, 0);
        edit_nth(&dir, RW_PROJECTS, r#"grants = [{ folder = "projects", access = "read" }]"#, 0);
        assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);
        // Moving the user's grant elsewhere kills it at once.
        edit_nth(&dir, r#"grants = [{ folder = "projects", access = "read" }]"#, r#"grants = [{ folder = "shared", access = "read" }]"#, 0);
        assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND, "never={never}");
        // And raw access is dead too.
        assert_eq!(send(&app, "GET", &format!("{url}&raw=1"), &[], "").await.status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn share_dies_when_the_creating_token_is_removed_or_narrowed() {
    let dir = web_setup("x2a_share_token");
    let app = shelf::http::app(&dir).unwrap();
    let url = share_url(&app, r#"{"path":"projects/a.md","never":true}"#).await;
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);
    // Narrow the token's own grant (second occurrence of the line): the link dies.
    edit_nth(&dir, RW_PROJECTS, r#"grants = [{ folder = "projects/other", access = "readwrite" }]"#, 1);
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
    // Restore, then delete the token entirely.
    edit_nth(&dir, r#"grants = [{ folder = "projects/other", access = "readwrite" }]"#, RW_PROJECTS, 0);
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::OK);
    let text = fs::read_to_string(cfg_path(&dir)).unwrap();
    let cut = text.find("[[tokens]]\nlabel = \"alice-rw\"").unwrap();
    let end = text[cut..].find("[[tokens]]\nlabel = \"bob-ro\"").unwrap() + cut;
    fs::write(cfg_path(&dir), format!("{}{}", &text[..cut], &text[end..])).unwrap();
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn share_dies_when_the_creator_is_removed() {
    let dir = web_setup("x2a_share_user");
    let app = shelf::http::app(&dir).unwrap();
    let url = share_url(&app, r#"{"path":"projects/a.md"}"#).await;
    let text = fs::read_to_string(cfg_path(&dir)).unwrap();
    // Drop alice's user block and her token (a token must name an existing user).
    let u0 = text.find("[[users]]\nname = \"alice\"").unwrap();
    let u1 = text.find("[[users]]\nname = \"bob\"").unwrap();
    let t0 = text.find("[[tokens]]\nlabel = \"alice-rw\"").unwrap();
    let t1 = text.find("[[tokens]]\nlabel = \"bob-ro\"").unwrap();
    fs::write(cfg_path(&dir), format!("{}{}{}{}", &text[..u0], &text[u1..t0], &text[t1..], "")).unwrap();
    assert_eq!(send(&app, "GET", &url, &[], "").await.status, StatusCode::NOT_FOUND);
}

// ---- Finding 8: who may create a share -------------------------------------------------------

#[tokio::test]
async fn share_creation_needs_readwrite_through_the_creating_tokens_own_scope() {
    let dir = common::test_root().join("x2a_share_create");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let (m, ro, sub) = ("m-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ro-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "sub-token-cccccccccccccccccccccccccccc");
    let cfg = format!(
        r#"
[[users]]
name = "m"
grants = [{{ folder = "inbox", access = "readwrite" }}, {{ folder = "alice/private", access = "read" }}, {{ folder = "projects", access = "readwrite" }}]

[[tokens]]
label = "m-all"
user = "m"
sha256 = "{a}"
grants = [{{ folder = "inbox", access = "readwrite" }}, {{ folder = "alice/private", access = "read" }}]

[[tokens]]
label = "m-ro"
user = "m"
sha256 = "{b}"
grants = [{{ folder = "projects", access = "read" }}]

[[tokens]]
label = "m-sub"
user = "m"
sha256 = "{c}"
grants = [{{ folder = "projects/sub", access = "readwrite" }}]
"#,
        a = hash_token(m),
        b = hash_token(ro),
        c = hash_token(sub)
    );
    fs::write(cfg_path(&dir), cfg).unwrap();
    seed(&dir, "inbox/x.md", "# x\n");
    seed(&dir, "alice/private/x.md", "# p\n");
    seed(&dir, "projects/a.md", "# a\n");
    seed(&dir, "projects/sub/n.md", "# n\n");
    let app = shelf::http::app(&dir).unwrap();
    // Read on the target is not enough.
    let (s, _) = api(&app, m, "share_create", r#"{"path":"alice/private/x.md"}"#).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = api(&app, m, "share_create", r#"{"path":"inbox/x.md"}"#).await;
    assert_eq!(s, StatusCode::OK);
    // A read-only token never creates a link, whatever its user may do.
    let (s, _) = api(&app, ro, "share_create", r#"{"path":"projects/a.md"}"#).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // A token scoped to projects/sub cannot make a link for projects/a.md, but can for its own note.
    let (s, _) = api(&app, sub, "share_create", r#"{"path":"projects/a.md"}"#).await;
    assert_ne!(s, StatusCode::OK);
    let (s, _) = api(&app, sub, "share_create", r#"{"path":"projects/sub/n.md"}"#).await;
    assert_eq!(s, StatusCode::OK);
    let _ = (BOB, ALICE);
}

// ---- Finding 2: atomic login limit and bounded argon2 ----------------------------------------

async fn burst(app: &Router, n: usize, make: impl Fn(usize) -> (String, String)) -> Vec<StatusCode> {
    let mut tasks = Vec::new();
    for i in 0..n {
        let app = app.clone();
        let (body, ip) = make(i);
        tasks.push(tokio::spawn(async move {
            send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", ip)]), &body).await.status
        }));
    }
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_burst_on_one_account_reaches_the_password_check_at_most_five_times() {
    let dir = web_setup("x2a_burst_user");
    let app = shelf::http::app(&dir).unwrap();
    // One IP.
    let r = burst(&app, 100, |i| (format!("username=alice&password=guess{i}&csrf={CSRF}"), "10.20.0.1".into())).await;
    let verified = r.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count();
    let refused = r.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count();
    assert!(verified >= 1 && verified <= 5, "{verified} reached verify");
    assert_eq!(verified + refused, 100);
    // Many IPs, same account: the account limit still holds.
    let dir = web_setup("x2a_burst_user2");
    let app = shelf::http::app(&dir).unwrap();
    let r = burst(&app, 100, |i| (format!("username=alice&password=guess{i}&csrf={CSRF}"), format!("10.21.0.{i}"))).await;
    let verified = r.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count();
    assert!(verified <= 5, "{verified} reached verify");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_burst_from_one_ip_is_capped_at_twenty_per_minute() {
    let dir = web_setup("x2a_burst_ip");
    let app = shelf::http::app(&dir).unwrap();
    let r = burst(&app, 100, |i| (format!("username=ghost{i}&password=guess&csrf={CSRF}"), "10.22.0.1".into())).await;
    let verified = r.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count();
    assert!(verified <= 20, "{verified} reached verify");
    assert!(r.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count() >= 80);
}

// ---- Finding 3: audit log ---------------------------------------------------------------------

#[test]
fn audit_fields_are_truncated_and_stripped_and_failures_aggregate() {
    let dir = common::test_root().join("x2a_audit_fields");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let evil = format!("{}\n\x1b[31mred", "A".repeat(1_000_000));
    let path = "p/".repeat(50_000);
    audit::record(&dir, &audit::Event { action: "login", actor: &evil, via: "login", path: Some(&path), result: "failed", ip: &"9".repeat(5000) });
    let raw = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(raw.len() < 1200, "{} bytes", raw.len());
    assert_eq!(raw.lines().count(), 1);
    assert!(!raw.contains('\x1b'));
    let v: Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
    assert_eq!(v["actor"].as_str().unwrap().chars().count(), 64);
    // 10,000 repeated failures from one source: one full line, one summary with the count.
    for _ in 0..10_000 {
        audit::record(&dir, &audit::Event { action: "auth", actor: "-", via: "anonymous", path: None, result: "unauthorized", ip: "203.0.113.5" });
    }
    audit::flush(&dir);
    let lines = audit_lines(&dir);
    let auth: Vec<&Value> = lines.iter().filter(|l| l["action"] == "auth").collect();
    assert_eq!(auth.len(), 2, "{auth:?}");
    assert_eq!(auth[1]["count"], 9_999);
    assert!(fs::metadata(dir.join("audit.log")).unwrap().len() < 4096);
    assert_eq!(fs::metadata(dir.join("audit.log")).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn audit_log_rotates_by_size_and_keeps_a_fixed_number_of_files() {
    let dir = common::test_root().join("x2a_audit_rotate");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for i in 0..400 {
        let p = format!("note-{i}.md");
        audit::record_with(
            &dir,
            &audit::Event { action: "write", actor: "alice", via: "token:a", path: Some(&p), result: "ok", ip: "10.0.0.1" },
            2000,
            3,
        );
    }
    for n in ["audit.log", "audit.log.1", "audit.log.2", "audit.log.3"] {
        let len = fs::metadata(dir.join(n)).unwrap_or_else(|_| panic!("{n} missing")).len();
        assert!(len <= 2000 + 400, "{n} is {len}");
    }
    assert!(!dir.join("audit.log.4").exists());
}

#[tokio::test]
async fn oversize_login_bodies_get_413_and_leave_no_audit_line() {
    let dir = web_setup("x2a_login_cap");
    let app = shelf::http::app(&dir).unwrap();
    let body = format!("username={}&password=x&csrf={CSRF}", "A".repeat(100_000));
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let json = format!(r#"{{"username":"{}","password":"x"}}"#, "B".repeat(100_000));
    let r = send(&app, "POST", "/login", &[("content-type", "application/json".into())], &json).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!dir.join("audit.log").exists());
    // A 70-character name that fits the body cap is cut in the audit log.
    let body = format!("username={}&password=x&csrf={CSRF}", "N".repeat(500));
    send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
    let lines = audit_lines(&dir);
    assert_eq!(lines[0]["actor"].as_str().unwrap().len(), 64);
}

// ---- Finding 4 and PH3 item 13: client IP ---------------------------------------------------

#[tokio::test]
async fn forwarded_headers_from_an_untrusted_peer_cannot_dodge_the_ip_limit() {
    let dir = web_setup("x2a_xff_untrusted");
    prepend_cfg(&dir, "# no trusted proxies");
    edit_nth(&dir, r#"trust_proxy = ["127.0.0.1"]"#, "trust_proxy = []", 0);
    let app = shelf::http::app(&dir).unwrap();
    let mut last = StatusCode::OK;
    for i in 0..21 {
        let body = format!("username=ghost{i}&password=guess&csrf={CSRF}");
        let hs = form_headers(vec![("x-forwarded-for", format!("1.2.3.{i}")), ("cf-connecting-ip", format!("5.6.7.{i}"))]);
        last = send_from(&app, "192.0.2.77:5000", "POST", "/login", &hs, &body).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS, "forged headers must not give a fresh bucket");
    let lines = audit_lines(&dir);
    assert!(lines.iter().all(|l| l["ip"] == "192.0.2.77"), "{lines:?}");
}

#[tokio::test]
async fn trusted_proxy_uses_the_address_it_appended_not_a_forged_first_hop() {
    let dir = web_setup("x2a_xff_trusted");
    let app = shelf::http::app(&dir).unwrap();
    let mut last = StatusCode::OK;
    for i in 0..21 {
        let body = format!("username=ghost{i}&password=guess&csrf={CSRF}");
        let hs = form_headers(vec![("x-forwarded-for", format!("6.6.6.{i}, 203.0.113.9"))]);
        last = send(&app, "POST", "/login", &hs, &body).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    assert!(audit_lines(&dir).iter().all(|l| l["ip"] == "203.0.113.9"));
    // CF-Connecting-IP wins when present.
    let body = format!("username=ghost1&password=guess&csrf={CSRF}");
    let hs = form_headers(vec![("cf-connecting-ip", "198.51.100.4".into())]);
    send(&app, "POST", "/login", &hs, &body).await;
    assert!(audit_lines(&dir).iter().any(|l| l["ip"] == "198.51.100.4"));
}

#[test]
fn trust_proxy_true_is_refused_and_parse_errors_do_not_quote_hashes() {
    let e = Config::parse("trust_proxy = true\n").unwrap_err();
    assert!(e.message.contains("list"), "{}", e.message);
    assert!(Config::parse("trust_proxy = [\"10.0.0.0/8\", \"::1\"]\n").unwrap().trust_proxy.len() == 2);
    assert!(Config::parse("trust_proxy = [\"nonsense\"]\n").is_err());
    assert!(Config::parse("").unwrap().trust_proxy.is_empty());
    let bad = "[[users]]\nname = \"a\"\npassword_hash = \"$argon2id$v=19$SECRETHASHLINE\"\nrole = 5\n";
    let e = Config::parse(bad).unwrap_err();
    assert!(!e.message.contains("SECRETHASHLINE") && !e.message.contains("argon2id"), "{}", e.message);
}

// ---- Finding 5: progressive delay, never a hard lock -----------------------------------------

#[tokio::test]
async fn account_delay_refuses_the_right_password_briefly_but_never_for_good() {
    let dir = web_setup("x2a_delay");
    let app = shelf::http::app(&dir).unwrap();
    for i in 0..5 {
        let body = format!("username=alice&password=wrong{i}&csrf={CSRF}");
        let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", format!("10.30.0.{i}"))]), &body).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let right = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.30.1.1".into())]), &right).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(session_pair(&r).is_none());
    assert_eq!(r.header("retry-after"), "1");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.30.1.1".into())]), &right).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "the delay must pass: {}", r.body);
    // Success clears the failures.
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.30.1.2".into())]), &right).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

// ---- PH1: audit events, enumeration parity, hashing, sessions --------------------------------

#[tokio::test]
async fn login_events_cover_ok_failed_locked_and_rate_limited_without_secrets() {
    let dir = web_setup("x2a_login_events");
    let app = shelf::http::app(&dir).unwrap();
    for i in 0..5 {
        let body = format!("username=alice&password=never-log-me-{i}&csrf={CSRF}");
        send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.31.0.1".into())]), &body).await;
    }
    let right = format!("username=alice&password={PW}&csrf={CSRF}");
    send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.31.0.1".into())]), &right).await; // locked
    for i in 0..21 {
        let body = format!("username=ghost{i}&password=x&csrf={CSRF}");
        send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.31.0.2".into())]), &body).await;
    }
    login(&app, "bob", PW, "10.31.0.3").await;
    let results: std::collections::HashSet<String> = audit_lines(&dir)
        .iter()
        .filter(|l| l["action"] == "login")
        .map(|l| l["result"].as_str().unwrap().to_string())
        .collect();
    for want in ["ok", "failed", "locked", "rate_limited"] {
        assert!(results.contains(want), "{want} missing in {results:?}");
    }
    let raw = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(!raw.contains("never-log-me") && !raw.contains(PW) && !raw.contains("$argon2"));
}

#[tokio::test]
async fn unknown_user_and_wrong_password_look_alike() {
    let dir = web_setup("x2a_enum");
    let app = shelf::http::app(&dir).unwrap();
    let mut known = Duration::ZERO;
    let mut unknown = Duration::ZERO;
    let (mut b_known, mut b_unknown) = (String::new(), String::new());
    for i in 0..3 {
        let t = Instant::now();
        let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", format!("10.32.0.{i}"))]), &format!("username=alice&password=wrong{i}&csrf={CSRF}")).await;
        known += t.elapsed();
        b_known = r.body.clone();
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let t = Instant::now();
        let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", format!("10.32.1.{i}"))]), &format!("username=nobody{i}&password=wrong{i}&csrf={CSRF}")).await;
        unknown += t.elapsed();
        b_unknown = r.body.clone();
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(b_known, b_unknown);
    // Both ran an argon2 verify: neither is the near-instant path.
    assert!(unknown * 3 > known && known * 3 > unknown, "known {known:?} unknown {unknown:?}");
    assert!(unknown > Duration::from_millis(30), "unknown user skipped the dummy verify: {unknown:?}");
}

#[tokio::test]
async fn weak_hashes_verify_and_are_rehashed_on_login() {
    use argon2::{
        password_hash::{PasswordHasher, SaltString},
        Algorithm, Argon2, Params, Version,
    };
    let dir = web_setup("x2a_rehash");
    let salt = SaltString::encode_b64(b"0123456789abcdef").unwrap();
    let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8, 1, 1, None).unwrap())
        .hash_password(PW.as_bytes(), &salt)
        .unwrap()
        .to_string();
    let text = fs::read_to_string(cfg_path(&dir)).unwrap();
    fs::write(cfg_path(&dir), text.replacen(&strong_of(&text), &weak, 1)).unwrap();
    assert!(shelf::auth::needs_rehash(&weak));
    let app = shelf::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.33.0.1").await;
    // The rehash must not strand the session it just created.
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await.status, StatusCode::OK);
    let after = fs::read_to_string(cfg_path(&dir)).unwrap();
    assert!(!after.contains("m=8,t=1,p=1"), "weak hash still stored");
    let cfg = Config::load(&cfg_path(&dir)).unwrap();
    let h = cfg.user("alice").unwrap().password_hash.clone().unwrap();
    assert!(h.contains("m=19456,t=2,p=1") && !shelf::auth::needs_rehash(&h));
    assert!(shelf::auth::verify_password(&h, PW));
    // Other users' hashes and grants are untouched, and the file stays private.
    assert_eq!(cfg.user("bob").unwrap().password_hash.as_deref(), Some(strong_of(&text).as_str()));
    assert_eq!(fs::metadata(cfg_path(&dir)).unwrap().permissions().mode() & 0o777, 0o600);
    login(&app, "alice", PW, "10.33.0.2").await;
}

fn strong_of(cfg: &str) -> String {
    let start = cfg.find("password_hash = \"").unwrap() + "password_hash = \"".len();
    cfg[start..start + cfg[start..].find('"').unwrap()].to_string()
}

#[tokio::test]
async fn session_ends_when_idle_but_stays_while_in_use() {
    let dir = web_setup("x2a_idle");
    prepend_cfg(&dir, "session_idle_secs = 3");
    let app = shelf::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.34.0.1").await;
    for _ in 0..5 {
        let r = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await;
        assert_eq!(r.status, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(800)).await;
    }
    tokio::time::sleep(Duration::from_millis(4200)).await;
    let r = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "idle session must be dead");
}

#[tokio::test]
async fn session_ends_at_the_absolute_limit_even_when_in_use() {
    let dir = web_setup("x2a_absolute");
    prepend_cfg(&dir, "session_max_secs = 2");
    let app = shelf::http::app(&dir).unwrap();
    let body = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.35.0.1".into())]), &body).await;
    assert!(r.set_cookies().iter().any(|c| c.contains("Max-Age=2")), "{:?}", r.set_cookies());
    let sess = session_pair(&r).unwrap();
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await.status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn logout_deletes_the_session_on_the_server() {
    let dir = web_setup("x2a_logout");
    let app = shelf::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.36.0.1").await;
    let id = sess.trim_start_matches("shelf_session=").to_string();
    let hs = form_headers(vec![("cookie", sess.clone())]);
    let r = send(&app, "POST", "/logout", &hs, &format!("csrf={CSRF}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // The old cookie, replayed, is worth nothing.
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await.status, StatusCode::SEE_OTHER);
    let stored = fs::read_to_string(dir.join("sessions.json")).unwrap_or_default();
    assert!(!stored.contains(&sha256_hex(id.as_bytes())), "session id hash still stored");
}

#[tokio::test]
async fn changing_the_password_ends_that_users_sessions_only() {
    let dir = web_setup("x2a_setpw");
    let app = shelf::http::app(&dir).unwrap();
    let a = login(&app, "alice", PW, "10.37.0.1").await;
    let b = login(&app, "bob", PW, "10.37.0.2").await;
    let new_hash = shelf::auth::hash_password("a-brand-new-password").unwrap();
    let text = fs::read_to_string(cfg_path(&dir)).unwrap();
    fs::write(cfg_path(&dir), text.replacen(&strong_of(&text), &new_hash, 1)).unwrap();
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&a)], "").await.status, StatusCode::SEE_OTHER);
    assert_eq!(send(&app, "GET", "/view/shared/b.md", &[cookie_header(&b)], "").await.status, StatusCode::OK);
}

#[tokio::test]
async fn public_https_forces_secure_cookies_and_hsts() {
    let dir = web_setup("x2a_public_https");
    prepend_cfg(&dir, "public_https = true");
    let app = shelf::http::app(&dir).unwrap();
    let r = send(&app, "GET", "/login", &[], "").await;
    assert!(r.set_cookies().iter().all(|c| c.contains("Secure")), "{:?}", r.set_cookies());
    assert!(r.header("strict-transport-security").starts_with("max-age="));
    let body = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &body).await;
    let c = r.set_cookies();
    assert!(c.iter().any(|c| c.starts_with("shelf_session=") && c.contains("Secure")), "{c:?}");
}

#[tokio::test]
async fn api_responses_are_not_cacheable_or_sniffable_and_files_are_private() {
    let dir = web_setup("x2a_headers");
    let app = shelf::http::app(&dir).unwrap();
    let r = send(&app, "POST", "/api/whoami", &[], "{}").await;
    assert_eq!(r.header("cache-control"), "no-store");
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    let _ = share_url(&app, r#"{"path":"projects/a.md"}"#).await;
    for f in ["shares.toml", "audit.log"] {
        assert_eq!(fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{f}");
    }
}

// ---- Finding 6: concurrent share updates -------------------------------------------------------

#[test]
fn concurrent_share_create_and_revoke_lose_nothing() {
    let dir = common::setup("x2a_share_race");
    seed(&dir, "projects/a.md", "# a\n");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw").clone();
    let threads = 8;
    let per = 12;
    let ids: Vec<Vec<String>> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    for _ in 0..per {
                        let v = share::create(&store, &alice, "projects/a.md", None, false).unwrap();
                        let id = v["id"].as_str().unwrap().to_string();
                        share::revoke(&store, &alice, &id).unwrap();
                        mine.push(id);
                    }
                    mine
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let all = share::load(&dir).expect("shares.toml is valid TOML");
    assert_eq!(all.len(), threads * per, "a create was lost");
    for id in ids.iter().flatten() {
        let rec = all.iter().find(|r| &r.id == id).expect("record kept");
        assert!(rec.revoked_at.is_some(), "revoke of {id} was lost");
    }
    let stray: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
    assert!(stray.is_empty(), "{stray:?}");
}

// ---- Finding 7: linear wikilink scan ------------------------------------------------------------

#[test]
fn a_one_megabyte_note_of_open_brackets_reads_quickly() {
    let dir = common::setup("x2a_wiki_dos");
    let mut body = "[[a ".repeat(250_000);
    body.push_str("]]");
    assert!(body.len() > 1_000_000);
    seed(&dir, "projects/big.md", &body);
    seed(&dir, "projects/few.md", &format!("{} [[x]]", "[[".repeat(50_000)));
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let t = Instant::now();
    store.read(alice, "projects/big.md").unwrap();
    store.read(alice, "projects/few.md").unwrap();
    let _ = store.backlinks(alice, "projects/big.md");
    assert!(t.elapsed() < Duration::from_secs(5), "took {:?}", t.elapsed());
}
