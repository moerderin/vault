//! SR6 fixes X6a: findings 1 to 8 (high and medium).

mod common;

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use common::*;
use vault::{
    config::Config,
    http::app_with_state,
    peer::limits::SystemClock,
    store::Limits,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn alice_hdr() -> Vec<(&'static str, String)> {
    vec![("authorization", format!("Bearer {ALICE}")), ("content-type", "application/json".into())]
}

// ---- #1: auth before the body ----------------------------------------------------------------

#[tokio::test]
async fn big_body_without_or_with_bad_auth_is_refused_without_reading_it() {
    let dir = web_setup("x6a_f1");
    let app = vault::http::app(&dir).unwrap();
    let big = "x".repeat(4 * 1024 * 1024);
    for path in ["/api/write", "/mcp"] {
        let r = send(&app, "POST", path, &[], &big).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
        let r = send(&app, "POST", path, &[("authorization", "Bearer nope".into())], &big).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    // A good token still works, and a body over the cap is refused.
    let r = send(&app, "POST", "/api/whoami", &alice_hdr(), "{}").await;
    assert_eq!(r.status, StatusCode::OK);
    let over = "x".repeat(5 * 1024 * 1024);
    let r = send(&app, "POST", "/api/write", &alice_hdr(), &over).await;
    assert!(r.status == StatusCode::PAYLOAD_TOO_LARGE || r.status == StatusCode::BAD_REQUEST, "{}", r.status);
    // Small endpoints have a small cap.
    let r = send(&app, "POST", "/api/read", &alice_hdr(), &"y".repeat(200 * 1024)).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn raw_tcp_content_length_without_body_gets_401_at_once() {
    let dir = web_setup("x6a_f1_tcp");
    let (app, _state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
    });
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /api/write HTTP/1.1\r\nHost: x\r\nContent-Length: 4000000\r\nContent-Type: application/json\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await.expect("answered without a body").unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 401"), "{}", String::from_utf8_lossy(&buf[..n]));
}

// ---- #2: config cache and per-IP web gate ------------------------------------------------------

#[tokio::test]
async fn config_is_cached_and_a_flood_from_one_ip_gets_429() {
    let dir = web_setup("x6a_f2");
    let (app, state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await; // past the racy window
    state.config();
    let before = state.config_parse_count();
    let mut limited = 0;
    for _ in 0..400 {
        let r = send(&app, "GET", "/login", &[("x-forwarded-for", "10.60.0.1".into())], "").await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited += 1;
        }
    }
    assert!(limited > 0, "a flood must be rate limited");
    assert_eq!(state.config_parse_count(), before, "no re-parse while the file is unchanged");
    // Another address is not affected.
    let r = send(&app, "GET", "/login", &[("x-forwarded-for", "10.60.0.2".into())], "").await;
    assert_eq!(r.status, StatusCode::OK);
    // A change is seen at once.
    let p = dir.join("vault.toml");
    let t = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, format!("{t}\n# changed\n")).unwrap();
    state.config();
    assert!(state.config_parse_count() > before);
}

// ---- #3: login delay is per address ------------------------------------------------------------

#[tokio::test]
async fn attacker_failures_do_not_lock_out_the_owner_on_another_address() {
    let dir = web_setup("x6a_f3");
    let app = vault::http::app(&dir).unwrap();
    for _ in 0..8 {
        let body = format!("username=alice&password=wrong&csrf={CSRF}");
        send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.61.0.9".into())]), &body).await;
    }
    let ok = format!("username=alice&password={PW}&csrf={CSRF}");
    let r = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.61.0.1".into())]), &ok).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[test]
fn global_account_ceiling_is_short_and_spares_known_addresses() {
    use vault::auth::{global_delay_ms, LoginGuard, Reject, GLOBAL_FREE_FAILURES, GLOBAL_MAX_DELAY_MS};
    assert_eq!(global_delay_ms(GLOBAL_FREE_FAILURES - 1), 0);
    assert_eq!(global_delay_ms(10_000), GLOBAL_MAX_DELAY_MS);
    let mut g = LoginGuard::default();
    g.reserve("home", "alice", 0).unwrap();
    g.finish("home", "alice", true, 0);
    for i in 0..60 {
        let ip = format!("bot{}", i % 30);
        if g.reserve(&ip, "alice", 1000 + i).is_ok() {
            g.finish(&ip, "alice", false, 1000 + i);
        }
    }
    // A stranger is held, briefly; the known address is not.
    assert!(matches!(g.reserve("stranger", "alice", 1100), Err(Reject::Delayed { .. })));
    // (success from the known address also clears the global count)
    assert!(g.reserve("home", "alice", 1100).is_ok());
}

// ---- #4: share list and revoke respect the token scope -----------------------------------------

#[test]
fn share_list_and_revoke_are_limited_to_the_tokens_scope() {
    let dir = setup("x6a_f4");
    seed(&dir, "projects/a.md", "# a\n");
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    let v = vault::share::create(&store, rw, "projects/a.md", None, false).unwrap();
    let id = v["id"].as_str().unwrap().to_string();
    // A token of the same user with no grants neither sees nor revokes it.
    let mut narrow = rw.clone();
    narrow.grants.clear();
    let l = vault::share::list(&store, &narrow).unwrap();
    assert!(l["shares"].as_array().unwrap().is_empty());
    assert_eq!(vault::share::revoke(&store, &narrow, &id).unwrap_err().code(), "not_found");
    // Another user cannot either.
    let bob = token(&cfg, "bob-ro");
    assert_eq!(vault::share::revoke(&store, bob, &id).unwrap_err().code(), "not_found");
    assert_eq!(vault::share::list(&store, rw).unwrap()["shares"].as_array().unwrap().len(), 1);
    assert!(vault::share::revoke(&store, rw, &id).is_ok());
}

// ---- #5: audit log keeps security events; reads are audited ------------------------------------

#[tokio::test]
async fn share_views_are_aggregated_and_token_reads_are_audited() {
    let dir = web_setup("x6a_f5");
    seed(&dir, "projects/a.md", "# a\n");
    let app = vault::http::app(&dir).unwrap();
    for _ in 0..5 {
        let r = send(&app, "POST", "/api/read", &alice_hdr(), r#"{"path":"projects/a.md"}"#).await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let log = std::fs::read_to_string(dir.join("audit.log")).unwrap_or_default();
    let reads: Vec<&str> = log.lines().filter(|l| l.contains("\"action\":\"read\"")).collect();
    assert_eq!(reads.len(), 1, "five reads in one minute are one aggregated line: {log}");
    assert!(reads[0].contains("alice"));
}

#[test]
fn audit_reads_accepts_named_options_only() {
    for ok in ["off", "aggregate", "all"] {
        assert!(Config::parse(&format!("audit_reads = \"{ok}\"\n")).is_ok(), "{ok}");
    }
    let e = Config::parse("audit_reads = \"sometimes\"\n").unwrap_err();
    for o in ["off", "aggregate", "all"] {
        assert!(e.message.contains(o), "{}", e.message);
    }
}

#[tokio::test]
async fn failed_logins_land_in_security_log() {
    let dir = web_setup("x6a_f5_sec");
    let app = vault::http::app(&dir).unwrap();
    let body = format!("username=alice&password=wrong&csrf={CSRF}");
    send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.62.0.1".into())]), &body).await;
    let sec = std::fs::read_to_string(dir.join("security.log")).unwrap_or_default();
    assert!(sec.contains("login"), "security.log: {sec}");
}

// ---- #6: MCP batch cap, time budget, search limits ---------------------------------------------

#[tokio::test]
async fn mcp_batch_over_the_cap_is_refused_and_the_budget_stops_tool_calls() {
    let dir = web_setup("x6a_f6");
    let (_app, state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let cfg = state.config();
    let tok = cfg.tokens.iter().find(|t| t.label == "alice-rw").unwrap().clone();
    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}"#;
    let batch = |n: usize| format!("[{}]", vec![call; n].join(","));
    let out = vault::mcp::handle_authed(&state, &tok, batch(21).as_bytes(), "127.0.0.1", Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(out["error"]["code"], -32600, "{out}");
    let out = vault::mcp::handle_authed(&state, &tok, batch(20).as_bytes(), "127.0.0.1", Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(out.as_array().unwrap().len(), 20);
    // An exhausted budget fails the calls instead of doing the work.
    let out = vault::mcp::handle_authed(&state, &tok, batch(3).as_bytes(), "127.0.0.1", Duration::ZERO).unwrap().unwrap();
    assert!(out.as_array().unwrap().iter().all(|r| r["error"]["code"] == -32000), "{out}");
}

#[test]
fn search_stops_at_its_limits_and_says_so() {
    let dir = setup("x6a_f6_search");
    for i in 0..30 {
        seed(&dir, &format!("projects/n{i}.md"), &format!("# n{i}\nneedle {i}\n"));
    }
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    store.set_limits(Limits { search_max_files: 5, ..Limits::default() });
    let r = store.search(rw, "needle", None).unwrap();
    assert_eq!(r.limited_by, Some("files"));
    assert!(r.truncated);
    store.set_limits(Limits::default());
    let r = store.search(rw, "needle", None).unwrap();
    assert_eq!(r.limited_by, None);
    assert_eq!(r.hits.len(), 30);
}

// ---- #7: wikilink amplification ----------------------------------------------------------------

#[test]
fn a_note_with_thousands_of_links_is_capped() {
    let dir = setup("x6a_f7");
    let body: String = (0..5000).map(|i| format!("[[t{i}]] ")).collect();
    seed(&dir, "projects/many.md", &body);
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    let r = store.read(rw, "projects/many.md").unwrap();
    let v = serde_json::to_value(&r).unwrap();
    assert!(v["links"].as_array().unwrap().len() <= vault::note::MAX_LINKS_PER_NOTE);
    assert_eq!(v["links_truncated"], true);
    let small = store.read(rw, "projects/many.md").map(|_| ()).is_ok();
    assert!(small);
}

// ---- #8: trash purge and quota -----------------------------------------------------------------

#[test]
fn trash_is_purged_by_size_and_age() {
    let dir = setup("x6a_f8_trash");
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    store.set_limits(Limits { trash_max_bytes: 3000, ..Limits::default() });
    for i in 0..6 {
        store.write(rw, &format!("projects/t{i}.md"), &"z".repeat(1000), false, None).unwrap();
        store.delete(rw, &format!("projects/t{i}.md")).unwrap();
    }
    let size = dir_size(&dir.join(".trash"));
    assert!(size <= 3000 + 1100, "trash stays near its cap: {size}");
    assert!(size > 0, "the newest entry is kept");
    // Age: everything older than keep goes, with an injected clock.
    let far = u128::from(vault::util::now_secs()) * 1000 + 40 * 86_400_000;
    store.purge_trash_at(far, None);
    assert_eq!(dir_size(&dir.join(".trash")), 0);
}

fn dir_size(p: &std::path::Path) -> u64 {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let m = e.metadata().unwrap();
            n += if m.is_dir() { dir_size(&e.path()) } else { m.len() };
        }
    }
    n
}

#[test]
fn quota_refuses_growth_with_a_clear_code_and_allows_shrinking() {
    let dir = setup("x6a_f8_quota");
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    store.set_limits(Limits { default_quota_bytes: 5000, ..Limits::default() });
    store.write(rw, "projects/a.md", &"a".repeat(3000), false, None).unwrap();
    let e = store.write(rw, "projects/b.md", &"b".repeat(3000), false, None).unwrap_err();
    assert_eq!(e.code(), "quota_exceeded");
    // Freeing space works again.
    store.delete(rw, "projects/a.md").unwrap();
    store.write(rw, "projects/b.md", &"b".repeat(3000), false, None).unwrap();
    // 0 means no limit.
    store.set_limits(Limits { default_quota_bytes: 0, ..Limits::default() });
    store.write(rw, "projects/c.md", &"c".repeat(9000), false, None).unwrap();
}

#[test]
fn quota_and_trash_config_keys_parse() {
    let c = Config::parse("trash_max_mb = 7\ntrash_keep_days = 3\ndefault_quota_mb = 11\n[[users]]\nname = \"a\"\nquota_mb = 2\n").unwrap();
    assert_eq!((c.trash_max_mb, c.trash_keep_days, c.default_quota_mb), (7, 3, 11));
    assert_eq!(c.users[0].quota_mb, Some(2));
    let d = Config::parse("").unwrap();
    assert_eq!(d.default_quota_mb, vault::config::DEFAULT_QUOTA_MB);
}
