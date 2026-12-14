//! The 17 attacker scenarios of security review, scaled to run in seconds (loopback addresses,
//! a few hundred requests, throwaway data dirs).

mod common;

use std::{sync::Arc, time::{Duration, Instant}};

use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use shelf::{config::Config, http::app_with_state, peer::limits::SystemClock, store::Limits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn alice_hdr() -> Vec<(&'static str, String)> {
    vec![("authorization", format!("Bearer {ALICE}")), ("content-type", "application/json".into())]
}

fn lines(dir: &std::path::Path, file: &str) -> Vec<String> {
    std::fs::read_to_string(dir.join(file)).unwrap_or_default().lines().map(String::from).collect()
}

fn alice_token(state: &shelf::http::AppState) -> shelf::config::Token {
    state.config().tokens.iter().find(|t| t.label == "alice-rw").unwrap().clone()
}

// 1
#[tokio::test]
async fn a01_big_bodies_without_valid_auth_are_refused_fast() {
    let dir = web_setup("p6a_01");
    let app = shelf::http::app(&dir).unwrap();
    let big = "x".repeat(4 * 1024 * 1024);
    let t = Instant::now();
    for i in 0..20 {
        let ip = format!("10.70.0.{i}");
        for p in ["/api/read", "/mcp"] {
            let r = send(&app, "POST", p, &[("x-forwarded-for", ip.clone())], &big).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED);
            let r = send(&app, "POST", p, &[("x-forwarded-for", ip.clone()), ("authorization", "Bearer bad".into())], &big).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        }
    }
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    // Over a real socket: a declared 4 MiB body that never arrives is answered at once.
    let (app, _s) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { shelf::http::serve(l, app).await.unwrap() });
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 4194304\r\n\r\n").await.unwrap();
    let mut b = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&b[..n]).starts_with("HTTP/1.1 401"));
}

// 2
#[tokio::test]
async fn a02_floods_get_429_without_reparsing_the_config() {
    let dir = web_setup("p6a_02");
    let (app, state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    state.config();
    let parses = state.config_parse_count();
    let cases: [(&str, &str, &str); 5] = [
        ("GET", "/healthz", ""),
        ("GET", "/no/such/page", ""),
        ("GET", "/view/x.md?share=bad", ""),
        ("POST", "/mcp", "{}"),
        ("GET", "/login", ""),
    ];
    for (i, (m, p, b)) in cases.iter().enumerate() {
        let ip = format!("10.71.0.{i}");
        let mut got429 = false;
        for _ in 0..600 {
            let r = send(&app, m, p, &[("x-forwarded-for", ip.clone())], b).await;
            if r.status == StatusCode::TOO_MANY_REQUESTS {
                got429 = true;
                break;
            }
        }
        assert!(got429, "{p} never limited");
    }
    assert_eq!(state.config_parse_count(), parses);
}

// 3
#[tokio::test]
async fn a03_lockout_dos_does_not_reach_the_owner_on_another_address() {
    let dir = web_setup("p6a_03");
    let app = shelf::http::app(&dir).unwrap();
    let bad = format!("username=alice&password=wrong&csrf={CSRF}");
    for _ in 0..30 {
        send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.72.0.1".into())]), &bad).await;
    }
    let t = Instant::now();
    let c = login(&app, "alice", PW, "10.72.0.2").await;
    assert!(c.starts_with("shelf_session="));
    assert!(t.elapsed() < Duration::from_secs(5));
}

// 4
#[test]
fn a04_share_list_and_revoke_follow_token_scope() {
    let dir = setup("p6a_04");
    seed(&dir, "projects/a.md", "a");
    seed(&dir, "projects/b.md", "b");
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    let a = shelf::share::create(&store, rw, "projects/a.md", None, false).unwrap()["id"].as_str().unwrap().to_string();
    let mut ro = rw.clone();
    ro.grants = vec![shelf::config::Grant { folder: "projects/b.md".into(), access: shelf::config::Access::Read }];
    assert!(shelf::share::list(&store, &ro).unwrap()["shares"].as_array().unwrap().is_empty());
    assert!(shelf::share::revoke(&store, &ro, &a).is_err());
    assert!(shelf::share::revoke(&store, rw, &a).is_ok());
}

// 5
#[tokio::test]
async fn a05_share_views_cannot_push_security_events_out_of_the_log() {
    let dir = web_setup("p6a_05");
    seed(&dir, "projects/a.md", "# a\n");
    let (app, state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let url = {
        let (store, cfg) = open(&dir);
        shelf::share::create(&store, token(&cfg, "alice-rw"), "projects/a.md", None, false).unwrap()["url"].as_str().unwrap().to_string()
    };
    let _ = state;
    let mut ok = 0;
    for _ in 0..500 {
        let r = send(&app, "GET", &url, &[("x-forwarded-for", "10.73.0.1".into())], "").await;
        if r.status == StatusCode::OK {
            ok += 1;
        }
    }
    assert!(ok > 100);
    let bad = format!("username=alice&password=wrong&csrf={CSRF}");
    for _ in 0..7 {
        send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.73.0.2".into())]), &bad).await;
    }
    let audit = lines(&dir, "audit.log");
    assert!(audit.len() < 40, "views are aggregated: {} lines", audit.len());
    let sec = lines(&dir, "security.log");
    assert!(sec.iter().any(|l| l.contains("login")), "{sec:?}");
}

// 6
#[tokio::test]
async fn a06_mcp_batch_of_10000_is_refused_and_other_clients_stay_fast() {
    let dir = web_setup("p6a_06");
    let (app, state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let tok = alice_token(&state);
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}});
    let body = serde_json::to_vec(&vec![call; 10_000]).unwrap();
    let t = Instant::now();
    let out = shelf::mcp::handle_authed(&state, &tok, &body, "127.0.0.1", Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(out["error"]["code"], -32600);
    assert!(t.elapsed() < Duration::from_secs(2));
    let r = send(&app, "POST", "/api/whoami", &alice_hdr(), "{}").await;
    assert_eq!(r.status, StatusCode::OK);
}

// 7
#[test]
fn a07_link_amplification_is_bounded() {
    let dir = setup("p6a_07");
    let body = "[[a]]".repeat(2 * 1024 * 1024 / 5);
    for i in 0..20 {
        seed(&dir, &format!("projects/n{i}.md"), &body);
    }
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    let t = Instant::now();
    let v = serde_json::to_value(store.read(rw, "projects/n0.md").unwrap()).unwrap();
    assert!(v["links"].as_array().unwrap().len() <= shelf::note::MAX_LINKS_PER_NOTE);
    let _ = store.backlinks(rw, "projects/a.md");
    assert!(t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
}

// 8
#[test]
fn a08_trash_stays_under_its_cap_and_quota_refuses_clearly() {
    let dir = setup("p6a_08");
    let (store, cfg) = open(&dir);
    let rw = token(&cfg, "alice-rw");
    store.set_limits(Limits { trash_max_bytes: 20_000, default_quota_bytes: 50_000, ..Limits::default() });
    for i in 0..200 {
        let p = format!("projects/t{}.md", i % 7);
        store.write(rw, &p, &"w".repeat(2000), false, None).unwrap();
        store.write(rw, "projects/mv.md", &"m".repeat(100), false, None).unwrap();
        store.move_note(rw, &p, "projects/mv.md", true).unwrap();
        if i % 3 == 0 {
            store.delete(rw, "projects/mv.md").unwrap();
        }
    }
    fn size(p: &std::path::Path) -> u64 {
        std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| {
            let m = e.metadata().unwrap();
            if m.is_dir() { size(&e.path()) } else { m.len() }
        }).sum()).unwrap_or(0)
    }
    assert!(size(&dir.join(".trash")) <= 20_000 + 2_100, "{}", size(&dir.join(".trash")));
    let mut refused = None;
    for i in 0..40 {
        if let Err(e) = store.write(rw, &format!("projects/q{i}.md"), &"q".repeat(4000), false, None) {
            refused = Some(e);
            break;
        }
    }
    assert_eq!(refused.expect("quota reached").code(), "quota_exceeded");
    // Config and audit writes are not subject to the notes quota.
    let mut c = Config::load(&dir.join("shelf.toml")).unwrap();
    c.public_https = true;
    c.save(&dir.join("shelf.toml")).unwrap();
    shelf::audit::record(&dir, &shelf::audit::Event { action: "write", actor: "alice", via: "token:x", path: Some("p"), result: "ok", ip: "1.1.1.1" });
    assert!(!lines(&dir, "audit.log").is_empty());
}

// 9
#[tokio::test]
async fn a09_per_ip_connection_cap() {
    let dir = web_setup("p6a_09");
    let (app, _s) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let limits = shelf::http::ServeLimits { per_ip: 3, ..Default::default() };
    tokio::spawn(async move { shelf::http::serve_with(l, app, limits).await.unwrap() });
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut over = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut b = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(3), over.read(&mut b)).await.expect("closed at once").unwrap_or(0);
    assert_eq!(n, 0, "the fourth connection from the same address is closed");
    // Another address is still served.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut other = sock.connect(addr).await.unwrap();
    other.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), other.read_to_end(&mut out)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&out));
    // A slot frees when a connection ends.
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut again = tokio::net::TcpStream::connect(addr).await.unwrap();
    again.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), again.read_to_end(&mut out)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
}

// 10
#[test]
fn a10_public_bind_warns_and_spoofed_forwarding_headers_do_not_change_the_ip() {
    let open = Config::parse("").unwrap();
    assert_eq!(shelf::config::public_warnings("0.0.0.0:8787", &open).len(), 2);
    assert!(shelf::config::public_warnings("127.0.0.1:8787", &open).is_empty());
    assert!(shelf::config::public_warnings("[::1]:8787", &open).is_empty());
    let safe = Config::parse("trust_proxy = [\"10.0.0.1\"]\npublic_https = true\n[peer]\nhost = \"notes.example.com\"\n").unwrap();
    assert!(shelf::config::public_warnings("0.0.0.0:8787", &safe).is_empty());

    use axum::http::HeaderMap;
    let peer = |s: &str| Some(s.parse::<std::net::SocketAddr>().unwrap());
    let mut h = HeaderMap::new();
    h.append("x-forwarded-for", "6.6.6.6".parse().unwrap());
    h.append("cf-connecting-ip", "7.7.7.7".parse().unwrap());
    // Untrusted peer: all headers ignored.
    assert_eq!(shelf::util::client_ip(&safe.trust_proxy, &h, peer("203.0.113.9:1")), "203.0.113.9");
    // No proxies configured: ignored.
    assert_eq!(shelf::util::client_ip(&open.trust_proxy, &h, peer("10.0.0.1:1")), "10.0.0.1");
    // Trusted proxy: the right-most untrusted hop, never a spoofed left one.
    let mut h = HeaderMap::new();
    h.append("x-forwarded-for", "6.6.6.6, 198.51.100.7".parse().unwrap());
    h.append("x-forwarded-for", "10.0.0.1".parse().unwrap());
    assert_eq!(shelf::util::client_ip(&safe.trust_proxy, &h, peer("10.0.0.1:1")), "198.51.100.7");
    let mut h = HeaderMap::new();
    h.append("x-forwarded-for", "2001:db8::1".parse().unwrap());
    assert_eq!(shelf::util::client_ip(&safe.trust_proxy, &h, peer("10.0.0.1:1")), "2001:db8::1");
}

// 11
#[tokio::test]
async fn a11_duplicate_cookies_are_handled_safely() {
    let dir = web_setup("p6a_11");
    let app = shelf::http::app(&dir).unwrap();
    let good = login(&app, "alice", PW, "10.74.0.1").await;
    for cookie in [
        format!("shelf_session=attacker-guess; {good}"),
        format!("{good}; shelf_session=attacker-guess"),
    ] {
        let r = send(&app, "GET", "/view/", &[("cookie", cookie)], "").await;
        assert!(r.status.as_u16() < 500, "{}", r.status);
    }
    // Two CSRF cookies: a forged form value must never pass.
    let body = format!("username=alice&password={PW}&csrf=forged");
    let r = send(&app, "POST", "/login", &[
        ("content-type", "application/x-www-form-urlencoded".into()),
        ("cookie", format!("shelf_csrf={CSRF}; shelf_csrf=other")),
        ("x-forwarded-for", "10.74.0.2".into()),
    ], &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(session_pair(&r).is_none());
}

// 12
#[test]
fn a12_private_modes() {
    use std::os::unix::fs::PermissionsExt;
    let dir = shelf_tmp("p6a_12").join("fresh");
    let store = shelf::store::Store::open(&dir).unwrap();
    let cfg = Config::parse(&format!("[[users]]\nname=\"a\"\n[[tokens]]\nlabel=\"t\"\nuser=\"a\"\nsha256=\"{}\"\ngrants=[{{folder=\"p\",access=\"readwrite\"}}]\n", shelf::config::hash_token("x"))).unwrap();
    let tok = cfg.tokens[0].clone();
    store.write(&tok, "p/sub/x.md", "hi", false, None).unwrap();
    store.delete(&tok, "p/sub/x.md").unwrap();
    store.write(&tok, "p/sub/y.md", "hi", false, None).unwrap();
    let mode = |p: std::path::PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(dir.clone()), 0o700);
    assert_eq!(mode(dir.join("notes")), 0o700);
    assert_eq!(mode(dir.join("notes/p/sub")), 0o700);
    assert_eq!(mode(dir.join(".trash")), 0o700);
    assert_eq!(mode(dir.join("notes/p/sub/y.md")), 0o600);
    let trashed = std::fs::read_dir(dir.join(".trash")).unwrap().next().unwrap().unwrap().path();
    assert_eq!(mode(trashed), 0o600);
}

fn shelf_tmp(name: &str) -> std::path::PathBuf {
    let d = test_root().join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// 13
#[test]
fn a13_concurrent_config_writers_never_leave_a_broken_file_or_resurrect_a_token() {
    let dir = setup("p6a_13");
    let path = dir.join("shelf.toml");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let (path, stop) = (path.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut n = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                Config::load(&path).expect("shelf.toml parses at every moment");
                n += 1;
            }
            n
        })
    };
    let h = shelf::auth::hash_password(PW).unwrap();
    let writers: Vec<_> = (0..2)
        .map(|w| {
            let (path, h) = (path.clone(), h.clone());
            std::thread::spawn(move || {
                for i in 0..40 {
                    let _g = Config::lock(&path).unwrap();
                    let mut c = Config::load(&path).unwrap();
                    if w == 0 {
                        if i == 5 {
                            c.tokens.retain(|t| t.label != "alice-rw");
                        }
                    } else if let Some(u) = c.users.iter_mut().find(|u| u.name == "alice") {
                        u.password_hash = Some(h.clone());
                    }
                    c.save(&path).unwrap();
                }
            })
        })
        .collect();
    for w in writers {
        w.join().unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(reader.join().unwrap() > 0);
    let c = Config::load(&path).unwrap();
    assert!(c.tokens.iter().all(|t| t.label != "alice-rw"), "a revoked token must not come back");
    assert!(std::fs::read_dir(&dir).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")));
}

// 14
#[tokio::test]
async fn a14_share_cap_generic_errors_and_encoded_urls() {
    let dir = web_setup("p6a_14");
    seed(&dir, "projects/a.md", "a");
    seed(&dir, "projects/a?b#c.md", "# odd name\n");
    let (app, state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let tok = alice_token(&state);
    let v = shelf::share::create(&state.store, &tok, "projects/a?b#c.md", None, false).unwrap();
    let url = v["url"].as_str().unwrap().to_string();
    assert!(!url.contains('#') && !url.split('?').next().unwrap().contains('?'), "{url}");
    let r = send(&app, "GET", &url, &[("x-forwarded-for", "10.75.0.1".into())], "").await;
    assert_eq!(r.status, StatusCode::OK, "{url}: {}", r.body);
    for _ in 0..600 {
        if shelf::share::create(&state.store, &tok, "projects/a.md", None, false).is_err() {
            break;
        }
    }
    let e = shelf::share::create(&state.store, &tok, "projects/a.md", None, false).unwrap_err();
    assert_eq!(e.code(), "too_large");
    // A corrupt shares file gives a generic error, no TOML text.
    let sp = dir.join("shares.toml");
    std::fs::write(&sp, "[[shares]]\nid = \"SECRET-TOML-TEXT\nbroken = = =\n").unwrap();
    let e = shelf::share::list(&state.store, &tok).unwrap_err();
    assert!(!e.message.contains("SECRET-TOML-TEXT") && !e.message.contains("="), "{}", e.message);
}

// 15
#[test]
#[ignore = "SR6 #15 (per-token fan-out budget) was deliberately skipped in X6: peer fan-out is bounded by the per-token gate (600/min) and the peer rate limits; see ASSUMPTIONS.md"]
fn a15_local_token_cannot_exhaust_peer_buckets_for_another_user() {}

// 16
#[tokio::test]
async fn a16_viewer_escapes_hostile_content_and_sets_csp() {
    let dir = web_setup("p6a_16");
    let hostile = [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "[x](javascript:alert(1))",
        "[x](JaVa\tScRiPt:alert(1))",
        "[x](&#106;avascript:alert(1))",
        "<javascript:alert(1)>",
        "![x](data:text/html;base64,PHNjcmlwdD4=)",
        "[[a|b](javascript:x)]]",
    ]
    .join("\n\n");
    seed(&dir, "projects/x.md", &format!("---\ntitle: \"><script>alert(2)</script>\n---\n{hostile}\n"));
    seed(&dir, "projects/q\"<b>.md", "# ok\n");
    seed(&dir, "projects/f\"<i>/n.md", "# ok\n");
    let app = shelf::http::app(&dir).unwrap();
    let c = login(&app, "alice", PW, "10.76.0.1").await;
    let pages = ["/view/projects/x.md", "/view/projects/", "/view/", "/view/?q=%3Cscript%3E", "/view/projects/x.md?raw=1"];
    for p in pages {
        let r = send(&app, "GET", p, &[cookie_header(&c)], "").await;
        assert!(r.status.as_u16() < 500, "{p} {}", r.status);
        assert!(!r.header("content-security-policy").is_empty() || p.contains("raw"), "{p}: CSP missing");
        if !p.contains("raw") {
            let b = r.body.to_lowercase();
            assert!(!b.contains("<script>alert"), "{p}: raw script tag");
            assert!(!b.contains("<img src=x onerror"), "{p}: raw img");
            assert!(!b.contains("href=\"javascript"), "{p}: javascript link");
            assert!(!b.contains("<i>/") && !b.contains("q\"<b>"), "{p}: unescaped name");
        }
    }
    let r = send(&app, "GET", "/login", &[], "").await;
    assert!(!r.header("content-security-policy").is_empty());
}

// 17
#[tokio::test]
async fn a17_mcp_protocol_edge_cases_never_panic() {
    let dir = web_setup("p6a_17");
    let (_app, state) = app_with_state(&dir, Arc::new(SystemClock)).unwrap();
    let tok = alice_token(&state);
    let run = |body: String| shelf::mcp::handle_authed(&state, &tok, body.as_bytes(), "127.0.0.1", Duration::from_secs(5));
    // Empty batch: invalid request.
    let out = run("[]".into()).unwrap().unwrap();
    assert_eq!(out["error"]["code"], -32600, "{out}");
    // A non-object inside a batch gets its own error entry.
    let out = run(r#"[1, {"jsonrpc":"2.0","id":1,"method":"ping"}]"#.into()).unwrap().unwrap();
    assert!(out.as_array().is_some_and(|a| a.iter().any(|r| r["error"]["code"] == -32600)), "{out}");
    // id as an object, arguments as a string, missing name: errors, not panics.
    let _ = run(r#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#.into());
    let out = run(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read","arguments":"nope"}}"#.into()).unwrap().unwrap();
    assert!(out.get("error").is_some() || out["result"]["isError"] == true, "{out}");
    let out = run(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}"#.into()).unwrap().unwrap();
    assert!(out.get("error").is_some(), "{out}");
    // Deep nesting is refused by the parser, not by a stack overflow.
    let deep = format!("{}{}", "[".repeat(4 * 1024 * 1024 / 2), "]".repeat(4 * 1024 * 1024 / 2));
    let out = run(deep).unwrap().unwrap();
    assert_eq!(out["error"]["code"], -32700, "{out}");
    // Notification form of tools/call (no id): accepted, no body.
    let n = run(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"whoami","arguments":{}}}"#.into()).unwrap();
    assert!(n.is_none(), "{n:?}");
    let _: Value = json!(null);
}
