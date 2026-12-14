//! PH2r: response-header snapshot for every route class, no path or TOML text in any error
//! body (fuzzed), and a JSON `too_large` 413 for a body over the limit.
mod common;

use std::{collections::BTreeSet, fs, net::SocketAddr, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

fn bearer() -> (&'static str, String) {
    ("authorization", format!("Bearer {ALICE}"))
}

/// Send raw bytes as the body (so invalid UTF-8 can be tested).
async fn send_bytes(app: &Router, method: &str, uri: &str, headers: &[(&str, Vec<u8>)], body: Vec<u8>) -> (StatusCode, axum::http::HeaderMap, String) {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut req = Request::builder().method(method).uri(uri);
    if !headers.iter().any(|(k, _)| *k == "x-forwarded-for") {
        // A fresh client address per request keeps the per-IP request limit out of the way.
        req = req.header("x-forwarded-for", format!("10.{}.{}.{}", (n >> 16) & 255, (n >> 8) & 255, n & 255));
    }
    for (k, v) in headers {
        req = req.header(*k, axum::http::HeaderValue::from_bytes(v).unwrap());
    }
    let mut req = req.body(Body::from(body)).unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo("127.0.0.1:40001".parse::<SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22).await.unwrap();
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

async fn spawn_server(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = shelf::http::serve(listener, app).await;
    });
    addr
}

/// Send `head` then `body_len` bytes of body (when `chunked`, as chunks) and return the whole
/// reply text. Write errors are ignored: a server may answer before the body is finished.
async fn raw_exchange(addr: SocketAddr, head: String, body_len: usize, chunked: bool) -> String {
    let s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    let writer = tokio::spawn(async move {
        if wr.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        let chunk = vec![b'x'; 64 * 1024];
        let mut left = body_len;
        while left > 0 {
            let n = left.min(chunk.len());
            let ok = if chunked {
                let mut piece = format!("{n:x}\r\n").into_bytes();
                piece.extend_from_slice(&chunk[..n]);
                piece.extend_from_slice(b"\r\n");
                wr.write_all(&piece).await.is_ok()
            } else {
                wr.write_all(&chunk[..n]).await.is_ok()
            };
            if !ok {
                return;
            }
            left -= n;
        }
        if chunked {
            let _ = wr.write_all(b"0\r\n\r\n").await;
        }
        // Keep the write half open: the server closes after its answer.
        tokio::time::sleep(Duration::from_secs(8)).await;
    });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), async {
        let mut buf = vec![0u8; 8192];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    // Stop once the headers and a complete short body are in.
                    let t = String::from_utf8_lossy(&out);
                    if let Some(i) = t.find("\r\n\r\n") {
                        let cl = t[..i]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)));
                        if cl.is_some_and(|c| out.len() >= i + 4 + c) {
                            break;
                        }
                    }
                }
            }
        }
    })
    .await;
    writer.abort();
    String::from_utf8_lossy(&out).into_owned()
}

// ---- header snapshot -----------------------------------------------------------------------

const CSP_PARTS: [&str; 3] = ["default-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"];

fn check_common(label: &str, h: &axum::http::HeaderMap) {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert_eq!(get("x-content-type-options"), "nosniff", "{label}");
    assert_eq!(get("referrer-policy"), "no-referrer", "{label}");
    assert!(get("cache-control").contains("no-store"), "{label}: cache-control {:?}", get("cache-control"));
    let csp = get("content-security-policy");
    for p in CSP_PARTS {
        assert!(csp.contains(p), "{label}: CSP {csp:?} lacks {p}");
    }
    assert_eq!(get("x-frame-options"), "DENY", "{label}");
    assert_eq!(get("cross-origin-opener-policy"), "same-origin", "{label}");
    let pp = get("permissions-policy");
    for f in ["camera=()", "microphone=()", "geolocation=()", "payment=()", "usb=()"] {
        assert!(pp.contains(f), "{label}: Permissions-Policy {pp:?} lacks {f}");
    }
    for leak in ["server", "x-powered-by", "x-aspnet-version", "via"] {
        assert!(h.get(leak).is_none(), "{label}: leaks header {leak}");
    }
    for (k, v) in h {
        let v = v.to_str().unwrap_or("").to_ascii_lowercase();
        for word in ["axum", "hyper", "tokio", "rustc", "cargo", "/srv/work/", "/srv/project", "/srv/shelf"] {
            assert!(!v.contains(word), "{label}: header {k} mentions {word}: {v}");
        }
    }
}

#[tokio::test]
async fn every_route_class_carries_the_full_security_header_set() {
    let dir = web_setup("ph2r_headers");
    let app = shelf::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.20.0.1").await;
    let cookie = cookie_header(&sess);
    let mcp = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let cases: Vec<(&str, &str, Vec<(&str, String)>, &str)> = vec![
        ("GET", "/healthz", vec![], ""),
        ("GET", "/llms.txt", vec![], ""),
        ("GET", "/skill.md", vec![], ""),
        ("GET", "/agents.md", vec![], ""),
        ("GET", "/login", vec![], ""),
        ("GET", "/static/shelf.css", vec![], ""),
        ("GET", "/.well-known/shelf", vec![], ""),
        ("GET", "/view/", vec![cookie.clone()], ""),
        ("GET", "/view/projects/a.md", vec![cookie.clone()], ""),
        ("GET", "/view/projects/nope.md", vec![cookie.clone()], ""),
        ("GET", "/view/projects/a.md", vec![], ""),
        ("GET", "/search?q=alpha", vec![cookie.clone()], ""),
        ("GET", "/account", vec![cookie.clone()], ""),
        ("POST", "/api/whoami", vec![bearer()], "{}"),
        ("POST", "/api/read", vec![bearer()], r#"{"path":"projects/a.md"}"#),
        ("POST", "/api/read", vec![bearer()], "not json"),
        ("POST", "/api/whoami", vec![], "{}"),
        ("POST", "/mcp", vec![bearer()], mcp),
        ("POST", "/mcp", vec![], mcp),
        ("POST", "/logout", vec![], ""),
        ("POST", "/login", form_headers(vec![]), "username=x&password=y"),
        ("POST", "/v1/peer/handshake", vec![], "{}"),
        ("POST", "/v1/peer/established", vec![], "{}"),
        ("POST", "/v1/peer/op/read", vec![], "{}"),
        ("POST", "/v1/peer/rotate", vec![], "{}"),
        ("POST", "/v1/peer/revoke", vec![], "{}"),
        ("GET", "/v1/admin/peers", vec![], ""),
        ("GET", "/v1/admin/audit", vec![], ""),
        ("GET", "/no-such-route", vec![], ""),
        ("DELETE", "/healthz", vec![], ""),
    ];
    for (method, uri, hdrs, body) in cases {
        let r = send(&app, method, uri, &hdrs, body).await;
        check_common(&format!("{method} {uri} -> {}", r.status), &r.headers);
    }

    // Exact header-name snapshot of the three response shapes (the handler's own headers plus
    // the common set). A header added or dropped by accident changes these lists.
    let names = |h: &axum::http::HeaderMap| -> BTreeSet<String> { h.keys().map(|k| k.as_str().to_string()).collect() };
    let common_set = ["cache-control", "content-length", "content-security-policy", "cross-origin-opener-policy", "permissions-policy", "referrer-policy", "x-content-type-options", "x-frame-options"];
    let health = send(&app, "GET", "/healthz", &[], "").await;
    let want: BTreeSet<String> = common_set.iter().chain(["content-type"].iter()).map(|s| s.to_string()).collect();
    assert_eq!(names(&health.headers), want, "healthz");
    let api = send(&app, "POST", "/api/whoami", &[bearer()], "{}").await;
    assert_eq!(names(&api.headers), want, "api json");
    let page = send(&app, "GET", "/view/projects/a.md", &[cookie.clone()], "").await;
    let mut want_page = want.clone();
    want_page.insert("set-cookie".to_string()); // the CSRF cookie
    assert_eq!(names(&page.headers), want_page, "viewer page");
    assert!(page.header("content-security-policy").contains("script-src 'none'"), "the viewer keeps its stricter CSP");
}

#[tokio::test]
async fn real_server_answers_without_a_server_header_and_hsts_follows_public_https() {
    let dir = web_setup("ph2r_real");
    let app = shelf::http::app(&dir).unwrap();
    let addr = spawn_server(app).await;
    let reply = raw_exchange(addr, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into(), 0, false).await;
    let lower = reply.to_ascii_lowercase();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(!lower.contains("\r\nserver:") && !lower.contains("x-powered-by"), "{reply}");
    assert!(lower.contains("x-content-type-options: nosniff") && lower.contains("content-security-policy:"), "{reply}");
    assert!(!lower.contains("strict-transport-security"), "plain http: {reply}");

    let dir = web_setup("ph2r_hsts");
    let t = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    fs::write(dir.join("shelf.toml"), format!("public_https = true\n{t}")).unwrap();
    let app = shelf::http::app(&dir).unwrap();
    for uri in ["/healthz", "/login", "/no-such-route", "/v1/peer/handshake"] {
        let m = if uri.starts_with("/v1") { "POST" } else { "GET" };
        let r = send(&app, m, uri, &[], "").await;
        assert_eq!(r.header("strict-transport-security"), "max-age=31536000", "{uri}");
    }
}

// ---- error bodies never show paths or TOML ----------------------------------------------------

fn assert_clean(label: &str, dir: &std::path::Path, body: &str) {
    let dir_s = dir.to_string_lossy().to_string();
    let mut bad = vec![dir_s.as_str(), "/srv/work/", "/srv/shelf", "/srv/project", "/tmp/", "src/", "shelf.toml", "[[users]]", "[[tokens]]", "password_hash", "sha256 =", "trust_proxy", "panicked", "RUST_BACKTRACE", "os error", ".rs:"];
    bad.retain(|b| !b.is_empty());
    for b in bad {
        assert!(!body.contains(b), "{label}: body leaks {b:?}: {body}");
    }
}

#[tokio::test]
async fn fuzzed_error_paths_show_no_absolute_path_and_no_toml() {
    let dir = web_setup("ph2r_fuzz");
    let app = shelf::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.20.0.2").await;
    let cookie = cookie_header(&sess);
    let json_h = || vec![("authorization", format!("Bearer {ALICE}").into_bytes()), ("content-type", b"application/json".to_vec())];

    let mut bodies: Vec<(String, Vec<u8>)> = Vec::new();
    for b in ["", "{", "}", "[", "[]", "null", "\"s\"", "123", "{\"path\":", "{\"path\":null}", "{\"path\":123}", "{\"path\":[\"a\"]}", "{\"path\":\"a\",\"path\":\"b\"}", "{\"q\":{}}", "{\"content\":1}", "\u{feff}{}", "{\"a\":1e999999}"] {
        bodies.push((format!("json {b:?}"), b.as_bytes().to_vec()));
    }
    bodies.push(("invalid utf-8".into(), vec![b'{', b'"', 0xff, 0xfe, 0xc0, 0x80, b'"', b'}']));
    bodies.push(("only 0xff".into(), vec![0xff; 64]));
    bodies.push(("deep nesting".into(), format!("{}{}", "[".repeat(5000), "]".repeat(5000)).into_bytes()));
    let bad_paths = ["../etc/passwd", "/etc/passwd", "projects/../../etc/passwd", "projects/a.md/", "a\\b", "a\u{0}b", "projects//a.md", ".shelf/x", "projects/.trash/x", "C:\\x", "~root", &"p/".repeat(3000), "\u{202e}x", "projects/\u{ff}"];
    for p in bad_paths {
        let esc = serde_json::to_string(p).unwrap();
        bodies.push((format!("path {p:.20?}"), format!("{{\"path\":{esc},\"content\":\"x\",\"q\":\"x\",\"folder\":{esc},\"to\":{esc},\"from\":{esc}}}").into_bytes()));
    }

    let ops = ["whoami", "read", "write", "edit", "append", "list", "search", "move", "delete", "find", "backlinks", "share", "nonsense", "x%ff", "..%2f..%2fetc"];
    for op in ops {
        for (label, body) in &bodies {
            let (st, h, text) = send_bytes(&app, "POST", &format!("/api/{op}"), &json_h(), body.clone()).await;
            let l = format!("/api/{op} {label} -> {st}");
            assert_ne!(st, StatusCode::INTERNAL_SERVER_ERROR, "{l}: {text}");
            assert_clean(&l, &dir, &text);
            check_common(&l, &h);
        }
    }
    for (label, body) in &bodies {
        let (st, _h, text) = send_bytes(&app, "POST", "/mcp", &json_h(), body.clone()).await;
        assert_ne!(st, StatusCode::INTERNAL_SERVER_ERROR, "/mcp {label}: {text}");
        assert_clean(&format!("/mcp {label}"), &dir, &text);
    }
    // MCP with well-formed envelopes and bad arguments.
    for call in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"/etc/passwd"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"../../x"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","arguments":{"path":"projects/x.md","content":5}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"x"}"#,
        r#"{"jsonrpc":"2.0","id":[1],"method":7}"#,
    ] {
        let (st, _, text) = send_bytes(&app, "POST", "/mcp", &json_h(), call.as_bytes().to_vec()).await;
        assert_ne!(st, StatusCode::INTERNAL_SERVER_ERROR, "{call}: {text}");
        assert_clean(call, &dir, &text);
    }

    // GET routes with odd paths and queries, with and without a session.
    let gets = [
        "/view/%ff", "/view/..%2f..%2fetc%2fpasswd", "/view/%2e%2e/%2e%2e/etc/passwd", "/view/projects/a.md%00", "/view/projects/\u{ff}", "/view/../shelf.toml",
        "/view/shelf.toml", "/view/projects/a.md?share=%ff", "/view/projects/a.md?share=", "/view/projects/a.md?raw=%ff", "/search?q=%ff", "/search?q=", "/search", "/search?q=a&folder=../..",
        "/search?folder=%2Fetc", "/account?x=%ff", "/login?next=%ff", "/login?next=//evil", "/static/..%2fshelf.toml", "/.well-known/shelf?x=%ff",
    ];
    for uri in gets {
        for hdrs in [vec![], vec![cookie.clone()]] {
            let r = send(&app, "GET", uri, &hdrs, "").await;
            assert_ne!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{uri}: {}", r.body);
            assert_clean(uri, &dir, &r.body);
            check_common(uri, &r.headers);
        }
    }

    // Bad bytes in headers.
    for (k, v) in [
        ("authorization", vec![b'B', b'e', b'a', b'r', b'e', b'r', b' ', 0xff, 0xfe]),
        ("authorization", b"Bearer ".to_vec()),
        ("authorization", b"Basic Zm9vOmJhcg==".to_vec()),
        ("cookie", vec![b's', b'h', b'e', b'l', b'f', b'_', b's', b'=', 0xff]),
        ("cookie", b"shelf_session=;;;==".to_vec()),
        ("x-forwarded-for", vec![0xff, 0xff]),
        ("x-forwarded-for", b"::::,999.1.1.1,,".to_vec()),
        ("host", vec![0xfe]),
        ("content-type", vec![0xff]),
        ("content-length", b"-5".to_vec()),
    ] {
        for (m, uri) in [("POST", "/api/read"), ("POST", "/mcp"), ("GET", "/view/projects/a.md"), ("POST", "/login"), ("POST", "/v1/peer/handshake"), ("POST", "/v1/peer/op/read")] {
            let (st, _h, text) = send_bytes(&app, m, uri, &[(k, v.clone())], b"x=\xff".to_vec()).await;
            assert_ne!(st, StatusCode::INTERNAL_SERVER_ERROR, "{m} {uri} {k}: {text}");
            assert_clean(&format!("{m} {uri} {k}"), &dir, &text);
        }
    }

    // Forms with bad bytes.
    let (st, _, text) = send_bytes(&app, "POST", "/login", &[("content-type", b"application/x-www-form-urlencoded".to_vec()), ("cookie", format!("shelf_csrf={CSRF}").into_bytes())], b"username=%ff&password=%c0%80&csrf=x".to_vec()).await;
    assert_ne!(st, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert_clean("login bytes", &dir, &text);
    for body in ["not a form", "username", "a=b&&&&=", "%zz=%zz"] {
        let r = send(&app, "POST", "/login", &form_headers(vec![]), body).await;
        assert_ne!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_clean(body, &dir, &r.body);
    }

    // A broken config must not show its text either (everything is denied).
    fs::write(dir.join("shelf.toml"), "secret_marker = = \n[[users]\nname = \"zedq9\"\npassword_hash = \"$argon2id$leakme\"\n").unwrap();
    for (m, uri) in [("POST", "/api/whoami"), ("POST", "/mcp"), ("GET", "/view/projects/a.md"), ("GET", "/login"), ("POST", "/v1/peer/handshake"), ("GET", "/v1/admin/peers"), ("GET", "/.well-known/shelf")] {
        let r = send(&app, m, uri, &[bearer()], "{}").await;
        assert_clean(&format!("broken config {uri}"), &dir, &r.body);
        assert!(!r.body.contains("secret_marker") && !r.body.contains("leakme") && !r.body.contains("zedq9"), "{uri}: {}", r.body);
    }
}

#[tokio::test]
async fn huge_headers_and_malformed_requests_get_a_clean_answer_or_a_close() {
    let dir = web_setup("ph2r_hugehdr");
    let app = shelf::http::app(&dir).unwrap();
    let addr = spawn_server(app).await;
    let big = "a".repeat(100 * 1024);
    let many: String = (0..2000).map(|i| format!("X-H{i}: v\r\n")).collect();
    let heads = [
        format!("GET /healthz HTTP/1.1\r\nHost: x\r\nX-Big: {big}\r\nConnection: close\r\n\r\n"),
        format!("GET /healthz HTTP/1.1\r\nHost: x\r\n{many}Connection: close\r\n\r\n"),
        format!("GET /{} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "z".repeat(70_000)),
        "GET /healthz HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer \u{ff}\u{fe}\r\nConnection: close\r\n\r\n".to_string(),
        "NOT HTTP\r\n\r\n".to_string(),
        "GET /healthz HTTP/9.9\r\nHost: x\r\n\r\n".to_string(),
        "POST /api/read HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\nConnection: close\r\n\r\n".to_string(),
        "POST /api/read HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_string(),
    ];
    for h in heads {
        let reply = raw_exchange(addr, h.clone(), 0, false).await;
        assert_clean(&format!("raw {:.40}", h), &dir, &reply);
        assert!(!reply.starts_with("HTTP/1.1 500"), "{reply}");
        assert!(!reply.to_ascii_lowercase().contains("\r\nserver:"), "{reply}");
    }
    // The server still answers afterwards.
    let ok = raw_exchange(addr, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into(), 0, false).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
}

// ---- 413 is a JSON answer, not a closed connection --------------------------------------------

fn assert_json_413(label: &str, reply: &str) {
    assert!(reply.starts_with("HTTP/1.1 413"), "{label}: {reply:.300}");
    let lower = reply.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/json"), "{label}: {reply:.300}");
    let body = reply.split("\r\n\r\n").nth(1).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(body.trim()).unwrap_or_else(|e| panic!("{label}: body not JSON ({e}): {body:.200}"));
    assert_eq!(v["error"], "too_large", "{label}: {body}");
    assert!(v["message"].is_string(), "{label}");
}

#[tokio::test]
async fn body_over_the_limit_gets_a_json_too_large_answer() {
    let dir = web_setup("ph2r_413");
    let app = shelf::http::app(&dir).unwrap();
    let addr = spawn_server(app).await;
    let auth = format!("Authorization: Bearer {ALICE}\r\nContent-Type: application/json\r\n");
    let cases: Vec<(&str, &str, usize)> = vec![
        ("POST", "/api/write", 5 * 1024 * 1024),
        ("POST", "/api/edit", 5 * 1024 * 1024),
        ("POST", "/mcp", 5 * 1024 * 1024),
        ("POST", "/api/read", 200 * 1024),
        ("POST", "/api/search", 200 * 1024),
    ];
    for (m, p, n) in cases {
        let head = format!("{m} {p} HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: {n}\r\nConnection: close\r\n\r\n");
        let reply = raw_exchange(addr, head, n, false).await;
        assert_json_413(&format!("{p} content-length"), &reply);
    }
    // Chunked, no declared length.
    for (p, n) in [("/api/write", 5 * 1024 * 1024), ("/mcp", 5 * 1024 * 1024), ("/api/read", 200 * 1024)] {
        let head = format!("POST {p} HTTP/1.1\r\nHost: x\r\n{auth}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        let reply = raw_exchange(addr, head, n, true).await;
        assert_json_413(&format!("{p} chunked"), &reply);
    }
    // A form post over the login limit.
    let head = "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 300000\r\nConnection: close\r\n\r\n".to_string();
    let reply = raw_exchange(addr, head, 300_000, false).await;
    assert_json_413("login", &reply);
    // The server is fine afterwards.
    let ok = raw_exchange(addr, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into(), 0, false).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
}

#[tokio::test]
async fn oversize_body_in_process_is_json_too_large_with_security_headers() {
    let dir = web_setup("ph2r_413b");
    let app = shelf::http::app(&dir).unwrap();
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &"u".repeat(300_000)).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["error"], "too_large");
    check_common("login 413", &r.headers);
}
