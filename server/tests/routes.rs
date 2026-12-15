//! PH3: route allowlist (every route in the source is listed here with the code an
//! unauthenticated caller gets), per-IP limit on every `/v1/peer/*` route, token formats.
mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::{Command, Stdio},
};

use axum::http::StatusCode;
use common::*;

/// One route: path pattern as written in the router, the methods it answers, and what a caller
/// with NO credentials gets for each. `public` routes are meant to be open (200 or the listed
/// code); everything else must refuse (401 or the listed redirect/404).
struct Route {
    path: &'static str,
    method: &'static str,
    /// Concrete URI to probe.
    uri: &'static str,
    body: &'static str,
    expect: u16,
    public: bool,
}

const fn r(path: &'static str, method: &'static str, uri: &'static str, body: &'static str, expect: u16, public: bool) -> Route {
    Route { path, method, uri, body, expect, public }
}

/// THE ALLOWLIST. Adding a route to the router without a row here fails
/// `every_router_route_is_listed_and_answers_as_designed`.
fn table() -> Vec<Route> {
    vec![
        // Open on purpose.
        r("/", "GET", "/", "", 303, true), // to /login (no session); never 200
        r("/healthz", "GET", "/healthz", "", 200, true),
        r("/llms.txt", "GET", "/llms.txt", "", 200, true),
        r("/skill.md", "GET", "/skill.md", "", 200, true),
        r("/agents.md", "GET", "/agents.md", "", 200, true),
        r("/login", "GET", "/login", "", 200, true),
        r("/login", "POST", "/login", "username=x&password=y", 403, true), // no CSRF cookie: refused, nothing created
        r("/logout", "POST", "/logout", "", 403, true),                    // CSRF-gated, shows no data
        r("/static/shelf.css", "GET", "/static/shelf.css", "", 200, true),
        r("/.well-known/shelf", "GET", "/.well-known/shelf", "", 200, true), // names and key only, no secrets
        // Signed peer calls: an unsigned request is refused by Shelf itself (400 where the body is
        // checked before the signature, 401 elsewhere).
        r("/v1/peer/handshake", "POST", "/v1/peer/handshake", "{}", 400, true),
        r("/v1/peer/established", "POST", "/v1/peer/established", "{}", 400, true),
        r("/v1/peer/rotate", "POST", "/v1/peer/rotate", "{}", 401, true),
        r("/v1/peer/revoke", "POST", "/v1/peer/revoke", "{}", 401, true),
        r("/v1/peer/op/{op}", "POST", "/v1/peer/op/read", "{}", 401, true),
        r("/v1/peer/access/request", "POST", "/v1/peer/access/request", "{}", 401, true),
        r("/v1/peer/access/status", "POST", "/v1/peer/access/status", "{}", 401, true),
        r("/v1/peer/access/withdraw", "POST", "/v1/peer/access/withdraw", "{}", 401, true),
        r("/v1/peer/access/release", "POST", "/v1/peer/access/release", "{}", 401, true),
        r("/v1/peer/access/answer", "POST", "/v1/peer/access/answer", "{}", 401, true),
        r("/v1/peer/access/revoked", "POST", "/v1/peer/access/revoked", "{}", 401, true),
        // Need a session, token or share link.
        r("/api/{op}", "POST", "/api/whoami", "{}", 401, false),
        r("/mcp", "POST", "/mcp", "{}", 401, false),
        r("/view", "GET", "/view", "", 303, false),
        r("/view/", "GET", "/view/", "", 303, false),
        r("/view/{*path}", "GET", "/view/projects/a.md", "", 303, false),
        r("/search", "GET", "/search?q=alpha", "", 303, false),
        r("/account", "GET", "/account", "", 303, false),
        r("/account/password", "POST", "/account/password", "{}", 303, false), // to /login
        r("/account/tokens", "POST", "/account/tokens", "{}", 303, false), // to /login
        r("/account/tokens/revoke", "POST", "/account/tokens/revoke", "{}", 303, false), // to /login
        // Admin API: needs an admin token.
        r("/v1/admin/peers", "GET", "/v1/admin/peers", "", 401, false),
        r("/v1/admin/peers/invites", "POST", "/v1/admin/peers/invites", "{}", 401, false),
        r("/v1/admin/peers/accept", "POST", "/v1/admin/peers/accept", "{}", 401, false),
        r("/v1/admin/peers/{name}/approve", "POST", "/v1/admin/peers/x.example/approve", "{}", 401, false),
        r("/v1/admin/peers/{name}/revoke", "POST", "/v1/admin/peers/x.example/revoke", "{}", 401, false),
        r("/v1/admin/peers/{name}/alias", "POST", "/v1/admin/peers/x.example/alias", "{}", 401, false),
        r("/v1/admin/peer-grants", "GET", "/v1/admin/peer-grants", "", 401, false),
        r("/v1/admin/peer-grants", "POST", "/v1/admin/peer-grants", "{}", 401, false),
        r("/v1/admin/peer-grants/revoke", "POST", "/v1/admin/peer-grants/revoke", "{}", 401, false),
        r("/v1/admin/peers/rotate-key", "POST", "/v1/admin/peers/rotate-key", "{}", 401, false),
        r("/v1/admin/audit", "GET", "/v1/admin/audit", "", 404, false),
        // User management (A2): admin token needed; the invite page is public with one uniform 410.
        r("/v1/admin/users", "GET", "/v1/admin/users", "", 401, false),
        r("/v1/admin/users", "POST", "/v1/admin/users", "{}", 401, false),
        r("/v1/admin/users/bulk", "POST", "/v1/admin/users/bulk", "{}", 401, false),
        r("/v1/admin/users/audit", "GET", "/v1/admin/users/audit", "", 401, false),
        r("/v1/admin/users/{name}", "GET", "/v1/admin/users/nick", "", 401, false),
        r("/v1/admin/users/{name}", "PATCH", "/v1/admin/users/nick", "{}", 401, false),
        r("/v1/admin/users/{name}", "DELETE", "/v1/admin/users/nick", "", 401, false),
        r("/v1/admin/users/{name}/grants", "GET", "/v1/admin/users/nick/grants", "", 401, false),
        r("/v1/admin/users/{name}/grants", "POST", "/v1/admin/users/nick/grants", "{}", 401, false),
        r("/v1/admin/users/{name}/grants", "DELETE", "/v1/admin/users/nick/grants", "", 401, false),
        r("/v1/admin/users/{name}/invites", "GET", "/v1/admin/users/nick/invites", "", 401, false),
        r("/v1/admin/users/{name}/invites", "POST", "/v1/admin/users/nick/invites", "{}", 401, false),
        r("/v1/admin/users/{name}/tokens", "GET", "/v1/admin/users/nick/tokens", "", 401, false),
        r("/v1/admin/users/{name}/tokens", "POST", "/v1/admin/users/nick/tokens", "{}", 401, false),
        r("/v1/admin/invites/{id}/revoke", "POST", "/v1/admin/invites/inv_x/revoke", "{}", 401, false),
        r("/v1/admin/tokens/{label}/revoke", "POST", "/v1/admin/tokens/x/revoke", "{}", 401, false),
        // Admin pages (A3): a session of an admin is needed; anyone else goes to /login.
        r("/admin/users", "GET", "/admin/users", "", 303, false),
        r("/admin/users/new", "GET", "/admin/users/new", "", 303, false),
        r("/admin/users/new", "POST", "/admin/users/new", "{}", 303, false),
        r("/admin/users/audit", "GET", "/admin/users/audit", "", 303, false),
        r("/admin/users/{name}", "GET", "/admin/users/nick", "", 303, false),
        r("/admin/users/{name}/{action}", "POST", "/admin/users/nick/role", "{}", 303, false),
        r("/admin/reauth", "GET", "/admin/reauth", "", 303, false),
        r("/admin/reauth", "POST", "/admin/reauth", "{}", 303, false),
        // Access-request pages (B5): a session is needed; anyone else goes to /login.
        r("/access", "GET", "/access", "", 303, false),
        r("/access/{id}", "GET", "/access/ar_x", "", 303, false),
        r("/access/{id}/answer", "POST", "/access/ar_x/answer", "{}", 303, false),
        r("/access/{id}/snooze", "POST", "/access/ar_x/snooze", "{}", 303, false),
        r("/access/{id}/revoke", "POST", "/access/ar_x/revoke", "{}", 303, false),
        r("/access/{id}/confirm-key", "POST", "/access/ar_x/confirm-key", "{}", 303, false),
        r("/account/access", "GET", "/account/access", "", 303, false),
        r("/account/access/request", "POST", "/account/access/request", "{}", 303, false),
        r("/account/access/confirm-key", "POST", "/account/access/confirm-key", "{}", 303, false),
        r("/account/access/{id}/withdraw", "POST", "/account/access/ar_x/withdraw", "{}", 303, false),
        r("/account/access/{id}/release", "POST", "/account/access/ar_x/release", "{}", 303, false),
        r("/admin/access", "GET", "/admin/access", "", 303, false),
        r("/invite/{token}", "GET", "/invite/inv_x.nope", "", 410, true),
        r("/invite/{token}", "POST", "/invite/inv_x.nope", "csrf=test-csrf-token-0123456789&password=long-enough-pw&password_confirm=long-enough-pw", 410, true),
    ]
}

/// Every `.route("<path>"` in `src/`, recursively.
fn router_paths() -> BTreeSet<String> {
    fn walk(dir: &Path, out: &mut BTreeSet<String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let text = fs::read_to_string(&p).unwrap();
                let mut rest = text.as_str();
                while let Some(i) = rest.find(".route(\"") {
                    rest = &rest[i + 8..];
                    if let Some(j) = rest.find('"') {
                        out.insert(rest[..j].to_string());
                    }
                }
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut out);
    out
}

fn peer_fixture(name: &str) -> std::path::PathBuf {
    let dir = web_setup(name);
    let t = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    fs::write(dir.join("shelf.toml"), format!("{t}\n[peer]\nhost = \"shelf.test\"\n")).unwrap();
    dir
}

#[test]
fn route_table_matches_the_router_source() {
    let in_src = router_paths();
    let in_table: BTreeSet<String> = table().iter().map(|r| r.path.to_string()).collect();
    let missing: Vec<_> = in_src.difference(&in_table).collect();
    let stale: Vec<_> = in_table.difference(&in_src).collect();
    assert!(missing.is_empty(), "routes in the router but not in the allowlist table (add them, with the expected unauthenticated code): {missing:?}");
    assert!(stale.is_empty(), "allowlist rows for routes that no longer exist: {stale:?}");
}

#[tokio::test]
async fn every_router_route_is_listed_and_answers_as_designed() {
    let dir = peer_fixture("ph3_routes");
    let app = shelf::http::app(&dir).unwrap();
    let mut open = Vec::new();
    let mut wrong = Vec::new();
    for (i, rt) in table().iter().enumerate() {
        let ip = format!("10.30.{}.{}", i / 200, i % 200 + 1);
        let hdrs = if rt.method == "POST" && rt.path != "/mcp" && !rt.path.starts_with("/v1/") && !rt.path.starts_with("/api") {
            form_headers(vec![("x-forwarded-for", ip.clone())])
        } else {
            vec![("content-type", "application/json".to_string()), ("x-forwarded-for", ip.clone())]
        };
        // For the two CSRF-gated form posts, send NO csrf cookie at all: still refused.
        let hdrs: Vec<_> = if matches!(rt.path, "/logout" | "/account/password" | "/account/tokens" | "/account/tokens/revoke" | "/login") {
            hdrs.into_iter().filter(|(k, _)| *k != "cookie").collect()
        } else {
            hdrs
        };
        let mut hdrs = hdrs;
        hdrs.push(("host", "shelf.test".to_string())); // the name set under [peer] host
        let resp = send(&app, rt.method, rt.uri, &hdrs, rt.body).await;
        if resp.status.as_u16() != rt.expect {
            wrong.push(format!("{} {} gave {} (want {}): {:.100}", rt.method, rt.uri, resp.status, rt.expect, resp.body));
        }
        if !rt.public {
            assert!(!resp.status.is_success(), "{} {} is open without credentials", rt.method, rt.uri);
        }
        assert!(!resp.body.contains("alpha body") && !resp.body.contains("needle-"), "{} {} shows note text", rt.method, rt.uri);
        if resp.status.is_success() {
            open.push(format!("{} {}", rt.method, rt.path));
        }
    }
    assert!(wrong.is_empty(), "unexpected unauthenticated answers:\n{}", wrong.join("\n"));
    // The set of routes that answer 200 to nobody-at-all is exactly the public GET list.
    let want: Vec<&str> = vec!["GET /healthz", "GET /llms.txt", "GET /skill.md", "GET /agents.md", "GET /login", "GET /static/shelf.css", "GET /.well-known/shelf"];
    let want: BTreeSet<String> = want.into_iter().map(String::from).collect();
    assert_eq!(open.iter().cloned().collect::<BTreeSet<_>>(), want, "the set of routes open to anyone changed");
}

#[tokio::test]
async fn other_methods_never_open_a_route_and_unknown_paths_are_404() {
    let dir = peer_fixture("ph3_methods");
    let app = shelf::http::app(&dir).unwrap();
    let mut by_path: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for rt in table() {
        by_path.entry(rt.uri).or_default().push(rt.method);
    }
    let mut n = 0;
    for (uri, allowed) in &by_path {
        for method in ["GET", "POST", "PUT", "DELETE", "PATCH"] {
            if allowed.contains(&method) {
                continue;
            }
            n += 1;
            let ip = format!("10.31.{}.{}", n / 200, n % 200 + 1);
            let resp = send(&app, method, uri, &[("x-forwarded-for", ip)], "{}").await;
            assert!(
                matches!(resp.status, StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED | StatusCode::SEE_OTHER),
                "{method} {uri}: {}",
                resp.status
            );
        }
    }
    for (i, uri) in ["/admin", "/api", "/api/", "/v1", "/v1/peer", "/v1/peer/", "/v1/admin", "/.git/config", "/.env", "/metrics", "/debug", "/shelf.toml", "/sessions.json", "/shares.toml", "/peers.toml", "/identity.key", "/notes/projects/a.md", "/.well-known/", "/.well-known/security.txt", "/static/", "/static/shelf.js", "/v1/peer/op", "/v1/peer/other"].iter().enumerate() {
        for method in ["GET", "POST"] {
            let ip = format!("10.32.0.{}", i + 1);
            let resp = send(&app, method, uri, &[("x-forwarded-for", ip)], "{}").await;
            assert!(matches!(resp.status, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED), "{method} {uri}: {}", resp.status);
        }
    }
}

// ---- pre-auth per-IP limit on /v1/peer/* ---------------------------------------------------

#[tokio::test]
async fn every_peer_route_limits_unauthenticated_requests_per_address() {
    let dir = peer_fixture("ph3_peer_limit");
    let app = shelf::http::app(&dir).unwrap();
    let routes = [
        ("POST", "/v1/peer/handshake"),
        ("POST", "/v1/peer/established"),
        ("POST", "/v1/peer/rotate"),
        ("POST", "/v1/peer/revoke"),
        ("POST", "/v1/peer/op/read"),
        ("POST", "/v1/peer/op/write"),
        ("POST", "/v1/peer/access/request"),
        ("POST", "/v1/peer/access/status"),
        ("POST", "/v1/peer/access/withdraw"),
        ("POST", "/v1/peer/access/release"),
        ("POST", "/v1/peer/access/answer"),
        ("POST", "/v1/peer/access/revoked"),
        ("GET", "/.well-known/shelf"),
    ];
    for (i, (m, p)) in routes.iter().enumerate() {
        let attacker = format!("203.0.113.{}", i + 10);
        let mut first_429 = None;
        for n in 0..400 {
            let resp = send(&app, m, p, &[("x-forwarded-for", attacker.clone()), ("content-type", "application/json".into())], "{}").await;
            if resp.status == StatusCode::TOO_MANY_REQUESTS {
                first_429 = Some(n);
                assert!(resp.headers.get("retry-after").is_some(), "{p}: 429 without Retry-After");
                break;
            }
        }
        assert!(first_429.is_some(), "{m} {p}: 400 unauthenticated requests from one address were never limited");
        // Another address is not affected.
        let other = format!("198.51.100.{}", i + 10);
        let resp = send(&app, m, p, &[("x-forwarded-for", other), ("content-type", "application/json".into())], "{}").await;
        assert_ne!(resp.status, StatusCode::TOO_MANY_REQUESTS, "{m} {p}: limit leaked to another address");
    }
}

// ---- token formats -------------------------------------------------------------------------

fn b64url_ok(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn cli(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_shelf"))
        .args(args)
        .arg("--data")
        .arg(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test]
async fn secrets_have_the_documented_formats_and_are_not_repeated() {
    let dir = web_setup("ph3_tokens");
    // Agent tokens: `shelf_at_` + 32 random bytes (43 chars base64url), from the CLI.
    let mut tokens = BTreeSet::new();
    for i in 0..8 {
        let out = cli(&dir, &["new-token", "--user", "alice", "--root", "projects", "--access", "read", "--label", &format!("fmt{i}")]);
        let t = out.split_whitespace().find(|w| w.starts_with("shelf_at_")).unwrap_or_else(|| panic!("no token in {out}")).to_string();
        let body = t.strip_prefix("shelf_at_").unwrap();
        assert_eq!(body.len(), 43, "256 bits base64url without padding: {t}");
        assert!(b64url_ok(body), "{t}");
        assert!(tokens.insert(t), "repeated token");
    }
    // The stored form is a SHA-256 hash, 64 lowercase hex, never the token.
    let toml = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    for t in &tokens {
        assert!(!toml.contains(t.as_str()));
        assert!(toml.contains(&shelf::config::sha256_hex(t.as_bytes())), "hash of {t} not stored");
    }

    // Share secrets: `shl_` + 256 bits; id `shl_` + 64 bits.
    let app = shelf::http::app(&dir).unwrap();
    let mut secrets = BTreeSet::new();
    for (i, f) in ["a", "b", "c", "d"].iter().enumerate() {
        seed(&dir, &format!("projects/{f}.md"), "x");
        let resp = send(&app, "POST", "/api/share_create", &[("authorization", format!("Bearer {ALICE}")), ("x-forwarded-for", format!("10.33.0.{}", i + 1))], &format!(r#"{{"path":"projects/{f}.md"}}"#)).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
        let v: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        let url = v["url"].as_str().unwrap();
        let secret = url.split("share=").nth(1).unwrap().to_string();
        let body = secret.strip_prefix("shl_").unwrap();
        assert_eq!(body.len(), 43, "{secret}");
        assert!(b64url_ok(body));
        let id = v["id"].as_str().unwrap();
        assert!(id.starts_with("shl_") && id[4..].len() == 11 && b64url_ok(&id[4..]), "{id}");
        assert!(secrets.insert(secret));
    }
    // Only a hash of the secret is stored.
    let shares = fs::read_to_string(dir.join("shares.toml")).unwrap();
    for s in &secrets {
        assert!(!shares.contains(s.as_str()), "share secret stored in clear");
    }

    // Session ids: 256 bits, never stored raw (see x1a), distinct per login.
    let mut sess = BTreeSet::new();
    for i in 0..3 {
        let pair = login(&app, "alice", PW, &format!("10.34.0.{}", i + 1)).await;
        let id = pair.split('=').nth(1).unwrap().to_string();
        assert_eq!(id.len(), 43, "{id}");
        assert!(b64url_ok(&id));
        assert!(sess.insert(id));
    }

    // Invite nonces: 128 bits.
    let mut nonces = BTreeSet::new();
    for _ in 0..20 {
        let n = shelf::peer::registry::new_nonce();
        assert_eq!(n.len(), 22, "128 bits base64url: {n}");
        assert!(b64url_ok(&n));
        assert!(nonces.insert(n));
    }
}

// ---- GET / sends the browser to login or to its home -------------------------------------------

#[tokio::test]
async fn root_redirects_to_login_or_home() {
    let dir = web_setup("root_redirect");
    let app = shelf::http::app(&dir).unwrap();
    for method in ["GET", "HEAD"] {
        let r = send(&app, method, "/", &[], "").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{method}");
        assert_eq!(r.header("location"), "/login");
        assert!(r.body.is_empty());
        assert_eq!(r.header("x-content-type-options"), "nosniff");
        assert!(r.header("content-security-policy").contains("default-src 'self'"));
        // Query text is never reflected, and a bad cookie is just "not signed in".
        let r = send(&app, method, "/?next=//evil.example&x=%3Cb%3E", &[("cookie", "shelf_session=bogus".to_string())], "").await;
        assert_eq!(r.header("location"), "/login");
    }
    let alice = login(&app, "alice", PW, "10.7.0.1").await;
    for method in ["GET", "HEAD"] {
        let r = send(&app, method, "/?next=//evil.example", &[cookie_header(&alice)], "").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{method}");
        assert_eq!(r.header("location"), "/view/");
    }
    // A user with no grants still gets the (empty) viewer, same as /view/.
    // Other methods are untouched; unknown paths stay 404.
    for method in ["POST", "PUT", "DELETE"] {
        let r = send(&app, method, "/", &[cookie_header(&alice)], "").await;
        assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
    for uri in ["/nope", "//", "/index.html", "/home"] {
        let r = send(&app, "GET", uri, &[cookie_header(&alice)], "").await;
        assert!(matches!(r.status, StatusCode::NOT_FOUND), "{uri}: {}", r.status);
    }
}

#[tokio::test]
async fn root_is_rate_limited_like_every_route() {
    let dir = web_setup("root_rate");
    let app = shelf::http::app(&dir).unwrap();
    let mut limited = false;
    for _ in 0..2000 {
        let r = send(&app, "GET", "/", &[("x-forwarded-for", "10.7.9.9".to_string())], "").await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "web gate did not apply to /");
}
