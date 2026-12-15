#![allow(dead_code)]

pub mod e2e;

use std::{
    fs,
    path::{Path, PathBuf},
};

use shelf::config::{hash_token, Config, Token};
use shelf::store::Store;

pub const ALICE: &str = "alice-test-token-rw";
pub const BOB: &str = "bob-test-token-ro";
pub const CAROL: &str = "carol-test-token-none";

/// Root for throwaway data dirs: `$TMPDIR/shelf-tests` (default: the system temp dir), never the
/// source tree.
pub fn test_root() -> PathBuf {
    let base = std::env::temp_dir();
    base.join("shelf-tests")
}

/// Fresh data dir under `<test_root>/<name>` with three tokens:
/// - alice (readwrite on `projects/`)
/// - bob (read on `shared/`)
/// - carol (no grants)
pub fn setup(name: &str) -> PathBuf {
    let dir = test_root().join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let cfg = format!(
        r#"
[[users]]
name = "alice"
grants = [{{ folder = "projects", access = "readwrite" }}]

[[users]]
name = "bob"
grants = [{{ folder = "shared", access = "read" }}]

[[users]]
name = "carol"

[[tokens]]
label = "alice-rw"
user = "alice"
sha256 = "{a}"
grants = [{{ folder = "projects", access = "readwrite" }}]

[[tokens]]
label = "bob-ro"
user = "bob"
sha256 = "{b}"
grants = [{{ folder = "shared", access = "read" }}]

[[tokens]]
label = "carol-none"
user = "carol"
sha256 = "{c}"
grants = []
"#,
        a = hash_token(ALICE),
        b = hash_token(BOB),
        c = hash_token(CAROL),
    );
    fs::write(dir.join("shelf.toml"), cfg).unwrap();
    dir
}

pub fn open(dir: &Path) -> (Store, Config) {
    let store = Store::open(dir).unwrap();
    let cfg = Config::load(&dir.join("shelf.toml")).unwrap();
    (store, cfg)
}

pub fn token<'a>(cfg: &'a Config, label: &str) -> &'a Token {
    cfg.tokens.iter().find(|t| t.label == label).unwrap()
}

/// Write a file directly under `<dir>/notes/<rel>` (test setup, bypasses grants).
pub fn seed(dir: &Path, rel: &str, content: &str) {
    let p = dir.join("notes").join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

pub fn read_raw(dir: &Path, rel: &str) -> String {
    fs::read_to_string(dir.join("notes").join(rel)).unwrap()
}

// ---- Phase 2 helpers: web fixtures with real password hashes -------------------------------

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use tower::ServiceExt;

pub const PW: &str = "correct-horse-battery";
pub const CSRF: &str = "test-csrf-token-0123456789";

/// Data dir with users alice (projects rw), bob (shared read), carol (no grants), all with
/// password `PW`, `trust_proxy = ["127.0.0.1"]` (so tests can pick client IPs with X-Forwarded-For),
/// and the Phase 1 tokens for alice and bob.
pub fn web_setup(name: &str) -> PathBuf {
    let dir = test_root().join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let h = shelf::auth::hash_password(PW).unwrap();
    let cfg = format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "alice"
password_hash = "{h}"
grants = [{{ folder = "projects", access = "readwrite" }}]

[[users]]
name = "bob"
password_hash = "{h}"
grants = [{{ folder = "shared", access = "read" }}]

[[users]]
name = "carol"
password_hash = "{h}"

[[tokens]]
label = "alice-rw"
user = "alice"
sha256 = "{a}"
grants = [{{ folder = "projects", access = "readwrite" }}]

[[tokens]]
label = "bob-ro"
user = "bob"
sha256 = "{b}"
grants = [{{ folder = "shared", access = "read" }}]
"#,
        a = hash_token(ALICE),
        b = hash_token(BOB),
    );
    fs::write(dir.join("shelf.toml"), cfg).unwrap();
    seed(&dir, "projects/a.md", "# Alpha\n\nalpha body needle-alpha\n");
    seed(&dir, "shared/b.md", "# Bee\n\nbee body needle-bee\n");
    seed(&dir, "secret/s.md", "# Secret\n\nclassified needle-secret\n");
    dir
}

#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: String,
}

impl Resp {
    pub fn header(&self, name: &str) -> String {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap_or("").to_string())
            .unwrap_or_default()
    }
    /// All Set-Cookie values.
    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap_or("").to_string())
            .collect()
    }
}

/// Send one request from the TCP peer 127.0.0.1 (the trusted proxy in `web_setup`).
/// `headers` may include Cookie, Authorization, etc.
pub async fn send(app: &Router, method: &str, uri: &str, headers: &[(&str, String)], body: &str) -> Resp {
    send_from(app, "127.0.0.1:40000", method, uri, headers, body).await
}

/// Like `send`, with an explicit TCP peer address.
pub async fn send_from(app: &Router, peer: &str, method: &str, uri: &str, headers: &[(&str, String)], body: &str) -> Resp {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
    }
    let mut req = req.body(Body::from(body.to_string())).unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
    let resp = app
        .clone()
        .oneshot(req)
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22).await.unwrap();
    Resp { status, headers, body: String::from_utf8_lossy(&bytes).into_owned() }
}

/// Headers for a form POST with the matching CSRF cookie, plus `extra`.
pub fn form_headers(extra: Vec<(&'static str, String)>) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("content-type", "application/x-www-form-urlencoded".to_string()),
        ("cookie", format!("shelf_csrf={CSRF}")),
    ];
    v.extend(extra);
    v
}

/// Log in with the form. Returns the `shelf_session=...` cookie pair, or panics.
pub async fn login(app: &Router, user: &str, pw: &str, ip: &str) -> String {
    let body = format!("username={user}&password={pw}&csrf={CSRF}&next=/view/");
    let resp = send(
        app,
        "POST",
        "/login",
        &form_headers(vec![("x-forwarded-for", ip.to_string())]),
        &body,
    )
    .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "login failed: {}", resp.body);
    session_pair(&resp).expect("no session cookie")
}

/// `shelf_session=<id>` from a response's Set-Cookie headers, if present and non-empty.
pub fn session_pair(resp: &Resp) -> Option<String> {
    resp.set_cookies()
        .into_iter()
        .find(|c| c.starts_with("shelf_session=") && !c.starts_with("shelf_session=;"))
        .and_then(|c| c.split(';').next().map(str::to_string))
}

pub fn cookie_header(pair: &str) -> (&'static str, String) {
    ("cookie", pair.to_string())
}
