//! HTTP layer.
//! - `POST /api/<op>`: JSON body, `Authorization: Bearer <token>`, JSON responses.
//! - `POST /mcp`: MCP JSON-RPC over streamable HTTP (JSON responses only).
//! - `POST /login`, `POST /logout`, `GET /login`: browser sessions (see `auth`).
//! - `GET /view/...`, `GET /search`: human viewer (see `view`). `GET /llms.txt`, `GET /skill.md`.
//! - `GET /healthz`, `GET /agents.md`, `GET /.well-known/shelf` (stub, 404).
//!
//! Public exposure: body limits (2 MiB notes, 64 KiB elsewhere), a 10 s header read timeout and
//! a 30 s request timeout, HSTS behind a trusted https proxy, and the route tables below,
//! which a test checks against this file.
//! API errors are `{"error": <code>, "message": <text>}`.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path as AxPath, Request, State},
    http::{header, request::Parts, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::Value;

use crate::{
    api, audit, auth, docs, mcp, peer,
    config::Config,
    error::{Result, ShelfError},
    store::Store,
    util::{self, file_stamp, now_secs, stamp_trusted, FileStamp},
    view, webtokens,
};
use crate::peer::limits::{Clock, IpGate, IpLimits, Rate, SystemClock};

/// Peer socket address, if the server was started with connect info. Never rejects, so
/// handlers also work under `oneshot` in tests.
pub struct Peer(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for Peer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> std::result::Result<Self, Self::Rejection> {
        Ok(Peer(parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0)))
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Session {
    pub user: String,
    /// Absolute end (unix seconds): login time plus `session_max_secs`.
    pub expires_at: u64,
    /// Last use (unix seconds, refreshed at most every 5 minutes). 0 in files from before
    /// X2a, which makes such a session count as idle.
    #[serde(default)]
    pub last_seen: u64,
    /// Fingerprint of the user's password hash at login; a different hash ends the session.
    #[serde(default)]
    pub pw_fp: String,
}

/// Most entries kept in the in-memory session and rate-limit maps.
pub const MAP_CAP: usize = 10_000;
/// Body limit for note-carrying endpoints (`/api/write`, `/api/edit`, `/mcp`): 2 MiB of note
/// text plus room for JSON escaping. The exact note cap (`too_large`) is enforced per note.
pub const NOTE_BODY_LIMIT: usize = 4 * 1024 * 1024;
/// Body limit for every other endpoint.
pub const SMALL_BODY_LIMIT: usize = 64 * 1024;
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 4096;
/// Open connections one client address may hold (SR6 #9); the rest are closed at accept.
pub const MAX_CONNECTIONS_PER_IP: usize = 64;

/// Connection limits for `serve_with`.
#[derive(Clone, Debug)]
pub struct ServeLimits {
    pub total: usize,
    pub per_ip: usize,
    /// Peers (the trusted reverse proxies) that carry many clients and so have no per-address cap.
    pub exempt: Vec<crate::util::Cidr>,
}

impl Default for ServeLimits {
    fn default() -> Self {
        ServeLimits { total: MAX_CONNECTIONS, per_ip: MAX_CONNECTIONS_PER_IP, exempt: Vec::new() }
    }
}

/// Releases a client address's connection slot when the connection ends.
struct IpSlot {
    map: Arc<Mutex<HashMap<std::net::IpAddr, usize>>>,
    ip: Option<std::net::IpAddr>,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let Some(ip) = self.ip else { return };
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&ip);
            }
        }
    }
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub store: Store,
    /// Browser sessions keyed by sha256(session id). Persisted (hashed ids only) in
    /// `<data>/sessions.json`, so a restart keeps logins.
    pub sessions: Mutex<HashMap<String, Session>>,
    /// Login throttling: per-IP attempts and per-account failures/delays (see `auth`).
    pub guard: Mutex<auth::LoginGuard>,
    /// Permits for concurrent password hashes; a login that finds none gets 429 at once.
    pub login_sem: Arc<tokio::sync::Semaphore>,
    /// Argon2 hash checked against when a login names an unknown user (timing parity).
    pub dummy_hash: String,
    /// Per-IP limits for the routes that need no login (`/v1/peer/*`, `/v1/admin/*`,
    /// `/.well-known/shelf`), checked before any body is read or any file is touched.
    pub ip_gate: peer::limits::IpGate,
    /// `peers.toml` in memory, re-read only when the file changed (no disk parse per
    /// unauthenticated request).
    pub peer_registry: peer::registry::RegistryCache,
    /// True while the last config load failed (so the error is logged once, not per request).
    config_bad: AtomicBool,
    /// The parsed config and the stamp of `shelf.toml` it came from (SR6 #2).
    cfg_cache: Mutex<Option<CfgEntry>>,
    /// How many times `shelf.toml` was parsed (tests assert this stays flat under a flood).
    cfg_loads: AtomicU64,
    /// Per-IP request and failed-authentication limits on EVERY route (peer routes also have
    /// `ip_gate`). Charged before any body is read or any file is touched.
    pub web_gate: IpGate,
    /// Per-token call budget for `/api` and `/mcp` (keyed `user/label`).
    pub token_gate: IpGate,
}

struct CfgEntry {
    stamp: Option<FileStamp>,
    loaded_at: u64,
    cfg: Arc<Config>,
}

/// Requests one address may make (steady rate and burst), and how many failed credentials
/// (bad token, unknown share link) it may present before every request from it is refused.
pub const WEB_RATE: Rate = Rate { per_min: 1200, burst: 300 };
pub const WEB_FAIL_RATE: Rate = Rate { per_min: 30, burst: 60 };
/// Tool calls one token may make.
pub const TOKEN_RATE: Rate = Rate { per_min: 600, burst: 120 };

impl AppState {
    /// Current config, read from `shelf.toml` on every request so revocations apply at once.
    /// Fails closed: a missing file is an empty config, and an unreadable or invalid file is
    /// logged and treated as an empty config too. Either way every token, login and share
    /// link is denied until the file is valid again. The last good config is never reused.
    ///
    /// The parse is cached against the file's stamp (mtime, ctime, size, inode), so a request
    /// costs one `stat`, and a change (or a file touched within the last 2 s) is seen at once.
    pub fn config(&self) -> Arc<Config> {
        let path = self.data_dir.join("shelf.toml");
        let stamp = file_stamp(&path);
        if let Some(e) = self.cfg_cache.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
            if stamp_trusted(e.stamp, stamp, e.loaded_at) {
                return e.cfg.clone();
            }
        }
        let loaded_at = now_secs();
        self.cfg_loads.fetch_add(1, Ordering::Relaxed);
        match Config::load(&path) {
            Ok(cfg) => {
                if self.config_bad.swap(false, Ordering::Relaxed) {
                    eprintln!("shelf: config is valid again, access restored");
                }
                self.store.set_limits(crate::store::Limits::from_config(&cfg));
                let cfg = Arc::new(cfg);
                *self.cfg_cache.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(CfgEntry { stamp, loaded_at, cfg: cfg.clone() });
                cfg
            }
            Err(e) => {
                if !self.config_bad.swap(true, Ordering::Relaxed) {
                    eprintln!("shelf: config reload failed, DENYING all access until it is fixed: {e}");
                }
                // Errors are never cached: the next request tries again.
                *self.cfg_cache.lock().unwrap_or_else(|p| p.into_inner()) = None;
                Arc::new(Config::default())
            }
        }
    }

    /// Times `shelf.toml` has been parsed since start.
    pub fn config_parse_count(&self) -> u64 {
        self.cfg_loads.load(Ordering::Relaxed)
    }

    /// Client IP under the current `trust_proxy` setting.
    pub fn client_ip(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
        util::client_ip(&self.config().trust_proxy, headers, peer)
    }
}

/// Routes that need no credentials, as (method, path pattern). Kept next to `app` and checked
/// by a test against the `.route(` calls below and against actual behaviour.
pub const PUBLIC_ROUTES: &[(&str, &str)] = &[
    ("GET", "/"), // 303 to /view/ with a live session, else to /login; fixed targets
    ("GET", "/healthz"),
    ("GET", "/llms.txt"),
    ("GET", "/skill.md"),
    ("GET", "/agents.md"),
    ("GET", "/login"),
    ("POST", "/login"),
    ("POST", "/logout"), // CSRF-gated, shows no data
    ("GET", "/static/shelf.css"),
    ("GET", "/.well-known/shelf"),
    ("GET", "/invite/{token}"), // one-time link; every bad link gets the same 410
    ("POST", "/invite/{token}"), // CSRF-gated, limited, sets the person's own password
];

/// Routes that need a session, token or share link.
pub const PROTECTED_ROUTES: &[(&str, &str)] = &[
    ("POST", "/api/{op}"),
    ("POST", "/mcp"),
    ("GET", "/view"),
    ("GET", "/view/"),
    ("GET", "/view/{*path}"),
    ("GET", "/search"),
    ("GET", "/account"),
    ("POST", "/account/password"),
    ("POST", "/account/tokens"),
    ("POST", "/account/tokens/revoke"),
];

/// Build the router for a data dir. Validates the config once at startup.
pub fn app(data_dir: &Path) -> Result<Router> {
    app_with_state(data_dir, Arc::new(SystemClock)).map(|(r, _)| r)
}

/// Like `app`, with the clock the per-IP and per-token limits use, and the shared state (so a
/// test can read counters and inject time).
pub fn app_with_state(data_dir: &Path, clock: Arc<dyn Clock>) -> Result<(Router, Arc<AppState>)> {
    let store = Store::open(data_dir)?;
    Config::load(&data_dir.join("shelf.toml"))?;
    let dummy_hash = auth::hash_password(&util::b64url(&util::random_bytes::<16>()))?;
    let state = Arc::new(AppState {
        data_dir: data_dir.to_path_buf(),
        store,
        sessions: Mutex::new(auth::load_sessions(data_dir)),
        guard: Mutex::new(auth::LoginGuard::default()),
        login_sem: Arc::new(tokio::sync::Semaphore::new(auth::MAX_CONCURRENT_VERIFIES)),
        dummy_hash,
        ip_gate: peer::limits::IpGate::with_defaults(),
        peer_registry: peer::registry::RegistryCache::default(),
        config_bad: AtomicBool::new(false),
        cfg_cache: Mutex::new(None),
        cfg_loads: AtomicU64::new(0),
        web_gate: IpGate::new(clock.clone(), IpLimits { all: WEB_RATE, fail: WEB_FAIL_RATE, max_entries: 20_000 }),
        token_gate: IpGate::new(clock, IpLimits { all: TOKEN_RATE, fail: WEB_FAIL_RATE, max_entries: 20_000 }),
    });
    state.config();
    let small = DefaultBodyLimit::max(SMALL_BODY_LIMIT);
    let big = DefaultBodyLimit::max(NOTE_BODY_LIMIT);
    let router = Router::new()
        .route("/", get(view::root_redirect))
        .route("/healthz", get(healthz))
        .route("/api/{op}", post(api_call).layer(big.clone()))
        .route("/mcp", post(mcp_call).layer(big))
        .route("/login", get(auth::login_page).post(auth::login_post).layer(DefaultBodyLimit::max(auth::LOGIN_BODY_LIMIT)))
        .route("/logout", post(auth::logout_post))
        .route("/view", get(view::view_root))
        .route("/view/", get(view::view_root))
        .route("/view/{*path}", get(view::view_path))
        .route("/search", get(view::search_page))
        .route("/account", get(view::account_page))
        .route("/account/password", post(auth::password_post).layer(DefaultBodyLimit::max(auth::LOGIN_BODY_LIMIT)))
        .route("/account/tokens", post(webtokens::create_post).layer(DefaultBodyLimit::max(auth::LOGIN_BODY_LIMIT)))
        .route("/account/tokens/revoke", post(webtokens::revoke_post).layer(DefaultBodyLimit::max(auth::LOGIN_BODY_LIMIT)))
        .route("/static/shelf.css", get(view::stylesheet))
        .route("/llms.txt", get(docs::llms_txt))
        .route("/skill.md", get(docs::skill_md))
        .route("/agents.md", get(docs::agents_md))
        .route("/.well-known/shelf", get(peer::identity::well_known))
        .route("/invite/{token}", get(crate::admin_http::invite_get).post(crate::admin_http::invite_post))
        .merge(crate::admin_http::routes())
        .merge(crate::admin_view::routes())
        .merge(crate::access::view::routes())
        .merge(peer::router(state.clone()))
        .layer(small)
        .layer(middleware::from_fn_with_state(state.clone(), hardening))
        .with_state(state.clone());
    Ok((router, state))
}

/// Per-request limits and headers: a 30 s ceiling on the whole request (body included), and
/// HSTS when a trusted proxy says the client used https.
async fn hardening(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let cfg = state.config();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    // Per-address limit on every route, before anything else is done (SR6 #1, #2).
    let ip = util::client_ip(&cfg.trust_proxy, req.headers(), peer);
    if let Err(e) = state.web_gate.admit(&ip) {
        return with_security_headers(error_response(e));
    }
    // https is believed from a header only when the TCP peer is a trusted proxy; the
    // `public_https` setting says so without any header.
    let https = cfg.public_https || (util::is_https(req.headers()) && util::peer_trusted(&cfg.trust_proxy, peer));
    let mut resp = match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(r) => r,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "request timed out").into_response(),
    };
    if https {
        resp.headers_mut().insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=31536000"),
        );
    }
    if cfg.public_https {
        // Every cookie goes out Secure, whatever the proxy headers said.
        let cookies: Vec<String> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        if !cookies.is_empty() {
            resp.headers_mut().remove(header::SET_COOKIE);
            for c in cookies {
                let c = if c.split(';').any(|a| a.trim().eq_ignore_ascii_case("secure")) { c } else { format!("{c}; Secure") };
                if let Ok(v) = header::HeaderValue::from_str(&c) {
                    resp.headers_mut().append(header::SET_COOKIE, v);
                }
            }
        }
    }
    let resp = generic_error_body(resp).await;
    with_security_headers(resp)
}

/// Header set every response carries, whatever route made it (PH2r). Handlers that set their
/// own value for one of these keep it; the rest get the defaults. No `Server` or
/// `X-Powered-By` header is ever sent.
/// Browser features Shelf never uses, denied for every page (and so for anything embedded).
pub const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), xr-spatial-tracking=()";
pub const DEFAULT_CSP: &str = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'";

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.remove(header::SERVER);
    h.remove("x-powered-by");
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
        ("content-security-policy", DEFAULT_CSP),
        ("x-frame-options", "DENY"),
        ("permissions-policy", PERMISSIONS_POLICY),
        ("cross-origin-opener-policy", "same-origin"),
    ] {
        if !h.contains_key(name) {
            h.insert(header::HeaderName::from_static(name), header::HeaderValue::from_static(value));
        }
    }
    resp
}

/// Plain-text error bodies made by the framework (a rejected JSON or path extractor, a
/// timeout, an oversize form) can quote request text or parser internals. Every 4xx/5xx with a
/// `text/plain` body is replaced by the standard JSON error with a fixed message.
async fn generic_error_body(resp: Response) -> Response {
    let status = resp.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return resp;
    }
    let is_text = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/plain"));
    if !is_text {
        return resp;
    }
    let (code, message) = match status.as_u16() {
        413 => ("too_large", "request body is too large"),
        408 => ("timeout", "request timed out"),
        401 => ("unauthorized", "not authorized"),
        403 => ("forbidden", "forbidden"),
        404 => ("not_found", "not found"),
        s if s >= 500 => ("internal", "internal error"),
        _ => ("bad_request", "the request could not be understood"),
    };
    let (mut parts, _) = resp.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    let body = serde_json::json!({ "error": code, "message": message }).to_string();
    Response::from_parts(parts, axum::body::Body::from(body))
}

/// `GET /healthz`: public, no data. `{"ok":true,"version":"<crate version>"}`.
async fn healthz() -> Response {
    let body = format!("{{\"ok\":true,\"version\":\"{}\"}}", env!("CARGO_PKG_VERSION"));
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Serve `app` on `listener` with a header read timeout (slowloris), a connection cap and
/// the per-request timeout from `hardening`. HTTP/1.1 only.
pub async fn serve(listener: tokio::net::TcpListener, app: Router) -> std::io::Result<()> {
    serve_with(listener, app, ServeLimits::default()).await
}

/// `serve` with explicit connection limits. A connection over a limit is closed at once, so a
/// flood from one address (or a pile of idle sockets) never stalls `accept` for everyone else.
pub async fn serve_with(listener: tokio::net::TcpListener, app: Router, limits: ServeLimits) -> std::io::Result<()> {
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::Service;

    let mut make = app.into_make_service_with_connect_info::<SocketAddr>();
    let permits = Arc::new(tokio::sync::Semaphore::new(limits.total));
    let per_ip: Arc<Mutex<HashMap<std::net::IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let (stream, remote) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("shelf: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            drop(stream); // over the total cap: refuse rather than queue
            continue;
        };
        let ip = crate::util::unmap(remote.ip());
        let counted = !limits.exempt.iter().any(|c| c.contains(ip));
        let slot = if counted {
            let mut m = per_ip.lock().unwrap_or_else(|p| p.into_inner());
            let n = m.entry(ip).or_insert(0);
            if *n >= limits.per_ip {
                drop(m);
                drop(stream);
                continue;
            }
            *n += 1;
            IpSlot { map: per_ip.clone(), ip: Some(ip) }
        } else {
            IpSlot { map: per_ip.clone(), ip: None }
        };
        let svc = match make.call(remote).await {
            Ok(s) => s,
            Err(never) => match never {},
        };
        tokio::spawn(async move {
            let hyper_svc = service_fn(move |req: axum::http::Request<Incoming>| {
                let mut svc = svc.clone();
                async move { svc.call(req).await }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), hyper_svc);
            let _ = conn.await;
            drop(permit);
            drop(slot);
        });
    }
}

/// Authenticate before the body is read (SR6 #1): the `Authorization` header is checked first,
/// so an unauthenticated client never makes the server buffer anything. Bad credentials cost the
/// caller a failure token (`web_gate`).
fn pre_auth(state: &AppState, headers: &HeaderMap, ip: &str) -> Result<crate::config::Token> {
    let bearer = match bearer_token(headers) {
        Ok(t) => t,
        Err(e) => {
            auth_failed(state, ip);
            state.web_gate.failed(ip);
            return Err(e);
        }
    };
    let Some(token) = state.config().authenticate(&bearer) else {
        auth_failed(state, ip);
        state.web_gate.failed(ip);
        return Err(ShelfError::unauthorized("invalid bearer token"));
    };
    state.token_gate.admit(&format!("{}/{}", token.user, token.label))?;
    Ok(token)
}

/// Read the body up to `limit` bytes. A longer declared length is refused without reading.
async fn read_limited(headers: &HeaderMap, body: axum::body::Body, limit: usize) -> Result<Bytes> {
    let declared = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    let too_big = || ShelfError::too_large(format!("request body is larger than {} KiB", limit / 1024));
    if declared.is_some_and(|n| n > limit as u64) {
        drain(body).await;
        return Err(too_big());
    }
    match axum::body::to_bytes(body, limit).await {
        Ok(b) => Ok(b),
        Err(_) => Err(too_big()),
    }
}

/// Most bytes of an oversize (but authenticated) body read and thrown away so the client can
/// finish sending and then read the 413, and the longest this may take.
const DRAIN_MAX: usize = 16 * 1024 * 1024;
const DRAIN_TIME: Duration = Duration::from_secs(5);

async fn drain(body: axum::body::Body) {
    use http_body_util::BodyExt;
    let mut body = body;
    let _ = tokio::time::timeout(DRAIN_TIME, async {
        let mut n = 0usize;
        while let Some(Ok(frame)) = body.frame().await {
            n += frame.data_ref().map_or(0, |d| d.len());
            if n > DRAIN_MAX {
                break;
            }
        }
    })
    .await;
}

async fn api_call(
    State(state): State<Arc<AppState>>,
    AxPath(op): AxPath<String>,
    peer: Peer,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let ip = state.client_ip(&parts.headers, peer.0);
    let token = match pre_auth(&state, &parts.headers, &ip) {
        Ok(t) => t,
        Err(e) => return error_response(e),
    };
    let limit = if matches!(op.as_str(), "write" | "edit") { NOTE_BODY_LIMIT } else { SMALL_BODY_LIMIT };
    let body = match read_limited(&parts.headers, body, limit).await {
        Ok(b) => b,
        Err(e) => return error_response(e),
    };
    match tokio::task::spawn_blocking(move || run_api(&state, &token, &op, &body, &ip)).await {
        Ok(Ok(value)) => (StatusCode::OK, Json(value)).into_response(),
        Ok(Err(e)) => error_response(e),
        Err(_) => error_response(ShelfError::internal("request worker failed")),
    }
}

fn run_api(state: &AppState, token: &crate::config::Token, op: &str, body: &[u8], ip: &str) -> Result<Value> {
    let args = api::parse_body(body)?;
    let result = api::dispatch(&state.store, token, op, &args);
    let via = format!("token:{}", token.label);
    api::audit(&state.data_dir, token, &via, op, &args, &result, ip, state.config().audit_reads);
    result
}

/// Record a request that carried no valid token.
pub fn auth_failed(state: &AppState, ip: &str) {
    audit::record(
        &state.data_dir,
        &audit::Event { action: "auth", actor: "-", via: "anonymous", path: None, result: "unauthorized", ip },
    );
}

async fn mcp_call(State(state): State<Arc<AppState>>, peer: Peer, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let ip = state.client_ip(&parts.headers, peer.0);
    let token = match pre_auth(&state, &parts.headers, &ip) {
        Ok(t) => t,
        Err(e) => return error_response(e),
    };
    let body = match read_limited(&parts.headers, body, NOTE_BODY_LIMIT).await {
        Ok(b) => b,
        Err(e) => return error_response(e),
    };
    match tokio::task::spawn_blocking(move || mcp::handle_authed(&state, &token, &body, &ip, mcp::BATCH_BUDGET)).await {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => StatusCode::ACCEPTED.into_response(),
        Ok(Err(e)) => error_response(e),
        Err(_) => error_response(ShelfError::internal("request worker failed")),
    }
}

fn bearer_token(headers: &HeaderMap) -> Result<String> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ShelfError::unauthorized("missing Authorization header"))?;
    value
        .strip_prefix("Bearer ")
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ShelfError::unauthorized("expected 'Authorization: Bearer <token>'"))
}

pub fn error_response(mut e: ShelfError) -> Response {
    // An internal error's text can carry paths or parser output. The caller gets a fixed
    // message; the detail goes to the server log.
    if e.kind == crate::error::Kind::Internal && e.message != "storage error" {
        eprintln!("shelf: internal error: {}", e.message);
        e.message = "internal error".to_string();
    }
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let retry_after = e.retry_after();
    let mut resp = (status, Json(e.to_json())).into_response();
    if let Some(secs) = retry_after {
        if let Ok(v) = header::HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
    }
    resp
}
