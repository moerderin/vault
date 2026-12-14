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
        atomic::{AtomicBool, Ordering},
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
use serde_json::{json, Value};

use crate::{
    api, audit, auth, docs, mcp,
    config::Config,
    error::{Result, ShelfError},
    store::Store,
    util,
    view,
};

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
    /// True while the last config load failed (so the error is logged once, not per request).
    config_bad: AtomicBool,
}

impl AppState {
    /// Current config, read from `shelf.toml` on every request so revocations apply at once.
    /// Fails closed: a missing file is an empty config, and an unreadable or invalid file is
    /// logged and treated as an empty config too. Either way every token, login and share
    /// link is denied until the file is valid again. The last good config is never reused.
    pub fn config(&self) -> Arc<Config> {
        let path = self.data_dir.join("shelf.toml");
        match Config::load(&path) {
            Ok(cfg) => {
                if self.config_bad.swap(false, Ordering::Relaxed) {
                    eprintln!("shelf: config is valid again, access restored");
                }
                Arc::new(cfg)
            }
            Err(e) => {
                if !self.config_bad.swap(true, Ordering::Relaxed) {
                    eprintln!("shelf: config reload failed, DENYING all access until it is fixed: {e}");
                }
                Arc::new(Config::default())
            }
        }
    }

    /// Client IP under the current `trust_proxy` setting.
    pub fn client_ip(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
        util::client_ip(&self.config().trust_proxy, headers, peer)
    }
}

/// Routes that need no credentials, as (method, path pattern). Kept next to `app` and checked
/// by a test against the `.route(` calls below and against actual behaviour.
pub const PUBLIC_ROUTES: &[(&str, &str)] = &[
    ("GET", "/healthz"),
    ("GET", "/llms.txt"),
    ("GET", "/skill.md"),
    ("GET", "/agents.md"),
    ("GET", "/login"),
    ("POST", "/login"),
    ("POST", "/logout"), // CSRF-gated, shows no data
    ("GET", "/static/shelf.css"),
    ("GET", "/.well-known/shelf"),
];

/// Routes that need a session, token or share link.
pub const PROTECTED_ROUTES: &[(&str, &str)] = &[
    ("POST", "/api/{op}"),
    ("POST", "/mcp"),
    ("GET", "/view"),
    ("GET", "/view/"),
    ("GET", "/view/{*path}"),
    ("GET", "/search"),
];

/// Build the router for a data dir. Validates the config once at startup.
pub fn app(data_dir: &Path) -> Result<Router> {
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
        config_bad: AtomicBool::new(false),
    });
    let small = DefaultBodyLimit::max(SMALL_BODY_LIMIT);
    let big = DefaultBodyLimit::max(NOTE_BODY_LIMIT);
    Ok(Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/{op}", post(api_call).layer(big.clone()))
        .route("/mcp", post(mcp_call).layer(big))
        .route("/login", get(auth::login_page).post(auth::login_post).layer(DefaultBodyLimit::max(auth::LOGIN_BODY_LIMIT)))
        .route("/logout", post(auth::logout_post))
        .route("/view", get(view::view_root))
        .route("/view/", get(view::view_root))
        .route("/view/{*path}", get(view::view_path))
        .route("/search", get(view::search_page))
        .route("/static/shelf.css", get(view::stylesheet))
        .route("/llms.txt", get(docs::llms_txt))
        .route("/skill.md", get(docs::skill_md))
        .route("/agents.md", get(docs::agents_md))
        .route("/.well-known/shelf", get(well_known))
        .layer(small)
        .layer(middleware::from_fn_with_state(state.clone(), hardening))
        .with_state(state))
}

/// Federation discovery stub: not implemented yet.
async fn well_known() -> Response {
    error_response(ShelfError::not_found("not found"))
}

/// Per-request limits and headers: a 30 s ceiling on the whole request (body included), and
/// HSTS when a trusted proxy says the client used https.
async fn hardening(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let cfg = state.config();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    // https is believed from a header only when the TCP peer is a trusted proxy; the
    // `public_https` setting says so without any header.
    let https = cfg.public_https || (util::is_https(req.headers()) && util::peer_trusted(&cfg.trust_proxy, peer));
    let data_path = {
        let p = req.uri().path();
        p.starts_with("/api/") || p == "/mcp"
    };
    let mut resp = match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(r) => r,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "request timed out").into_response(),
    };
    if https {
        resp.headers_mut().insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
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
    if data_path {
        resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
        resp.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    }
    resp
}

/// Serve `app` on `listener` with a header read timeout (slowloris), a connection cap and
/// the per-request timeout from `hardening`. HTTP/1.1 only.
pub async fn serve(listener: tokio::net::TcpListener, app: Router) -> std::io::Result<()> {
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::Service;

    let mut make = app.into_make_service_with_connect_info::<SocketAddr>();
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = permits.clone().acquire_owned().await.map_err(std::io::Error::other)?;
        let (stream, remote) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("shelf: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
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
        });
    }
}

async fn api_call(
    State(state): State<Arc<AppState>>,
    AxPath(op): AxPath<String>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let bearer = match bearer_token(&headers) {
        Ok(t) => t,
        Err(e) => {
            auth_failed(&state, &ip);
            return error_response(e);
        }
    };
    if !matches!(op.as_str(), "write" | "edit") && body.len() > SMALL_BODY_LIMIT {
        return error_response(ShelfError::too_large("request body is larger than 64 KiB"));
    }
    match tokio::task::spawn_blocking(move || run_api(&state, &op, &bearer, &body, &ip)).await {
        Ok(Ok(value)) => (StatusCode::OK, Json(value)).into_response(),
        Ok(Err(e)) => error_response(e),
        Err(_) => error_response(ShelfError::internal("request worker failed")),
    }
}

fn run_api(state: &AppState, op: &str, bearer: &str, body: &[u8], ip: &str) -> Result<Value> {
    let cfg = state.config();
    let Some(token) = cfg.authenticate(bearer) else {
        audit::record(
            &state.data_dir,
            &audit::Event { action: "auth", actor: "-", via: "anonymous", path: None, result: "unauthorized", ip },
        );
        return Err(ShelfError::unauthorized("invalid bearer token"));
    };
    let args = api::parse_body(body)?;
    let result = api::dispatch(&state.store, &token, op, &args);
    let via = format!("token:{}", token.label);
    api::audit(&state.data_dir, &token, &via, op, &args, &result, ip);
    result
}

/// Record a request that carried no valid token.
pub fn auth_failed(state: &AppState, ip: &str) {
    audit::record(
        &state.data_dir,
        &audit::Event { action: "auth", actor: "-", via: "anonymous", path: None, result: "unauthorized", ip },
    );
}

async fn mcp_call(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let bearer = match bearer_token(&headers) {
        Ok(t) => t,
        Err(e) => {
            auth_failed(&state, &ip);
            return error_response(e);
        }
    };
    match tokio::task::spawn_blocking(move || mcp::handle(&state, &bearer, &body, &ip)).await {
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

fn error_response(e: ShelfError) -> Response {
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(json!({ "error": e.code(), "message": e.message }))).into_response()
}
