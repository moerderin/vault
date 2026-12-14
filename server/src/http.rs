//! HTTP layer.
//! - `POST /api/<op>`: JSON body, `Authorization: Bearer <token>`, JSON responses.
//! - `POST /mcp`: MCP JSON-RPC over streamable HTTP (JSON responses only).
//! - `POST /login`, `POST /logout`, `GET /login`: browser sessions (see `auth`).
//! - `GET /view/...`, `GET /search`: human viewer (see `view`). `GET /llms.txt`, `GET /skill.md`.
//! - `GET /healthz`.
//! API errors are `{"error": <code>, "message": <text>}`.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, FromRequestParts, Path as AxPath, State},
    http::{header, request::Parts, HeaderMap, StatusCode},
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

pub struct Session {
    pub user: String,
    pub expires_at: u64,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub store: Store,
    config: RwLock<Arc<Config>>,
    /// Browser sessions keyed by sha256(session id). In memory: a restart logs everyone out.
    pub sessions: Mutex<HashMap<String, Session>>,
    /// Failed-login timestamps (unix seconds) keyed by `ip:<addr>` and `user:<name>`.
    pub failures: Mutex<HashMap<String, Vec<u64>>>,
    /// Argon2 hash checked against when a login names an unknown user (timing parity).
    pub dummy_hash: String,
}

impl AppState {
    /// Current config. Reloaded from `shelf.toml` on every request so revocations apply
    /// at once. If the reload fails, the last good config stays in use.
    /// Current config. Reloaded from `shelf.toml` on every request so revocations apply
    /// at once. If the reload fails, the last good config stays in use. (A deleted file also
    /// keeps the last good config; Phase 1 test `broken_config_reload_keeps_last_good_config`
    /// pins that.)
    pub fn config(&self) -> Arc<Config> {
        let path = self.data_dir.join("shelf.toml");
        if path.is_file() {
            match Config::load(&path) {
                Ok(cfg) => {
                    let cfg = Arc::new(cfg);
                    *self.config.write().unwrap_or_else(|p| p.into_inner()) = cfg.clone();
                    return cfg;
                }
                Err(e) => eprintln!("shelf: config reload failed, keeping last good config: {e}"),
            }
        }
        self.config.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Client IP under the current `trust_proxy` setting.
    pub fn client_ip(&self, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
        util::client_ip(self.config().trust_proxy, headers, peer)
    }
}

/// Build the router for a data dir. Validates the config once at startup.
pub fn app(data_dir: &Path) -> Result<Router> {
    let store = Store::open(data_dir)?;
    let cfg = Config::load(&data_dir.join("shelf.toml"))?;
    let dummy_hash = auth::hash_password(&util::b64url(&util::random_bytes::<16>()))?;
    let state = Arc::new(AppState {
        data_dir: data_dir.to_path_buf(),
        store,
        config: RwLock::new(Arc::new(cfg)),
        sessions: Mutex::new(HashMap::new()),
        failures: Mutex::new(HashMap::new()),
        dummy_hash,
    });
    Ok(Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/{op}", post(api_call))
        .route("/mcp", post(mcp_call))
        .route("/login", get(auth::login_page).post(auth::login_post))
        .route("/logout", post(auth::logout_post))
        .route("/view", get(view::view_root))
        .route("/view/", get(view::view_root))
        .route("/view/{*path}", get(view::view_path))
        .route("/search", get(view::search_page))
        .route("/static/shelf.css", get(view::stylesheet))
        .route("/llms.txt", get(docs::llms_txt))
        .route("/skill.md", get(docs::skill_md))
        .with_state(state))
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
