//! User management over HTTP (ACCESS-REQUESTS.md 3.3 and 3.5, step A2).
//!
//! JSON routes under `/v1/admin/users*`, `/v1/admin/invites/*` and `/v1/admin/tokens/*`, all
//! behind `handshake::admin_gate` (full-scope token of an admin user; per-IP admission first).
//! They call the same `users_admin` and `invites` functions as the CLI. Rules shared by all:
//!
//! - writes hold `Config::lock` from load to save, so a failed save leaves the old file;
//! - `Idempotency-Key` on POST/PATCH/DELETE: the result is stored 24 h WITHOUT secrets (a replay of
//!   an invite or token creation returns `link: null` / `token: null` and
//!   `secret_already_shown: true`); the same key with another request is a `conflict`;
//! - limits per admin: 60 writes a minute, 10 bulk calls an hour, 200 invites a day;
//! - every write and every failure is audited (`user.*`, `grant.*`, `token.*`, `invite.*`) with the
//!   target user as `path`; secrets, passwords and tokens never reach the log;
//! - errors are the usual typed set.
//!
//! The public `GET|POST /invite/{token}` page (registered in `http.rs`) lets a person set their
//! own password with a one-time link: CSRF cookie, per-IP and per-invite limits, argon2 under the
//! login worker permits, and one identical 410 page for an unknown, used, expired or revoked link.

use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxPath, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    audit,
    auth::{self, CSRF_COOKIE, MAX_PASSWORD_LEN},
    config::{ct_eq, sha256_hex, Config, Grant, Role, User, UserStatus},
    error::{Kind, Result, VaultError},
    http::{error_response, AppState, Peer},
    invites::{self, Invite, InviteKind, InviteState, InviteStore},
    paths,
    peer::{
        handshake::{admin_gate, blocking},
        registry::Registry,
    },
    users_admin::{self as ua, CreateCtx, GrantSpec, IdempotencyStore, NewUser, Replay},
    util::{self, cookie_value, now_secs},
    view,
};

// ---- limits ------------------------------------------------------------------------------------

/// (max calls, window seconds)
pub const ADMIN_WRITES: (usize, u64) = (60, 60);
pub const BULK_CALLS: (usize, u64) = (10, 3600);
pub const INVITE_CREATES: (usize, u64) = (200, 86_400);
/// POSTs to `/invite/*` per client address, and wrong-form tries per invite.
pub const REDEEM_PER_IP: (usize, u64) = (10, 900);
pub const REDEEM_FORM_TRIES: (usize, u64) = (5, 900);
const WINDOW_CAP: usize = 20_000;

struct Entry {
    window: u64,
    times: VecDeque<u64>,
}

static WINDOWS: Mutex<Option<HashMap<String, Entry>>> = Mutex::new(None);

fn scoped(data_dir: &Path, kind: &str, key: &str) -> String {
    format!("{}|{kind}|{key}", data_dir.display())
}

fn retry_in(e: &Entry, now: u64) -> u64 {
    e.times.front().map_or(1, |t| (t + e.window).saturating_sub(now).max(1))
}

/// Count one call; refuse (`rate_limited`) when the window is full.
fn charge(data_dir: &Path, kind: &str, key: &str, limit: (usize, u64), now: u64) -> Result<()> {
    let mut g = WINDOWS.lock().unwrap_or_else(|p| p.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    if map.len() >= WINDOW_CAP {
        map.retain(|_, e| e.times.back().is_some_and(|t| now < t + e.window));
        // Still full of live windows: the keys a stranger chooses (invite ids) go first, so the
        // map cannot grow without bound (review L3).
        if map.len() >= WINDOW_CAP {
            map.retain(|k, _| !k.contains("|redeem-id|"));
        }
    }
    let e = map.entry(scoped(data_dir, kind, key)).or_insert_with(|| Entry { window: limit.1, times: VecDeque::new() });
    while e.times.front().is_some_and(|t| now >= t + limit.1) {
        e.times.pop_front();
    }
    if e.times.len() >= limit.0 {
        return Err(VaultError::rate_limited(retry_in(e, now), "too many requests, try again later"));
    }
    e.times.push_back(now);
    Ok(())
}

/// Seconds to wait if `key` is already at its limit (does not count).
fn blocked(data_dir: &Path, kind: &str, key: &str, limit: (usize, u64), now: u64) -> Option<u64> {
    let mut g = WINDOWS.lock().unwrap_or_else(|p| p.into_inner());
    let e = g.get_or_insert_with(HashMap::new).get_mut(&scoped(data_dir, kind, key))?;
    while e.times.front().is_some_and(|t| now >= t + limit.1) {
        e.times.pop_front();
    }
    (e.times.len() >= limit.0).then(|| retry_in(e, now))
}

// ---- routes ------------------------------------------------------------------------------------

/// Admin JSON routes. The public `/invite/{token}` route is registered in `http.rs`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/admin/users", get(users_list).post(users_create))
        .route("/v1/admin/users/bulk", post(users_bulk))
        .route("/v1/admin/users/audit", get(audit_view))
        .route("/v1/admin/users/{name}", get(user_get).patch(user_patch).delete(user_delete))
        .route("/v1/admin/users/{name}/grants", get(grants_list).post(grants_set).delete(grants_rm))
        .route("/v1/admin/users/{name}/invites", get(invites_list).post(invites_new))
        .route("/v1/admin/users/{name}/tokens", get(tokens_list).post(tokens_new))
        .route("/v1/admin/invites/{id}/revoke", post(invite_revoke))
        .route("/v1/admin/tokens/{label}/revoke", post(token_revoke))
        .layer(DefaultBodyLimit::max(crate::http::SMALL_BODY_LIMIT))
}

// ---- call machinery ----------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Read,
    Write,
    Bulk,
}

pub(crate) struct Spec {
    /// Audit action for a failure.
    action: &'static str,
    mode: Mode,
    /// Counts against the invite budget.
    invite: bool,
    /// Target user for the audit `path`.
    target: Option<String>,
}

pub(crate) fn spec(action: &'static str, mode: Mode, target: Option<&str>) -> Spec {
    Spec { action, mode, invite: false, target: target.map(str::to_string) }
}

/// What a handler produces: the answer for this caller (may hold a secret) and the same answer
/// without secrets, which is what an idempotent replay returns.
pub(crate) struct Out {
    status: u16,
    live: Value,
    stored: Value,
}

impl Out {
    fn plain(status: u16, v: Value) -> Out {
        Out { status, stored: v.clone(), live: v }
    }

    fn with_user(mut self, user: Value) -> Out {
        self.live["user"] = user.clone();
        self.stored["user"] = user;
        self
    }
}

/// Everything a write handler may change. Saved only when the handler returns `Ok`.
pub(crate) struct Tx {
    dir: PathBuf,
    cfg: Config,
    invites: InviteStore,
    now: u64,
    actor: String,
    base: String,
    reserved: Vec<String>,
    /// (audit action, target) for each change made.
    audits: Vec<(&'static str, String)>,
    /// Users whose browser sessions end.
    purge: Vec<String>,
    /// Deleted users whose access state (delegated grants, requests, mount aliases) is cascaded.
    forget: Vec<String>,
}

impl Tx {
    fn audit(&mut self, action: &'static str, target: &str) {
        self.audits.push((action, target.to_string()));
    }

    fn link(&self, token: &str) -> String {
        format!("{}/invite/{token}", self.base)
    }
}

pub(crate) fn base_url(cfg: &Config, headers: &HeaderMap) -> String {
    if let Some(h) = &cfg.peer_host {
        return format!("https://{h}");
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.len() < 256 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)));
    match host {
        Some(h) => format!("{}://{h}", if cfg.public_https || util::is_https(headers) { "https" } else { "http" }),
        None => String::new(),
    }
}

fn idem_key(headers: &HeaderMap) -> Result<Option<String>> {
    let Some(v) = headers.get("idempotency-key") else { return Ok(None) };
    let s = v.to_str().ok().map(str::trim).unwrap_or("");
    if !(8..=128).contains(&s.len()) || !s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c)) {
        return Err(VaultError::bad_request("Idempotency-Key must be 8 to 128 characters of letters, digits and - _ . :"));
    }
    Ok(Some(s.to_string()))
}

fn parse_query(uri: &Uri) -> Result<HashMap<String, String>> {
    serde_urlencoded::from_str(uri.query().unwrap_or("")).map_err(|_| VaultError::bad_request("the query string could not be understood"))
}

fn parse_body(method: &Method, body: &[u8]) -> Result<Value> {
    if *method == Method::GET || *method == Method::DELETE || body.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(VaultError::bad_request("body must be a JSON object")),
    }
}

fn audit_one(state: &AppState, action: &str, actor: &str, via: &str, target: Option<&str>, result: &str, ip: &str) {
    audit::record(&state.data_dir, &audit::Event { action, actor, via, path: target, result, ip });
}

pub(crate) type Handler = Box<dyn FnOnce(&mut Tx, &Value, &HashMap<String, String>) -> Result<Out> + Send>;

struct Call {
    state: Arc<AppState>,
    peer: Peer,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
}

async fn run_call(c: Call, sp: Spec, f: Handler) -> Response {
    let ip = c.state.client_ip(&c.headers, c.peer.0);
    let (actor, via) = match admin_gate(&c.state, &c.headers, &ip).await {
        Ok(x) => x,
        Err(e) => return error_response(e),
    };
    let state = c.state.clone();
    let (a2, v2, ip2) = (actor.clone(), via.clone(), ip.clone());
    let target = sp.target.clone();
    let action = sp.action;
    let r = blocking(move || execute(&c, &sp, f, &a2, &v2, &ip2)).await;
    match r {
        Ok((out, replayed)) => {
            let status = StatusCode::from_u16(out.status).unwrap_or(StatusCode::OK);
            let mut resp = (status, Json(out.live)).into_response();
            if replayed {
                resp.headers_mut().insert("idempotent-replay", HeaderValue::from_static("true"));
            }
            resp
        }
        Err(e) => {
            audit_one(&state, action, &actor, &via, target.as_deref(), e.code(), &ip);
            error_response(e)
        }
    }
}

/// Where a call came from, for the idempotency fingerprint.
pub(crate) struct Meta {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
}

fn execute(c: &Call, sp: &Spec, f: Handler, actor: &str, via: &str, ip: &str) -> Result<(Out, bool)> {
    let query = parse_query(&c.uri)?;
    let body = parse_body(&c.method, &c.body)?;
    let key = if sp.mode == Mode::Read { None } else { idem_key(&c.headers)? };
    let base = base_url(&c.state.config(), &c.headers);
    let meta = Meta { method: c.method.as_str().to_string(), path: c.uri.path().to_string(), query: c.uri.query().map(str::to_string) };
    execute_core(&c.state, sp, f, actor, via, ip, &meta, body, &query, key, base)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_core(state: &AppState, sp: &Spec, f: Handler, actor: &str, via: &str, ip: &str, meta: &Meta, body: Value, query: &HashMap<String, String>, key: Option<String>, base: String) -> Result<(Out, bool)> {
    let now = now_secs();
    let dd = &state.data_dir;
    if sp.mode != Mode::Read {
        charge(dd, "write", actor, ADMIN_WRITES, now)?;
    }
    if sp.mode == Mode::Bulk {
        charge(dd, "bulk", actor, BULK_CALLS, now)?;
    }
    if sp.invite {
        charge(dd, "invite", actor, INVITE_CREATES, now)?;
    }
    let cfg_path = dd.join("vault.toml");
    let _lock = if sp.mode == Mode::Read { None } else { Some(Config::lock(&cfg_path)?) };
    let cfg = if sp.mode == Mode::Read { (*state.config()).clone() } else { Config::load(&cfg_path)? };
    let reserved = Registry::load(dd).map(|r| r.peers.iter().map(|p| p.alias.clone()).collect()).unwrap_or_default();
    let mut tx = Tx {
        dir: dd.clone(),
        base,
        invites: InviteStore::load(dd)?,
        cfg,
        now,
        actor: actor.to_string(),
        reserved,
        audits: Vec::new(),
        purge: Vec::new(),
        forget: Vec::new(),
    };
    let mut idem = IdempotencyStore::default();
    let request = json!({ "actor": actor, "method": meta.method, "path": meta.path, "query": meta.query, "body": body });
    let key = key.map(|k| format!("{actor}:{k}"));
    if let Some(k) = &key {
        idem = IdempotencyStore::load(dd);
        match idem.check(k, &request, now) {
            Replay::Stored(v) => {
                let status = v["status"].as_u64().unwrap_or(200) as u16;
                return Ok((Out::plain(status, v["body"].clone()), true));
            }
            Replay::Mismatch => {
                return Err(VaultError::conflict("this Idempotency-Key was already used for a different request")
                    .with_details(json!({ "reason": "idempotency_mismatch" })));
            }
            Replay::Fresh => {}
        }
    }
    let out = f(&mut tx, &body, query)?;
    if sp.mode != Mode::Read {
        tx.invites.prune(now);
        // Invites first: an orphan invite (user save failed) cannot be redeemed; the reverse
        // would leave a user nobody can invite.
        tx.invites.save(dd)?;
        // Access state of a deleted user goes first: if this fails nothing else is saved and the
        // delete can be retried; a failure after the config save would let a re-created user
        // inherit the old delegations.
        for u in &tx.forget {
            crate::access::forget_user(dd, u, now)?;
        }
        tx.cfg.save(&cfg_path)?;
        for u in &tx.purge {
            ua::purge_sessions(dd, u);
        }
        for (action, target) in &tx.audits {
            audit_one(state, action, actor, via, Some(target), "ok", ip);
        }
        if let Some(k) = &key {
            idem.put(k, &request, json!({ "status": out.status, "body": out.stored }), now);
            if let Err(e) = idem.save(dd) {
                eprintln!("vault: admin idempotency store not saved: {}", e.message);
            }
        }
    }
    Ok((out, false))
}

macro_rules! handler {
    ($state:expr, $peer:expr, $headers:expr, $uri:expr, $method:expr, $body:expr, $spec:expr, $f:expr) => {
        run_call(Call { state: $state, peer: $peer, headers: $headers, uri: $uri, method: $method, body: $body }, $spec, Box::new($f)).await
    };
}

// ---- JSON shapes (never a hash, token or secret) -----------------------------------------------

fn role_word(r: Role) -> &'static str {
    if r == Role::Admin { "admin" } else { "user" }
}

fn status_word(s: UserStatus) -> &'static str {
    if s == UserStatus::Active { "active" } else { "disabled" }
}

fn kind_word(k: InviteKind) -> &'static str {
    match k {
        InviteKind::SetPassword => "set-password",
        InviteKind::ResetPassword => "reset-password",
        InviteKind::NewUser => "new-user",
    }
}

fn grants_json(u: &User) -> Value {
    Value::Array(
        u.grants
            .iter()
            .map(|g| json!({ "folder": g.folder, "access": ua::access_word(g.access), "delegate": u.delegate.contains(&g.folder) }))
            .collect(),
    )
}

fn invite_json(i: &Invite, now: u64) -> Value {
    json!({
        "id": i.id, "user": i.user, "kind": kind_word(i.kind),
        "created_by": i.created_by, "created_at": i.created_at, "expires_at": i.expires_at,
        "used_at": i.used_at, "revoked_at": i.revoked_at, "state": i.state(now).as_str(),
    })
}

fn token_json(t: &ua::TokenInfo) -> Value {
    json!({
        "label": t.label, "user": t.user, "expires_at": t.expires_at, "created_at": t.created_at,
        "answer_access": t.answer_access,
        "grants": t.grants.iter().map(|g| json!({ "folder": g.folder, "access": ua::access_word(g.access) })).collect::<Vec<_>>(),
    })
}

fn summary_json(s: &ua::UserSummary) -> Value {
    json!({
        "name": s.name, "role": role_word(s.role), "status": status_word(s.status), "display_name": s.display_name,
        "has_password": s.has_password, "grants": s.grants, "tokens": s.tokens, "open_invites": s.open_invites,
        "created_at": s.created_at, "quota_mb": s.quota_mb,
    })
}

fn no_user(name: &str) -> VaultError {
    VaultError::not_found(format!("no user '{name}'"))
}

fn user_detail(tx: &Tx, name: &str) -> Result<Value> {
    let u = tx.cfg.user(name).ok_or_else(|| no_user(name))?;
    let all = ua::list_users(&tx.cfg, &tx.invites, tx.now);
    let s = all.iter().find(|s| s.name == name).ok_or_else(|| no_user(name))?;
    let mut v = summary_json(s);
    v["created_by"] = json!(u.created_by);
    v["grants"] = grants_json(u);
    v["tokens"] = Value::Array(ua::list_tokens(&tx.cfg, Some(name)).iter().map(token_json).collect());
    v["invites"] = Value::Array(tx.invites.list(Some(name)).into_iter().map(|i| invite_json(i, tx.now)).collect());
    Ok(v)
}

/// An invite for the caller: the link once. The stored copy has no link.
fn invite_out(tx: &Tx, status: u16, issued: &invites::IssuedInvite, extra: Value) -> Out {
    let mut stored = json!({
        "id": issued.id, "user": issued.user, "kind": kind_word(issued.kind), "expires_at": issued.expires_at,
        "link": null, "secret_already_shown": true,
    });
    let mut live = stored.clone();
    live["link"] = json!(tx.link(&issued.token));
    live["secret_already_shown"] = json!(false);
    if let (Some(e), Some(s), Some(l)) = (extra.as_object(), stored.as_object_mut(), live.as_object_mut()) {
        for (k, v) in e {
            s.insert(k.clone(), v.clone());
            l.insert(k.clone(), v.clone());
        }
    }
    Out { status, live, stored }
}

// ---- body readers ------------------------------------------------------------------------------

fn need_str<'a>(b: &'a Value, k: &str) -> Result<&'a str> {
    match b.get(k) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(VaultError::bad_request(format!("field '{k}' (string) is required"))),
    }
}

fn opt_str<'a>(b: &'a Value, k: &str) -> Result<Option<&'a str>> {
    match b.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => Err(VaultError::bad_request(format!("field '{k}' must be a string"))),
    }
}

fn opt_u64(b: &Value, k: &str) -> Result<Option<u64>> {
    match b.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| VaultError::bad_request(format!("field '{k}' must be a whole number"))),
    }
}

fn opt_bool(b: &Value, k: &str, default: bool) -> Result<bool> {
    match b.get(k) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(x)) => Ok(*x),
        _ => Err(VaultError::bad_request(format!("field '{k}' must be true or false"))),
    }
}

fn known_keys(b: &Value, allowed: &[&str]) -> Result<()> {
    if let Some(o) = b.as_object() {
        if let Some(k) = o.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(VaultError::bad_request(format!("unknown field '{k}'")));
        }
    }
    Ok(())
}

fn grant_specs(b: &Value) -> Result<Vec<GrantSpec>> {
    let Some(v) = b.get("grants").filter(|v| !v.is_null()) else { return Ok(Vec::new()) };
    let arr = v.as_array().ok_or_else(|| VaultError::bad_request("field 'grants' must be a list"))?;
    arr.iter()
        .map(|g| Ok(GrantSpec { folder: need_str(g, "folder")?.to_string(), access: ua::parse_access(need_str(g, "access")?)?, delegate: opt_bool(g, "delegate", false)? }))
        .collect()
}

fn route_name(name: &str) -> Result<()> {
    if matches!(name, "bulk" | "audit") {
        return Err(VaultError::bad_request(format!("'{name}' is a route name and cannot be a user name")));
    }
    Ok(())
}

fn new_user_from(b: &Value) -> Result<NewUser> {
    let name = need_str(b, "name")?;
    route_name(name)?;
    let mut u = NewUser::new(name);
    if let Some(r) = opt_str(b, "role")? {
        u.role = ua::parse_role(r)?;
    }
    u.display_name = opt_str(b, "display_name")?.map(str::to_string);
    u.quota_mb = opt_u64(b, "quota_mb")?;
    u.home_folder = opt_bool(b, "home_folder", true)?;
    u.grants = grant_specs(b)?;
    Ok(u)
}

fn ctx_of(tx: &Tx, confirm_root: bool) -> CreateCtx {
    CreateCtx { actor: Some(tx.actor.clone()), now: tx.now, reserved_names: tx.reserved.clone(), confirm_root }
}

/// A value from the query string, else from the body.
fn qstr<'a>(q: &'a HashMap<String, String>, body: &'a Value, k: &str) -> Option<&'a str> {
    q.get(k).map(String::as_str).or_else(|| body.get(k).and_then(Value::as_str))
}

// ---- handlers: users ---------------------------------------------------------------------------

pub(crate) fn h_users_list(tx: &mut Tx, _b: &Value, q: &HashMap<String, String>) -> Result<Out> {
    let rows: Vec<Value> = ua::list_users(&tx.cfg, &tx.invites, tx.now)
        .iter()
        .filter(|s| q.get("status").is_none_or(|w| w == status_word(s.status)))
        .filter(|s| q.get("role").is_none_or(|w| w == role_word(s.role)))
        .map(summary_json)
        .collect();
    Ok(Out::plain(200, json!({ "users": rows })))
}

async fn users_list(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    handler!(state, peer, headers, uri, method, body, spec("user.list", Mode::Read, None), |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_users_list(tx, b, q))
}

pub(crate) fn h_users_create(tx: &mut Tx, b: &Value, _q: &HashMap<String, String>) -> Result<Out> {
    known_keys(b, &["name", "role", "display_name", "grants", "quota_mb", "invite_ttl_hours", "home_folder", "confirm_root"])?;
    let nu = new_user_from(b)?;
    let ttl = opt_u64(b, "invite_ttl_hours")?;
    let ctx = ctx_of(tx, opt_bool(b, "confirm_root", false)?);
    ua::create_user(&mut tx.cfg, &nu, &ctx)?;
    let issued = invites::create(&mut tx.invites, &tx.cfg, &nu.name, InviteKind::SetPassword, Some(&tx.actor), ttl, tx.now)?;
    tx.audit("user.create", &nu.name);
    tx.audit("invite.new", &nu.name);
    let user = user_detail(tx, &nu.name)?;
    Ok(invite_out(tx, 201, &issued, json!({})).with_user(user))
}

async fn users_create(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let mut sp = spec("user.create", Mode::Write, None);
    sp.invite = true;
    handler!(state, peer, headers, uri, method, body, sp, |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_users_create(tx, b, q))
}

/// One line of text for the bulk parser from a user object.
fn bulk_line(u: &Value) -> Result<String> {
    known_keys(u, &["name", "role", "display_name", "grants", "quota_mb", "home_folder"])?;
    let name = need_str(u, "name")?;
    if name.chars().any(|c| c.is_whitespace() || c == '"' || c == '=') {
        return Err(VaultError::bad_request(format!("user name '{name}' has characters a bulk line cannot carry")));
    }
    let mut line = name.to_string();
    if let Some(r) = opt_str(u, "role")? {
        if r.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '=') {
            return Err(VaultError::bad_request("role has characters a bulk line cannot carry"));
        }
        line += &format!(" role={r}");
    }
    if let Some(d) = opt_str(u, "display_name")? {
        if d.contains('"') {
            return Err(VaultError::bad_request("display_name may not contain a double quote in a bulk call"));
        }
        // A newline would start a second bulk line (a second user or role) (review L1).
        if d.chars().any(char::is_control) {
            return Err(VaultError::bad_request("display_name may not contain control characters or line breaks"));
        }
        line += &format!(" display=\"{d}\"");
    }
    if let Some(q) = opt_u64(u, "quota_mb")? {
        line += &format!(" quota={q}");
    }
    if !opt_bool(u, "home_folder", true)? {
        line += " home=no";
    }
    for g in grant_specs(u)? {
        if g.folder.chars().any(|c| c.is_whitespace() || c == '"') {
            return Err(VaultError::bad_request("a bulk grant folder may not contain spaces or quotes"));
        }
        line += &format!(" grant={}:{}{}", g.folder, ua::access_word(g.access), if g.delegate { ":delegate" } else { "" });
    }
    Ok(line)
}

pub(crate) fn h_users_bulk(tx: &mut Tx, b: &Value, _q: &HashMap<String, String>) -> Result<Out> {
    known_keys(b, &["lines", "users", "dry_run", "invite_ttl_hours", "confirm_root"])?;
    let text = match (b.get("lines"), b.get("users")) {
        (Some(_), Some(_)) => return Err(VaultError::bad_request("send either 'lines' or 'users', not both")),
        (Some(Value::String(s)), None) => s.clone(),
        (Some(Value::Array(a)), None) => a
            .iter()
            .map(|l| l.as_str().map(str::to_string).ok_or_else(|| VaultError::bad_request("'lines' must be strings")))
            .collect::<Result<Vec<_>>>()?
            .join("\n"),
        (None, Some(Value::Array(a))) => a.iter().map(bulk_line).collect::<Result<Vec<_>>>()?.join("\n"),
        _ => return Err(VaultError::bad_request("'lines' (text or list of lines) or 'users' (list of objects) is required")),
    };
    let planned: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    for l in &planned {
        route_name(l.split_whitespace().next().unwrap_or(""))?;
    }
    let dry = opt_bool(b, "dry_run", false)?;
    let ttl = opt_u64(b, "invite_ttl_hours")?;
    if !dry {
        // A real run draws on the daily invite budget, one per user.
        for _ in 0..planned.len() {
            charge(&tx.dir, "invite", &tx.actor, INVITE_CREATES, tx.now)?;
        }
    }
    let ctx = ctx_of(tx, opt_bool(b, "confirm_root", false)?);
    let rep = ua::bulk_create(&mut tx.cfg, &mut tx.invites, &text, &ctx, dry, ttl)?;
    let base = tx.base.clone();
    let make = |live: bool| {
        let lines: Vec<Value> = rep
            .lines
            .iter()
            .map(|r| {
                let inv = r.invite.as_ref();
                json!({
                    "line": r.line_no, "name": r.name, "ok": r.ok(), "error": r.error,
                    "invite_id": inv.map(|i| i.id.clone()), "expires_at": inv.map(|i| i.expires_at),
                    "link": if live { inv.map(|i| format!("{base}/invite/{}", i.token)) } else { None },
                    "secret_already_shown": inv.is_some() && !live,
                })
            })
            .collect();
        json!({ "dry_run": rep.dry_run, "committed": rep.committed, "all_ok": rep.all_ok(), "lines": lines })
    };
    if !dry && !rep.all_ok() {
        return Err(VaultError::bad_request("bulk rejected: some lines are invalid, nothing was created").with_details(make(false)));
    }
    let (live, stored) = (make(true), make(false));
    if rep.committed {
        tx.audit("user.bulk", &format!("{} users", rep.lines.len()));
        for r in &rep.lines {
            if let Some(n) = &r.name {
                tx.audit("user.create", n);
            }
        }
    }
    Ok(Out { status: 200, live, stored })
}

async fn users_bulk(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    handler!(state, peer, headers, uri, method, body, spec("user.bulk", Mode::Bulk, None), |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_users_bulk(tx, b, q))
}

pub(crate) fn h_user_get(tx: &mut Tx, _b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    Ok(Out::plain(200, user_detail(tx, &n)?))
}

async fn user_get(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("user.get", Mode::Read, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_user_get(tx, b, q, &n))
}

pub(crate) fn h_user_patch(tx: &mut Tx, b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    known_keys(b, &["role", "status", "display_name", "quota_mb"])?;
    if b.as_object().is_none_or(|o| o.is_empty()) {
        return Err(VaultError::bad_request("nothing to change: send role, status, display_name or quota_mb"));
    }
    let before = tx.cfg.user(&n).ok_or_else(|| no_user(&n))?.clone();
    if let Some(r) = opt_str(b, "role")? {
        let role = ua::parse_role(r)?;
        if role != before.role {
            ua::set_role(&mut tx.cfg, &n, role)?;
            tx.audit("user.role", &n);
        }
    }
    if b.get("display_name").is_some() {
        ua::set_display_name(&mut tx.cfg, &n, opt_str(b, "display_name")?)?;
        tx.audit("user.update", &n);
    }
    if b.get("quota_mb").is_some() {
        ua::set_quota(&mut tx.cfg, &n, opt_u64(b, "quota_mb")?)?;
        tx.audit("user.update", &n);
    }
    if let Some(s) = opt_str(b, "status")? {
        match s {
            "disabled" if before.is_active() => {
                ua::disable_user(&mut tx.cfg, &n)?;
                tx.purge.push(n.to_string());
                tx.audit("user.disable", &n);
            }
            "active" if !before.is_active() => {
                ua::enable_user(&mut tx.cfg, &n)?;
                tx.audit("user.enable", &n);
            }
            "disabled" | "active" => {}
            other => return Err(VaultError::bad_request(format!("status must be 'active' or 'disabled', not '{other}'"))),
        }
    }
    Ok(Out::plain(200, user_detail(tx, &n)?))
}

async fn user_patch(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("user.update", Mode::Write, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_user_patch(tx, b, q, &n))
}

pub(crate) fn h_user_delete(tx: &mut Tx, b: &Value, q: &HashMap<String, String>, n: &str) -> Result<Out> {
    let confirm = qstr(q, b, "confirm_name").unwrap_or("").to_string();
    let r = ua::delete_user(&mut tx.cfg, &mut tx.invites, &n, &confirm)?;
    tx.purge.push(n.to_string());
    tx.forget.push(n.to_string());
    tx.audit("user.delete", &n);
    Ok(Out::plain(200, json!({ "deleted": n, "tokens_removed": r.tokens_removed, "invites_removed": r.invites_removed })))
}

async fn user_delete(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("user.delete", Mode::Write, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_user_delete(tx, b, q, &n))
}

// ---- handlers: grants ----------------------------------------------------------------------------

pub(crate) fn h_grants_list(tx: &mut Tx, _b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    let u = tx.cfg.user(&n).ok_or_else(|| no_user(&n))?;
    Ok(Out::plain(200, json!({ "user": n, "grants": grants_json(u) })))
}

async fn grants_list(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("grant.list", Mode::Read, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_grants_list(tx, b, q, &n))
}

pub(crate) fn h_grants_set(tx: &mut Tx, b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    known_keys(b, &["folder", "access", "delegate", "confirm_root"])?;
    let access = ua::parse_access(need_str(b, "access")?)?;
    ua::set_grant(&mut tx.cfg, &n, need_str(b, "folder")?, access, opt_bool(b, "delegate", false)?, opt_bool(b, "confirm_root", false)?)?;
    tx.audit("grant.add", &n);
    let u = tx.cfg.user(&n).ok_or_else(|| no_user(&n))?;
    Ok(Out::plain(200, json!({ "user": n, "grants": grants_json(u) })))
}

async fn grants_set(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("grant.add", Mode::Write, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_grants_set(tx, b, q, &n))
}

pub(crate) fn h_grants_rm(tx: &mut Tx, b: &Value, q: &HashMap<String, String>, n: &str) -> Result<Out> {
    let folder = qstr(q, b, "folder").ok_or_else(|| VaultError::bad_request("query parameter 'folder' is required (empty for the whole tree)"))?.to_string();
    ua::remove_grant(&mut tx.cfg, &n, &folder)?;
    tx.audit("grant.rm", &n);
    let u = tx.cfg.user(&n).ok_or_else(|| no_user(&n))?;
    Ok(Out::plain(200, json!({ "user": n, "grants": grants_json(u) })))
}

async fn grants_rm(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("grant.rm", Mode::Write, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_grants_rm(tx, b, q, &n))
}

// ---- handlers: invites ---------------------------------------------------------------------------

pub(crate) fn h_invites_list(tx: &mut Tx, _b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    tx.cfg.user(&n).ok_or_else(|| no_user(&n))?;
    Ok(Out::plain(200, json!({ "user": n, "invites": tx.invites.list(Some(&n)).into_iter().map(|i| invite_json(i, tx.now)).collect::<Vec<_>>() })))
}

async fn invites_list(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("invite.list", Mode::Read, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_invites_list(tx, b, q, &n))
}

pub(crate) fn h_invites_new(tx: &mut Tx, b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    known_keys(b, &["kind", "ttl_hours", "revoke_tokens"])?;
    let u = tx.cfg.user(&n).ok_or_else(|| no_user(&n))?;
    let kind = match opt_str(b, "kind")? {
        None if u.password_hash.is_some() => InviteKind::ResetPassword,
        None | Some("set-password") => InviteKind::SetPassword,
        Some("reset-password") => InviteKind::ResetPassword,
        Some(o) => return Err(VaultError::bad_request(format!("kind must be 'set-password' or 'reset-password', not '{o}'"))),
    };
    let revoke = opt_bool(b, "revoke_tokens", false)?;
    if revoke && kind != InviteKind::ResetPassword {
        return Err(VaultError::bad_request("revoke_tokens only applies to a reset-password invite"));
    }
    let issued = invites::create(&mut tx.invites, &tx.cfg, &n, kind, Some(&tx.actor), opt_u64(b, "ttl_hours")?, tx.now)?;
    tx.audit("invite.new", &n);
    let mut revoked = 0;
    if revoke {
        revoked = ua::revoke_user_tokens(&mut tx.cfg, &n);
        tx.audit("token.revoke", &n);
    }
    Ok(invite_out(tx, 201, &issued, json!({ "tokens_revoked": revoked })))
}

async fn invites_new(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    let mut sp = spec("invite.new", Mode::Write, Some(&name));
    sp.invite = true;
    handler!(state, peer, headers, uri, method, body, sp, move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_invites_new(tx, b, q, &n))
}

pub(crate) fn h_invite_revoke(tx: &mut Tx, _b: &Value, _q: &HashMap<String, String>, id: &str) -> Result<Out> {
    let user = tx.invites.invites.iter().find(|i| i.id == id).map(|i| i.user.clone());
    invites::revoke(&mut tx.invites, &id, tx.now)?;
    tx.audit("invite.revoke", user.as_deref().unwrap_or("-"));
    let inv = tx.invites.invites.iter().find(|i| i.id == id).map(|i| invite_json(i, tx.now));
    Ok(Out::plain(200, json!({ "invite": inv })))
}

async fn invite_revoke(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let target = InviteStore::load(&state.data_dir).ok().and_then(|s| s.invites.iter().find(|i| i.id == id).map(|i| i.user.clone()));
    handler!(state, peer, headers, uri, method, body, spec("invite.revoke", Mode::Write, target.as_deref()), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_invite_revoke(tx, b, q, &id))
}

// ---- handlers: tokens ----------------------------------------------------------------------------

pub(crate) fn h_tokens_list(tx: &mut Tx, _b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    tx.cfg.user(&n).ok_or_else(|| no_user(&n))?;
    Ok(Out::plain(200, json!({ "user": n, "tokens": ua::list_tokens(&tx.cfg, Some(&n)).iter().map(token_json).collect::<Vec<_>>() })))
}

async fn tokens_list(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("token.list", Mode::Read, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_tokens_list(tx, b, q, &n))
}

pub(crate) fn h_tokens_new(tx: &mut Tx, b: &Value, _q: &HashMap<String, String>, n: &str) -> Result<Out> {
    known_keys(b, &["label", "grants", "expires_at", "expires_in_days", "answer_access"])?;
    let label = need_str(b, "label")?;
    if label.is_empty() || label.len() > 64 || !label.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err(VaultError::bad_request("label must be 1 to 64 characters of letters, digits and - _ ."));
    }
    let user = tx.cfg.user(&n).ok_or_else(|| no_user(&n))?;
    let grants: Vec<Grant> = if b.get("grants").is_some_and(|g| !g.is_null()) {
        let mut v = Vec::new();
        for g in grant_specs(b)? {
            v.push(Grant { folder: paths::grant_folder(&g.folder)?, access: g.access });
        }
        v
    } else {
        // Default grants: the user's own, minus any private home when someone else issues it.
        let mut g = user.grants.clone();
        if !tx.actor.eq_ignore_ascii_case(n) {
            g.retain(|x| crate::config::home_owner(&tx.cfg, &x.folder).is_none());
        }
        g
    };
    let expires = match (opt_u64(b, "expires_at")?, opt_u64(b, "expires_in_days")?) {
        (Some(_), Some(_)) => return Err(VaultError::bad_request("send expires_at or expires_in_days, not both")),
        (Some(e), None) if e > tx.now => Some(e),
        (Some(_), None) => return Err(VaultError::bad_request("expires_at is in the past")),
        (None, Some(d)) if (1..=3650).contains(&d) => Some(tx.now + d * 86_400),
        (None, Some(_)) => return Err(VaultError::bad_request("expires_in_days must be 1 to 3650")),
        (None, None) => None,
    };
    let answer = opt_bool(b, "answer_access", false)?;
    let token = { let actor = tx.actor.clone(); ua::issue_token_by(&mut tx.cfg, Some(&actor), &n, label, grants, expires, answer, tx.now)? };
    tx.audit("token.new", &n);
    let info = ua::list_tokens(&tx.cfg, Some(&n)).into_iter().find(|t| t.label == label).map(|t| token_json(&t)).unwrap_or(Value::Null);
    let mut stored = info.clone();
    stored["token"] = Value::Null;
    stored["secret_already_shown"] = json!(true);
    let mut live = info;
    live["token"] = json!(token);
    live["secret_already_shown"] = json!(false);
    Ok(Out { status: 201, live, stored })
}

async fn tokens_new(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let n = name.clone();
    handler!(state, peer, headers, uri, method, body, spec("token.new", Mode::Write, Some(&name)), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_tokens_new(tx, b, q, &n))
}

pub(crate) fn h_token_revoke(tx: &mut Tx, _b: &Value, _q: &HashMap<String, String>, label: &str) -> Result<Out> {
    let user = ua::revoke_token(&mut tx.cfg, &label)?;
    tx.audit("token.revoke", &user);
    Ok(Out::plain(200, json!({ "revoked": label, "user": user })))
}

async fn token_revoke(State(state): State<Arc<AppState>>, AxPath(label): AxPath<String>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let target = state.config().tokens.iter().find(|t| t.label == label).map(|t| t.user.clone());
    handler!(state, peer, headers, uri, method, body, spec("token.revoke", Mode::Write, target.as_deref()), move |tx: &mut Tx, b: &Value, q: &HashMap<String, String>| h_token_revoke(tx, b, q, &label))
}

// ---- audit view ----------------------------------------------------------------------------------

const AUDIT_PREFIXES: &[&str] = &["user.", "invite.", "grant.", "token.", "login", "access."];

pub(crate) fn h_audit_view(dd: &Path, q: &HashMap<String, String>) -> Result<Out> {
    let limit = match q.get("limit") {
        None => 100,
        Some(l) => l.parse::<usize>().ok().filter(|n| (1..=500).contains(n)).ok_or_else(|| VaultError::bad_request("limit must be 1 to 500"))?,
    };
    let since = match q.get("since") {
        None => None,
        Some(s) => Some(match s.parse::<u64>() {
            Ok(n) => util::rfc3339(n),
            Err(_) if s.len() >= 10 && s.chars().all(|c| c.is_ascii_digit() || "-:TZ.".contains(c)) => s.clone(),
            Err(_) => return Err(VaultError::bad_request("since must be unix seconds or an RFC 3339 time")),
        }),
    };
    let mut rows: Vec<Value> = Vec::new();
    // audit.log is the newest file; .1 to .5 are older. Newest line first.
    let files: Vec<String> = std::iter::once("audit.log".to_string()).chain((1..=audit::KEEP_FILES).map(|i| format!("audit.log.{i}"))).collect();
    'files: for f in files {
        let Ok(text) = std::fs::read_to_string(dd.join(&f)) else { continue };
        for line in text.lines().rev() {
            let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
            let action = v["action"].as_str().unwrap_or("");
            if !AUDIT_PREFIXES.iter().any(|p| action.starts_with(p)) {
                continue;
            }
            if q.get("actor").is_some_and(|a| v["actor"].as_str() != Some(a)) || q.get("action").is_some_and(|a| a != action) {
                continue;
            }
            if since.as_deref().is_some_and(|s| v["ts"].as_str().unwrap_or("") < s) {
                break;
            }
            rows.push(v);
            if rows.len() >= limit {
                break 'files;
            }
        }
    }
    Ok(Out::plain(200, json!({ "events": rows })))
}

async fn audit_view(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, uri: Uri, method: Method, body: Bytes) -> Response {
    let dd = state.data_dir.clone();
    handler!(state, peer, headers, uri, method, body, spec("user.audit", Mode::Read, None), move |_tx: &mut Tx, _b: &Value, q: &HashMap<String, String>| h_audit_view(&dd, q))
}

// ---- public invite page --------------------------------------------------------------------------

fn gone() -> Response {
    view::respond(
        StatusCode::GONE,
        view::text_page(
            "This link does not work",
            "This invite link is not valid. It may have been used, may have expired or may have been withdrawn. Ask the person who sent it for a new one.",
        ),
        &[],
    )
}

fn too_many(retry: u64) -> Response {
    let mut r = view::respond(StatusCode::TOO_MANY_REQUESTS, view::text_page("Too many attempts", "Too many attempts. Try again later."), &[]);
    if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

/// Characters a link token may hold; anything else cannot be a real link.
fn token_shape_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= 128 && t.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// The id part of a token, for audit and keys (never the secret); `None` without a valid shape.
fn id_part(token: &str) -> Option<String> {
    let id = token.split('.').next().unwrap_or("");
    (id.starts_with("inv_") && id.len() <= 24 && id.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))).then(|| id.to_string())
}

/// What an open, matching invite is for; `None` for every kind of bad link.
enum Peeked {
    /// Set or reset the password of this existing user.
    Existing(String),
    /// A name-less invite: the person picks a name and a password.
    NewUser,
}

fn peek(store: &InviteStore, cfg: &Config, token: &str, now: u64) -> Option<Peeked> {
    if !token_shape_ok(token) {
        return None;
    }
    let (id, secret) = token.split_once('.').unwrap_or(("", ""));
    let want = sha256_hex(secret.as_bytes());
    let mut hit = None;
    for i in &store.invites {
        let same = ct_eq(i.secret_sha256.as_bytes(), want.as_bytes()) & ct_eq(i.id.as_bytes(), id.as_bytes());
        if same && hit.is_none() {
            hit = Some(i);
        }
    }
    let inv = hit.filter(|i| i.state(now) == InviteState::Open)?;
    if inv.kind == InviteKind::NewUser {
        return Some(Peeked::NewUser);
    }
    let u = cfg.user(&inv.user).filter(|u| u.is_active())?;
    match (inv.kind, u.password_hash.is_some()) {
        (InviteKind::SetPassword, true) | (InviteKind::ResetPassword, false) => None,
        _ => Some(Peeked::Existing(u.name.clone())),
    }
}

fn csrf_token(headers: &HeaderMap, secure: bool) -> (String, Option<String>) {
    match cookie_value(headers, CSRF_COOKIE).filter(|v| !v.is_empty()) {
        Some(t) => (t, None),
        None => {
            let t = util::b64url(&util::random_bytes::<24>());
            let c = format!("{CSRF_COOKIE}={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}", if secure { "; Secure" } else { "" });
            (t, Some(c))
        }
    }
}

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"robots\" content=\"noindex\"><title>{} - Vault</title><link rel=\"stylesheet\" href=\"/static/vault.css\"></head>\
<body><header class=\"top\"><span class=\"brand\">Vault</span></header><main>{body}</main></body></html>\n",
        view::esc(title)
    )
}

/// `who`: the account and host for an existing user. `name`: `Some` makes it the name-less
/// new-user form (a Name field, pre-filled with `name` after a refusal).
fn form_html(who: Option<(&str, &str)>, csrf: &str, error: Option<&str>, min_len: u64, name: Option<&str>) -> String {
    let intro = match who {
        Some((user, host)) => format!("<p>Set the password for <strong>{}</strong> on {}.</p>", view::esc(user), view::esc(host)),
        None => String::new(),
    };
    let err = error.map(|e| format!("<p class=\"error\" role=\"alert\">{}</p>", view::esc(e))).unwrap_or_default();
    let (title, name_field, button) = match name {
        Some(n) => (
            "Create your account",
            format!(
                "<label>Choose your name (letters, digits, - _ .) <input name=\"name\" value=\"{}\" maxlength=\"64\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required autofocus></label>",
                view::esc(n)
            ),
            "Create account",
        ),
        None => ("Set your password", String::new(), "Set password"),
    };
    let intro = if name.is_some() { "<p>You were invited to this server. Choose the name you sign in with and a password.</p>".to_string() } else { intro };
    shell(
        title,
        &format!(
            "<h1>{title}</h1>{intro}{err}<form class=\"login\" method=\"post\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">{name_field}\
<label>{pwlabel} (at least {min_len} characters) <input name=\"password\" type=\"password\" autocomplete=\"new-password\" required{pwfocus}></label>\
<label>Repeat the password <input name=\"password_confirm\" type=\"password\" autocomplete=\"new-password\" required></label>\
<button type=\"submit\">{button}</button></form>",
            csrf = view::esc(csrf),
            pwlabel = if name.is_some() { "Password" } else { "New password" },
            pwfocus = if name.is_some() { "" } else { " autofocus" },
        ),
    )
}

fn host_of(cfg: &Config, headers: &HeaderMap) -> String {
    cfg.peer_host
        .clone()
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(|h| h.chars().take(100).collect()))
        .unwrap_or_else(|| "this server".to_string())
}

/// True when `token` names a name-less invite (the caller still redeems and checks everything).
fn invite_is_new_user(store: &InviteStore, token: &str) -> bool {
    let id = token.split('.').next().unwrap_or("");
    store.invites.iter().any(|i| i.id == id && i.kind == InviteKind::NewUser)
}

fn invite_audit(state: &AppState, actor: &str, token: &str, result: &str, ip: &str) {
    let id = id_part(token);
    audit_one(state, "invite.use", actor, "invite", id.as_deref(), result, ip);
}

/// `GET /invite/{token}`: the set-password form for a valid link, else the one 410 page.
pub async fn invite_get(State(state): State<Arc<AppState>>, AxPath(token): AxPath<String>, peer: Peer, headers: HeaderMap) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (st, t) = (state.clone(), token.clone());
    let found = blocking(move || {
        let store = InviteStore::load(&st.data_dir)?;
        Ok(peek(&store, &st.config(), &t, now_secs()))
    })
    .await
    .unwrap_or(None);
    let cfg = state.config();
    match found {
        Some(p) => {
            let (csrf, cookie) = csrf_token(&headers, cfg.public_https || util::is_https(&headers));
            let extra: Vec<(&str, String)> = cookie.map(|c| vec![("set-cookie", c)]).unwrap_or_default();
            let page = match &p {
                Peeked::Existing(user) => form_html(Some((user, &host_of(&cfg, &headers))), &csrf, None, cfg.user_settings.min_password_len, None),
                Peeked::NewUser => form_html(None, &csrf, None, cfg.user_settings.min_password_len, Some("")),
            };
            view::respond(StatusCode::OK, page, &extra)
        }
        None => {
            state.web_gate.failed(&ip);
            invite_audit(&state, "-", &token, "invalid", &ip);
            gone()
        }
    }
}

#[derive(Deserialize, Default)]
struct RedeemForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    password_confirm: String,
    /// Present only on the new-user form.
    #[serde(default)]
    name: Option<String>,
}

/// `POST /invite/{token}`: set the password. Order: per-address limit, form and CSRF, per-invite
/// tries, form rules (independent of the token, so no oracle), argon2 under a worker permit, then
/// the redeem under the config lock. Every bad link is the same 410.
pub async fn invite_post(State(state): State<Arc<AppState>>, AxPath(token): AxPath<String>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let now = now_secs();
    let dd = state.data_dir.clone();
    if let Err(e) = charge(&dd, "redeem-ip", &util::ip_bucket(&ip), REDEEM_PER_IP, now) {
        invite_audit(&state, "-", &token, "rate_limited", &ip);
        return too_many(e.retry_after().unwrap_or(60));
    }
    let form: RedeemForm = match serde_urlencoded::from_bytes(&body) {
        Ok(f) => f,
        Err(_) => return view::respond(StatusCode::BAD_REQUEST, view::text_page("Bad request", "The form could not be understood."), &[]),
    };
    if !auth::csrf_ok(&headers, &form.csrf) {
        invite_audit(&state, "-", &token, "csrf_failed", &ip);
        return view::respond(StatusCode::FORBIDDEN, view::text_page("Forbidden", "The form expired. Open the invite link again and retry."), &[]);
    }
    let key = id_part(&token).unwrap_or_else(|| "-".to_string());
    if let Some(w) = blocked(&dd, "redeem-id", &key, REDEEM_FORM_TRIES, now) {
        invite_audit(&state, "-", &token, "rate_limited", &ip);
        return too_many(w);
    }
    let cfg = state.config();
    let min = cfg.user_settings.min_password_len;
    let form_error = if form.password != form.password_confirm {
        Some("The two passwords are not the same.".to_string())
    } else if (form.password.chars().count() as u64) < min {
        Some(format!("The password must be at least {min} characters."))
    } else if form.password.len() > MAX_PASSWORD_LEN {
        Some(format!("The password must be at most {MAX_PASSWORD_LEN} bytes."))
    } else {
        None
    };
    if let Some(msg) = form_error {
        let _ = charge(&dd, "redeem-id", &key, REDEEM_FORM_TRIES, now);
        return view::respond(StatusCode::BAD_REQUEST, form_html(None, &form.csrf, Some(&msg), min, form.name.as_deref()), &[]);
    }
    let Ok(permit) = state.login_sem.clone().try_acquire_owned() else {
        return too_many(1);
    };
    let (st, t, pw, typed) = (state.clone(), token.clone(), form.password, form.name.clone());
    let out = blocking(move || {
        let _permit = permit;
        let path = st.data_dir.join("vault.toml");
        let _lock = Config::lock(&path)?;
        let mut cfg = Config::load(&path)?;
        let before = cfg.clone();
        let mut store = InviteStore::load(&st.data_dir)?;
        let at = now_secs();
        // The kind decides the path; both run under the one lock, so two redemptions of the same
        // invite (or of the same name) cannot both succeed.
        let new_user = invite_is_new_user(&store, &t);
        let user = if new_user {
            let reserved: Vec<String> = Registry::load(&st.data_dir).map(|r| r.peers.iter().map(|p| p.alias.clone()).collect()).unwrap_or_default();
            invites::redeem_new_user(&mut store, &mut cfg, &t, typed.as_deref().unwrap_or(""), &pw, &reserved, crate::admin_view::ROUTE_NAMES, at)?
        } else {
            invites::redeem(&mut store, &mut cfg, &t, &pw, at)?
        };
        // Two files cannot be written as one. Config first: if that save fails nothing changed
        // (no user, invite still open). If the invite save then fails, put the old config back so
        // the same state holds (no user, invite open). Only a second failure on top of the first
        // can leave the new account with a still-open link; it is logged.
        cfg.save(&path)?;
        if let Err(e) = store.save(&st.data_dir) {
            if let Err(e2) = before.save(&path) {
                eprintln!("vault: invite {user}: marking it used failed and the config rollback failed too: {}", e2.message);
            }
            return Err(e);
        }
        Ok((user, new_user))
    })
    .await;
    match out {
        Ok((user, new_user)) => {
            invite_audit(&state, &user, &token, "ok", &ip);
            if new_user {
                audit_one(&state, "user.create", &user, "invite", Some(&user), "ok", &ip);
                audit_one(&state, "invite.redeem", &user, "invite", Some(&user), "ok", &ip);
                return view::respond(
                    StatusCode::OK,
                    shell("Account created", "<h1>Account created</h1><p>Your account and password are saved. You can now <a href=\"/login\">log in</a>, then add an agent token from your account page.</p>"),
                    &[],
                );
            }
            view::respond(
                StatusCode::OK,
                shell("Password set", "<h1>Password set</h1><p>Your password is saved. You can now <a href=\"/login\">log in</a>.</p>"),
                &[],
            )
        }
        Err(e) if e.kind == Kind::Conflict => {
            // A refused name: always this one message; the invite stays open, and the try counts.
            let _ = charge(&dd, "redeem-id", &key, REDEEM_FORM_TRIES, now);
            invite_audit(&state, "-", &token, "name_unavailable", &ip);
            view::respond(StatusCode::CONFLICT, form_html(None, &form.csrf, Some(&e.message), min, Some(form.name.as_deref().unwrap_or(""))), &[])
        }
        Err(e) if e.kind == Kind::NotFound => {
            state.web_gate.failed(&ip);
            invite_audit(&state, "-", &token, "invalid", &ip);
            gone()
        }
        Err(e) if e.kind == Kind::BadRequest => view::respond(StatusCode::BAD_REQUEST, form_html(None, &form.csrf, Some(&e.message), min, form.name.as_deref()), &[]),
        Err(e) => {
            invite_audit(&state, "-", &token, e.code(), &ip);
            error_response(e)
        }
    }
}

// ---- MCP entry (admin tools in mcp.rs) -----------------------------------------------------------

/// Run one admin MCP tool for an admin-capable token (the caller checked that). The tools call the
/// same handlers as the JSON routes: same limits, `Config::lock`, audit lines and idempotency
/// (`idempotency_key` argument, stored 24 h without secrets).
pub(crate) fn mcp_call(state: &AppState, token: &crate::config::Token, tool: &str, args: &Value, ip: &str) -> Result<Value> {
    let actor = token.user.clone();
    let via = format!("token:{}", token.label);
    let mut body = match args {
        Value::Object(_) => args.clone(),
        Value::Null => json!({}),
        _ => return Err(VaultError::bad_request("arguments must be a JSON object")),
    };
    let obj = body.as_object_mut().expect("object");
    obj.remove("project");
    let key = match obj.remove("idempotency_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if (8..=128).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c)) => Some(s),
        _ => return Err(VaultError::bad_request("idempotency_key must be 8 to 128 characters of letters, digits and - _ . :")),
    };
    let take_name = |obj: &mut serde_json::Map<String, Value>| -> Result<String> {
        match obj.remove("name") {
            Some(Value::String(s)) if !s.is_empty() => Ok(s),
            _ => Err(VaultError::bad_request("field 'name' (string) is required")),
        }
    };
    let fingerprint = body.to_string();
    let query: HashMap<String, String> = body
        .as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| match v {
                    Value::String(s) => Some((k.clone(), s.clone())),
                    Value::Number(n) => Some((k.clone(), n.to_string())),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let dd = state.data_dir.clone();
    let obj = body.as_object_mut().expect("object");
    let (sp, f): (Spec, Handler) = match tool {
        "admin_list_users" => {
            if obj.contains_key("name") {
                let n = take_name(obj)?;
                (spec("user.get", Mode::Read, Some(&n)), Box::new(move |tx, b, q| h_user_get(tx, b, q, &n)))
            } else {
                (spec("user.list", Mode::Read, None), Box::new(|tx, b, q| h_users_list(tx, b, q)))
            }
        }
        "admin_create_users" => {
            obj.entry("dry_run").or_insert(json!(true));
            (spec("user.bulk", Mode::Bulk, None), Box::new(|tx, b, q| h_users_bulk(tx, b, q)))
        }
        "admin_update_user" | "admin_disable_user" | "admin_enable_user" => {
            let n = take_name(obj)?;
            match tool {
                "admin_disable_user" => obj.insert("status".into(), json!("disabled")),
                "admin_enable_user" => obj.insert("status".into(), json!("active")),
                _ => None,
            };
            (spec("user.update", Mode::Write, Some(&n)), Box::new(move |tx, b, q| h_user_patch(tx, b, q, &n)))
        }
        "admin_delete_user" => {
            let n = take_name(obj)?;
            (spec("user.delete", Mode::Write, Some(&n)), Box::new(move |tx, b, q| h_user_delete(tx, b, q, &n)))
        }
        "admin_set_grant" => {
            let n = take_name(obj)?;
            (spec("grant.add", Mode::Write, Some(&n)), Box::new(move |tx, b, q| h_grants_set(tx, b, q, &n)))
        }
        "admin_remove_grant" => {
            let n = take_name(obj)?;
            (spec("grant.rm", Mode::Write, Some(&n)), Box::new(move |tx, b, q| h_grants_rm(tx, b, q, &n)))
        }
        "admin_new_invite" => {
            let n = take_name(obj)?;
            let mut sp = spec("invite.new", Mode::Write, Some(&n));
            sp.invite = true;
            (sp, Box::new(move |tx, b, q| h_invites_new(tx, b, q, &n)))
        }
        "admin_revoke_invite" => {
            let id = match obj.remove("id") {
                Some(Value::String(s)) if !s.is_empty() => s,
                _ => return Err(VaultError::bad_request("field 'id' (string) is required")),
            };
            let target = InviteStore::load(&dd).ok().and_then(|s| s.invites.iter().find(|i| i.id == id).map(|i| i.user.clone()));
            (spec("invite.revoke", Mode::Write, target.as_deref()), Box::new(move |tx, b, q| h_invite_revoke(tx, b, q, &id)))
        }
        "admin_list_tokens" => {
            if obj.contains_key("name") {
                let n = take_name(obj)?;
                (spec("token.list", Mode::Read, Some(&n)), Box::new(move |tx, b, q| h_tokens_list(tx, b, q, &n)))
            } else {
                (
                    spec("token.list", Mode::Read, None),
                    Box::new(|tx, _b, _q| Ok(Out::plain(200, json!({ "tokens": ua::list_tokens(&tx.cfg, None).iter().map(token_json).collect::<Vec<_>>() })))),
                )
            }
        }
        "admin_new_token" => {
            let n = take_name(obj)?;
            (spec("token.new", Mode::Write, Some(&n)), Box::new(move |tx, b, q| h_tokens_new(tx, b, q, &n)))
        }
        "admin_revoke_token" => {
            let label = match obj.remove("label") {
                Some(Value::String(s)) if !s.is_empty() => s,
                _ => return Err(VaultError::bad_request("field 'label' (string) is required")),
            };
            let target = state.config().tokens.iter().find(|t| t.label == label).map(|t| t.user.clone());
            (spec("token.revoke", Mode::Write, target.as_deref()), Box::new(move |tx, b, q| h_token_revoke(tx, b, q, &label)))
        }
        "admin_user_audit" => (spec("user.audit", Mode::Read, None), Box::new(move |_tx, _b, q| h_audit_view(&dd, q))),
        other => return Err(VaultError::bad_request(format!("unknown admin tool '{other}'"))),
    };
    let (body, query) = if sp.mode == Mode::Read { (json!({}), query) } else { (body, HashMap::new()) };
    let key = if sp.mode == Mode::Read { None } else { key };
    let base = state.config().peer_host.as_ref().map(|h| format!("https://{h}")).unwrap_or_default();
    let meta = Meta { method: "MCP".to_string(), path: tool.to_string(), query: Some(fingerprint) };
    match execute_core(state, &sp, f, &actor, &via, ip, &meta, body, &query, key, base) {
        Ok((out, replayed)) => {
            let mut v = out.live;
            if replayed {
                v["idempotent_replay"] = json!(true);
            }
            Ok(v)
        }
        Err(e) => {
            audit_one(state, sp.action, &actor, &via, sp.target.as_deref(), e.code(), ip);
            Err(e)
        }
    }
}
