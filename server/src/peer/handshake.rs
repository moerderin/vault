//! Federation: pairing endpoints (PROTOCOL section 2).
//!
//! Admin side (bearer token of an admin user):
//! - `POST /v1/admin/peers/invites`      create an invite (server A)
//! - `POST /v1/admin/peers/accept`       paste an invite, confirm A's fingerprint, send the
//!   handshake (server B)
//! - `GET  /v1/admin/peers`              list peers
//! - `GET|POST /v1/admin/peer-grants`, `POST /v1/admin/peer-grants/revoke`: the owner's grants to
//!   peer users (`peer-grants.toml`), for `vault peer grant add|list|rm`
//! - `POST /v1/admin/peers/{name}/approve` confirm B's fingerprint; calls B's `established`
//! - `POST /v1/admin/peers/{name}/revoke`, `.../alias`
//!
//! Peer side (authenticated by the RFC 9421 signature only, never by a login):
//! - `POST /v1/peer/handshake`   B to A, signed with the key in the body
//! - `POST /v1/peer/established` A to B, signed with the key B pinned from the invite
//!
//! Every mismatch (fingerprint, key, nonce, expiry) fails with a typed error and writes nothing
//! that could make a peer `active`: a record only becomes `active` when both the admin check and
//! the signed `established` call have passed.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

use crate::{
    audit,
    config::{Config, Role},
    error::{Result, VaultError},
    http::{AppState, Peer},
    peer::{
        client::{check_peer_target, remote_error, PeerClient},
        identity::{self, Identity},
        registry::{valid_peer_name, InviteExpiry, PeerStatus, Registry},
        sig::{self, Msg},
        verify::Verifier,
    },
    util,
};

/// Per-router peer state. `peer::router` creates one and layers it onto every peer route, so two
/// routers in one process (tests) never share a replay cache or registry lock.
pub struct PeerCtx {
    pub verifier: Verifier,
    /// Serializes load-modify-save of `peers.toml` (`Registry` has no lock of its own).
    pub registry_lock: Mutex<()>,
}

impl PeerCtx {
    pub fn new() -> PeerCtx {
        PeerCtx { verifier: Verifier::new(util::now_secs()), registry_lock: Mutex::new(()) }
    }
}

impl Default for PeerCtx {
    fn default() -> Self {
        PeerCtx::new()
    }
}

const BODY_LIMIT: usize = 16 * 1024;
const PROTOCOL: &str = "vault/1";
const INVITE_PREFIX: &str = "vault-invite-v1.";
/// Time budget for one outbound pairing call.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Routes of this module. `peer::router` merges them and adds the `PeerCtx` layer.
pub fn routes() -> Router<Arc<AppState>> {
    let lim = DefaultBodyLimit::max(BODY_LIMIT);
    Router::new()
        .route("/v1/peer/handshake", post(handshake_route).layer(lim.clone()))
        .route("/v1/peer/established", post(established_route).layer(lim.clone()))
        .route("/v1/admin/peers", get(list_route))
        .route("/v1/admin/peers/invites", post(invite_route).layer(lim.clone()))
        .route("/v1/admin/peers/accept", post(accept_route).layer(lim.clone()))
        .route("/v1/admin/peers/{name}/approve", post(approve_route).layer(lim.clone()))
        .route("/v1/admin/peers/{name}/revoke", post(revoke_route).layer(lim.clone()))
        .route("/v1/admin/peers/{name}/alias", post(alias_route).layer(lim.clone()))
        .route("/v1/admin/peer-grants", get(grants_list_route).post(grants_add_route).layer(lim.clone()))
        .route("/v1/admin/peer-grants/revoke", post(grants_revoke_route).layer(lim))
}

// ---- invite string ---------------------------------------------------------------------------

/// What an invite string carries (PROTOCOL section 2, step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteInfo {
    pub server: String,
    /// base64url raw public key
    pub public: String,
    /// 64 hex chars
    pub fingerprint: String,
    pub nonce: String,
    pub expires: u64,
}

pub fn encode_invite(i: &InviteInfo) -> String {
    let v = json!({ "v": 1, "server": i.server, "public": i.public, "fingerprint": i.fingerprint, "nonce": i.nonce, "expires": i.expires });
    format!("{INVITE_PREFIX}{}", util::b64url(v.to_string().as_bytes()))
}

/// Parse an invite string and check it is self-consistent (the fingerprint is the SHA-256 of the
/// public key). Expiry is checked by the caller against its clock.
pub fn decode_invite(s: &str) -> Result<InviteInfo> {
    let bad = |m: &str| VaultError::bad_request(format!("invalid invite: {m}"));
    let body = s.trim().strip_prefix(INVITE_PREFIX).ok_or_else(|| bad("wrong prefix"))?;
    let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| bad("not base64url"))?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| bad("not JSON"))?;
    let field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string).ok_or_else(|| bad(&format!("missing {k}")));
    if v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(bad("unsupported version"));
    }
    let info = InviteInfo {
        server: field("server")?,
        public: field("public")?,
        fingerprint: field("fingerprint")?,
        nonce: field("nonce")?,
        expires: v.get("expires").and_then(Value::as_u64).ok_or_else(|| bad("missing expires"))?,
    };
    if !valid_peer_name(&info.server) {
        return Err(bad("server name"));
    }
    let key = identity::decode_public(&info.public)?;
    if !identity::fingerprints_match(&info.fingerprint, &identity::fingerprint_hex(&key.to_bytes())) {
        return Err(VaultError::forbidden("invite is inconsistent: fingerprint does not match its key")
            .with_details(json!({ "reason": "invite_inconsistent" })));
    }
    Ok(info)
}

// ---- small helpers ---------------------------------------------------------------------------

fn fp_mismatch(m: &str) -> VaultError {
    VaultError::forbidden(m).with_details(json!({ "reason": "fingerprint_mismatch" }))
}

pub(crate) fn reply(r: Result<Value>) -> Response {
    match r {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => crate::http::error_response(e),
    }
}

pub(crate) fn audit_ev(state: &AppState, action: &str, actor: &str, via: &str, path: Option<&str>, r: &Result<Value>, ip: &str) {
    let result = match r {
        Ok(_) => "ok",
        Err(e) => e.code(),
    };
    audit::record(&state.data_dir, &audit::Event { action, actor, via, path, result, ip });
}

fn bearer(headers: &HeaderMap) -> Result<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| VaultError::unauthorized("expected 'Authorization: Bearer <token>'"))
}

/// The admin user behind the bearer token, plus the token label for the audit line.
///
/// Two things are needed (SR5 #2): the token's user has the admin role AND the token itself is
/// admin-capable, meaning its effective grants (the token's own, cut down to its user's) include
/// `readwrite` on the whole notes root. A read-only or folder-scoped agent token of an admin user
/// is an agent credential, not an admin one, and is refused.
pub(crate) fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(String, String)> {
    let b = bearer(headers)?;
    let cfg = state.config();
    let token = cfg.authenticate(&b).ok_or_else(|| VaultError::unauthorized("invalid bearer token"))?;
    match cfg.user(&token.user) {
        Some(u) if u.role == Role::Admin => {}
        _ => return Err(VaultError::forbidden("peer administration needs an admin user")),
    }
    if !token_is_admin_capable(&token) {
        return Err(VaultError::forbidden("peer administration needs a full-access token (readwrite on the whole notes root); this token is narrower")
            .with_details(json!({ "reason": "token_scope" })));
    }
    Ok((token.user.clone(), format!("token:{}", token.label)))
}

/// Effective grants of `token` include readwrite on the notes root.
pub(crate) fn token_is_admin_capable(token: &crate::config::Token) -> bool {
    token.grants.iter().any(|g| g.folder.is_empty() && g.access == crate::config::Access::ReadWrite)
}

/// `require_admin` for an HTTP route: per-IP admission first (before any config or token work),
/// and a refusal is audited (`auth` event, `via=admin-api`) and counted against the address.
pub(crate) async fn admin_gate(state: &Arc<AppState>, headers: &HeaderMap, ip: &str) -> Result<(String, String)> {
    state.ip_gate.admit(ip)?;
    let (st, hd) = (state.clone(), headers.clone());
    let r = blocking(move || require_admin(&st, &hd)).await;
    if let Err(e) = &r {
        state.ip_gate.failed(ip);
        let st = state.clone();
        let (code, ip) = (e.code(), ip.to_string());
        let _ = blocking(move || {
            audit::record(&st.data_dir, &audit::Event { action: "auth", actor: "-", via: "admin-api", path: None, result: code, ip: &ip });
            Ok(())
        })
        .await;
    }
    r
}

/// Run blocking file work off the async threads.
pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r,
        Err(_) => Err(VaultError::internal("request worker failed")),
    }
}

pub(crate) fn json_body(body: &[u8]) -> Result<Value> {
    serde_json::from_slice(body).map_err(|_| VaultError::bad_request("body must be a JSON object"))
}

pub(crate) fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

pub(crate) fn need<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    str_field(v, k).ok_or_else(|| VaultError::bad_request(format!("missing field {k:?}")))
}

pub(crate) fn host_header(headers: &HeaderMap) -> Option<String> {
    headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty())
}

fn peer_host_unset() -> VaultError {
    VaultError::forbidden("federation is off: the operator has not set this server's public name")
        .with_details(json!({ "reason": "peer_host_unset" }))
}

/// This server's own name for peer routes (SR5 #9). `[peer] host` when configured. Without it
/// the `Host` header is NOT believed (any client can send any value) with one exception: in
/// loopback test mode (`[peer] allow_http_loopback = true`) a loopback `Host` is accepted, so
/// local tests need no name. Otherwise the peer routes refuse (`peer_host_unset`).
pub(crate) fn own_name(cfg: &Config, headers: &HeaderMap) -> Result<String> {
    if let Some(own) = &cfg.peer_host {
        return Ok(own.clone());
    }
    if cfg.allow_http_loopback {
        if let Some(h) = host_header(headers) {
            let name = h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(h.as_str(), |(n, _)| n);
            if crate::config::is_loopback_host(name) && valid_peer_name(&h) {
                return Ok(h);
            }
        }
    }
    Err(peer_host_unset())
}

/// This server's name for an admin call: `[peer] host` when configured (a `server` field in
/// the admin call must then agree with it). Without `[peer] host` only loopback test mode
/// works; there the explicit `server` field of the call, else the loopback `Host` header, names it.
pub(crate) fn my_server(cfg: &Config, headers: &HeaderMap, body: &Value) -> Result<String> {
    if let Some(own) = &cfg.peer_host {
        if let Some(s) = str_field(body, "server") {
            if !s.eq_ignore_ascii_case(own) {
                return Err(VaultError::bad_request(format!("server name {s:?} differs from this server's configured [peer] host {own:?}")));
            }
        }
        return Ok(own.clone());
    }
    if !cfg.allow_http_loopback {
        return Err(peer_host_unset());
    }
    let name = match str_field(body, "server") {
        Some(s) => s.to_ascii_lowercase(),
        None => own_name(cfg, headers)?,
    };
    if !valid_peer_name(&name) {
        return Err(VaultError::bad_request(format!("server name {name:?} is not a lowercase DNS host (optional :port)")));
    }
    Ok(name)
}

/// Replay guard for every signed peer call (SR5 #4). The signature covers `@authority` (the
/// `Host` the sender used); a signed request captured on the wire could otherwise be replayed to
/// a THIRD server by setting that Host. The authority must be this server's own name
/// (`own_name`: `[peer] host`, or a loopback `Host` in test mode).
pub(crate) fn check_authority(cfg: &Config, headers: &HeaderMap) -> Result<()> {
    let own = own_name(cfg, headers)?;
    match host_header(headers) {
        Some(h) if h == own => Ok(()),
        other => Err(VaultError::bad_signature(format!("this request was signed for {}, not for {own}", other.as_deref().unwrap_or("no host")))
            .with_details(json!({ "reason": "authority_mismatch" }))),
    }
}

fn local_users(cfg: &Config) -> Vec<String> {
    cfg.users.iter().map(|u| u.name.clone()).collect()
}

pub(crate) fn load_registry(state: &AppState) -> Result<Registry> {
    Registry::load(&state.data_dir)
}

/// Signed-request view of an incoming HTTP request.
pub(crate) fn msg_from(method: &Method, headers: &HeaderMap, uri: &Uri) -> Result<Msg> {
    let authority = host_header(headers).ok_or_else(|| VaultError::bad_signature("Host header is missing"))?;
    let mut m = Msg::new(method.as_str(), &authority, uri.path(), uri.query());
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            m.headers.push((k.as_str().to_string(), s.to_string()));
        }
    }
    Ok(m)
}

// ---- outbound call: the one client in client.rs ------------------------------------------------

/// POST a signed pairing call to `host` through the shared peer client (`client.rs`): the same
/// URL rules (https, or loopback http with `peer.allow_http_loopback`), the same error mapping
/// (`peer_unreachable` with a cause, owner errors rebuilt with `peer` set).
pub(crate) async fn http_post(cfg: &Config, id: &Identity, me: &str, host: &str, path: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
    let client = PeerClient::new(id.clone(), me, cfg.allow_http_loopback).with_timeouts(CALL_TIMEOUT, CALL_TIMEOUT);
    client.post_signed(&client.base_url(host), path, &headers, body).await
}

/// Sign a pairing call (no acting user) and return the headers to send.
pub(crate) fn signed_headers(id: &Identity, signer: &str, authority: &str, path: &str, body: &[u8], now: u64) -> Result<Vec<(String, String)>> {
    let nonce = util::b64url(&util::random_bytes::<16>());
    let h = sig::sign_vault_request(id.signing_key(), signer, "POST", authority, path, None, body, None, now, &nonce)?;
    Ok(vec![
        ("content-digest".into(), h.content_digest),
        ("signature-input".into(), h.signed.signature_input),
        ("signature".into(), h.signed.signature),
    ])
}

// ---- admin: create invite --------------------------------------------------------------------

async fn invite_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let (st, cx, hd) = (state.clone(), ctx.clone(), headers.clone());
    let u = user.clone();
    let out = blocking(move || create_invite(&st, &cx, &hd, &body, &u)).await;
    audit_ev(&state, "peer.invite", &user, &via, None, &out, &ip);
    reply(out)
}

fn create_invite(state: &AppState, ctx: &PeerCtx, headers: &HeaderMap, body: &[u8], _user: &str) -> Result<Value> {
    let b = if body.is_empty() { json!({}) } else { json_body(body)? };
    let server = my_server(&state.config(), headers, &b)?;
    let expiry = match str_field(&b, "expires") {
        Some(e) => InviteExpiry::parse(e)?,
        None => InviteExpiry::TwentyFourHours,
    };
    let id = Identity::load_or_create(&state.data_dir)?;
    let now = util::now_secs();
    let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut reg = load_registry(state)?;
    let nonce = reg.create_invite_with(now, expiry);
    reg.save(&state.data_dir)?;
    let info = InviteInfo {
        server: server.clone(),
        public: id.public_b64(),
        fingerprint: id.fingerprint(),
        nonce,
        expires: now + expiry.secs(),
    };
    Ok(json!({
        "invite": encode_invite(&info),
        "server": server,
        "fingerprint": id.fingerprint_groups(),
        "expires_at": info.expires,
    }))
}

// ---- admin: accept an invite, send the handshake ----------------------------------------------

async fn accept_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let out = accept(&state, &ctx, &headers, &body).await;
    audit_ev(&state, "peer.accept", &user, &via, None, &out, &ip);
    reply(out)
}

async fn accept(state: &AppState, ctx: &PeerCtx, headers: &HeaderMap, body: &[u8]) -> Result<Value> {
    let b = json_body(body)?;
    let invite = decode_invite(need(&b, "invite")?)?;
    let typed = need(&b, "fingerprint")?;
    let alias = str_field(&b, "alias");
    let now = util::now_secs();
    if invite.expires <= now {
        return Err(VaultError::forbidden("invite has expired").with_details(json!({ "reason": "invite_expired" })));
    }
    // The admin's check against the fingerprint read out over another channel. No network yet.
    if !identity::fingerprints_match(typed, &invite.fingerprint) {
        return Err(fp_mismatch("the fingerprint you confirmed does not match the invite"));
    }
    let cfg = state.config();
    let me = my_server(&cfg, headers, &b)?;
    if me == invite.server {
        return Err(VaultError::bad_request("this server and the invite name the same host"));
    }
    // SR5 #8: never send a signed call to a loopback, private or metadata address.
    check_peer_target(&invite.server, cfg.allow_http_loopback)?;
    // Dry run: would the record be accepted? Nothing is saved yet.
    {
        let mut reg = load_registry(state)?;
        reg.add_pending(&invite.server, &invite.public, alias, &local_users(&cfg), now)?;
    }
    let id = Identity::load_or_create(&state.data_dir)?;
    let hs = json!({
        "protocol": PROTOCOL,
        "server": me,
        "public": id.public_b64(),
        "fingerprint": id.fingerprint(),
        "invite_nonce": invite.nonce,
    });
    let hs_body = hs.to_string().into_bytes();
    let sh = signed_headers(&id, &me, &invite.server, "/v1/peer/handshake", &hs_body, now)?;
    let (status, resp) = http_post(&cfg, &id, &me, &invite.server, "/v1/peer/handshake", sh, hs_body).await?;
    if !(200..300).contains(&status) {
        return Err(remote_error(&invite.server, status, &resp));
    }
    // The server that answered must hold the key the invite promised (swapped-key check).
    let answer: Value = serde_json::from_slice(&resp).unwrap_or(Value::Null);
    let same_key = str_field(&answer, "public") == Some(invite.public.as_str())
        && str_field(&answer, "fingerprint").is_some_and(|f| identity::fingerprints_match(f, &invite.fingerprint));
    if !same_key {
        return Err(VaultError::key_mismatch("the server answered with a different key than the invite").with_peer(&invite.server));
    }
    let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut reg = load_registry(state)?;
    let rec = reg.add_pending(&invite.server, &invite.public, alias, &local_users(&cfg), now)?.clone();
    reg.save(&state.data_dir)?;
    crate::peer::rotate::Seqs::forget(&state.data_dir, &rec.name)?;
    Ok(json!({
        "status": "pending",
        "peer": rec.name,
        "alias": rec.alias,
        "fingerprint": identity::group4(&rec.fingerprint),
        "message": "handshake sent; the other admin must now approve this server",
    }))
}

// ---- peer: handshake (B to A) -----------------------------------------------------------------

async fn handshake_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    if let Err(e) = state.ip_gate.admit(&ip) {
        return crate::http::error_response(e);
    }
    let actor = serde_json::from_slice::<Value>(&body).ok().and_then(|v| str_field(&v, "server").map(|s| s.to_string())).unwrap_or_else(|| "-".into());
    let (st, cx) = (state.clone(), ctx.clone());
    let out = blocking(move || handshake(&st, &cx, &method, &uri, &headers, &body)).await;
    if out.is_err() {
        state.ip_gate.failed(&ip);
    }
    audit_ev(&state, "peer.handshake", &actor, "peer", None, &out, &ip);
    reply(out)
}

fn handshake(state: &AppState, ctx: &PeerCtx, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Result<Value> {
    let now = util::now_secs();
    let cfg = state.config();
    check_authority(&cfg, headers)?;
    let b = json_body(body)?;
    if str_field(&b, "protocol") != Some(PROTOCOL) {
        return Err(VaultError::bad_request("protocol must be vault/1"));
    }
    let server = need(&b, "server")?.to_string();
    if !valid_peer_name(&server) {
        return Err(VaultError::bad_request("server must be a lowercase DNS host (optional :port)"));
    }
    // SR5 #8: a server that names a loopback, private or metadata address is not paired.
    check_peer_target(&server, cfg.allow_http_loopback)?;
    let public = need(&b, "public")?;
    let key = identity::decode_public(public)?;
    // The signature must verify against the key in the body, with a keyid naming that key. The
    // key is the caller's own claim, so this proves nothing but consistency: it takes NO replay
    // slot (SR5 #1). What stops a replayed handshake is the single-use invite checked below.
    let msg = msg_from(method, headers, uri)?;
    ctx.verifier.verify_self_signed(&server, &key, &msg, body, now)?;
    // The announced fingerprint must be the key's own.
    let real = identity::fingerprint_hex(&key.to_bytes());
    if !identity::fingerprints_match(need(&b, "fingerprint")?, &real) {
        return Err(fp_mismatch("the announced fingerprint does not match the announced key").with_peer(&server));
    }
    let nonce = need(&b, "invite_nonce")?;
    let me = Identity::load_or_create(&state.data_dir)?;
    let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut reg = load_registry(state)?;
    // Everything is decided in memory; the file is written once, at the end.
    reg.consume_invite(nonce, now).map_err(|e| e.with_peer(&server))?;
    reg.add_pending(&server, public, None, &local_users(&cfg), now)?;
    reg.save(&state.data_dir)?;
    crate::peer::rotate::Seqs::forget(&state.data_dir, &server)?;
    Ok(json!({
        "protocol": PROTOCOL,
        "status": "pending",
        "public": me.public_b64(),
        "fingerprint": me.fingerprint(),
    }))
}

// ---- admin: list, approve, revoke, alias -------------------------------------------------------

async fn list_route(axum::extract::State(state): axum::extract::State<Arc<AppState>>, peer: Peer, headers: HeaderMap) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    if let Err(e) = admin_gate(&state, &headers, &ip).await {
        return crate::http::error_response(e);
    }
    reply(blocking(move || {
        let reg = load_registry(&state)?;
        let peers: Vec<Value> = reg
            .peers
            .iter()
            .map(|p| {
                json!({
                    "name": p.name, "status": p.status.as_str(), "alias": p.alias,
                    "fingerprint": identity::group4(&p.fingerprint),
                    "created_at": p.created_at, "approved_at": p.approved_at, "last_seen": p.last_seen,
                })
            })
            .collect();
        Ok(json!({ "peers": peers, "pending_invites": reg.invites.len() }))
    })
    .await)
}

async fn approve_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let out = approve(&state, &ctx, &name, &headers, &body, &user).await;
    audit_ev(&state, "peer.approve", &user, &via, Some(&name), &out, &ip);
    reply(out)
}

async fn approve(state: &AppState, ctx: &PeerCtx, name: &str, headers: &HeaderMap, body: &[u8], user: &str) -> Result<Value> {
    let b = if body.is_empty() { json!({}) } else { json_body(body)? };
    let typed = need(&b, "fingerprint")?;
    let alias = str_field(&b, "alias");
    let cfg = state.config();
    let now = util::now_secs();
    {
        let reg = load_registry(state)?;
        let p = reg.peer(name).ok_or_else(|| VaultError::not_found(format!("no peer named {name}")))?;
        if p.status != PeerStatus::Pending {
            return Err(VaultError::conflict(format!("peer {name} is {}, only pending peers can be approved", p.status.as_str())));
        }
        // The admin's check against the fingerprint the other admin read out.
        if !identity::fingerprints_match(typed, &p.fingerprint) {
            return Err(fp_mismatch("the fingerprint you confirmed does not match this peer's key").with_peer(name));
        }
        if let Some(a) = alias {
            reg.check_alias(a, &local_users(&cfg), Some(name))?;
        }
    }
    let me = my_server(&cfg, headers, &b)?;
    let id = Identity::load_or_create(&state.data_dir)?;
    let est = json!({ "protocol": PROTOCOL, "server": me }).to_string().into_bytes();
    let sh = signed_headers(&id, &me, name, "/v1/peer/established", &est, now)?;
    let (status, resp) = http_post(&cfg, &id, &me, name, "/v1/peer/established", sh, est).await?;
    if !(200..300).contains(&status) {
        return Err(remote_error(name, status, &resp));
    }
    let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut reg = load_registry(state)?;
    if let Some(a) = alias {
        reg.set_alias(name, a, &local_users(&cfg))?;
    }
    let p = reg.approve(name, user, now)?.clone();
    reg.save(&state.data_dir)?;
    Ok(json!({ "status": "active", "peer": p.name, "alias": p.alias }))
}

async fn revoke_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let out = crate::peer::rotate::revoke_peer(&state, &ctx, &headers, &name).await;
    audit_ev(&state, "peer.revoke", &user, &via, Some(&name), &out, &ip);
    reply(out)
}

async fn alias_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let (st, name2) = (state.clone(), name.clone());
    let out = blocking(move || {
        let b = json_body(&body)?;
        let alias = need(&b, "alias")?.to_string();
        let cfg = st.config();
        let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut reg = load_registry(&st)?;
        reg.set_alias(&name2, &alias, &local_users(&cfg))?;
        reg.save(&st.data_dir)?;
        Ok(json!({ "peer": name2, "alias": alias }))
    })
    .await;
    audit_ev(&state, "peer.alias", &user, &via, Some(&name), &out, &ip);
    reply(out)
}

// ---- admin: grants to peer users (peer-grants.toml) -------------------------------------------

use crate::{config::Access, peer::ops::{PeerGrant, PeerGrants}};

const ACCESS_OPTIONS: &[&str] = &["read", "readwrite"];

fn parse_access(s: &str) -> Result<Access> {
    match s {
        "read" => Ok(Access::Read),
        "readwrite" => Ok(Access::ReadWrite),
        other => Err(VaultError::bad_request(format!("invalid access '{other}'; valid options: {}", ACCESS_OPTIONS.join(", ")))),
    }
}

fn grant_json(g: &PeerGrant, now: u64) -> Value {
    json!({
        "id": g.id, "grantee": g.grantee, "folder": g.folder,
        "access": if g.access == Access::ReadWrite { "readwrite" } else { "read" },
        "created_by": g.created_by, "created_at": g.created_at, "expires_at": g.expires_at, "revoked_at": g.revoked_at,
        "active": g.active_at(now),
    })
}

async fn grants_list_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    peer: Peer,
    headers: HeaderMap,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    if let Err(e) = admin_gate(&state, &headers, &ip).await {
        return crate::http::error_response(e);
    }
    reply(blocking(move || {
        if let Some(k) = q.keys().find(|k| !matches!(k.as_str(), "all" | "peer" | "user")) {
            return Err(VaultError::bad_request(format!("unknown parameter '{k}'; valid options: all, peer, user")));
        }
        let all = match q.get("all").map(String::as_str) {
            None | Some("0") | Some("false") => false,
            Some("1") | Some("true") => true,
            Some(o) => return Err(VaultError::bad_request(format!("invalid all '{o}'; valid options: 0, 1"))),
        };
        let now = util::now_secs();
        let table = PeerGrants::load(&state.data_dir)?;
        let want_peer = q.get("peer");
        let want_user = q.get("user");
        let rows: Vec<Value> = table
            .grants
            .iter()
            .filter(|g| all || g.active_at(now))
            .filter(|g| grantee_matches(&g.grantee, want_peer, want_user))
            .map(|g| grant_json(g, now))
            .collect();
        Ok(json!({ "grants": rows }))
    })
    .await)
}

/// `user@peer` against optional filters.
fn grantee_matches(grantee: &str, peer: Option<&String>, user: Option<&String>) -> bool {
    let (u, p) = grantee.rsplit_once('@').unwrap_or((grantee, ""));
    peer.is_none_or(|x| x == p) && user.is_none_or(|x| x == u)
}

async fn grants_add_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let (st, u) = (state.clone(), user.clone());
    let out = blocking(move || {
        let (state, user) = (st, u);
        let b = json_body(&body)?;
        let peer_name = need(&b, "peer")?;
        let grantee_user = need(&b, "user")?;
        let access = parse_access(need(&b, "access")?)?;
        let folder = need(&b, "folder")?;
        let now = util::now_secs();
        let expires = match b.get("expires_days") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().filter(|d| (1..=3650).contains(d)) {
                Some(d) => Some(now + d * 86_400),
                None => return Err(VaultError::bad_request("expires_days must be a whole number from 1 to 3650")),
            },
        };
        let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
        // The peer must be known (a typo would otherwise grant to nobody, silently).
        if load_registry(&state)?.peer(peer_name).is_none() {
            return Err(VaultError::not_found(format!("no peer named {peer_name}; `vault peer list` shows the known peers")));
        }
        // Private homes: nobody (an admin included) hands a peer a folder inside a user's home.
        // The home's owner delegates it themself (access requests), never through this route.
        let norm = crate::paths::grant_folder(folder)?;
        if let Some(owner) = crate::config::home_owner(&state.config(), &norm) {
            return Err(VaultError::forbidden(format!("folder '{norm}' is inside the private home of user '{owner}'; only '{owner}' can delegate it (docs/PRIVATE-HOMES.md)"))
                .with_details(json!({ "reason": "private_home" })));
        }
        let mut table = PeerGrants::load(&state.data_dir)?;
        let g = table.add(&format!("{grantee_user}@{peer_name}"), folder, access, &user, now, expires)?.clone();
        table.save(&state.data_dir)?;
        Ok(grant_json(&g, now))
    })
    .await;
    audit_ev(&state, "peer.grant.add", &user, &via, None, &out, &ip);
    reply(out)
}

async fn grants_revoke_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let st = state.clone();
    let out = blocking(move || {
        let state = st;
        let b = json_body(&body)?;
        let now = util::now_secs();
        let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut table = PeerGrants::load(&state.data_dir)?;
        // Either one grant by id, or every active grant matching peer + user + folder.
        let ids: Vec<String> = if let Some(id) = str_field(&b, "id") {
            vec![id.to_string()]
        } else {
            let (p, u, f) = (need(&b, "peer")?.to_string(), need(&b, "user")?.to_string(), crate::paths::grant_folder(need(&b, "folder")?)?);
            table.grants.iter().filter(|g| g.active_at(now) && g.folder == f && grantee_matches(&g.grantee, Some(&p), Some(&u))).map(|g| g.id.clone()).collect()
        };
        if ids.is_empty() {
            return Err(VaultError::not_found("no active grant matches"));
        }
        for id in &ids {
            table.revoke(id, now)?;
        }
        table.save(&state.data_dir)?;
        Ok(json!({ "revoked": ids }))
    })
    .await;
    audit_ev(&state, "peer.grant.revoke", &user, &via, None, &out, &ip);
    reply(out)
}

// ---- peer: established (A to B) ---------------------------------------------------------------

async fn established_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(ctx): Extension<Arc<PeerCtx>>,
    peer: Peer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    if let Err(e) = state.ip_gate.admit(&ip) {
        return crate::http::error_response(e);
    }
    let actor = serde_json::from_slice::<Value>(&body).ok().and_then(|v| str_field(&v, "server").map(|s| s.to_string())).unwrap_or_else(|| "-".into());
    let (st, cx) = (state.clone(), ctx.clone());
    let out = blocking(move || established(&st, &cx, &method, &uri, &headers, &body)).await;
    if out.is_err() {
        state.ip_gate.failed(&ip);
    }
    audit_ev(&state, "peer.established", &actor, "peer", None, &out, &ip);
    reply(out)
}

fn established(state: &AppState, ctx: &PeerCtx, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Result<Value> {
    let now = util::now_secs();
    check_authority(&state.config(), headers)?;
    let b = json_body(body)?;
    if str_field(&b, "protocol") != Some(PROTOCOL) {
        return Err(VaultError::bad_request("protocol must be vault/1"));
    }
    let server = need(&b, "server")?.to_string();
    let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut reg = load_registry(state)?;
    // Only a server this admin already accepted an invite from can establish. The signing key
    // must be the one pinned from that invite.
    let p = match reg.peer(&server) {
        Some(p) => p.clone(),
        None => {
            return Err(VaultError::forbidden("unknown peer").with_peer(&server).with_details(json!({ "reason": "peer_unknown" })));
        }
    };
    if p.status == PeerStatus::Revoked {
        return Err(VaultError::forbidden("peer is revoked").with_peer(&server).with_details(json!({ "reason": "peer_revoked" })));
    }
    let key = identity::decode_public(&p.public)?;
    let msg = msg_from(method, headers, uri)?;
    ctx.verifier.verify_with_key(&server, &key, &msg, body, now, false)?;
    if p.status == PeerStatus::Pending {
        reg.approve(&server, "pairing:established", now)?;
        reg.save(&state.data_dir)?;
    }
    Ok(json!({ "protocol": PROTOCOL, "status": "active" }))
}
