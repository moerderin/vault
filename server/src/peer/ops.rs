//! Federation: owner-side operations for signed peer calls (PROTOCOL sections 4 and 6).
//!
//! `POST /v1/peer/op/{op}`. Every call is verified by the F4 pipeline (steps 1-7), then the
//! owner applies grants (step 8) on its own disk state, on EVERY call and with no cache:
//! `peer-grants.toml` is read again each time.
//!
//! Grants live in `<data>/peer-grants.toml` (see `PeerGrants`): one `[[grant]]` per row of
//! PROTOCOL section 4 (`id`, `grantee` = `name@peerhost`, `folder`, `access`, `created_by`,
//! `created_at`, `expires_at`, `revoked_at`). Rules:
//! - paths are normalized first (`paths::normalize` / `paths::note_path`, the same functions
//!   local calls use), grants are checked on the normalized form;
//! - a path outside every grant is `not_found` (never `forbidden`), so existence does not leak;
//! - the most specific covering grant decides the access level of a path;
//! - the actual file work goes through `Store`, so atomic writes, size caps, symlink rules and
//!   checksums are the same as for local calls. The store sees a synthetic token whose user is
//!   the acting user (`name@peerhost`) and whose grants are the acting user's active peer grants.
//!
//! Checksums travel as `sha256:<hex>`; the store's own form is bare hex.

use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    extract::{DefaultBodyLimit, Path as AxPath, Query},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{
    audit,
    config::{sha256_hex, Access, Config, Grant, Token},
    error::{Kind, Result, VaultError},
    http::{AppState, Peer, NOTE_BODY_LIMIT, SMALL_BODY_LIMIT},
    paths,
    peer::{
        handshake::{check_authority, msg_from, PeerCtx},
        limits::{Limiter, OpClass},
        registry::{valid_peer_name, PeerStatus},
        verify::Verified,
    },
    store::{Store, MAX_NOTE_BYTES},
    util,
};

pub const PROTOCOL: &str = "vault/1";
const GRANTS_FILE: &str = "peer-grants.toml";

/// Operations served by this module: F7a reads, F7b writes.
pub const READ_OPS: &[&str] = &["whoami", "grants", "list", "read", "search"];
pub const WRITE_OPS: &[&str] = &["write", "edit", "append", "move", "delete"];
pub const OPS: &[&str] = &["whoami", "grants", "list", "read", "search", "write", "edit", "append", "move", "delete", "share.create", "share.revoke"];

/// Idempotency keys are remembered for 24 hours (PROTOCOL 6).
pub const IDEMPOTENCY_TTL_SECS: u64 = 24 * 3600;
/// Most remembered keys; a full table refuses new keyed writes (`overloaded`) instead of
/// forgetting a key that may still be retried.
pub const IDEMPOTENCY_MAX: usize = 10_000;
const IDEMPOTENCY_FILE: &str = "peer-idempotency.json";

/// Most bytes a single `list` or `search` call may hash (cache misses only). Past it, entries
/// carry `checksum: null`; `read` still gives the checksum of one note.
pub const SUM_BUDGET_BYTES: u64 = 8 * 1024 * 1024;
const SUM_CACHE_MAX: usize = 20_000;
/// Body limit of every operation except the note-carrying ones (write, edit, append).
pub const OP_SMALL_BODY_LIMIT: usize = SMALL_BODY_LIMIT;

pub const MAX_LIST_DEPTH: u64 = 8;
pub const MAX_LIST_LIMIT: u64 = 1000;
pub const DEFAULT_LIST_LIMIT: u64 = 100;
pub const MAX_SEARCH_LIMIT: u64 = 100;
pub const DEFAULT_SEARCH_LIMIT: u64 = 20;
const MAX_LIST_COLLECT: usize = 20_000;
const MAX_QUERY_CHARS: usize = 1000;

// ---- per-router state ------------------------------------------------------------------------

/// State of the op routes, layered by `peer::router` next to the pairing `PeerCtx`.
pub struct OpsCtx {
    /// Checksums of files seen by `list` and `search`, keyed by path, mtime and size, so a file is
    /// hashed again only when it changed (SR5 #6).
    /// Serializes peer write operations (idempotency table, audit order).
    pub write_lock: Mutex<()>,
    sums: Mutex<std::collections::HashMap<(String, i64, i64, u64), String>>,
    /// Token buckets for peer calls (PROTOCOL 12, F5), one per router.
    pub limiter: Limiter,
    /// Serializes appends to (and rotation of) the peer audit log.
    audit_lock: Mutex<()>,
}

impl OpsCtx {
    pub fn new() -> OpsCtx {
        OpsCtx::with_limiter(Limiter::with_defaults())
    }

    pub fn with_limiter(limiter: Limiter) -> OpsCtx {
        OpsCtx { write_lock: Mutex::new(()), sums: Mutex::new(std::collections::HashMap::new()), limiter, audit_lock: Mutex::new(()) }
    }
}

impl Default for OpsCtx {
    fn default() -> Self {
        OpsCtx::new()
    }
}

/// Routes of this module; `peer::router` merges them and layers the contexts.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/peer/op/{op}", post(op_route).layer(DefaultBodyLimit::disable()))
        .route("/v1/admin/audit", get(audit_route))
}

// ---- owner-side grants -----------------------------------------------------------------------

/// How a `write` without `if_checksum` (unconditional overwrite) is treated. PROTOCOL 6:
/// "allowed only where the admin allows it". Default `deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnconditionalWrite {
    Allow,
    #[default]
    Deny,
}

impl UnconditionalWrite {
    pub const OPTIONS: &'static [&'static str] = &["allow", "deny"];

    pub fn parse(s: &str) -> Result<UnconditionalWrite> {
        match s {
            "allow" => Ok(UnconditionalWrite::Allow),
            "deny" => Ok(UnconditionalWrite::Deny),
            other => Err(VaultError::bad_request(format!(
                "unknown unconditional_write value {other:?}; valid options: {}",
                Self::OPTIONS.join(", ")
            ))),
        }
    }
}

/// One row of PROTOCOL section 4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerGrant {
    pub id: String,
    /// `name@peerhost`
    pub grantee: String,
    /// Normalized, no leading or trailing slash; "" is the whole notes root.
    pub folder: String,
    pub access: Access,
    pub created_by: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
    /// Local user who handed this out through an access request or a direct delegation
    /// (ACCESS-REQUESTS.md 6.5). Absent: an admin grant, no delegation check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_by: Option<String>,
    /// The access request this grant came from, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub delegated: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl PeerGrant {
    /// Usable at `now`: not revoked and not expired.
    pub fn active_at(&self, now: u64) -> bool {
        self.revoked_at.is_none_or(|r| r > now) && self.expires_at.is_none_or(|e| e > now)
    }
}

/// `<data>/peer-grants.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerGrants {
    /// Whether `write` may omit `if_checksum`. Default `deny`.
    #[serde(default)]
    pub unconditional_write: UnconditionalWrite,
    #[serde(default, rename = "grant", skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<PeerGrant>,
}

fn storage_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    eprintln!("vault: peer grants {}: {e}", path.display());
    VaultError::internal("storage error")
}

/// `name@host` with `name` in `[a-z0-9-]{2,32}` and a valid peer host.
pub fn valid_grantee(s: &str) -> bool {
    match s.rsplit_once('@') {
        Some((n, h)) => crate::peer::registry::valid_alias(n) && valid_peer_name(h),
        None => false,
    }
}

/// `projects/demo/` for a stored `projects/demo`; the root stays "".
fn folder_wire(folder: &str) -> String {
    if folder.is_empty() {
        String::new()
    } else {
        format!("{folder}/")
    }
}

impl PeerGrants {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join(GRANTS_FILE)
    }

    /// Load the file; a missing file means no grants. A damaged file is an error, so callers
    /// fail closed (nothing is granted when the file cannot be read).
    pub fn load(data_dir: &Path) -> Result<PeerGrants> {
        let path = Self::path(data_dir);
        match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|e| storage_err(&path, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PeerGrants::default()),
            Err(e) => Err(storage_err(&path, e)),
        }
    }

    /// Atomic write (temp file 0600, fsync, rename).
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let path = Self::path(data_dir);
        let text = toml::to_string_pretty(self).map_err(|e| storage_err(&path, e))?;
        let tmp = data_dir.join(format!(".peer-grants.toml.{}.tmp", util::b64url(&util::random_bytes::<6>())));
        let result = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(storage_err(&path, e));
        }
        Ok(())
    }

    /// Add a grant. `folder` is normalized here (the same function every call uses).
    pub fn add(&mut self, grantee: &str, folder: &str, access: Access, created_by: &str, now: u64, expires_at: Option<u64>) -> Result<&PeerGrant> {
        if !valid_grantee(grantee) {
            return Err(VaultError::bad_request("grantee must be name@host"));
        }
        let folder = paths::grant_folder(folder)?;
        let id = format!("pg_{}", util::b64url(&util::random_bytes::<9>()));
        self.grants.push(PeerGrant { id, grantee: grantee.to_string(), folder, access, created_by: created_by.to_string(), created_at: now, expires_at, revoked_at: None, granted_by: None, request_id: None, delegated: false });
        Ok(self.grants.last().expect("just pushed"))
    }

    /// Add a grant a local user delegated (`granted_by = user`). The delegation check is the
    /// caller's (`access::model::check_delegation`); `effective_grants` re-applies the granter's
    /// current delegable grants on every call. `request_id` is absent for a direct grant.
    pub fn add_delegated(&mut self, grantee: &str, folder: &str, access: Access, granted_by: &str, request_id: Option<&str>, now: u64, expires_at: Option<u64>) -> Result<&PeerGrant> {
        if !valid_grantee(grantee) {
            return Err(VaultError::bad_request("grantee must be name@host"));
        }
        let folder = paths::grant_folder(folder)?;
        let id = format!("pg_{}", util::b64url(&util::random_bytes::<9>()));
        self.grants.push(PeerGrant {
            id,
            grantee: grantee.to_string(),
            folder,
            access,
            created_by: granted_by.to_string(),
            created_at: now,
            expires_at,
            revoked_at: None,
            granted_by: Some(granted_by.to_string()),
            request_id: request_id.map(str::to_string),
            delegated: true,
        });
        Ok(self.grants.last().expect("just pushed"))
    }

    /// Mark a grant revoked as of `now`.
    pub fn revoke(&mut self, id: &str, now: u64) -> Result<()> {
        let g = self.grants.iter_mut().find(|g| g.id == id).ok_or_else(|| VaultError::not_found("no such grant"))?;
        if g.revoked_at.is_none() {
            g.revoked_at = Some(now);
        }
        Ok(())
    }

    /// The acting user's grants that are usable at `now`.
    pub fn active_for(&self, grantee: &str, now: u64) -> Vec<PeerGrant> {
        self.grants.iter().filter(|g| g.grantee == grantee && g.active_at(now)).cloned().collect()
    }
}

/// The grants a peer user effectively holds (ACCESS-REQUESTS.md 6.5, T16): each stored row is
/// intersected with its granter's CURRENT delegable grants, so a row shrinks or vanishes when
/// the granter loses a grant or its `delegate` mark, or is disabled or deleted. Rows without
/// `granted_by` (admin grants) are kept as they are. When the calling peer is only `introduced`
/// every row is capped at `read`. The result keeps the row ids; one stored row can become
/// several narrower ones. Evaluated per call, so a race with an admin change resolves to deny.
pub fn effective_grants(cfg: &Config, rows: Vec<PeerGrant>, peer_introduced: bool) -> Vec<PeerGrant> {
    let mut out = Vec::new();
    for row in rows {
        let mut parts = match &row.granted_by {
            None => vec![row],
            Some(granter) => {
                let Some(u) = cfg.user(granter).filter(|u| u.is_active()) else { continue };
                let delegable = u.delegable_grants();
                let stored = [Grant { folder: row.folder.clone(), access: row.access }];
                crate::config::intersect(&stored, &delegable)
                    .into_iter()
                    .map(|g| PeerGrant { folder: g.folder, access: g.access, ..row.clone() })
                    .collect()
            }
        };
        if peer_introduced {
            for p in &mut parts {
                p.access = p.access.min(Access::Read);
            }
        }
        out.extend(parts);
    }
    out
}

/// Private homes for a peer principal (docs/PRIVATE-HOMES.md): every home is blocked except the
/// parts a local user delegated from their OWN home (`granted_by` = the home's owner and the row's
/// folder inside that home). A whole-tree row never opens a home, whoever made it.
pub fn peer_private(cfg: &Config, rows: &[PeerGrant]) -> crate::config::Private {
    let homes: Vec<String> = cfg.users.iter().map(|u| u.name.to_ascii_lowercase()).collect();
    let mut allow = Vec::new();
    for r in rows {
        let Some(by) = r.granted_by.as_deref() else { continue };
        let head = r.folder.split('/').next().unwrap_or("");
        if !head.is_empty() && head.eq_ignore_ascii_case(by) && homes.contains(&by.to_ascii_lowercase()) {
            let l = match r.folder.split_once('/') {
                Some((h, rest)) => format!("{}/{rest}", h.to_ascii_lowercase()),
                None => r.folder.to_ascii_lowercase(),
            };
            allow.push(l);
        }
    }
    crate::config::Private { homes, allow }
}

/// The grant that decides access to `rel`: among the grants covering it, the most specific
/// folder wins, and the higher access wins between grants of the same folder (PROTOCOL 4).
fn deciding_grant<'a>(grants: &'a [PeerGrant], rel: &str) -> Option<&'a PeerGrant> {
    grants
        .iter()
        .filter(|g| paths::covers(&g.folder, rel))
        .max_by(|a, b| a.folder.len().cmp(&b.folder.len()).then(a.access.cmp(&b.access)))
}

// ---- audit plumbing (filled in by F7c) ---------------------------------------------------------

/// What the operation learned about itself, for the audit entry (PROTOCOL 13).
#[derive(Debug, Default, Clone)]
pub struct AuditInfo {
    pub path: Option<String>,
    pub path_to: Option<String>,
    pub grant_id: Option<String>,
    pub checksum_before: Option<String>,
    pub checksum_after: Option<String>,
    pub bytes: Option<u64>,
    pub idempotency_key: Option<String>,
    /// The answer came from the idempotency table; this call applied nothing.
    pub replayed: bool,
}

// ---- request handling --------------------------------------------------------------------------

/// Operations that carry a note body (and so may be larger than a small request).
fn carries_note(op: &str) -> bool {
    matches!(op, "write" | "edit" | "append")
}

fn audit_auth_failure(state: &AppState, e: &VaultError, uri: &Uri, ip: &str) {
    // The caller is not proven, so this goes to the shared log as an `auth` failure (which the
    // audit module aggregates per source), not to the peer table.
    let via = format!("peer:{}", e.peer.as_deref().unwrap_or("-"));
    audit::record(&state.data_dir, &audit::Event { action: "auth", actor: "-", via: &via, path: Some(uri.path()), result: e.code(), ip });
}

async fn op_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    Extension(pctx): Extension<Arc<PeerCtx>>,
    Extension(octx): Extension<Arc<OpsCtx>>,
    AxPath(op): AxPath<String>,
    peer: Peer,
    req: axum::extract::Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let (headers, uri) = (parts.headers, parts.uri);
    let ip = state.client_ip(&headers, peer.0);
    // 1. Per-IP admission, before anything is read.
    if let Err(e) = state.ip_gate.admit(&ip) {
        return crate::http::error_response(e);
    }
    // 2. A body past the limit is refused unread (declared length), or cut off while it streams.
    let limit = if carries_note(&op) { NOTE_BODY_LIMIT } else { OP_SMALL_BODY_LIMIT };
    let too_big = || VaultError::too_large(format!("request body is larger than {} KiB", limit / 1024));
    if headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok()).is_some_and(|n| n > limit) {
        state.ip_gate.failed(&ip);
        return crate::http::error_response(too_big());
    }
    // 3. The keyid must name an active peer and one of its keys, checked on the cached registry
    //    (no body, no signature work, no replay slot) before the body is read.
    let (st, px, hd, ur) = (state.clone(), pctx.clone(), headers.clone(), uri.clone());
    let pre = crate::peer::handshake::blocking(move || {
        check_authority(&st.config(), &hd)?;
        let msg = msg_from(&Method::POST, &hd, &ur)?;
        let reg = st.peer_registry.load(&st.data_dir)?;
        px.verifier.precheck(&reg, &msg, util::now_secs())
    })
    .await;
    if let Err(e) = pre {
        state.ip_gate.failed(&ip);
        audit_auth_failure(&state, &e, &uri, &ip);
        return crate::http::error_response(e);
    }
    let bytes = match axum::body::to_bytes(body, limit).await {
        Ok(b) => b,
        Err(_) => {
            state.ip_gate.failed(&ip);
            return crate::http::error_response(too_big());
        }
    };
    // 4. Full verification and the operation, off the async threads.
    let (st, ip2) = (state.clone(), ip.clone());
    let r = crate::peer::handshake::blocking(move || handle(&st, &pctx, &octx, &op, &headers, &uri, &bytes, &ip2)).await;
    match r {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => crate::http::error_response(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle(state: &AppState, pctx: &PeerCtx, octx: &OpsCtx, op: &str, headers: &HeaderMap, uri: &Uri, body: &[u8], ip: &str) -> Result<Value> {
    let now = util::now_secs();
    let verified = (|| -> Result<(Verified, String)> {
        // SR5 #4: the signed authority must be this server's own name.
        check_authority(&state.config(), headers)?;
        let msg = msg_from(&Method::POST, headers, uri)?;
        let reg = state.peer_registry.load(&state.data_dir)?;
        let v = pctx.verifier.verify(&reg, &msg, body, now, true)?;
        Ok((v, msg.authority.to_ascii_lowercase()))
    })();
    let (v, host) = match verified {
        Ok(x) => x,
        Err(e) => {
            state.ip_gate.failed(ip);
            audit_auth_failure(state, &e, uri, ip);
            return Err(e);
        }
    };
    let mut info = AuditInfo::default();
    let r = run_op(state, octx, &v, &host, op, body, now, &mut info);
    write_peer_audit(state, octx, &v, op, &info, &r, ip, now);
    r
}

/// Everything after verification: parse the operation, apply grants, do the work.
#[allow(clippy::too_many_arguments)]
fn run_op(state: &AppState, octx: &OpsCtx, v: &Verified, host: &str, op: &str, body: &[u8], now: u64, info: &mut AuditInfo) -> Result<Value> {
    let op = check_op(op)?;
    let actor = v.acting_user.clone().ok_or_else(|| VaultError::bad_signature("vault-acting-user is missing"))?;
    // PROTOCOL 12: the per-peer bucket, then the (peer, acting user, class) bucket. A refused
    // call costs nothing and never reaches the grants or the disk.
    octx.limiter.check_peer_call(&v.peer, &actor, OpClass::of_op(op)?)?;
    let args = parse_args(body)?;
    // Fresh from disk on every call. An unreadable file grants nothing (fail closed).
    let table = PeerGrants::load(&state.data_dir)?;
    // PROTOCOL 4 / ACCESS-REQUESTS 6.5: delegated rows are cut down to what the granting user
    // may still delegate right now; an introduced peer never gets more than read.
    let introduced = state.peer_registry.load(&state.data_dir)?.peer(&v.peer).is_some_and(|p| p.status == PeerStatus::Introduced);
    let grants = effective_grants(&state.config(), table.active_for(&actor, now), introduced);
    let token = Token {
        label: format!("peer:{}", v.peer),
        user: actor.clone(),
        sha256: String::new(),
        grants: grants.iter().map(|g| Grant { folder: g.folder.clone(), access: g.access }).collect(),
        private: peer_private(&state.config(), &grants),
    };
    let mut c = Call { state, octx, sum_budget: SUM_BUDGET_BYTES, grants, token, actor, peer: v.peer.clone(), host: host.to_string(), table, info };
    c.dispatch(op, &args)
}

fn check_op(op: &str) -> Result<&'static str> {
    OPS.iter().copied().find(|o| *o == op).ok_or_else(|| {
        VaultError::bad_request(format!("unknown operation {op:?}; valid options: {}", OPS.join(", ")))
            .with_details(json!({ "reason": "unknown_operation", "valid": OPS }))
    })
}

fn parse_args(body: &[u8]) -> Result<Map<String, Value>> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(VaultError::bad_request("body must be a JSON object")),
    }
}

fn opt_str<'a>(a: &'a Map<String, Value>, k: &str) -> Result<Option<&'a str>> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(VaultError::bad_request(format!("field {k:?} must be a string"))),
    }
}

fn need_str<'a>(a: &'a Map<String, Value>, k: &str) -> Result<&'a str> {
    opt_str(a, k)?.ok_or_else(|| VaultError::bad_request(format!("missing field {k:?}")))
}

fn opt_u64(a: &Map<String, Value>, k: &str) -> Result<Option<u64>> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| VaultError::bad_request(format!("field {k:?} must be a non-negative integer"))),
    }
}

/// An integer option within `1..=max`; out-of-range values are rejected, not clamped.
fn ranged(a: &Map<String, Value>, k: &str, default: u64, max: u64) -> Result<u64> {
    let n = opt_u64(a, k)?.unwrap_or(default);
    if n == 0 || n > max {
        return Err(VaultError::bad_request(format!("field {k:?} must be between 1 and {max}")));
    }
    Ok(n)
}

/// `sha256:<hex>` for the wire.
pub fn wire_sum(hex: &str) -> String {
    format!("sha256:{hex}")
}

/// Parse `sha256:<64 lowercase hex>` into bare hex.
pub fn parse_sum(s: &str) -> Result<String> {
    let bad = || VaultError::bad_request(format!("checksum must look like sha256:<64 lowercase hex characters>, got {s:?}"));
    let hex = s.strip_prefix("sha256:").ok_or_else(bad)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(bad());
    }
    Ok(hex.to_string())
}

/// Store errors reach a peer without the local `forbidden` wording: grants were already
/// checked on the normalized path, so a `forbidden` from the store is a symlink that leaves the
/// granted area, and an outside path is `not_found` for peers (no existence leak).
fn map_store(e: VaultError) -> VaultError {
    if e.kind == Kind::Forbidden {
        VaultError::not_found("path is not accessible")
    } else {
        e
    }
}

fn iso(secs: i64) -> String {
    util::rfc3339(secs.max(0) as u64)
}

struct Call<'a> {
    state: &'a AppState,
    octx: &'a OpsCtx,
    /// Bytes this call may still hash for `list` / `search` checksums (cache misses only).
    sum_budget: u64,
    /// The acting user's active grants (full rows, for ids).
    grants: Vec<PeerGrant>,
    /// Synthetic token handed to the store.
    token: Token,
    actor: String,
    /// The verified peer's server name.
    peer: String,
    host: String,
    table: PeerGrants,
    info: &'a mut AuditInfo,
}

impl Call<'_> {
    fn store(&self) -> &Store {
        &self.state.store
    }

    fn notes_path(&self, rel: &str) -> PathBuf {
        self.state.data_dir.join("notes").join(rel)
    }

    /// The path on disk when it still lands inside a granted folder after symlinks are resolved. A
    /// link that leaves the grant answers as if the note did not exist, so neither its size nor its
    /// checksum can be learned through a conflict answer.
    fn inside_root(&self, rel: &str) -> Option<PathBuf> {
        let p = self.notes_path(rel);
        let real = fs::canonicalize(&p).ok()?;
        let root = fs::canonicalize(self.state.data_dir.join("notes")).ok()?;
        // Where the link really lands must itself be covered by one of the caller's grants.
        let landed = real.strip_prefix(&root).ok()?.to_string_lossy().replace('\\', "/");
        if self.token.private.blocks(&landed) {
            return None;
        }
        deciding_grant(&self.grants, &landed).map(|_| p)
    }

    /// Access check on a normalized path. Outside every grant: `not_found`. Inside a grant that
    /// is too low: `forbidden` with `required`.
    fn require(&mut self, rel: &str, need: Access) -> Result<()> {
        // Private homes: another user's home looks like a path that does not exist.
        if self.token.private.blocks(rel) {
            return Err(VaultError::not_found(format!("no note or folder '{rel}'")));
        }
        match deciding_grant(&self.grants, rel) {
            None => Err(VaultError::not_found(format!("no note or folder '{rel}'"))),
            Some(g) if g.access < need => Err(VaultError::forbidden(format!("your grant for '{}' is read-only", folder_wire(&g.folder)))
                .with_details(json!({ "required": "readwrite", "grant_access": "read" }))),
            Some(g) => {
                self.info.grant_id = Some(g.id.clone());
                Ok(())
            }
        }
    }

    /// A folder may be listed or searched when it is inside a grant or an ancestor of one.
    fn require_dir_visible(&mut self, rel: &str) -> Result<()> {
        if self.token.private.hides_dir(rel) {
            return Err(VaultError::not_found(format!("no folder '{rel}'")));
        }
        if let Some(g) = deciding_grant(&self.grants, rel) {
            self.info.grant_id = Some(g.id.clone());
            return Ok(());
        }
        if let Some(g) = self.grants.iter().find(|g| paths::covers(rel, &g.folder)) {
            self.info.grant_id = Some(g.id.clone());
            return Ok(());
        }
        Err(VaultError::not_found(format!("no folder '{rel}'")))
    }

    fn dispatch(&mut self, op: &str, a: &Map<String, Value>) -> Result<Value> {
        match op {
            "whoami" => Ok(self.whoami()),
            "grants" => Ok(self.grants_op()),
            "list" => self.list(a),
            "read" => self.read(a),
            "search" => self.search(a),
            // F13: share links for peer users (`peer::viewer` has the logic). Creating one needs
            // readwrite on the target, like the local rule.
            "share.create" => {
                let rel = paths::normalize(need_str(a, "path")?)?;
                self.require(&rel, Access::ReadWrite)?;
                self.info.path = Some(rel);
                crate::peer::viewer::owner_share_create(self.store(), &self.token, a)
            }
            "share.revoke" => crate::peer::viewer::owner_share_revoke(self.store(), &self.token, a),
            _ => self.write_op(op, a),
        }
    }

    /// Write-type operations run one at a time (so `absent` and checksum checks cannot race
    /// each other) and honour `idempotency_key`: the same key with the same request returns the
    /// stored result instead of writing again.
    fn write_op(&mut self, op: &str, a: &Map<String, Value>) -> Result<Value> {
        // Grants are checked before anything else, so a stored result is never replayed to a
        // caller whose grant is gone (SR5 #8).
        self.grant_precheck(op, a)?;
        let octx = self.octx;
        let _guard = octx.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        // The peer may have been revoked or its key rotated while this call waited (SR5 #9).
        self.still_active()?;
        let key = match opt_str(a, "idempotency_key")? {
            Some(k) => Some(valid_idempotency_key(k)?.to_string()),
            None => None,
        };
        self.info.idempotency_key = key.clone();
        let now = util::now_secs();
        let slot = key.as_ref().map(|k| format!("{}|{}|{k}", self.peer, self.actor));
        let req_hash = {
            let mut m = a.clone();
            m.remove("idempotency_key");
            sha256_hex(format!("{op}\n{}", Value::Object(m)).as_bytes())
        };
        if let Some(slot) = &slot {
            let table = IdemTable::load(&self.state.data_dir, now)?;
            if let Some(e) = table.entries.get(slot) {
                if e.op != op || e.req_hash != req_hash {
                    return Err(VaultError::conflict("this idempotency_key was already used for a different request")
                        .with_details(json!({ "reason": "idempotency_key_reuse" })));
                }
                if let Some(p) = e.result.get("path").and_then(Value::as_str) {
                    self.info.path = Some(p.to_string());
                }
                self.info.replayed = true;
                self.info.checksum_after = e.result.get("checksum").and_then(Value::as_str).map(str::to_string);
                return Ok(e.result.clone());
            }
        }
        let result = match op {
            "write" => self.write(a),
            "edit" => self.edit(a),
            "append" => self.append(a),
            "move" => self.move_op(a),
            "delete" => self.delete(a),
            _ => Err(VaultError::internal("operation is not wired")),
        }?;
        if let Some(slot) = slot {
            let mut table = IdemTable::load(&self.state.data_dir, now)?;
            if table.entries.len() >= IDEMPOTENCY_MAX {
                // The write already happened; say so rather than lose the key silently.
                return Err(VaultError::overloaded("idempotency table is full; the write was applied")
                    .with_outcome("applied")
                    .with_details(json!({ "result": result })));
            }
            table.entries.insert(slot, IdemEntry { op: op.to_string(), req_hash, expires: now + IDEMPOTENCY_TTL_SECS, result: result.clone() });
            table.save(&self.state.data_dir)?;
        }
        Ok(result)
    }

    fn grant_precheck(&mut self, op: &str, a: &Map<String, Value>) -> Result<()> {
        match op {
            "write" | "edit" | "append" | "delete" => {
                let rel = paths::note_path(need_str(a, "path")?)?;
                self.require(&rel, Access::ReadWrite)
            }
            "move" => {
                let from = paths::note_path(need_str(a, "from")?)?;
                self.require(&from, Access::ReadWrite)
            }
            _ => Ok(()),
        }
    }

    /// The caller must still be an active peer, with the key it signed with, right now.
    fn still_active(&self) -> Result<()> {
        let reg = self.state.peer_registry.load(&self.state.data_dir)?;
        match reg.peers.iter().find(|p| p.name == self.peer) {
            Some(p) if matches!(p.status, PeerStatus::Active | PeerStatus::Introduced) => Ok(()),
            _ => Err(VaultError::forbidden("peer is not active").with_details(json!({ "reason": "peer_revoked" }))),
        }
    }

    /// Response shape of write, edit and append.
    fn write_answer(&mut self, rel: &str, sum_hex: &str, created: bool) -> Value {
        let sum = wire_sum(sum_hex);
        self.info.checksum_after = Some(sum.clone());
        let mtime = self.stat(rel).map(|s| iso(s.1));
        json!({ "path": rel, "checksum": sum, "mtime": mtime, "author": self.actor, "created": created })
    }

    /// Current checksum of a note as `sha256:..`, or None when it is missing or unreadable.
    fn current_sum(&self, rel: &str) -> Option<String> {
        self.disk_sum(rel)
    }

    fn conflict_with(&self, rel: &str, msg: &str) -> VaultError {
        VaultError::conflict(msg.to_string()).with_details(json!({ "current_checksum": self.current_sum(rel) }))
    }

    fn write(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let content = need_str(a, "content")?;
        let rel = paths::note_path(need_str(a, "path")?)?;
        self.info.path = Some(rel.clone());
        self.require(&rel, Access::ReadWrite)?;
        let cond = parse_condition(a, "if_checksum")?;
        if cond == Cond::Unconditional && self.table.unconditional_write != UnconditionalWrite::Allow {
            return Err(VaultError::bad_request(
                "if_checksum is required: use \"absent\" for a new note or sha256:<hex> for an existing one (unconditional overwrite is not enabled on this server)",
            )
            .with_details(json!({ "reason": "if_checksum_required", "valid": ["absent", "sha256:<hex>"] })));
        }
        let existed = self.stat(&rel).is_some();
        if !existed && fs::symlink_metadata(self.notes_path(&rel)).is_ok() {
            // Something is there but it lands outside the grant (a link): not accessible, no details.
            return Err(VaultError::not_found("path is not accessible"));
        }
        self.info.checksum_before = self.current_sum(&rel);
        let expected = match &cond {
            Cond::Absent if existed => return Err(self.conflict_with(&rel, "the note already exists")),
            Cond::Sum(want) => {
                let cur = self.info.checksum_before.clone();
                if cur.as_deref() != Some(&wire_sum(want)) {
                    return Err(self.conflict_with(&rel, "checksum mismatch"));
                }
                Some(want.clone())
            }
            _ => None,
        };
        let absent = cond == Cond::Absent;
        let r = self.store().write_cond(&self.token, &rel, content, false, expected.as_deref(), absent).map_err(map_store)?;
        self.info.bytes = Some(content.len() as u64);
        Ok(self.write_answer(&r.path, &r.checksum, r.created))
    }

    fn edit(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let rel = paths::note_path(need_str(a, "path")?)?;
        self.info.path = Some(rel.clone());
        self.require(&rel, Access::ReadWrite)?;
        let want = parse_sum(need_str(a, "checksum")?)?;
        let old = need_str(a, "old_text")?;
        let new = opt_str(a, "new_text")?.ok_or_else(|| VaultError::bad_request("missing field \"new_text\""))?;
        let replace_all = match a.get("replace_all") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(VaultError::bad_request("field \"replace_all\" must be true or false")),
        };
        let cur = self.store().read(&self.token, &rel).map_err(map_store)?;
        self.info.checksum_before = Some(wire_sum(&cur.checksum));
        if cur.checksum != want {
            return Err(VaultError::conflict("checksum mismatch").with_details(json!({ "current_checksum": wire_sum(&cur.checksum) })));
        }
        if old.is_empty() {
            return Err(VaultError::bad_request("old_text must not be empty").with_details(json!({ "reason": "old_text_not_found" })));
        }
        let count = cur.content.matches(old).count();
        if count == 0 {
            return Err(VaultError::bad_request("old_text was not found in the note").with_details(json!({ "reason": "old_text_not_found" })));
        }
        if count > 1 && !replace_all {
            return Err(VaultError::bad_request(format!("old_text occurs {count} times; add context or set replace_all"))
                .with_details(json!({ "reason": "old_text_ambiguous", "occurrences": count })));
        }
        let updated = if replace_all { cur.content.replace(old, new) } else { cur.content.replacen(old, new, 1) };
        let r = self.store().write(&self.token, &rel, &updated, false, Some(&cur.checksum)).map_err(map_store)?;
        self.info.bytes = Some(updated.len() as u64);
        Ok(self.write_answer(&r.path, &r.checksum, false))
    }

    fn append(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let content = need_str(a, "content")?;
        let rel = paths::note_path(need_str(a, "path")?)?;
        self.info.path = Some(rel.clone());
        self.require(&rel, Access::ReadWrite)?;
        let create = match a.get("create") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(VaultError::bad_request("field \"create\" must be true or false")),
        };
        if !create && self.stat(&rel).is_none() {
            return Err(VaultError::not_found(format!("no note '{rel}'; pass create:true to create it")));
        }
        self.info.checksum_before = self.current_sum(&rel);
        let r = self.store().write(&self.token, &rel, content, true, None).map_err(map_store)?;
        self.info.bytes = Some(content.len() as u64);
        Ok(self.write_answer(&r.path, &r.checksum, r.created))
    }

    /// `if_checksum` for move and delete: absent means unconditional (the note is only moved
    /// or trashed, nothing is lost), a value must match the note on disk.
    fn check_if_sum(&mut self, rel: &str, a: &Map<String, Value>) -> Result<Option<String>> {
        self.info.checksum_before = self.current_sum(rel);
        if let Some(s) = opt_str(a, "if_checksum")? {
            let want = parse_sum(s)?;
            if self.info.checksum_before.as_deref() != Some(&wire_sum(&want)) {
                return Err(self.conflict_with(rel, "checksum mismatch"));
            }
            // The store compares again under its own lock, so nothing can slip in between.
            return Ok(Some(want));
        }
        Ok(None)
    }

    fn move_op(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let from = paths::note_path(need_str(a, "from")?)?;
        let to = paths::note_path(need_str(a, "to")?)?;
        self.info.path = Some(from.clone());
        self.info.path_to = Some(to.clone());
        // Both ends need readwrite. A destination outside every grant is refused as `not_found`
        // like any other outside path; a read-only destination is `forbidden`.
        self.require(&from, Access::ReadWrite)?;
        self.require(&to, Access::ReadWrite).map_err(|e| {
            if e.kind == Kind::NotFound {
                VaultError::not_found("the destination is outside your grants; a move cannot leave them")
            } else {
                e
            }
        })?;
        let want = self.check_if_sum(&from, a)?;
        let r = self.store().move_note_if(&self.token, &from, &to, false, want.as_deref()).map_err(map_store)?;
        let sum = self.disk_sum(&r.to);
        self.info.checksum_after = sum.clone();
        Ok(json!({ "from": r.from, "to": r.to, "checksum": sum }))
    }

    fn delete(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let rel = paths::note_path(need_str(a, "path")?)?;
        self.info.path = Some(rel.clone());
        self.require(&rel, Access::ReadWrite)?;
        let want = self.check_if_sum(&rel, a)?;
        let r = self.store().delete_if(&self.token, &rel, want.as_deref()).map_err(map_store)?;
        let name = rel.rsplit('/').next().unwrap_or(&rel);
        let trashed = newest_trash_entry(&self.state.data_dir.join(".trash"), name).map(|f| format!(".trash/{f}"));
        Ok(json!({ "path": r.path, "deleted": r.deleted, "trashed_to": trashed }))
    }

    fn whoami(&self) -> Value {
        json!({ "user": self.actor, "server": self.host, "protocol": PROTOCOL })
    }

    fn grants_op(&self) -> Value {
        let list: Vec<Value> = self
            .grants
            .iter()
            .map(|g| json!({ "folder": folder_wire(&g.folder), "access": g.access, "id": g.id }))
            .collect();
        json!({ "grants": list })
    }

    /// (size, mtime seconds) of a note on disk.
    fn stat(&self, rel: &str) -> Option<(u64, i64)> {
        fs::metadata(self.inside_root(rel)?).ok().map(|m| (m.len(), m.mtime()))
    }

    /// Checksum of the exact bytes on disk (None when unreadable or over the note cap).
    fn disk_sum(&self, rel: &str) -> Option<String> {
        let f = fs::File::open(self.inside_root(rel)?).ok()?;
        let mut buf = Vec::new();
        f.take(MAX_NOTE_BYTES as u64 + 1).read_to_end(&mut buf).ok()?;
        (buf.len() <= MAX_NOTE_BYTES).then(|| wire_sum(&sha256_hex(&buf)))
    }

    /// Checksum for `list` / `search` entries: cached by (path, mtime, size) so unchanged files
    /// are not hashed again, and bounded by a per-call byte budget for cache misses (SR5 #6).
    /// `None` means "not computed here"; `read` gives the checksum of one note.
    fn listing_sum(&mut self, rel: &str) -> Option<String> {
        let (size, mtime) = self.stat(rel)?;
        let key = (rel.to_string(), mtime, 0i64, size);
        if let Some(v) = self.octx.sums.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return Some(v.clone());
        }
        if size > self.sum_budget {
            return None;
        }
        self.sum_budget -= size;
        let sum = self.disk_sum(rel)?;
        let mut cache = self.octx.sums.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= SUM_CACHE_MAX {
            cache.clear();
        }
        cache.insert(key, sum.clone());
        Some(sum)
    }

    fn list(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let folder = paths::normalize(opt_str(a, "path")?.unwrap_or(""))?;
        self.info.path = Some(folder.clone());
        let depth = ranged(a, "depth", 1, MAX_LIST_DEPTH)?;
        let limit = ranged(a, "limit", DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT)? as usize;
        let after = match opt_str(a, "cursor")? {
            Some(c) => Some(decode_cursor(c)?),
            None => None,
        };
        self.require_dir_visible(&folder)?;
        let mut flat: Vec<(String, &'static str)> = Vec::new();
        self.collect(&folder, depth, &mut flat)?;
        flat.sort();
        let mut page: Vec<&(String, &'static str)> = flat.iter().filter(|(p, _)| after.as_deref().is_none_or(|x| p.as_str() > x)).take(limit + 1).collect();
        let more = page.len() > limit;
        page.truncate(limit);
        let next_cursor = if more { page.last().map(|(p, _)| encode_cursor(p)) } else { None };
        let page: Vec<(String, &'static str)> = page.into_iter().cloned().collect();
        let mut entries: Vec<Value> = Vec::new();
        for (p, kind) in &page {
            let st = self.stat(p);
            entries.push(if *kind == "dir" {
                json!({ "path": p, "kind": "dir", "size": null, "mtime": st.map(|s| iso(s.1)), "checksum": null })
            } else {
                let sum = self.listing_sum(p);
                json!({ "path": p, "kind": "file", "size": st.map(|s| s.0), "mtime": st.map(|s| iso(s.1)), "checksum": sum })
            });
        }
        Ok(json!({ "path": folder, "entries": entries, "next_cursor": next_cursor }))
    }

    fn collect(&self, folder: &str, depth: u64, out: &mut Vec<(String, &'static str)>) -> Result<()> {
        let r = self.store().list(&self.token, folder).map_err(map_store)?;
        for e in r.entries {
            if out.len() >= MAX_LIST_COLLECT {
                return Err(VaultError::bad_request("too many entries; list a narrower folder or use a smaller depth").with_details(json!({ "reason": "too_many_entries" })));
            }
            if e.kind == "dir" && depth > 1 {
                self.collect(&e.path, depth - 1, out)?;
            }
            out.push((e.path, e.kind));
        }
        Ok(())
    }

    fn read(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let rel = paths::note_path(need_str(a, "path")?)?;
        self.info.path = Some(rel.clone());
        self.require(&rel, Access::Read)?;
        let r = self.store().read(&self.token, &rel).map_err(map_store)?;
        let (size, mtime) = self.stat(&rel).unwrap_or((r.content.len() as u64, 0));
        let author = r.frontmatter.get("author").or_else(|| r.frontmatter.get("from")).cloned();
        let sum = wire_sum(&r.checksum);
        self.info.checksum_after = Some(sum.clone());
        self.info.bytes = Some(size);
        Ok(json!({ "path": rel, "content": r.content, "checksum": sum, "mtime": iso(mtime), "size": size, "author": author }))
    }

    fn search(&mut self, a: &Map<String, Value>) -> Result<Value> {
        let query = need_str(a, "query")?;
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(VaultError::bad_request(format!("query is limited to {MAX_QUERY_CHARS} characters")));
        }
        let scope = paths::normalize(opt_str(a, "scope")?.unwrap_or(""))?;
        self.info.path = Some(scope.clone());
        let limit = ranged(a, "limit", DEFAULT_SEARCH_LIMIT, MAX_SEARCH_LIMIT)? as usize;
        let offset = match opt_str(a, "cursor")? {
            Some(c) => decode_offset(c)?,
            None => 0,
        };
        if self.grants.is_empty() && scope.is_empty() {
            return Ok(json!({ "results": [], "next_cursor": null }));
        }
        self.require_dir_visible(&scope)?;
        let r = self.store().search(&self.token, query, if scope.is_empty() { None } else { Some(&scope) }).map_err(map_store)?;
        let total = r.hits.len();
        let end = (offset + limit).min(total);
        let mut sums: std::collections::HashMap<String, (Option<String>, Option<String>)> = std::collections::HashMap::new();
        let mut results = Vec::new();
        for (i, h) in r.hits.iter().enumerate().skip(offset).take(limit) {
            if !sums.contains_key(&h.path) {
                let v = (self.listing_sum(&h.path), self.stat(&h.path).map(|s| iso(s.1)));
                sums.insert(h.path.clone(), v);
            }
            let (sum, mtime) = sums[&h.path].clone();
            // Rank-derived: only the order is meaningful (PROTOCOL 10, scores are not comparable).
            let score = 1.0 / (1.0 + i as f64);
            results.push(json!({ "path": h.path, "line": h.line, "snippet": h.text, "score": score, "checksum": sum, "mtime": mtime }));
        }
        let next_cursor = if end < total { Some(encode_offset(end)) } else { None };
        let mut out = json!({ "results": results, "next_cursor": next_cursor });
        if r.truncated {
            out["truncated"] = json!(true);
        }
        if r.skipped_count > 0 {
            out["skipped_count"] = json!(r.skipped_count);
            out["skipped"] = json!(r.skipped);
        }
        Ok(out)
    }
}

// ---- audit (PROTOCOL 13) -------------------------------------------------------------------------

pub const PEER_AUDIT_FILE: &str = "peer-audit.log";
const PEER_AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
const PEER_AUDIT_KEEP: usize = 5;

/// A ULID: 48-bit millisecond time and 80 random bits in Crockford base32 (26 characters).
fn ulid() -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0) & ((1u128 << 48) - 1);
    let rnd = util::random_bytes::<10>();
    let mut low = 0u128;
    for b in rnd {
        low = (low << 8) | b as u128;
    }
    let n = (ms << 80) | low;
    (0..26).rev().map(|i| ALPHABET[((n >> (5 * i)) & 31) as usize] as char).collect()
}

fn rotated(base: &Path, n: usize) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// One audit line per verified peer call, ok or not. Fields as PROTOCOL 13: `id`, `ts`, `op`,
/// `path`, `path_to`, `actor`, `via` (`peer:<host>`), `token_id`/`share_id` (null here),
/// `grant_id` (null on denial), `result` (`ok` or the error code), `outcome`, `checksum_before`,
/// `checksum_after`, `bytes`, `request_nonce`, `idempotency_key`, `keyid`, `peer_addr`; plus
/// `peer` (the verified host). Note bodies are never written, and every client-controlled
/// string is cut to length and stripped of control characters.
#[allow(clippy::too_many_arguments)]
fn write_peer_audit(state: &AppState, octx: &OpsCtx, v: &Verified, op: &str, info: &AuditInfo, r: &Result<Value>, ip: &str, now: u64) {
    let (result, outcome) = match r {
        Ok(_) if info.replayed => ("ok".to_string(), "not_applied"),
        Ok(_) => ("ok".to_string(), "applied"),
        Err(e) => (e.code().to_string(), e.outcome()),
    };
    let homes = crate::config::Private::all_homes(&state.config());
    let clean = |s: &Option<String>, n: usize| s.as_ref().map(|s| util::clean_field(&homes.redact(s), n));
    let line = json!({
        "id": ulid(),
        "ts": util::rfc3339(now),
        "op": util::clean_field(op, 32),
        "path": clean(&info.path, 256),
        "path_to": clean(&info.path_to, 256),
        "actor": util::clean_field(v.acting_user.as_deref().unwrap_or("-"), 128),
        "via": format!("peer:{}", util::clean_field(&v.peer, 128)),
        "peer": util::clean_field(&v.peer, 128),
        "token_id": null,
        "share_id": null,
        "grant_id": if result == "ok" { info.grant_id.clone() } else { None },
        "result": util::clean_field(&result, 32),
        "outcome": outcome,
        "checksum_before": info.checksum_before,
        "checksum_after": info.checksum_after,
        "bytes": info.bytes,
        "request_nonce": util::clean_field(&v.nonce, 64),
        "idempotency_key": clean(&info.idempotency_key, 128),
        "keyid": util::clean_field(&v.keyid, 160),
        "idempotent_replay": info.replayed,
        "peer_addr": util::clean_field(ip, 64),
    });
    let mut text = line.to_string();
    text.push('\n');
    let _g = octx.audit_lock.lock().unwrap_or_else(|e| e.into_inner());
    let path = state.data_dir.join(PEER_AUDIT_FILE);
    let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if size > 0 && size + text.len() as u64 > PEER_AUDIT_MAX_BYTES {
        let _ = fs::remove_file(rotated(&path, PEER_AUDIT_KEEP));
        for n in (1..PEER_AUDIT_KEEP).rev() {
            let _ = fs::rename(rotated(&path, n), rotated(&path, n + 1));
        }
        let _ = fs::rename(&path, rotated(&path, 1));
    }
    let res = fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&path).and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = res {
        eprintln!("vault: peer audit write failed: {e}");
    }
}

/// Valid values of `GET /v1/admin/audit?via=`.
pub const AUDIT_VIA_OPTIONS: &[&str] = &["all", "peer", "local"];
const AUDIT_PARAMS: &[&str] = &["limit", "via", "peer"];
const AUDIT_MAX_LIMIT: u64 = 1000;
const AUDIT_TAIL_BYTES: u64 = 4 * 1024 * 1024;

/// The last `max` bytes of a log as JSON lines (a cut first line is dropped, bad lines skipped).
fn read_tail(path: &Path, max: u64) -> Vec<Value> {
    let Ok(mut f) = fs::File::open(path) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max);
    if std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if f.take(max).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if start > 0 {
        lines.next();
    }
    lines.filter_map(|l| serde_json::from_str::<Value>(l).ok()).collect()
}

/// An admin-capable bearer token (admin role and a root readwrite grant), else the same 404 as
/// an unknown path (the endpoint is not advertised to callers without credentials).
fn audit_admin(state: &AppState, headers: &HeaderMap) -> Result<()> {
    crate::peer::handshake::require_admin(state, headers).map(|_| ()).map_err(|_| VaultError::not_found("not found"))
}

/// `GET /v1/admin/audit?limit=N&via=all|peer|local&peer=<host>`: newest first. Reads the peer
/// audit log and the general `audit.log` (peer authentication failures and local calls).
async fn audit_route(axum::extract::State(state): axum::extract::State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Query(q): Query<std::collections::HashMap<String, String>>) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    if let Err(e) = state.ip_gate.admit(&ip) {
        return crate::http::error_response(e);
    }
    let st = state.clone();
    let r = crate::peer::handshake::blocking(move || {
        let state = st;
        if let Err(e) = audit_admin(&state, &headers) {
            state.ip_gate.failed(&ip);
            return Err(e);
        }
        if let Some(bad) = q.keys().find(|k| !AUDIT_PARAMS.contains(&k.as_str())) {
            return Err(VaultError::bad_request(format!("unknown parameter {bad:?}; valid parameters: {}", AUDIT_PARAMS.join(", "))));
        }
        let limit = match q.get("limit") {
            None => 100,
            Some(s) => s.parse::<u64>().ok().filter(|n| (1..=AUDIT_MAX_LIMIT).contains(n)).ok_or_else(|| VaultError::bad_request(format!("limit must be a number from 1 to {AUDIT_MAX_LIMIT}")))?,
        } as usize;
        let via = q.get("via").map(String::as_str).unwrap_or("all");
        if !AUDIT_VIA_OPTIONS.contains(&via) {
            return Err(VaultError::bad_request(format!("unknown via {via:?}; valid options: {}", AUDIT_VIA_OPTIONS.join(", "))));
        }
        let peer = q.get("peer").map(String::as_str);
        let mut all = Vec::new();
        for name in [PEER_AUDIT_FILE, "audit.log"] {
            let base = state.data_dir.join(name);
            all.extend(read_tail(&base, AUDIT_TAIL_BYTES));
            all.extend(read_tail(&rotated(&base, 1), AUDIT_TAIL_BYTES));
        }
        let is_peer = |e: &Value| e.get("via").and_then(Value::as_str).is_some_and(|v| v.starts_with("peer:"));
        all.retain(|e| match via {
            "peer" => is_peer(e),
            "local" => !is_peer(e),
            _ => true,
        });
        if let Some(p) = peer {
            let want = format!("peer:{p}");
            all.retain(|e| e.get("via").and_then(Value::as_str) == Some(want.as_str()));
        }
        let key = |e: &Value| (e.get("ts").and_then(Value::as_str).unwrap_or("").to_string(), e.get("id").and_then(Value::as_str).unwrap_or("").to_string());
        all.sort_by_key(|e| std::cmp::Reverse(key(e)));
        all.truncate(limit);
        Ok(json!({ "entries": all }))
    })
    .await;
    match r {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => crate::http::error_response(e),
    }
}

// ---- write helpers -----------------------------------------------------------------------------

/// What `if_checksum` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cond {
    /// Missing or null: overwrite whatever is there (only where the admin allows it).
    Unconditional,
    /// `"absent"`: the note must not exist.
    Absent,
    /// `sha256:<hex>` (hex only): the note must have exactly this content.
    Sum(String),
}

fn parse_condition(a: &Map<String, Value>, k: &str) -> Result<Cond> {
    match opt_str(a, k)? {
        None => Ok(Cond::Unconditional),
        Some("absent") => Ok(Cond::Absent),
        Some(s) => parse_sum(s).map(Cond::Sum).map_err(|_| {
            VaultError::bad_request(format!("{k} must be \"absent\" or sha256:<64 lowercase hex characters>, got {s:?}"))
                .with_details(json!({ "reason": "bad_if_checksum", "valid": ["absent", "sha256:<hex>"] }))
        }),
    }
}

fn valid_idempotency_key(k: &str) -> Result<&str> {
    let ok = (8..=128).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if ok {
        Ok(k)
    } else {
        Err(VaultError::bad_request("idempotency_key must be 8 to 128 characters of letters, digits, '-', '_', '.' or ':' (a UUID works)")
            .with_details(json!({ "reason": "bad_idempotency_key" })))
    }
}

/// The newest file in the trash folder that came from a note called `name`: names are
/// `<ms>-<name>` or `<ms>-<n>-<name>`.
fn newest_trash_entry(trash: &Path, name: &str) -> Option<String> {
    let suffix = format!("-{name}");
    let mut best: Option<((u128, u32), String)> = None;
    for e in fs::read_dir(trash).ok()?.flatten() {
        let Ok(f) = e.file_name().into_string() else { continue };
        let Some(prefix) = f.strip_suffix(&suffix) else { continue };
        let (stamp, n) = match prefix.split_once('-') {
            Some((a, b)) => (a.parse::<u128>().ok(), b.parse::<u32>().ok()),
            None => (prefix.parse::<u128>().ok(), Some(0)),
        };
        let (Some(stamp), Some(n)) = (stamp, n) else { continue };
        if best.as_ref().is_none_or(|(k, _)| (stamp, n) > *k) {
            best = Some(((stamp, n), f));
        }
    }
    best.map(|(_, f)| f)
}

/// Remembered idempotency keys: `<data>/peer-idempotency.json` (mode 0600, atomic writes).
#[derive(Debug, Default, Serialize, Deserialize)]
struct IdemTable {
    entries: std::collections::BTreeMap<String, IdemEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdemEntry {
    op: String,
    req_hash: String,
    expires: u64,
    /// The stored answer: path, checksum, mtime, author. Never note content.
    result: Value,
}

impl IdemTable {
    /// Load and drop entries that expired before `now`. A damaged file is an error (a keyed
    /// write cannot be checked, so it is refused).
    fn load(data_dir: &Path, now: u64) -> Result<IdemTable> {
        let path = data_dir.join(IDEMPOTENCY_FILE);
        let mut t: IdemTable = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| storage_err(&path, e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => IdemTable::default(),
            Err(e) => return Err(storage_err(&path, e)),
        };
        t.entries.retain(|_, e| e.expires > now);
        Ok(t)
    }

    fn save(&self, data_dir: &Path) -> Result<()> {
        let path = data_dir.join(IDEMPOTENCY_FILE);
        let text = serde_json::to_string(self).map_err(|e| storage_err(&path, e))?;
        let tmp = data_dir.join(format!(".peer-idempotency.json.{}.tmp", util::b64url(&util::random_bytes::<6>())));
        let result = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(storage_err(&path, e));
        }
        Ok(())
    }
}

// ---- opaque cursors (base64url of JSON) ----------------------------------------------------------

fn encode_cursor(after: &str) -> String {
    util::b64url(json!({ "after": after }).to_string().as_bytes())
}

fn decode_cursor(c: &str) -> Result<String> {
    let bad = || VaultError::bad_request("invalid cursor");
    let raw = URL_SAFE_NO_PAD.decode(c).map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
    v.get("after").and_then(Value::as_str).map(str::to_string).ok_or_else(bad)
}

fn encode_offset(n: usize) -> String {
    util::b64url(json!({ "offset": n }).to_string().as_bytes())
}

fn decode_offset(c: &str) -> Result<usize> {
    let bad = || VaultError::bad_request("invalid cursor");
    let raw = URL_SAFE_NO_PAD.decode(c).map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
    v.get("offset").and_then(Value::as_u64).map(|n| n as usize).ok_or_else(bad)
}
