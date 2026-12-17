//! Federation: planned key rotation (PROTOCOL section 6) and peer revoke (section 7).
//!
//! Rotation. The owner of a key announces a new one with a signed statement:
//! `POST /v1/peer/rotate`, a normal signed peer request (made with the OLD key) whose JSON body
//! is `{type:"key-rotation", server, old_kid, new_public, seq, valid_from, signature,
//! new_key_proof}`. `signature` is the old key's and `new_key_proof` the new key's signature over
//! the same canonical text (`canonical`), so a statement can neither be forged nor name a key its
//! sender does not hold. The receiver accepts it only when:
//! - the request verifies (steps 1-7) and was signed by the peer's CURRENT key (a key that is
//!   only inside an overlap window may not rotate again): else `key_mismatch`;
//! - both inline signatures verify (`bad_signature`);
//! - `seq` is higher than the last one seen from that peer (`conflict`, reason
//!   `seq_not_increasing`); the same `seq` with the same new key again is an idempotent success;
//! - `valid_from` is within 5 minutes of the receiver's clock (`expired`).
//!
//! Then `Registry::replace_key` moves the old key into `key_history` for 24 h, so calls signed
//! with it keep working until `valid_until` and fail with `key_mismatch` after.
//!
//! The sender side (`POST /v1/admin/peers/rotate-key`, `vault peer rotate-key`) keeps the new key
//! in `keys/rotation.toml` as "pending" until every active peer acknowledged (or `force`), and
//! only then replaces `keys/server.ed25519`; a retry reuses the same pending key and `seq`.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{HeaderMap, Method, Uri},
    response::Response,
    routing::post,
    Extension, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, Verifier as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    error::{Result, VaultError},
    http::{AppState, Peer},
    peer::{
        client::remote_error,
        handshake::{audit_ev, admin_gate, blocking, check_authority, http_post, json_body, load_registry, msg_from, my_server, need, reply, signed_headers, PeerCtx},
        identity::{self, Identity},
        ops::PeerGrants,
        registry::{PeerStatus, Registry},
        verify::Verified,
    },
    util,
};

/// How long the old key stays valid after a rotation (PROTOCOL section 6).
pub const OVERLAP_SECS: u64 = 24 * 3600;
/// How far `valid_from` may differ from the receiver's clock.
pub const MAX_SKEW_SECS: u64 = 300;
const STATEMENT_TYPE: &str = "key-rotation";
const BODY_LIMIT: usize = 4 * 1024;

pub fn routes() -> Router<Arc<AppState>> {
    let lim = DefaultBodyLimit::max(BODY_LIMIT);
    Router::new()
        .route("/v1/peer/rotate", post(rotate_in_route).layer(lim.clone()))
        .route("/v1/peer/revoke", post(revoke_in_route).layer(lim.clone()))
        .route("/v1/admin/peers/rotate-key", post(rotate_own_route).layer(lim))
}

fn io_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    eprintln!("vault: cannot write {}: {e}", path.display());
    VaultError::internal("storage error")
}

/// Write `text` to `path` through a 0600 temp file and a rename.
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("f"), util::b64url(&util::random_bytes::<6>())));
    let r = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if let Err(e) = r {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(path, e));
    }
    Ok(())
}

// ---- the statement ---------------------------------------------------------------------------------

/// The text both keys sign.
pub fn canonical(server: &str, old_kid: &str, new_public: &str, seq: u64, valid_from: u64) -> String {
    format!("vault-key-rotation/1\n{server}\n{old_kid}\n{new_public}\n{seq}\n{valid_from}")
}

/// Build the statement `old` announces for `new`.
pub fn build_statement(server: &str, old: &Identity, new: &Identity, seq: u64, valid_from: u64) -> Value {
    let (old_kid, new_public) = (old.kid(), new.public_b64());
    let text = canonical(server, &old_kid, &new_public, seq, valid_from);
    let sign = |id: &Identity| URL_SAFE_NO_PAD.encode(id.signing_key().sign(text.as_bytes()).to_bytes());
    json!({
        "type": STATEMENT_TYPE, "server": server, "old_kid": old_kid, "new_public": new_public,
        "seq": seq, "valid_from": valid_from, "signature": sign(old), "new_key_proof": sign(new),
    })
}

fn check_sig(key: &ed25519_dalek::VerifyingKey, text: &str, sig_b64: &str, what: &str) -> Result<()> {
    let raw = URL_SAFE_NO_PAD.decode(sig_b64).ok().and_then(|r| <[u8; 64]>::try_from(r).ok());
    match raw {
        Some(b) if key.verify(text.as_bytes(), &Signature::from_bytes(&b)).is_ok() => Ok(()),
        _ => Err(VaultError::bad_signature(format!("the {what} of the rotation statement does not verify"))),
    }
}

// ---- receiver: last seq per peer -----------------------------------------------------------------------

/// `<data>/peer-rotation.toml`: the highest rotation `seq` accepted from each peer.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Seqs {
    #[serde(default)]
    pub last: BTreeMap<String, u64>,
}

impl Seqs {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("peer-rotation.toml")
    }
    pub fn load(data_dir: &Path) -> Result<Seqs> {
        let p = Seqs::path(data_dir);
        match fs::read_to_string(&p) {
            Ok(t) => toml::from_str(&t).map_err(|e| io_err(&p, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Seqs::default()),
            Err(e) => Err(io_err(&p, e)),
        }
    }
    /// A peer that is added again (after a revoke) starts with a fresh key and a fresh counter
    /// (SR5 #13): the old `seq` would make its first rotation fail closed with no way out.
    pub fn forget(data_dir: &Path, peer: &str) -> Result<()> {
        let mut s = Seqs::load(data_dir)?;
        if s.last.remove(peer).is_some() {
            s.save(data_dir)?;
        }
        Ok(())
    }
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let p = Seqs::path(data_dir);
        write_atomic(&p, &toml::to_string_pretty(self).map_err(|e| io_err(&p, e))?)
    }
}

/// Apply a verified rotation statement to the registry (the caller saves it and the seqs).
/// `verified` is the result of verifying the request that carried it. Pure apart from `reg` and
/// `seqs`, so tests drive it with any `now`.
pub fn apply_statement(reg: &mut Registry, seqs: &mut Seqs, verified: &Verified, stmt: &Value, now: u64) -> Result<Value> {
    let peer = verified.peer.clone();
    let bad = |m: &str| VaultError::bad_request(m.to_string()).with_peer(&peer);
    if stmt.get("type").and_then(Value::as_str) != Some(STATEMENT_TYPE) {
        return Err(bad("type must be key-rotation"));
    }
    let server = need(stmt, "server")?;
    if server != peer {
        return Err(bad("the statement names another server than the one that signed the request"));
    }
    let (old_kid, new_public) = (need(stmt, "old_kid")?, need(stmt, "new_public")?);
    let seq = stmt.get("seq").and_then(Value::as_u64).ok_or_else(|| bad("seq must be a whole number"))?;
    let valid_from = stmt.get("valid_from").and_then(Value::as_u64).ok_or_else(|| bad("valid_from must be a whole number"))?;
    let new_key = identity::decode_public(new_public).map_err(|_| bad("new_public is not a valid key"))?;
    let new_b64 = util::b64url(&new_key.to_bytes());
    let record = reg.peer(&peer).ok_or_else(|| VaultError::forbidden("unknown peer").with_peer(&peer))?.clone();
    let last = seqs.last.get(&peer).copied().unwrap_or(0);
    // A retry of a statement that was applied (the answer got lost): same seq, same new key.
    if seq == last && record.public == new_b64 {
        return Ok(json!({ "status": "ok", "seq": seq, "already": true }));
    }
    let current = identity::decode_public(&record.public)?;
    let current_kid = identity::kid_of(&current.to_bytes());
    if old_kid != current_kid || verified.kid != current_kid {
        return Err(VaultError::key_mismatch("a rotation must name and be signed by the peer's current key").with_peer(&peer));
    }
    let text = canonical(server, old_kid, new_public, seq, valid_from);
    check_sig(&current, &text, need(stmt, "signature")?, "signature")?;
    check_sig(&new_key, &text, need(stmt, "new_key_proof")?, "new_key_proof")?;
    if seq <= last {
        return Err(VaultError::conflict(format!("seq {seq} is not higher than the last accepted {last}")).with_peer(&peer).with_details(json!({ "reason": "seq_not_increasing", "last_seq": last })));
    }
    if valid_from.abs_diff(now) > MAX_SKEW_SECS {
        return Err(VaultError::expired("valid_from is more than 5 minutes away from this server's clock").with_peer(&peer));
    }
    reg.replace_key(&peer, new_public, now, OVERLAP_SECS)?;
    seqs.last.insert(peer, seq);
    Ok(json!({ "status": "ok", "seq": seq, "old_key_valid_until": now + OVERLAP_SECS }))
}

async fn rotate_in_route(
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
    let actor = Arc::new(Mutex::new("-".to_string()));
    let (st, cx, act) = (state.clone(), ctx.clone(), actor.clone());
    let out = blocking(move || {
        let (state, ctx) = (st, cx);
        let now = util::now_secs();
        check_authority(&state.config(), &headers)?;
        let msg = msg_from(&method, &headers, &uri)?;
        let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut reg = load_registry(&state)?;
        let v = ctx.verifier.verify(&reg, &msg, &body, now, false)?;
        *act.lock().unwrap_or_else(|e| e.into_inner()) = v.peer.clone();
        let stmt = json_body(&body)?;
        let mut seqs = Seqs::load(&state.data_dir)?;
        let out = apply_statement(&mut reg, &mut seqs, &v, &stmt, now)?;
        if out.get("already").is_none() {
            reg.save(&state.data_dir)?;
            seqs.save(&state.data_dir)?;
        }
        Ok(out)
    })
    .await;
    if out.is_err() {
        state.ip_gate.failed(&ip);
    }
    let actor = actor.lock().unwrap_or_else(|e| e.into_inner()).clone();
    audit_ev(&state, "peer.rotate", &actor, "peer", None, &out, &ip);
    reply(out)
}

// ---- sender: rotate this server's own key ---------------------------------------------------------------

/// `<data>/keys/rotation.toml`: the last committed `seq` and a key waiting for acknowledgements.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct OwnRotation {
    #[serde(default)]
    seq: u64,
    /// base64url seed of the new key, kept until every peer acknowledged (or `force`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_seed: Option<String>,
}

impl OwnRotation {
    fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("keys").join("rotation.toml")
    }
    fn load(data_dir: &Path) -> Result<OwnRotation> {
        let p = OwnRotation::path(data_dir);
        match fs::read_to_string(&p) {
            Ok(t) => toml::from_str(&t).map_err(|e| io_err(&p, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(OwnRotation::default()),
            Err(e) => Err(io_err(&p, e)),
        }
    }
    fn save(&self, data_dir: &Path) -> Result<()> {
        let p = OwnRotation::path(data_dir);
        write_atomic(&p, &toml::to_string_pretty(self).map_err(|e| io_err(&p, e))?)
    }
    /// The pending new key, created and stored on first use.
    fn pending(&mut self, data_dir: &Path) -> Result<Identity> {
        if let Some(s) = &self.pending_seed {
            if let Some(seed) = URL_SAFE_NO_PAD.decode(s).ok().and_then(|r| <[u8; 32]>::try_from(r).ok()) {
                return Ok(Identity::from_seed(seed));
            }
        }
        let new = Identity::generate();
        self.pending_seed = Some(URL_SAFE_NO_PAD.encode(new.signing_key().to_bytes()));
        self.save(data_dir)?;
        Ok(new)
    }
}

/// Replace `keys/server.ed25519` with `new` (0600 temp file + rename).
fn install_key(data_dir: &Path, new: &Identity) -> Result<()> {
    write_atomic(&identity::key_path(data_dir), &format!("{}\n", URL_SAFE_NO_PAD.encode(new.signing_key().to_bytes())))
}

async fn rotate_own_route(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let (user, via) = match admin_gate(&state, &headers, &ip).await {
        Ok(x) => x,
        Err(e) => return crate::http::error_response(e),
    };
    let out = rotate_own(&state, &headers, &body).await;
    audit_ev(&state, "peer.rotate_key", &user, &via, None, &out, &ip);
    reply(out)
}

async fn rotate_own(state: &AppState, headers: &HeaderMap, body: &[u8]) -> Result<Value> {
    let b = if body.is_empty() { json!({}) } else { json_body(body)? };
    let force = match b.get("force") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or_else(|| VaultError::bad_request("force must be true or false"))?,
    };
    let cfg = state.config();
    let me = my_server(&cfg, headers, &b)?;
    let old = Identity::load_or_create(&state.data_dir)?;
    let mut st = OwnRotation::load(&state.data_dir)?;
    let new = st.pending(&state.data_dir)?;
    let seq = st.seq + 1;
    let now = util::now_secs();
    let stmt = serde_json::to_vec(&build_statement(&me, &old, &new, seq, now)).map_err(|_| VaultError::internal("cannot encode statement"))?;
    let targets: Vec<String> = load_registry(state)?.peers.iter().filter(|p| p.status == PeerStatus::Active).map(|p| p.name.clone()).collect();
    let mut results = Vec::new();
    for name in &targets {
        let r = async {
            let h = signed_headers(&old, &me, name, "/v1/peer/rotate", &stmt, util::now_secs())?;
            let (status, bytes) = http_post(&cfg, &old, &me, name, "/v1/peer/rotate", h, stmt.clone()).await?;
            if (200..300).contains(&status) {
                Ok(())
            } else {
                Err(remote_error(name, status, &bytes))
            }
        }
        .await;
        results.push(match r {
            Ok(()) => json!({ "peer": name, "status": "ok" }),
            Err(e) => json!({ "peer": name, "status": "failed", "error": e.code(), "message": e.message }),
        });
    }
    let unreached: Vec<&Value> = results.iter().filter(|r| r["status"] != "ok").collect();
    let all_ok = unreached.is_empty();
    if !(all_ok || force) {
        return Ok(json!({
            "rotated": false, "seq": seq, "peers": results,
            "message": "not every peer acknowledged; the old key is still in use. Fix the failed peers and run it again, or use --force (unreached peers must then be paired again)",
        }));
    }
    install_key(&state.data_dir, &new)?;
    st.seq = seq;
    st.pending_seed = None;
    st.save(&state.data_dir)?;
    Ok(json!({
        "rotated": true, "seq": seq, "fingerprint": new.fingerprint(), "old_key_valid_hours": OVERLAP_SECS / 3600,
        "peers": results, "forced": !all_ok,
    }))
}

// ---- revoke (PROTOCOL section 7) -----------------------------------------------------------------------------

/// Time budget for the best-effort revoke notice.
const NOTICE_TIMEOUT: Duration = Duration::from_secs(3);
const REVOKE_TYPE: &str = "peer-revoke";

/// Revoke every active grant whose grantee lives on `peer`; returns how many were revoked.
fn revoke_grants_to(data_dir: &Path, peer: &str, now: u64) -> Result<usize> {
    let mut table = PeerGrants::load(data_dir)?;
    let ids: Vec<String> = table.grants.iter().filter(|g| g.active_at(now) && g.grantee.rsplit_once('@').is_some_and(|(_, h)| h == peer)).map(|g| g.id.clone()).collect();
    for id in &ids {
        table.revoke(id, now)?;
    }
    if !ids.is_empty() {
        table.save(data_dir)?;
    }
    Ok(ids.len())
}

/// Owner side of `vault peer revoke`: the peer becomes `revoked`, every grant to its users ends
/// (`revoked_at`), then a best-effort signed `POST /v1/peer/revoke` tells the peer so its mounts
/// show `revoked` at once. The local part is done before the notice, and stays done whatever the
/// notice does (an unreachable peer simply finds out on its next call: `forbidden`,
/// `peer_revoked`).
pub async fn revoke_peer(state: &AppState, ctx: &PeerCtx, headers: &HeaderMap, name: &str) -> Result<Value> {
    let now = util::now_secs();
    let was_active = {
        let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut reg = load_registry(state)?;
        let was_active = reg.peer(name).is_some_and(|p| p.status == PeerStatus::Active);
        reg.revoke(name)?;
        reg.save(&state.data_dir)?;
        (was_active, revoke_grants_to(&state.data_dir, name, now)?)
    };
    let (was_active, grants_revoked) = was_active;
    let mut out = json!({ "status": "revoked", "peer": name, "grants_revoked": grants_revoked, "notified": false });
    if !was_active {
        out["notify_error"] = json!("the peer was not active, nothing to notify");
        return Ok(out);
    }
    let cfg = state.config();
    let sent = async {
        let me = my_server(&cfg, headers, &json!({}))?;
        let id = Identity::load_or_create(&state.data_dir)?;
        let body = serde_json::to_vec(&json!({ "type": REVOKE_TYPE, "server": me })).map_err(|_| VaultError::internal("cannot encode notice"))?;
        let h = signed_headers(&id, &me, name, "/v1/peer/revoke", &body, util::now_secs())?;
        let client = crate::peer::client::PeerClient::new(id, &me, cfg.allow_http_loopback).with_timeouts(NOTICE_TIMEOUT, NOTICE_TIMEOUT);
        let (status, bytes) = client.post_signed(&client.base_url(name), "/v1/peer/revoke", &h, body).await?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(remote_error(name, status, &bytes))
        }
    }
    .await;
    match sent {
        Ok(()) => out["notified"] = json!(true),
        Err(e) => out["notify_error"] = json!(format!("{}: {}", e.code(), e.message)),
    }
    Ok(out)
}

/// Grantee side: the owner says it revoked us. The notice is a normal signed request from an
/// `active` peer; that peer becomes `revoked` here (mounts stop forwarding and list `revoked`),
/// and grants we gave to its users end as well (conservative: a peer that cut us off keeps no
/// reach into our folders).
async fn revoke_in_route(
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
    let actor = Arc::new(Mutex::new("-".to_string()));
    let (st, cx, act) = (state.clone(), ctx.clone(), actor.clone());
    let out = blocking(move || {
        let (state, ctx) = (st, cx);
        let now = util::now_secs();
        check_authority(&state.config(), &headers)?;
        let msg = msg_from(&method, &headers, &uri)?;
        let _g = ctx.registry_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut reg = load_registry(&state)?;
        let v = ctx.verifier.verify(&reg, &msg, &body, now, false)?;
        *act.lock().unwrap_or_else(|e| e.into_inner()) = v.peer.clone();
        let b = json_body(&body)?;
        if b.get("type").and_then(Value::as_str) != Some(REVOKE_TYPE) || b.get("server").and_then(Value::as_str) != Some(v.peer.as_str()) {
            return Err(VaultError::bad_request("type must be peer-revoke and server must be the sender").with_peer(&v.peer));
        }
        reg.revoke(&v.peer)?;
        reg.save(&state.data_dir)?;
        let grants = revoke_grants_to(&state.data_dir, &v.peer, now)?;
        Ok(json!({ "status": "revoked", "peer": v.peer, "grants_revoked": grants }))
    })
    .await;
    if out.is_err() {
        state.ip_gate.failed(&ip);
    }
    let actor = actor.lock().unwrap_or_else(|e| e.into_inner()).clone();
    audit_ev(&state, "peer.revoked_by_peer", &actor, "peer", None, &out, &ip);
    reply(out)
}
