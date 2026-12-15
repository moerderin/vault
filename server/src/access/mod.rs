//! Cross-server access requests (ACCESS-REQUESTS.md part B, PROTOCOL section 17).
//!
//! - `model`: request records, the state machine (compare-and-set on status), the delegation
//!   rule (`check_delegation`) and field validators.
//! - `store`: the books under `<data>/access/` (0700, files 0600, atomic, flock).
//! - this file: the operations that touch both a request book and `peer-grants.toml` under one
//!   lock (`answer_grant`, `revoke_request`) and the expiry sweeper (`sweep`).
//!
//! The effective-grant rule lives with the peer operations (`peer::ops::effective_grants`): a
//! delegated peer grant is cut down on every call to what its granter may still delegate.
//! There is no background tick in the server yet; `sweep` is a plain function for the timer
//! that B4 adds (and for tests).

pub mod answer;
pub mod inbound;
pub mod model;
pub mod outbound;
pub mod store;
pub mod view;

use std::path::Path;

use crate::{
    config::Config,
    error::{Result, ShelfError},
    peer::{ops::PeerGrants, registry::{PeerStatus, Registry}},
};

pub use model::{Applied, GrantRef, RequestStatus};
pub use store::AccessStore;

/// Who answers and how (recorded in the request and the audit log).
#[derive(Debug, Clone)]
pub struct Answerer<'a> {
    /// The local user named in `to`.
    pub user: &'a str,
    /// `u2` or `agent:<token label>`.
    pub by: &'a str,
    /// `viewer`, `mcp` or `inbox`.
    pub via: &'a str,
    /// U2's own cap in days (policy `max_duration_days`).
    pub max_duration_days: Option<u64>,
}

/// Grant a pending request: all or nothing. Under `access.lock`: the request must be `pending`
/// and unexpired (else `already_answered` or `expired`, nothing written), the sender's server
/// must be a known peer (`active`, or `introduced` for `read`), every wished folder must pass
/// `model::check_delegation`, then one delegated `PeerGrant` per folder is written
/// (`granted_by = user`, `request_id`, `delegated = true`) and the request moves to `granted`.
/// The same grant repeated returns `Applied::Repeated` and the stored grants.
/// `wishes` must stay within what was requested: for a request that named paths, each wished
/// folder must lie inside a requested path and not exceed the requested level; only a request
/// with `ask_available` or no paths lets U2 choose freely (within the level).
pub fn answer_grant(
    data_dir: &Path,
    cfg: &Config,
    ans: &Answerer,
    id: &str,
    wishes: &[model::Wish],
    duration_days: Option<u64>,
    message: &str,
    now: u64,
) -> Result<(Applied, Vec<GrantRef>)> {
    let store = AccessStore::open(data_dir)?;
    let _g = store.lock()?;
    let mut book = store.load_incoming()?;
    let req = book.get(id).filter(|r| r.to == ans.user).ok_or_else(|| ShelfError::not_found("no such request"))?.clone();
    if req.status == RequestStatus::Granted {
        let grants = req.answer.map(|a| a.grants).unwrap_or_default();
        return Ok((Applied::Repeated, grants));
    }
    if req.status != RequestStatus::Pending {
        return Err(ShelfError::conflict(format!("the request is already {}", req.status.as_str()))
            .with_details(serde_json::json!({ "reason": "already_answered", "status": req.status.as_str() })));
    }
    if now > req.expires_at {
        return Err(ShelfError::expired("the request has expired").with_details(serde_json::json!({ "reason": "request_expired" })));
    }
    // No widening beyond what was asked (ACCESS-REQUESTS.md 6.4).
    for w in wishes {
        if w.access > req.level {
            return Err(ShelfError::forbidden("the answer may not give more than was requested").with_details(serde_json::json!({ "reason": "exceeds_request" })));
        }
        if !req.ask_available && !req.paths.is_empty() {
            let f = crate::paths::grant_folder(&w.folder)?;
            if !req.paths.iter().any(|p| crate::paths::covers(p, &f)) {
                return Err(ShelfError::forbidden("the answer may not add folders that were not requested").with_details(serde_json::json!({ "reason": "exceeds_request" })));
            }
        }
    }
    let registry = Registry::load(data_dir)?;
    let peer = registry.peer(&req.from_server).filter(|p| matches!(p.status, PeerStatus::Active | PeerStatus::Introduced));
    let Some(peer) = peer else {
        return Err(ShelfError::forbidden("the requesting server is not a known peer").with_details(serde_json::json!({ "reason": "peer_unknown" })));
    };
    let checked = model::check_delegation(
        &model::DelegationInput { cfg, granter: ans.user, peer_active: peer.status == PeerStatus::Active, max_duration_days: ans.max_duration_days, now },
        wishes,
        duration_days,
    )?;
    let mut table = PeerGrants::load(data_dir)?;
    let mut refs = Vec::new();
    for d in &checked {
        // A retry after a crash between the two saves finds its rows and does not add twins.
        let existing = table.grants.iter().find(|g| g.request_id.as_deref() == Some(id) && g.folder == d.folder && g.revoked_at.is_none());
        let row = match existing {
            Some(g) => g.clone(),
            None => table.add_delegated(&req.from, &d.folder, d.access, ans.user, Some(id), now, d.expires_at)?.clone(),
        };
        refs.push(GrantRef { grant_id: row.id, folder: row.folder, access: row.access, expires_at: row.expires_at });
    }
    table.save(data_dir)?;
    let applied = book.mark_granted(id, ans.user, refs.clone(), message, ans.by, ans.via, now)?;
    store.save_incoming(&book)?;
    Ok((applied, refs))
}

/// Deny a pending request (U2 only). Nothing about U2's folders is read or recorded.
pub fn answer_deny(data_dir: &Path, ans: &Answerer, id: &str, message: &str, now: u64) -> Result<Applied> {
    AccessStore::open(data_dir)?.update_incoming(|b| b.deny(id, ans.user, message, ans.by, ans.via, now))
}

/// The sender withdraws a pending request.
pub fn withdraw(data_dir: &Path, id: &str, from: &str, from_server: &str, now: u64) -> Result<Applied> {
    AccessStore::open(data_dir)?.update_incoming(|b| b.withdraw(id, from, from_server, now))
}

/// Revoke what a granted request handed out: every grant row of `id` gets `revoked_at`, the
/// request becomes `revoked`. Used by U2, the admin and `release` (then the caller records
/// `withdrawn` semantics itself if wanted). Effective on the next peer call.
pub fn revoke_request(data_dir: &Path, id: &str, now: u64) -> Result<Applied> {
    let store = AccessStore::open(data_dir)?;
    let _g = store.lock()?;
    let mut book = store.load_incoming()?;
    let applied = book.mark_revoked(id, now)?;
    let mut table = PeerGrants::load(data_dir)?;
    let ids: Vec<String> = table.grants.iter().filter(|g| g.request_id.as_deref() == Some(id) && g.revoked_at.is_none()).map(|g| g.id.clone()).collect();
    for gid in ids {
        table.revoke(&gid, now)?;
    }
    table.save(data_dir)?;
    store.save_incoming(&book)?;
    Ok(applied)
}

/// What `forget_user` removed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ForgetReport {
    pub grants_revoked: usize,
    pub incoming_removed: usize,
    pub outgoing_removed: usize,
    pub aliases_removed: usize,
}

/// Cascade of `delete_user` (design 3.2.9, review M1): everything keyed by the deleted user's
/// name goes, so a user created later under the same name inherits nothing. Revokes every peer
/// grant the user handed out (`granted_by`), ends the requests addressed to the user (granted
/// ones become `revoked`, pending ones `expired`, the requester server is told by a queued push)
/// and drops them, drops the user's outgoing requests, mount aliases and policy section. A
/// remote request that was still pending on the other server simply runs out there. Idempotent.
pub fn forget_user(data_dir: &Path, name: &str, now: u64) -> Result<ForgetReport> {
    let store = AccessStore::open(data_dir)?;
    let mut report = ForgetReport::default();
    let mut notify: Vec<model::AccessRequest> = Vec::new();
    {
        let _g = store.lock()?;
        let mut table = PeerGrants::load(data_dir)?;
        let ids: Vec<String> = table.grants.iter().filter(|g| g.granted_by.as_deref() == Some(name) && g.revoked_at.is_none()).map(|g| g.id.clone()).collect();
        for id in &ids {
            table.revoke(id, now)?;
        }
        report.grants_revoked = ids.len();
        let mut inc = store.load_incoming()?;
        for r in inc.requests.iter_mut().filter(|r| r.to == name) {
            match r.status {
                RequestStatus::Granted => {
                    r.status = RequestStatus::Revoked;
                    r.answered_at = Some(now);
                    notify.push(r.clone());
                }
                RequestStatus::Pending => {
                    r.status = RequestStatus::Expired;
                    r.answered_at = Some(now);
                    r.confirm_code_sha256 = None;
                    notify.push(r.clone());
                }
                _ => {}
            }
        }
        let before = inc.requests.len();
        inc.requests.retain(|r| r.to != name);
        report.incoming_removed = before - inc.requests.len();
        let mut out = store.load_outgoing()?;
        let before = out.requests.len();
        out.requests.retain(|r| r.user != name);
        report.outgoing_removed = before - out.requests.len();
        let mut aliases = crate::peer::mounts::UserAliases::load(data_dir)?;
        let before = aliases.entries.len();
        aliases.entries.retain(|e| e.user != name);
        report.aliases_removed = before - aliases.entries.len();
        // Order: grants first (they are what gives access), then the books.
        if report.grants_revoked > 0 {
            table.save(data_dir)?;
        }
        if report.incoming_removed > 0 {
            store.save_incoming(&inc)?;
        }
        if report.outgoing_removed > 0 {
            store.save_outgoing(&out)?;
        }
        if report.aliases_removed > 0 {
            store.save(crate::peer::mounts::USER_ALIASES_FILE, &aliases)?;
        }
        forget_policy(&store, name)?;
    }
    for r in &notify {
        if let Err(e) = inbound::rewrite_note(data_dir, r) {
            eprintln!("shelf: access request note not rewritten: {e}");
        }
        answer::enqueue_for(data_dir, r, now)?;
    }
    Ok(report)
}

/// The target user checked the sender's server key out of band and says so: "I verified this
/// key" for an introduced requester (ACCESS-REQUESTS.md 8.3). `typed_fingerprint` (any grouping,
/// case-insensitive) must be the pinned key's fingerprint, so the user really compared it.
/// Only for a server that sent a request to `user`. Moves the sender's host from
/// introduced-unverified to verified in the viewer (`key_confirmed_by_user`).
pub fn confirm_sender_key(data_dir: &Path, user: &str, id: &str, typed_fingerprint: &str) -> Result<()> {
    let store = AccessStore::open(data_dir)?;
    let _g = store.lock()?;
    let book = store.load_incoming()?;
    let req = book.get(id).filter(|r| r.to == user).ok_or_else(|| ShelfError::not_found("no such request"))?;
    let mut reg = Registry::load(data_dir)?;
    let peer = reg.peer(&req.from_server).ok_or_else(|| ShelfError::not_found("no such server"))?;
    if !crate::peer::identity::fingerprints_match(typed_fingerprint, &peer.fingerprint) {
        return Err(ShelfError::forbidden("the fingerprint you gave is not the fingerprint of that server's key").with_details(serde_json::json!({ "reason": "fingerprint_mismatch" })));
    }
    let host = req.from_server.clone();
    reg.set_key_confirmed(&host)?;
    reg.save(data_dir)
}

/// An introduced server that nothing refers to for this long is forgotten when its slot is needed.
pub const INTRODUCED_STALE_SECS: u64 = 30 * 86_400;

/// Free the slots of stale `introduced` peers (review M4): introduced for 30 days or more, not
/// seen for 30 days, with no live request (pending or granted, sent, received or parked), no
/// live peer grant and no unrevoked delegation to one of its users. Their per-user mount aliases
/// go with them. The CALLER HOLDS `access.lock` (and the registry lock where there is one) and
/// saves `reg` when this returns more than 0.
pub fn prune_introduced(store: &AccessStore, data_dir: &Path, reg: &mut Registry, now: u64) -> Result<usize> {
    let live = |s: RequestStatus| matches!(s, RequestStatus::Pending | RequestStatus::Granted);
    let inc = store.load_incoming()?;
    let silent = store.load_silent()?;
    let out = store.load_outgoing()?;
    let grants = PeerGrants::load(data_dir)?;
    let mut keep_hosts: std::collections::HashSet<String> = std::collections::HashSet::new();
    keep_hosts.extend(inc.requests.iter().chain(silent.requests.iter()).filter(|r| live(r.status)).map(|r| r.from_server.clone()));
    keep_hosts.extend(out.requests.iter().filter(|r| live(r.status)).map(|r| r.to_server.clone()));
    keep_hosts.extend(grants.grants.iter().filter(|g| g.active_at(now)).filter_map(|g| g.grantee.rsplit_once('@').map(|(_, h)| h.to_string())));
    let stale = |p: &crate::peer::registry::Peer| {
        p.status == PeerStatus::Introduced
            && !keep_hosts.contains(&p.name)
            && p.introduced_at.unwrap_or(p.created_at) + INTRODUCED_STALE_SECS <= now
            && p.last_seen.is_none_or(|t| t + INTRODUCED_STALE_SECS <= now)
    };
    let gone: Vec<String> = reg.peers.iter().filter(|p| stale(p)).map(|p| p.name.clone()).collect();
    if gone.is_empty() {
        return Ok(0);
    }
    reg.peers.retain(|p| !gone.contains(&p.name));
    let mut aliases = crate::peer::mounts::UserAliases::load(data_dir)?;
    let before = aliases.entries.len();
    aliases.entries.retain(|e| !gone.contains(&e.peer));
    if aliases.entries.len() != before {
        store.save(crate::peer::mounts::USER_ALIASES_FILE, &aliases)?;
    }
    Ok(gone.len())
}

/// Remove the `[name]` section of `policy.toml` (block lists must not pass to a new user).
fn forget_policy(store: &AccessStore, name: &str) -> Result<()> {
    let path = store.dir().join("policy.toml");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ShelfError::internal("storage error")),
    };
    let mut table: toml::Table = text.parse().map_err(|_| ShelfError::internal("storage error"))?;
    if table.remove(name).is_some() {
        let out = toml::to_string(&table).map_err(|_| ShelfError::internal("storage error"))?;
        crate::store::write_atomic(&path, out.as_bytes())?;
    }
    Ok(())
}

/// What the sweeper changed; the caller pushes `answer` messages and rewrites notes for them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Received requests that became `expired` (past `expires_at`, or the target user is gone
    /// or disabled).
    pub expired_incoming: Vec<String>,
    /// Sent requests that became `expired`.
    pub expired_outgoing: Vec<String>,
    /// Decided records purged after 90 days.
    pub purged: usize,
}

/// The expiry sweeper (ACCESS-REQUESTS.md 11). Run it every few minutes. Grants carry their own
/// `expires_at` and are checked per call, so they need no sweep. Does nothing when `access/`
/// holds no books.
pub fn sweep(data_dir: &Path, cfg: &Config, now: u64) -> Result<SweepReport> {
    let store = AccessStore::open(data_dir)?;
    let _g = store.lock()?;
    let mut report = SweepReport::default();
    let mut inc = store.load_incoming()?;
    report.expired_incoming = inc.expire_due(now, |u| cfg.user(u).is_some_and(|u| u.is_active()));
    let inc_purged = inc.purge(now);
    let mut out = store.load_outgoing()?;
    report.expired_outgoing = out.expire_due(now);
    let out_purged = out.purge(now);
    // Parked requests (silent.json) run out like delivered ones, so they stop counting towards
    // the per-host pending cap when a delivered one would (review M5).
    let mut silent = store.load_silent()?;
    let silent_expired = silent.expire_due(now, |_| true).len();
    let silent_purged = silent.purge(now);
    report.purged = inc_purged + out_purged + silent_purged;
    if silent_expired > 0 || silent_purged > 0 {
        store.save_silent(&silent)?;
    }
    if !report.expired_incoming.is_empty() || inc_purged > 0 {
        store.save_incoming(&inc)?;
    }
    if !report.expired_outgoing.is_empty() || out_purged > 0 {
        store.save_outgoing(&out)?;
    }
    Ok(report)
}
