//! Access requests (ACCESS-REQUESTS.md sections 6, 8, 11): the data model, the request state
//! machine and the delegation rule. Pure over in-memory values: every function takes `now`
//! (unix seconds), nothing here reads a clock or a disk. `store.rs` persists, `mod.rs` ties the
//! request book and the peer grants together under one lock.
//!
//! States: `pending` goes to `granted`, `denied`, `withdrawn` or `expired`; `granted` goes to
//! `revoked`. Every move is a compare-and-set on the current status (`Incoming::transition`):
//! the caller names the status it expects, and a request that is anywhere else answers
//! `409 already_answered`, so two racing answers can never both win. `snoozed` is not a status:
//! it is `snoozed_until` on a pending request.
//!
//! User decisions (2026-12-14) that override the design text: across an unpaired (`introduced`)
//! server only `read` may be requested or granted, `readwrite` needs an `active` peer; request
//! lifetime defaults to 14 days.

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    config::{intersect, Access, AccessConfig, Config, Grant},
    error::{Result, VaultError},
    paths,
};

/// Decided requests are kept this long, then purged (ACCESS-REQUESTS.md 6.1).
pub const DECIDED_KEEP_SECS: u64 = 90 * 86_400;
/// Hard cap on stored requests per book, whatever the config says (memory and file size bound).
pub const MAX_RECORDS: usize = 5_000;
/// Longest single path of a request, in bytes.
pub const MAX_PATH_BYTES: usize = 200;
/// Longest answer message and `user_said` string, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 500;
/// Most folders one answer may grant.
pub const MAX_GRANT_FOLDERS: usize = 20;
/// Longest grant duration a request may ask for, in days.
pub const MAX_DURATION_DAYS: u64 = 365;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestStatus {
    Pending,
    Granted,
    Denied,
    Withdrawn,
    Expired,
    Revoked,
}

impl RequestStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RequestStatus::Pending => "pending",
            RequestStatus::Granted => "granted",
            RequestStatus::Denied => "denied",
            RequestStatus::Withdrawn => "withdrawn",
            RequestStatus::Expired => "expired",
            RequestStatus::Revoked => "revoked",
        }
    }

    /// No further answer is possible (`granted` can still be revoked).
    pub fn is_decided(self) -> bool {
        self != RequestStatus::Pending
    }
}

/// One folder handed out by an answer (also what `access/status` reports).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRef {
    pub grant_id: String,
    pub folder: String,
    pub access: Access,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    /// `grant` or `deny`.
    pub decision: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<GrantRef>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notified {
    #[serde(default)]
    pub note: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_at: Option<u64>,
    #[serde(default)]
    pub push_tries: u32,
}

/// A request received on S2 (ACCESS-REQUESTS.md 6.1). `from` is the signed acting user, never
/// taken from the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    pub id: String,
    pub to: String,
    pub from: String,
    pub from_server: String,
    pub keyid: String,
    #[serde(default)]
    pub intro: bool,
    pub level: Access,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub ask_available: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_days_requested: Option<u64>,
    pub created_at: u64,
    pub expires_at: u64,
    pub status: RequestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Answer>,
    /// SHA-256 hex of the confirmation code; the code itself is never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_code_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_created: Option<u64>,
    #[serde(default)]
    pub notified: Notified,
}

/// What `Incoming::insert` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inserted {
    New,
    /// The id already existed, or an identical request is pending: nothing was stored.
    Existing(String),
}

/// What an answer function did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The state changed now.
    Applied,
    /// The same decision had been recorded before; nothing changed (idempotent).
    Repeated,
}

fn already_answered(status: RequestStatus) -> VaultError {
    VaultError::conflict(format!("the request is already {}", status.as_str()))
        .with_details(json!({ "reason": "already_answered", "status": status.as_str() }))
}

fn bounded(s: &str, max: usize, what: &str) -> Result<()> {
    if s.len() > max {
        return Err(VaultError::bad_request(format!("{what} is longer than {max} bytes")));
    }
    if s.chars().any(|c| c.is_control() && c != '\n') {
        return Err(VaultError::bad_request(format!("{what} contains control characters")));
    }
    Ok(())
}

/// `ar_` followed by 8 to 61 characters of letters, digits and `-` (ULID or UUID shapes).
pub fn valid_request_id(s: &str) -> bool {
    s.strip_prefix("ar_").is_some_and(|r| (8..=61).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Requested paths: at most `max_paths`, each normalized (no `..`, not absolute), at most 200
/// bytes, no `@` prefix (mounts cannot be requested), not the whole root. Empty is allowed
/// (it means "ask what is available"). Duplicates collapse. Only syntax is checked.
pub fn validate_paths(cfg: &AccessConfig, input: &[String]) -> Result<Vec<String>> {
    if input.len() as u64 > cfg.max_paths {
        return Err(VaultError::bad_request(format!("at most {} paths per request", cfg.max_paths)));
    }
    let mut out: Vec<String> = Vec::new();
    for p in input {
        if p.len() > MAX_PATH_BYTES {
            return Err(VaultError::bad_request(format!("a path is longer than {MAX_PATH_BYTES} bytes")));
        }
        let n = paths::normalize(p)?;
        if n.is_empty() {
            return Err(VaultError::bad_request("the whole tree cannot be requested; leave paths empty to ask what is available"));
        }
        if n.starts_with('@') {
            return Err(VaultError::bad_request("mounts (@...) cannot be requested"));
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

/// The text of a reason or message: within `max` bytes, no control characters except `\n`.
pub fn validate_text(s: &str, max: usize, what: &str) -> Result<()> {
    bounded(s, max, what)
}

/// The level rule across servers (user decision): `readwrite` only over an `active` (paired)
/// peer, never over an `introduced` one, and only while `[access] allow_readwrite` is on.
pub fn check_level(cfg: &AccessConfig, level: Access, peer_active: bool) -> Result<()> {
    if level == Access::ReadWrite {
        if !peer_active {
            return Err(VaultError::forbidden("readwrite needs a paired server; across an unpaired server only read can be requested or granted")
                .with_details(json!({ "reason": "readwrite_needs_pairing" })));
        }
        if !cfg.allow_readwrite {
            return Err(VaultError::forbidden("readwrite access requests are switched off on this server").with_details(json!({ "reason": "readwrite_disabled" })));
        }
    }
    Ok(())
}

// ---- incoming requests (S2) ---------------------------------------------------------------------

/// `<data>/access/requests.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incoming {
    #[serde(default)]
    pub requests: Vec<AccessRequest>,
}

impl Incoming {
    pub fn get(&self, id: &str) -> Option<&AccessRequest> {
        self.requests.iter().find(|r| r.id == id)
    }

    pub fn pending_count(&self) -> usize {
        self.requests.iter().filter(|r| r.status == RequestStatus::Pending).count()
    }

    /// Store a new request. A repeated `id` (idempotency) or an identical pending request (same
    /// sender, target, paths and level) stores nothing and returns the existing id. Caps
    /// (ACCESS-REQUESTS.md 6.2 step 8): pending per target user, per sender host and target
    /// user, and in total, plus `MAX_RECORDS`; beyond them `too_many_pending` (the inbound
    /// handler answers uniformly, never with this error). Field checks are `validate_*`.
    pub fn insert(&mut self, req: AccessRequest, cfg: &AccessConfig, now: u64) -> Result<Inserted> {
        if !valid_request_id(&req.id) {
            return Err(VaultError::bad_request("request_id must look like ar_<ULID>"));
        }
        if let Some(e) = self.requests.iter().find(|r| r.id == req.id && r.from_server == req.from_server) {
            return Ok(Inserted::Existing(e.id.clone()));
        }
        if self.requests.iter().any(|r| r.id == req.id) {
            return Err(VaultError::conflict("request id is already in use"));
        }
        if let Some(e) = self
            .requests
            .iter()
            .find(|r| r.status == RequestStatus::Pending && r.from == req.from && r.to == req.to && r.level == req.level && r.paths == req.paths && r.ask_available == req.ask_available)
        {
            return Ok(Inserted::Existing(e.id.clone()));
        }
        self.purge(now);
        let pending: Vec<&AccessRequest> = self.requests.iter().filter(|r| r.status == RequestStatus::Pending).collect();
        let over = |what: &str| VaultError::forbidden(format!("too many pending requests ({what})")).with_details(json!({ "reason": "too_many_pending" }));
        if pending.len() as u64 >= cfg.max_pending_total {
            return Err(over("server"));
        }
        if pending.iter().filter(|r| r.to == req.to).count() as u64 >= cfg.max_pending_per_user {
            return Err(over("user"));
        }
        if pending.iter().filter(|r| r.to == req.to && r.from_server == req.from_server).count() as u64 >= cfg.max_pending_per_host_per_user {
            return Err(over("host"));
        }
        if pending.iter().filter(|r| r.from == req.from && r.to == req.to).count() as u64 >= 5 {
            return Err(over("sender"));
        }
        if self.requests.len() >= MAX_RECORDS {
            return Err(over("store full"));
        }
        self.requests.push(req);
        Ok(Inserted::New)
    }

    /// The compare-and-set: `id` must be at `expect`, else `already_answered`. A pending
    /// request past `expires_at` is `expired` (nothing is written here; the sweeper marks it).
    /// `by_user` (when given) must be the target user, else `not_found` (no leak).
    fn transition(&mut self, id: &str, by_user: Option<&str>, expect: RequestStatus, now: u64) -> Result<&mut AccessRequest> {
        let r = self.requests.iter_mut().find(|r| r.id == id && by_user.is_none_or(|u| r.to == u)).ok_or_else(|| VaultError::not_found("no such request"))?;
        if r.status != expect {
            return Err(already_answered(r.status));
        }
        if expect == RequestStatus::Pending && now > r.expires_at {
            return Err(VaultError::expired("the request has expired").with_details(json!({ "reason": "request_expired" })));
        }
        Ok(r)
    }

    /// Pending to granted (U2 only). `Repeated` when it already is `granted`. The grants are
    /// created by the caller before this runs (`access::answer_grant`).
    pub fn mark_granted(&mut self, id: &str, user: &str, grants: Vec<GrantRef>, message: &str, by: &str, via: &str, now: u64) -> Result<Applied> {
        validate_text(message, MAX_MESSAGE_BYTES, "message")?;
        if let Some(r) = self.requests.iter().find(|r| r.id == id && r.to == user) {
            if r.status == RequestStatus::Granted {
                return Ok(Applied::Repeated);
            }
        }
        let r = self.transition(id, Some(user), RequestStatus::Pending, now)?;
        r.status = RequestStatus::Granted;
        r.answered_at = Some(now);
        r.answered_by = Some(by.to_string());
        r.answer_via = Some(via.to_string());
        r.answer = Some(Answer { decision: "grant".into(), grants, message: message.to_string() });
        Ok(Applied::Applied)
    }

    /// Pending to denied (U2 only). `Repeated` when it already is `denied`.
    pub fn deny(&mut self, id: &str, user: &str, message: &str, by: &str, via: &str, now: u64) -> Result<Applied> {
        validate_text(message, MAX_MESSAGE_BYTES, "message")?;
        if let Some(r) = self.requests.iter().find(|r| r.id == id && r.to == user) {
            if r.status == RequestStatus::Denied {
                return Ok(Applied::Repeated);
            }
        }
        let r = self.transition(id, Some(user), RequestStatus::Pending, now)?;
        r.status = RequestStatus::Denied;
        r.answered_at = Some(now);
        r.answered_by = Some(by.to_string());
        r.answer_via = Some(via.to_string());
        r.answer = Some(Answer { decision: "deny".into(), grants: Vec::new(), message: message.to_string() });
        Ok(Applied::Applied)
    }

    /// Pending to withdrawn, by the sender only (`from` and `from_server` must match; anyone
    /// else gets `not_found`). A granted request is not undone by withdraw (`already_answered`).
    pub fn withdraw(&mut self, id: &str, from: &str, from_server: &str, now: u64) -> Result<Applied> {
        let r = self.requests.iter_mut().find(|r| r.id == id && r.from == from && r.from_server == from_server).ok_or_else(|| VaultError::not_found("no such request"))?;
        match r.status {
            RequestStatus::Withdrawn => return Ok(Applied::Repeated),
            RequestStatus::Pending => {}
            other => return Err(already_answered(other)),
        }
        r.status = RequestStatus::Withdrawn;
        r.answered_at = Some(now);
        Ok(Applied::Applied)
    }

    /// Granted to revoked (by the answering user, the admin, or `release`). `Repeated` when it
    /// already is `revoked`.
    pub fn mark_revoked(&mut self, id: &str, now: u64) -> Result<Applied> {
        if self.get(id).is_some_and(|r| r.status == RequestStatus::Revoked) {
            return Ok(Applied::Repeated);
        }
        let r = self.transition(id, None, RequestStatus::Granted, now)?;
        r.status = RequestStatus::Revoked;
        r.answered_at = Some(now);
        Ok(Applied::Applied)
    }

    /// Hide a pending request from the top of the list until `until` (U2 only).
    pub fn snooze(&mut self, id: &str, user: &str, until: u64, now: u64) -> Result<()> {
        let r = self.transition(id, Some(user), RequestStatus::Pending, now)?;
        r.snoozed_until = Some(until.min(r.expires_at));
        Ok(())
    }

    /// Mark pending requests past `expires_at`, or whose target user is gone or disabled
    /// (`target_ok(user)` false), as `expired`. Returns the ids changed (the caller pushes
    /// `answer` for each, and rewrites the notification note).
    pub fn expire_due(&mut self, now: u64, target_ok: impl Fn(&str) -> bool) -> Vec<String> {
        let mut out = Vec::new();
        for r in self.requests.iter_mut().filter(|r| r.status == RequestStatus::Pending) {
            if now > r.expires_at || !target_ok(&r.to) {
                r.status = RequestStatus::Expired;
                r.answered_at = Some(now);
                out.push(r.id.clone());
            }
        }
        out
    }

    /// Drop decided requests older than 90 days. Returns how many went.
    pub fn purge(&mut self, now: u64) -> usize {
        let before = self.requests.len();
        self.requests.retain(|r| !r.status.is_decided() || r.answered_at.unwrap_or(r.created_at) + DECIDED_KEEP_SECS > now);
        before - self.requests.len()
    }
}

// ---- outgoing requests (S1) ---------------------------------------------------------------------

/// A request this server sent for one of its users (`<data>/access/outgoing.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutRequest {
    pub id: String,
    /// The local requesting user (U1).
    pub user: String,
    /// `u2` and the target server name.
    pub to: String,
    pub to_server: String,
    pub level: Access,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub ask_available: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_days: Option<u64>,
    pub created_at: u64,
    pub expires_at: u64,
    pub status: RequestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<GrantRef>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// Next status poll (unix seconds) and polls made, for the backoff of B3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_poll: Option<u64>,
    #[serde(default)]
    pub polls: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    #[serde(default)]
    pub requests: Vec<OutRequest>,
}

impl Outgoing {
    pub fn get(&self, id: &str) -> Option<&OutRequest> {
        self.requests.iter().find(|r| r.id == id)
    }

    /// Store a request for `req.user`. Caps: `out_pending_per_user` pending and
    /// `out_per_user_per_day` created in the last 24 h. `peer_active` is whether the target
    /// server is a paired (`active`) peer: `readwrite` is refused otherwise (`check_level`).
    pub fn insert(&mut self, req: OutRequest, cfg: &AccessConfig, peer_active: bool, now: u64) -> Result<()> {
        if !valid_request_id(&req.id) {
            return Err(VaultError::bad_request("request id must look like ar_<ULID>"));
        }
        check_level(cfg, req.level, peer_active)?;
        if self.requests.iter().any(|r| r.id == req.id) {
            return Err(VaultError::conflict("request id is already in use"));
        }
        self.purge(now);
        let mine = || self.requests.iter().filter(|r| r.user == req.user);
        if mine().filter(|r| r.status == RequestStatus::Pending).count() as u64 >= cfg.out_pending_per_user {
            return Err(VaultError::rate_limited(3600, "too many requests waiting for an answer; wait for one or withdraw it"));
        }
        if mine().filter(|r| r.created_at + 86_400 > now).count() as u64 >= cfg.out_per_user_per_day {
            return Err(VaultError::rate_limited(3600, "too many access requests in the last 24 hours"));
        }
        if self.requests.len() >= MAX_RECORDS {
            return Err(VaultError::rate_limited(3600, "too many stored access requests"));
        }
        self.requests.push(req);
        Ok(())
    }

    /// Record an answer pushed or polled from S2. CAS: from `pending` to `granted`, `denied` or
    /// `expired` or `revoked`; from `granted` to `revoked`. The same status again
    /// is `Repeated`; anything else is `already_answered`.
    pub fn record_answer(&mut self, id: &str, status: RequestStatus, grants: Vec<GrantRef>, message: &str, answered_at: u64) -> Result<Applied> {
        validate_text(message, MAX_MESSAGE_BYTES, "message")?;
        let r = self.requests.iter_mut().find(|r| r.id == id).ok_or_else(|| VaultError::not_found("no such request"))?;
        if r.status == status {
            return Ok(Applied::Repeated);
        }
        let ok = match (r.status, status) {
            (RequestStatus::Pending, RequestStatus::Granted | RequestStatus::Denied | RequestStatus::Expired | RequestStatus::Revoked) => true,
            (RequestStatus::Granted, RequestStatus::Revoked) => true,
            _ => false,
        };
        if !ok {
            return Err(already_answered(r.status));
        }
        r.status = status;
        r.answered_at = Some(answered_at);
        if !grants.is_empty() {
            r.grants = grants;
        }
        r.message = message.to_string();
        r.next_poll = None;
        Ok(Applied::Applied)
    }

    /// The requester withdraws a pending request (the push to S2 is the caller's).
    pub fn withdraw(&mut self, id: &str, user: &str, now: u64) -> Result<Applied> {
        let r = self.requests.iter_mut().find(|r| r.id == id && r.user == user).ok_or_else(|| VaultError::not_found("no such request"))?;
        match r.status {
            RequestStatus::Withdrawn => Ok(Applied::Repeated),
            RequestStatus::Pending => {
                r.status = RequestStatus::Withdrawn;
                r.answered_at = Some(now);
                r.next_poll = None;
                Ok(Applied::Applied)
            }
            other => Err(already_answered(other)),
        }
    }

    /// Pending requests past `expires_at` become `expired`. Returns the ids changed.
    pub fn expire_due(&mut self, now: u64) -> Vec<String> {
        let mut out = Vec::new();
        for r in self.requests.iter_mut().filter(|r| r.status == RequestStatus::Pending && now > r.expires_at) {
            r.status = RequestStatus::Expired;
            r.answered_at = Some(now);
            r.next_poll = None;
            out.push(r.id.clone());
        }
        out
    }

    pub fn purge(&mut self, now: u64) -> usize {
        let before = self.requests.len();
        self.requests.retain(|r| !r.status.is_decided() || r.answered_at.unwrap_or(r.created_at) + DECIDED_KEEP_SECS > now);
        before - self.requests.len()
    }
}

// ---- delegation (ACCESS-REQUESTS.md 6.5, D7) ----------------------------------------------------

/// One folder U2 wants to hand out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wish {
    pub folder: String,
    pub access: Access,
}

/// A folder that passed `check_delegation`, normalized, with its expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegated {
    pub folder: String,
    pub access: Access,
    pub expires_at: Option<u64>,
}

/// What `check_delegation` needs to know.
pub struct DelegationInput<'a> {
    pub cfg: &'a Config,
    /// The local user handing access out (U2).
    pub granter: &'a str,
    /// Whether the receiving server is an `active` (paired) peer; `introduced` allows `read` only.
    pub peer_active: bool,
    /// U2's own cap in days (policy `max_duration_days`); the effective cap is the smaller of
    /// this and `[access] max_grant_days` (0 or none = no cap).
    pub max_duration_days: Option<u64>,
    pub now: u64,
}

fn refuse(reason: &'static str, message: impl Into<String>) -> VaultError {
    VaultError::forbidden(message).with_details(json!({ "reason": reason }))
}

/// Folders the server keeps for itself, never delegable: the notification area, the trash, and
/// other users' mailboxes (`inbox/to-<other>`), and the folder `inbox` that would contain them.
fn reserved(folder: &str, granter: &str) -> bool {
    let first = folder.split('/').next().unwrap_or("");
    if first == "access-requests" || first == ".trash" {
        return true;
    }
    if folder == "inbox" {
        return true;
    }
    if let Some(rest) = folder.strip_prefix("inbox/") {
        let seg = rest.split('/').next().unwrap_or("");
        if seg.starts_with("to-") && seg != format!("to-{granter}") {
            return true;
        }
    }
    false
}

/// The folders `user` may delegate right now: its grants marked `delegate = true`, or none for
/// a missing or disabled user. For the answer form of the viewer (not for push replies).
pub fn delegable_folders(cfg: &Config, user: &str) -> Vec<Grant> {
    cfg.user(user).filter(|u| u.is_active()).map(|u| u.delegable_grants()).unwrap_or_default()
}

/// The rule at grant time, all or nothing. For each wish:
/// 1. the folder is normalized, not under `@`, not reserved, not the whole root (unless
///    `[access] allow_root_delegation`);
/// 2. a delegable grant of the granter covers it with access at least the wished level (a
///    `read` grant with `delegate` gives only `read`; a narrower folder inside it is fine);
/// 3. across an `introduced` server only `read` (`check_level`), and `readwrite` only while
///    `[access] allow_readwrite` is on;
/// 4. the duration is within the cap (`duration_days` of `None` means "until revoked" and is
///    refused when a cap exists); the result carries `expires_at`.
///
/// The granter must exist and be active. Errors are `forbidden` with a `reason`:
/// `granter_unavailable`, `not_delegable`, `root_not_allowed`, `reserved_folder`,
/// `mount_not_allowed`, `readwrite_needs_pairing`, `readwrite_disabled`, `duration_too_long`.
pub fn check_delegation(inp: &DelegationInput, wishes: &[Wish], duration_days: Option<u64>) -> Result<Vec<Delegated>> {
    if wishes.is_empty() {
        return Err(VaultError::bad_request("nothing to grant"));
    }
    if wishes.len() > MAX_GRANT_FOLDERS {
        return Err(VaultError::bad_request(format!("at most {MAX_GRANT_FOLDERS} folders per answer")));
    }
    let ac = &inp.cfg.access;
    let Some(user) = inp.cfg.user(inp.granter).filter(|u| u.is_active()) else {
        return Err(refuse("granter_unavailable", "the granting user does not exist or is disabled"));
    };
    let delegable = user.delegable_grants();
    let cap = [inp.max_duration_days.filter(|d| *d > 0), Some(ac.max_grant_days).filter(|d| *d > 0)].into_iter().flatten().min();
    let expires_at = match duration_days {
        Some(0) => return Err(VaultError::bad_request("duration must be at least 1 day")),
        Some(d) if d > MAX_DURATION_DAYS => return Err(refuse("duration_too_long", format!("duration is longer than {MAX_DURATION_DAYS} days"))),
        Some(d) if cap.is_some_and(|c| d > c) => return Err(refuse("duration_too_long", format!("duration is longer than the {} day limit", cap.unwrap_or(0)))),
        None if cap.is_some() => return Err(refuse("duration_too_long", "access without an end date is not allowed here; choose a duration")),
        Some(d) => Some(inp.now + d * 86_400),
        None => None,
    };
    let mut out: Vec<Delegated> = Vec::new();
    for w in wishes {
        let folder = paths::grant_folder(&w.folder)?;
        if folder.starts_with('@') {
            return Err(refuse("mount_not_allowed", "mounts (@...) cannot be shared on"));
        }
        if reserved(&folder, inp.granter) {
            return Err(refuse("reserved_folder", "that folder is kept by the server and cannot be shared"));
        }
        if folder.is_empty() && !ac.allow_root_delegation {
            return Err(refuse("root_not_allowed", "the whole tree cannot be shared; choose folders"));
        }
        // Private homes: only the home's owner may hand out a folder inside it, and only their own.
        if let Err(m) = crate::config::check_home_grant(inp.cfg, inp.granter, &folder) {
            return Err(refuse("private_home", m));
        }
        check_level(ac, w.access, inp.peer_active)?;
        let covered = delegable.iter().any(|g| paths::covers(&g.folder, &folder) && g.access >= w.access);
        if !covered {
            return Err(refuse("not_delegable", "you may not hand that folder out at that level"));
        }
        if let Some(prev) = out.iter_mut().find(|d| d.folder == folder) {
            prev.access = prev.access.max(w.access);
        } else {
            out.push(Delegated { folder, access: w.access, expires_at });
        }
    }
    Ok(out)
}

/// What a peer grant row still gives at the moment (`peer::ops::effective_grants` applies this to
/// every call): the row intersected with the granter's current delegable grants. Exposed for the
/// viewer and for tests.
pub fn still_delegable(cfg: &Config, granter: &str, folder: &str, access: Access) -> Vec<Grant> {
    let stored = [Grant { folder: folder.to_string(), access }];
    intersect(&stored, &delegable_folders(cfg, granter))
}
