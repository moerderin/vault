//! One-time invites (ACCESS-REQUESTS.md 3.1, 3.2): `<data>/invites.toml`.
//!
//! An invite lets a person set (or reset) the password of an account without the admin ever
//! seeing it. The link token is `<id>.<secret>`: the id is public (shown in lists), the secret is
//! 256 random bits shown once; only its sha256 is stored. An invite works once, until it expires,
//! unless revoked. Every way of failing to redeem (unknown id, wrong secret, used, expired,
//! revoked, disabled or vanished user, wrong state of the account) gives the same error.
//!
//! The functions are pure over `Config` and `InviteStore`; callers hold `Config::lock` from before
//! `Config::load` and `InviteStore::load` until after both `save`s.

use std::{fs, io::Write, path::{Path, PathBuf}};

use serde::{Deserialize, Serialize};

use crate::{
    auth,
    config::{ct_eq, sha256_hex, Config},
    error::{Result, VaultError},
    users_admin::{self, CreateCtx, NewUser},
    util::{b64url, random_bytes},
};

const FILE: &str = "invites.toml";
/// Used, revoked and expired invites are dropped by `prune` this long after they ended.
pub const KEEP_ENDED_SECS: u64 = 30 * 86_400;
/// Smallest and largest lifetime of an invite, in hours (1 hour to 14 days).
pub const TTL_RANGE_HOURS: std::ops::RangeInclusive<u64> = 1..=336;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InviteKind {
    /// Account has no password yet.
    #[serde(rename = "set-password")]
    SetPassword,
    /// Replaces the password of an existing account (ends its sessions).
    #[serde(rename = "reset-password")]
    ResetPassword,
    /// No account yet: the person who opens the link chooses their own name and password, and the
    /// account is created when they submit. `Invite.user` is empty.
    #[serde(rename = "new-user")]
    NewUser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub id: String,
    pub secret_sha256: String,
    pub user: String,
    pub kind: InviteKind,
    pub created_by: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteState {
    Open,
    Used,
    Revoked,
    Expired,
}

impl InviteState {
    pub fn as_str(self) -> &'static str {
        match self {
            InviteState::Open => "open",
            InviteState::Used => "used",
            InviteState::Revoked => "revoked",
            InviteState::Expired => "expired",
        }
    }
}

impl Invite {
    pub fn state(&self, now: u64) -> InviteState {
        if self.used_at.is_some() {
            InviteState::Used
        } else if self.revoked_at.is_some() {
            InviteState::Revoked
        } else if now >= self.expires_at {
            InviteState::Expired
        } else {
            InviteState::Open
        }
    }
}

/// What `create` returns. `token` is the only copy of the secret: show it once, never store it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedInvite {
    pub id: String,
    pub token: String,
    pub user: String,
    pub kind: InviteKind,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteStore {
    #[serde(default, rename = "invite", skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<Invite>,
}

fn storage_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    VaultError::internal(format!("invites file {}: {e}", path.display()))
}

impl InviteStore {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join(FILE)
    }

    /// A missing file means no invites; a damaged file is an error (nothing can be redeemed).
    pub fn load(data_dir: &Path) -> Result<InviteStore> {
        let path = Self::path(data_dir);
        match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|e| storage_err(&path, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(InviteStore::default()),
            Err(e) => Err(storage_err(&path, e)),
        }
    }

    /// Atomic write: temp file (0600), fsync, rename.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = Self::path(data_dir);
        if crate::util::fault_hit(data_dir, "invites") {
            return Err(storage_err(&path, "injected test failure"));
        }
        let text = toml::to_string_pretty(self).map_err(|e| storage_err(&path, e))?;
        let tmp = data_dir.join(format!(".invites.toml.{}.tmp", b64url(&random_bytes::<6>())));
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

    /// Drop invites that ended (used, revoked or expired) more than `KEEP_ENDED_SECS` ago.
    pub fn prune(&mut self, now: u64) -> usize {
        let before = self.invites.len();
        self.invites.retain(|i| {
            let ended = i.used_at.or(i.revoked_at).unwrap_or(i.expires_at);
            i.state(now) == InviteState::Open || now < ended.saturating_add(KEEP_ENDED_SECS)
        });
        before - self.invites.len()
    }

    /// Invites of one user (or all), newest first. No secret material.
    pub fn list(&self, user: Option<&str>) -> Vec<&Invite> {
        let mut v: Vec<&Invite> = self.invites.iter().filter(|i| user.is_none_or(|u| u == i.user)).collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        v
    }

    /// Remove every invite of `user` (used by the delete cascade). Returns how many.
    pub fn remove_user(&mut self, user: &str) -> usize {
        let before = self.invites.len();
        self.invites.retain(|i| i.user != user);
        before - self.invites.len()
    }
}

/// Create an invite for an existing, active user. `kind` must fit the account: `SetPassword` only
/// while it has no password, `ResetPassword` only once it has one. `ttl_hours` defaults to
/// `[user_settings] invite_ttl_hours` and must be 1 to 336.
pub fn create(
    store: &mut InviteStore,
    cfg: &Config,
    user: &str,
    kind: InviteKind,
    actor: Option<&str>,
    ttl_hours: Option<u64>,
    now: u64,
) -> Result<IssuedInvite> {
    let u = cfg.user(user).ok_or_else(|| VaultError::not_found(format!("no user '{user}'")))?;
    if !u.is_active() {
        return Err(VaultError::conflict(format!("user '{user}' is disabled; enable it first")));
    }
    match (kind, u.password_hash.is_some()) {
        (InviteKind::SetPassword, true) => {
            return Err(VaultError::conflict(format!("user '{user}' already has a password; use a reset-password invite")))
        }
        (InviteKind::ResetPassword, false) => {
            return Err(VaultError::conflict(format!("user '{user}' has no password yet; use a set-password invite")))
        }
        _ => {}
    }
    let ttl = ttl_hours.unwrap_or(cfg.user_settings.invite_ttl_hours);
    if !TTL_RANGE_HOURS.contains(&ttl) {
        return Err(VaultError::bad_request(format!("invite lifetime must be 1 to 336 hours, got {ttl}")));
    }
    let id = loop {
        let id = format!("inv_{}", b64url(&random_bytes::<8>()));
        if !store.invites.iter().any(|i| i.id == id) {
            break id;
        }
    };
    // A new invite replaces the older open ones of the same user: a link that leaked or was
    // "lost" must not keep working after the admin issued another (review M7).
    for old in store.invites.iter_mut().filter(|i| i.user == user && i.state(now) == InviteState::Open) {
        old.revoked_at = Some(now);
    }
    let secret = b64url(&random_bytes::<32>());
    let expires_at = now + ttl * 3600;
    store.invites.push(Invite {
        id: id.clone(),
        secret_sha256: sha256_hex(secret.as_bytes()),
        user: user.to_string(),
        kind,
        created_by: actor.unwrap_or("cli").to_string(),
        created_at: now,
        expires_at,
        used_at: None,
        revoked_at: None,
    });
    Ok(IssuedInvite { token: format!("{id}.{secret}"), id, user: user.to_string(), kind, expires_at })
}

/// Create a name-less invite: the invitee will pick the user name. Defaults of the account that
/// redeeming makes: member role, home folder, server default quota. It does not revoke other
/// open invites (there is no user to scope them to). `ttl_hours` as in `create`.
pub fn create_new_user(store: &mut InviteStore, cfg: &Config, actor: Option<&str>, ttl_hours: Option<u64>, now: u64) -> Result<IssuedInvite> {
    let ttl = ttl_hours.unwrap_or(cfg.user_settings.invite_ttl_hours);
    if !TTL_RANGE_HOURS.contains(&ttl) {
        return Err(VaultError::bad_request(format!("invite lifetime must be 1 to 336 hours, got {ttl}")));
    }
    let id = loop {
        let id = format!("inv_{}", b64url(&random_bytes::<8>()));
        if !store.invites.iter().any(|i| i.id == id) {
            break id;
        }
    };
    let secret = b64url(&random_bytes::<32>());
    let expires_at = now + ttl * 3600;
    store.invites.push(Invite {
        id: id.clone(),
        secret_sha256: sha256_hex(secret.as_bytes()),
        user: String::new(),
        kind: InviteKind::NewUser,
        created_by: actor.unwrap_or("cli").to_string(),
        created_at: now,
        expires_at,
        used_at: None,
        revoked_at: None,
    });
    Ok(IssuedInvite { token: format!("{id}.{secret}"), id, user: String::new(), kind: InviteKind::NewUser, expires_at })
}

/// The one error a refused name returns, whatever the reason (bad characters, reserved, taken,
/// a peer alias, a page name): it must not tell which, nor list who exists.
pub fn name_unavailable() -> VaultError {
    VaultError::conflict("That name is not available. Choose another.")
}

/// Redeem a name-less invite: create the member `name` (home folder `<name>/`, read-write,
/// delegable, server default quota), set its password and mark the invite used, all on the
/// config and store the caller holds under `Config::lock`. `reserved` are extra taken names (peer
/// aliases) and `page_names` the admin page names. A bad token is `invalid_invite()`, a short
/// password a `bad_request`, any refused name `name_unavailable()` with the invite left open.
/// Returns the new user name.
#[allow(clippy::too_many_arguments)]
pub fn redeem_new_user(
    store: &mut InviteStore,
    cfg: &mut Config,
    token: &str,
    name: &str,
    password: &str,
    reserved: &[String],
    page_names: &[&str],
    now: u64,
) -> Result<String> {
    if (password.chars().count() as u64) < cfg.user_settings.min_password_len {
        return Err(VaultError::bad_request(format!(
            "the password must be at least {} characters",
            cfg.user_settings.min_password_len
        )));
    }
    let hash = auth::hash_password(password)?;
    let (id, secret) = token.split_once('.').unwrap_or(("", ""));
    let want = sha256_hex(secret.as_bytes());
    let mut hit: Option<usize> = None;
    for (n, i) in store.invites.iter().enumerate() {
        let same = ct_eq(i.secret_sha256.as_bytes(), want.as_bytes()) & ct_eq(i.id.as_bytes(), id.as_bytes());
        if same && hit.is_none() {
            hit = Some(n);
        }
    }
    let n = hit.ok_or_else(invalid_invite)?;
    let inv = &store.invites[n];
    if inv.state(now) != InviteState::Open || inv.kind != InviteKind::NewUser {
        return Err(invalid_invite());
    }
    let name = name.trim();
    if page_names.contains(&name) || users_admin::name_taken(cfg, name) {
        return Err(name_unavailable());
    }
    let ctx = CreateCtx { actor: Some(inv.created_by.clone()), now, reserved_names: reserved.to_vec(), confirm_root: false };
    let mut user = users_admin::build_user(cfg, &NewUser::new(name), &ctx).map_err(|_| name_unavailable())?;
    user.password_hash = Some(hash);
    cfg.users.push(user);
    store.invites[n].used_at = Some(now);
    Ok(name.to_string())
}

/// The one error every failed redeem returns (not_found, one message).
pub fn invalid_invite() -> VaultError {
    VaultError::not_found("this invite link is invalid, used, expired or revoked")
}

/// Redeem `token` (`<id>.<secret>`): set the account's password and mark the invite used.
/// Returns the user name. The password is checked against `[user_settings] min_password_len`
/// (a form error, independent of the invite), hashed with argon2id (always, so timing does not
/// tell a bad token from a good one), and only the hash is stored. Failure of the token itself is
/// always `invalid_invite()`.
pub fn redeem(store: &mut InviteStore, cfg: &mut Config, token: &str, password: &str, now: u64) -> Result<String> {
    if (password.chars().count() as u64) < cfg.user_settings.min_password_len {
        return Err(VaultError::bad_request(format!(
            "the password must be at least {} characters",
            cfg.user_settings.min_password_len
        )));
    }
    let hash = auth::hash_password(password)?;
    let (id, secret) = token.split_once('.').unwrap_or(("", ""));
    let want = sha256_hex(secret.as_bytes());
    // Compare against every invite without exiting early.
    let mut hit: Option<usize> = None;
    for (n, i) in store.invites.iter().enumerate() {
        let same = ct_eq(i.secret_sha256.as_bytes(), want.as_bytes()) & ct_eq(i.id.as_bytes(), id.as_bytes());
        if same && hit.is_none() {
            hit = Some(n);
        }
    }
    let n = hit.ok_or_else(invalid_invite)?;
    let inv = &store.invites[n];
    if inv.state(now) != InviteState::Open {
        return Err(invalid_invite());
    }
    let user = cfg.users.iter_mut().find(|u| u.name == inv.user && u.is_active()).ok_or_else(invalid_invite)?;
    match (inv.kind, user.password_hash.is_some()) {
        (InviteKind::SetPassword, true) | (InviteKind::ResetPassword, false) => return Err(invalid_invite()),
        _ => {}
    }
    user.password_hash = Some(hash);
    let name = user.name.clone();
    store.invites[n].used_at = Some(now);
    Ok(name)
}

/// Revoke an open invite by id. Revoking an already revoked invite is fine (idempotent); a used
/// one cannot be revoked (`conflict`); an unknown id is `not_found`.
pub fn revoke(store: &mut InviteStore, id: &str, now: u64) -> Result<()> {
    let inv = store
        .invites
        .iter_mut()
        .find(|i| i.id == id)
        .ok_or_else(|| VaultError::not_found(format!("no invite '{id}'")))?;
    if inv.used_at.is_some() {
        return Err(VaultError::conflict(format!("invite '{id}' was already used")));
    }
    if inv.revoked_at.is_none() {
        inv.revoked_at = Some(now);
    }
    Ok(())
}
