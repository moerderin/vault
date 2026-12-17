//! User management as plain functions over `Config` (ACCESS-REQUESTS.md part A, decision D1).
//! The CLI calls them now; the HTTP routes, the web page and the MCP tools call the same ones.
//!
//! Rules kept here, once:
//! - default deny: a new user has no grants except the optional home folder `<name>/`;
//! - the admin never handles a password: `create_user` makes an account without one, and an
//!   invite (see `invites`) lets the person set it. Nothing here stores or returns a plaintext
//!   password or an invite secret beyond the value handed back once to the caller;
//! - last-admin guards: the last active admin cannot be demoted, disabled or deleted (`conflict`
//!   with `details.reason = "last_admin"`);
//! - a token never exceeds its user.
//!
//! Callers hold `Config::lock` around load, modify and save. The functions only change the
//! `Config` (and `InviteStore`) they are given, except `purge_sessions` and `IdempotencyStore`,
//! which have their own files in the data dir.

use std::{collections::HashMap, fs, io::Write, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    auth,
    config::{allows, check_home_grant, check_user_name, hash_token, home_owner, intersect, sha256_hex, Access, Config, Grant, Role, Token, User, UserStatus},
    error::{Result, VaultError},
    invites::{self, InviteKind, InviteStore, IssuedInvite},
    paths,
    util::{b64url, random_bytes},
};

fn no_user(name: &str) -> VaultError {
    VaultError::not_found(format!("no user '{name}'"))
}

fn last_admin(msg: String) -> VaultError {
    VaultError::conflict(msg).with_details(json!({ "reason": "last_admin" }))
}

pub fn access_word(a: Access) -> &'static str {
    if a == Access::ReadWrite { "readwrite" } else { "read" }
}

pub fn parse_access(s: &str) -> Result<Access> {
    match s {
        "read" => Ok(Access::Read),
        "readwrite" => Ok(Access::ReadWrite),
        other => Err(VaultError::bad_request(format!("access must be 'read' or 'readwrite', not '{other}'"))),
    }
}

pub fn parse_role(s: &str) -> Result<Role> {
    match s {
        "owner" | "admin" => Ok(Role::Admin),
        "member" | "user" => Ok(Role::User),
        other => Err(VaultError::bad_request(format!("role must be 'owner' or 'member', not '{other}'"))),
    }
}

/// Active admins other than `except`.
fn other_active_admins(cfg: &Config, except: &str) -> usize {
    cfg.users.iter().filter(|u| u.name != except && u.role == Role::Admin && u.is_active()).count()
}

// ---- create -------------------------------------------------------------------------------

/// One grant to hand a new user: folder (normalized by `paths::grant_folder`), level, and the
/// `delegate` flag (D7: may this be handed to other servers' users).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSpec {
    pub folder: String,
    pub access: Access,
    pub delegate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    pub name: String,
    pub role: Role,
    pub display_name: Option<String>,
    pub grants: Vec<GrantSpec>,
    pub quota_mb: Option<u64>,
    /// Add the default home grant `<name>` readwrite with `delegate` (unless listed explicitly).
    pub home_folder: bool,
}

impl NewUser {
    pub fn new(name: &str) -> NewUser {
        NewUser { name: name.to_string(), role: Role::User, display_name: None, grants: Vec::new(), quota_mb: None, home_folder: true }
    }
}

/// Who and when, plus names a user may not take (peer aliases) and the root-grant confirmation.
#[derive(Debug, Clone, Default)]
pub struct CreateCtx {
    pub actor: Option<String>,
    pub now: u64,
    /// Extra names that are taken (for example peer aliases); compared case-insensitively.
    pub reserved_names: Vec<String>,
    /// Allow a grant on the whole tree (`""`).
    pub confirm_root: bool,
}

fn check_display_name(d: &str) -> Result<()> {
    if d.chars().count() > 64 || d.chars().any(char::is_control) {
        return Err(VaultError::bad_request("display_name must be at most 64 characters, no control characters"));
    }
    Ok(())
}

fn push_grant(user: &mut User, folder: String, access: Access, delegate: bool) {
    match user.grants.iter_mut().find(|g| g.folder == folder) {
        Some(g) => g.access = access,
        None => user.grants.push(Grant { folder: folder.clone(), access }),
    }
    user.delegate.retain(|f| f != &folder);
    if delegate {
        user.delegate.push(folder);
    }
}

/// True when `name` equals an existing user name ignoring ASCII case. The one uniqueness rule for
/// every creation path (admin page, bulk, CLI, MCP, name-less invite): `Alice` and `sam` must not
/// both exist (they would share a home folder on a case-insensitive disk and confuse people).
/// Login and lookup (`Config::user`) stay exact.
pub fn name_taken(cfg: &Config, name: &str) -> bool {
    cfg.users.iter().any(|u| u.name.eq_ignore_ascii_case(name))
}

/// Validate and build a user without a password (`password_hash = None`).
pub(crate) fn build_user(cfg: &Config, spec: &NewUser, ctx: &CreateCtx) -> Result<User> {
    check_user_name(&spec.name)?;
    if name_taken(cfg, &spec.name) {
        return Err(VaultError::conflict(format!("user '{}' already exists", spec.name)).with_details(json!({ "reason": "user_exists" })));
    }
    if ctx.reserved_names.iter().any(|r| r.eq_ignore_ascii_case(&spec.name)) {
        return Err(VaultError::conflict(format!("user name '{}' is taken by a peer alias", spec.name)));
    }
    if let Some(d) = &spec.display_name {
        check_display_name(d)?;
    }
    // Private homes: a new user's home must not already hold someone else's grant or token.
    if let Some(who) = foreign_claim(cfg, &spec.name) {
        return Err(VaultError::conflict(format!(
            "'{}' cannot be a user name: {who} already has access inside a folder of that name, which would become this user's private home",
            spec.name
        ))
        .with_details(json!({ "reason": "home_in_use" })));
    }
    let mut user = User {
        name: spec.name.clone(),
        role: spec.role,
        status: UserStatus::Active,
        created_at: Some(ctx.now),
        created_by: ctx.actor.clone(),
        display_name: spec.display_name.clone(),
        delegate: Vec::new(),
        quota_mb: spec.quota_mb,
        password_hash: None,
        grants: Vec::new(),
    };
    for g in &spec.grants {
        let folder = paths::grant_folder(&g.folder)?;
        if folder.is_empty() && !ctx.confirm_root {
            return Err(VaultError::bad_request("a grant on the whole tree needs confirmation (confirm_root)"));
        }
        // Another user's home is never grantable (the new user's own home is fine).
        if let Some(owner) = home_owner(cfg, &folder) {
            if !owner.eq_ignore_ascii_case(&spec.name) {
                return Err(home_refusal(owner, &folder));
            }
        }
        push_grant(&mut user, folder, g.access, g.delegate);
    }
    if spec.home_folder {
        let home = paths::normalize(&spec.name)?;
        if !user.grants.iter().any(|g| g.folder == home) {
            push_grant(&mut user, home, Access::ReadWrite, true);
        }
    }
    Ok(user)
}

/// Create a user with no password. Refuses a bad or reserved name, a duplicate, a name taken by a
/// peer alias, a bad display name or folder, and a root grant without `confirm_root`.
pub fn create_user(cfg: &mut Config, spec: &NewUser, ctx: &CreateCtx) -> Result<()> {
    let user = build_user(cfg, spec, ctx)?;
    cfg.users.push(user);
    Ok(())
}

/// CLI `add-user`: a user with a password hash the caller made (bootstrap path, no invite).
/// No home grant (CLI behavior unchanged), same name and duplicate rules.
pub fn create_user_with_hash(cfg: &mut Config, name: &str, role: Role, hash: String, actor: Option<&str>, now: u64) -> Result<()> {
    check_user_name(name)?;
    if name_taken(cfg, name) {
        return Err(VaultError::conflict(format!("user '{name}' already exists (use set-password)")));
    }
    cfg.users.push(User {
        name: name.to_string(),
        role,
        status: UserStatus::Active,
        created_at: Some(now),
        created_by: actor.map(str::to_string),
        display_name: None,
        delegate: Vec::new(),
        quota_mb: None,
        password_hash: Some(hash),
        grants: Vec::new(),
    });
    Ok(())
}

// ---- bulk ---------------------------------------------------------------------------------

/// Most users one bulk call may carry.
pub const BULK_MAX_LINES: usize = 100;

/// Split a line on whitespace; `key="a value"` keeps the spaces inside the quotes.
fn tokenize(line: &str) -> std::result::Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut any = false;
    for c in line.chars() {
        match c {
            '"' => {
                in_q = !in_q;
                any = true;
            }
            c if c.is_whitespace() && !in_q => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if in_q {
        return Err("unbalanced quote".to_string());
    }
    if any {
        out.push(cur);
    }
    Ok(out)
}

/// Parse one bulk line: `name [role=member|owner] [display=...] [grant=folder:read|readwrite[:delegate]]...
/// [quota=MB] [home=no]`.
pub fn parse_bulk_line(line: &str) -> std::result::Result<NewUser, String> {
    let toks = tokenize(line)?;
    let (name, rest) = toks.split_first().ok_or("empty line")?;
    let mut u = NewUser::new(name);
    for t in rest {
        let (k, v) = t.split_once('=').ok_or_else(|| format!("unknown word '{t}' (expected key=value)"))?;
        match k {
            "role" => u.role = parse_role(v).map_err(|e| e.message)?,
            "display" => u.display_name = Some(v.to_string()),
            "quota" => u.quota_mb = Some(v.parse().map_err(|_| format!("quota must be a whole number of MB, got '{v}'"))?),
            "home" => match v {
                "no" | "false" => u.home_folder = false,
                "yes" | "true" => u.home_folder = true,
                _ => return Err(format!("home must be yes or no, got '{v}'")),
            },
            "grant" => {
                let (rest, delegate) = match v.strip_suffix(":delegate") {
                    Some(r) => (r, true),
                    None => (v, false),
                };
                let (folder, access) = rest.rsplit_once(':').ok_or_else(|| format!("grant needs folder:read|readwrite[:delegate], got '{v}'"))?;
                u.grants.push(GrantSpec { folder: folder.to_string(), access: parse_access(access).map_err(|e| e.message)?, delegate });
            }
            other => return Err(format!("unknown key '{other}'")),
        }
    }
    Ok(u)
}

#[derive(Debug, Clone)]
pub struct LineResult {
    /// 1-based line number in the pasted text.
    pub line_no: usize,
    pub name: Option<String>,
    pub error: Option<String>,
    /// Present only after a real (non dry-run) commit. The secret in `token` is shown once.
    pub invite: Option<IssuedInvite>,
}

impl LineResult {
    pub fn ok(&self) -> bool {
        self.error.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct BulkReport {
    pub dry_run: bool,
    /// True only when every line was valid and (not dry run) the users and invites were added.
    pub committed: bool,
    pub lines: Vec<LineResult>,
}

impl BulkReport {
    pub fn all_ok(&self) -> bool {
        self.lines.iter().all(LineResult::ok)
    }
}

/// Create many users from pasted text, one per line (`#` comments and blank lines ignored, at most
/// `BULK_MAX_LINES`). All or nothing: any bad line leaves `cfg` and `store` untouched. With
/// `dry_run` nothing is written and no invite is made. A real run creates one set-password invite
/// per user (`ttl_hours` or the configured default).
pub fn bulk_create(
    cfg: &mut Config,
    store: &mut InviteStore,
    text: &str,
    ctx: &CreateCtx,
    dry_run: bool,
    ttl_hours: Option<u64>,
) -> Result<BulkReport> {
    let lines: Vec<(usize, &str)> = text
        .lines()
        .enumerate()
        .map(|(n, l)| (n + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.len() > BULK_MAX_LINES {
        return Err(VaultError::bad_request(format!("at most {BULK_MAX_LINES} users per bulk call, got {}", lines.len())));
    }
    let mut work = cfg.clone();
    let mut work_store = store.clone();
    let mut results = Vec::new();
    for (line_no, line) in lines {
        let mut r = LineResult { line_no, name: None, error: None, invite: None };
        match parse_bulk_line(line) {
            Err(e) => r.error = Some(e),
            Ok(spec) => {
                r.name = Some(spec.name.clone());
                match create_user(&mut work, &spec, ctx) {
                    Err(e) => r.error = Some(e.message),
                    Ok(()) if !dry_run => {
                        match invites::create(&mut work_store, &work, &spec.name, InviteKind::SetPassword, ctx.actor.as_deref(), ttl_hours, ctx.now) {
                            Ok(i) => r.invite = Some(i),
                            Err(e) => r.error = Some(e.message),
                        }
                    }
                    Ok(()) => {}
                }
            }
        }
        results.push(r);
    }
    let ok = results.iter().all(LineResult::ok);
    let committed = ok && !dry_run;
    if committed {
        *cfg = work;
        *store = work_store;
    } else {
        // A failed real run must not show invites that were never stored.
        for r in &mut results {
            r.invite = None;
        }
    }
    Ok(BulkReport { dry_run, committed, lines: results })
}

// ---- role, status, profile ----------------------------------------------------------------

pub fn set_role(cfg: &mut Config, name: &str, role: Role) -> Result<()> {
    let u = cfg.user(name).ok_or_else(|| no_user(name))?;
    if u.role == Role::Admin && role != Role::Admin && u.is_active() && other_active_admins(cfg, name) == 0 {
        return Err(last_admin(format!("'{name}' is the last active admin; make another user an admin first")));
    }
    if let Some(u) = cfg.users.iter_mut().find(|u| u.name == name) {
        u.role = role;
    }
    Ok(())
}

pub fn set_display_name(cfg: &mut Config, name: &str, display: Option<&str>) -> Result<()> {
    if let Some(d) = display {
        check_display_name(d)?;
    }
    let u = cfg.users.iter_mut().find(|u| u.name == name).ok_or_else(|| no_user(name))?;
    u.display_name = display.map(str::to_string);
    Ok(())
}

/// `None` removes the per-user quota (the server default applies); `Some(0)` means unlimited.
pub fn set_quota(cfg: &mut Config, name: &str, quota_mb: Option<u64>) -> Result<()> {
    let u = cfg.users.iter_mut().find(|u| u.name == name).ok_or_else(|| no_user(name))?;
    u.quota_mb = quota_mb;
    Ok(())
}

/// CLI `set-password`: the hash is made by the caller. The running server ends the user's
/// sessions on its own (a session carries a fingerprint of the hash).
pub fn set_password_hash(cfg: &mut Config, name: &str, hash: String) -> Result<()> {
    let u = cfg.users.iter_mut().find(|u| u.name == name).ok_or_else(|| no_user(name))?;
    u.password_hash = Some(hash);
    Ok(())
}

/// Disable: no login, sessions end, tokens refuse (`Config::authenticate`). Idempotent. The last
/// active admin cannot be disabled.
pub fn disable_user(cfg: &mut Config, name: &str) -> Result<()> {
    let u = cfg.user(name).ok_or_else(|| no_user(name))?;
    if u.role == Role::Admin && u.is_active() && other_active_admins(cfg, name) == 0 {
        return Err(last_admin(format!("'{name}' is the last active admin and cannot be disabled")));
    }
    if let Some(u) = cfg.users.iter_mut().find(|u| u.name == name) {
        u.status = UserStatus::Disabled;
    }
    Ok(())
}

pub fn enable_user(cfg: &mut Config, name: &str) -> Result<()> {
    let u = cfg.users.iter_mut().find(|u| u.name == name).ok_or_else(|| no_user(name))?;
    u.status = UserStatus::Active;
    Ok(())
}

/// What `delete_user` removed besides the account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteReport {
    pub tokens_removed: usize,
    pub invites_removed: usize,
}

/// Delete a disabled user. Needs `confirm_name` equal to `name`. Cascade: the user's tokens (and
/// their expiry, creation and `answer_access` entries) and invites. Notes stay on disk. Sessions
/// and peer grants are separate files: `purge_sessions` clears the sessions; the sessions of a
/// deleted user stop working anyway because the user is gone. The last admin is never deleted.
pub fn delete_user(cfg: &mut Config, store: &mut InviteStore, name: &str, confirm_name: &str) -> Result<DeleteReport> {
    let u = cfg.user(name).ok_or_else(|| no_user(name))?;
    if confirm_name != name {
        return Err(VaultError::bad_request(format!("confirm_name must be exactly '{name}'")));
    }
    if u.is_active() {
        return Err(VaultError::conflict(format!("user '{name}' must be disabled before it is deleted")));
    }
    if u.role == Role::Admin && other_active_admins(cfg, name) == 0 {
        return Err(last_admin(format!("'{name}' is the last admin and cannot be deleted")));
    }
    let labels: Vec<String> = cfg.tokens.iter().filter(|t| t.user == name).map(|t| t.label.clone()).collect();
    for l in &labels {
        forget_token_meta(cfg, l);
    }
    cfg.tokens.retain(|t| t.user != name);
    cfg.users.retain(|u| u.name != name);
    Ok(DeleteReport { tokens_removed: labels.len(), invites_removed: store.remove_user(name) })
}

/// Remove the user's browser sessions from `<data>/sessions.json`. Returns how many. (A running
/// server also refuses them on its own: sessions of disabled or deleted users do not resolve.)
pub fn purge_sessions(data_dir: &Path, user: &str) -> usize {
    let mut map = auth::load_sessions(data_dir);
    let before = map.len();
    map.retain(|_, s| s.user != user);
    let removed = before - map.len();
    if removed > 0 {
        auth::save_sessions(data_dir, &map);
    }
    removed
}

// ---- private homes --------------------------------------------------------------------------

fn home_refusal_msg(m: &str) -> VaultError {
    VaultError::forbidden(m.to_string()).with_details(json!({ "reason": "private_home" }))
}

fn home_refusal(owner: &str, folder: &str) -> VaultError {
    home_refusal_msg(&format!(
        "folder '{folder}' is inside the private home of user '{owner}'; only '{owner}' can be given access to it (docs/PRIVATE-HOMES.md)"
    ))
}

/// Who already holds a grant inside the folder `name/` (a user other than `name`, or one of their
/// tokens), if anyone. Creating a user called `name` would make that folder a private home.
fn foreign_claim(cfg: &Config, name: &str) -> Option<String> {
    let inside = |folder: &str| folder.split('/').next().is_some_and(|h| h.eq_ignore_ascii_case(name));
    for u in &cfg.users {
        if u.grants.iter().any(|g| inside(&g.folder)) {
            return Some(format!("user '{}'", u.name));
        }
    }
    cfg.tokens.iter().find(|t| t.grants.iter().any(|g| inside(&g.folder))).map(|t| format!("token '{}'", t.label))
}

// ---- grants -------------------------------------------------------------------------------

/// CLI `grant add`: add a grant, or raise the level of an existing one (never lowers it). With
/// `delegate = Some(flag)` also set the delegate flag of the folder. Returns nothing; the caller
/// words the message.
pub fn add_grant(cfg: &mut Config, user: &str, grant: Grant, delegate: Option<bool>) -> Result<()> {
    check_home_grant(cfg, user, &grant.folder).map_err(|m| home_refusal_msg(&m))?;
    let u = cfg.users.iter_mut().find(|u| u.name == user).ok_or_else(|| no_user(user))?;
    let folder = grant.folder.clone();
    match u.grants.iter_mut().find(|g| g.folder == folder) {
        Some(existing) => existing.access = existing.access.max(grant.access),
        None => u.grants.push(grant),
    }
    match delegate {
        Some(true) if !u.delegate.contains(&folder) => u.delegate.push(folder),
        Some(false) => u.delegate.retain(|f| f != &folder),
        _ => {}
    }
    Ok(())
}

/// Set the grant of one folder exactly (add, raise or lower) with its delegate flag. A grant on
/// the whole tree needs `confirm_root`.
pub fn set_grant(cfg: &mut Config, user: &str, folder: &str, access: Access, delegate: bool, confirm_root: bool) -> Result<()> {
    let folder = paths::grant_folder(folder)?;
    if folder.is_empty() && !confirm_root {
        return Err(VaultError::bad_request("a grant on the whole tree needs confirmation (confirm_root)"));
    }
    check_home_grant(cfg, user, &folder).map_err(|m| home_refusal_msg(&m))?;
    let u = cfg.users.iter_mut().find(|u| u.name == user).ok_or_else(|| no_user(user))?;
    push_grant(u, folder, access, delegate);
    Ok(())
}

/// Remove the grant on `folder` (and its delegate flag). A token cannot outlive its user's grant:
/// `Config::authenticate` intersects, so token grants on this folder stop at once.
pub fn remove_grant(cfg: &mut Config, user: &str, folder: &str) -> Result<String> {
    let folder = paths::grant_folder(folder)?;
    let u = cfg.users.iter_mut().find(|u| u.name == user).ok_or_else(|| no_user(user))?;
    let before = u.grants.len();
    u.grants.retain(|g| g.folder != folder);
    if u.grants.len() == before {
        return Err(VaultError::not_found(format!("{user} has no grant on '{}'", paths::show_folder(&folder))));
    }
    u.delegate.retain(|f| f != &folder);
    Ok(folder)
}

/// `user<TAB>folder<TAB>level` rows for `grant list`.
pub fn list_grants(cfg: &Config, user: Option<&str>) -> Vec<(String, Grant, bool)> {
    cfg.users
        .iter()
        .filter(|u| user.is_none_or(|n| n == u.name))
        .flat_map(|u| u.grants.iter().map(move |g| (u.name.clone(), g.clone(), u.delegate.contains(&g.folder))))
        .collect()
}

// ---- tokens -------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub label: String,
    pub user: String,
    pub grants: Vec<Grant>,
    pub expires_at: Option<u64>,
    pub created_at: Option<u64>,
    pub answer_access: bool,
}

fn forget_token_meta(cfg: &mut Config, label: &str) {
    cfg.token_expiry.remove(label);
    cfg.token_created.remove(label);
    cfg.token_answer_access.remove(label);
}

/// Issue a token for `user`. Refuses a duplicate label, an unknown user (a disabled user is
/// refused too) and any grant the user does not hold ("a token cannot exceed its user").
/// Returns the plaintext token once; only its sha256 is stored. `expires_at` is a unix time.
pub fn issue_token(
    cfg: &mut Config,
    user: &str,
    label: &str,
    grants: Vec<Grant>,
    expires_at: Option<u64>,
    answer_access: bool,
    now: u64,
) -> Result<String> {
    issue_token_by(cfg, None, user, label, grants, expires_at, answer_access, now)
}

/// `issue_token` with the caller named. Private homes: a token that can reach the user's own home
/// is a bearer secret for it, so only that user may have one issued (`caller` = the user, ignoring
/// case). With `caller = None` nobody is vouching for the request and such a token is refused.
#[allow(clippy::too_many_arguments)]
pub fn issue_token_by(
    cfg: &mut Config,
    caller: Option<&str>,
    user: &str,
    label: &str,
    grants: Vec<Grant>,
    expires_at: Option<u64>,
    answer_access: bool,
    now: u64,
) -> Result<String> {
    if cfg.tokens.iter().any(|t| t.label == label) {
        return Err(VaultError::conflict(format!("token label '{label}' already exists")));
    }
    let owner = cfg.user(user).ok_or_else(|| no_user(user))?;
    if !owner.is_active() {
        return Err(VaultError::conflict(format!("user '{user}' is disabled")));
    }
    for g in &grants {
        check_home_grant(cfg, user, &g.folder).map_err(|m| home_refusal_msg(&m))?;
    }
    let reaches_home = intersect(&grants, &owner.grants).iter().any(|g| g.folder.is_empty() || home_owner(cfg, &g.folder).is_some_and(|o| o.eq_ignore_ascii_case(user)));
    if reaches_home && !caller.is_some_and(|c| c.eq_ignore_ascii_case(user)) {
        return Err(VaultError::forbidden(format!(
            "a token that can reach the private home of '{user}' can only be issued by '{user}' themself; choose folders outside it (docs/PRIVATE-HOMES.md)"
        ))
        .with_details(json!({ "reason": "private_home" })));
    }
    for g in &grants {
        if !allows(&owner.grants, g) {
            return Err(VaultError::forbidden(format!(
                "user '{user}' does not have {} on '{}'; a token cannot exceed its user",
                access_word(g.access),
                paths::show_folder(&g.folder)
            )));
        }
    }
    let token = format!("vault_at_{}", b64url(&random_bytes::<32>()));
    cfg.tokens.push(Token { label: label.to_string(), user: user.to_string(), sha256: hash_token(&token), grants, private: Default::default() });
    cfg.token_created.insert(label.to_string(), now);
    if let Some(e) = expires_at {
        cfg.token_expiry.insert(label.to_string(), e);
    }
    if answer_access {
        cfg.token_answer_access.insert(label.to_string());
    }
    Ok(token)
}

/// Tokens of one user (or all). Never includes the token or its hash.
pub fn list_tokens(cfg: &Config, user: Option<&str>) -> Vec<TokenInfo> {
    cfg.tokens
        .iter()
        .filter(|t| user.is_none_or(|n| n == t.user))
        .map(|t| TokenInfo {
            label: t.label.clone(),
            user: t.user.clone(),
            grants: t.grants.clone(),
            expires_at: cfg.token_expiry.get(&t.label).copied(),
            created_at: cfg.token_created.get(&t.label).copied(),
            answer_access: cfg.token_answer_access.contains(&t.label),
        })
        .collect()
}

/// Revoke a token by label. Returns the user it belonged to.
pub fn revoke_token(cfg: &mut Config, label: &str) -> Result<String> {
    let owner = cfg.tokens.iter().find(|t| t.label == label).map(|t| t.user.clone()).ok_or_else(|| VaultError::not_found(format!("no token '{label}'")))?;
    cfg.tokens.retain(|t| t.label != label);
    forget_token_meta(cfg, label);
    Ok(owner)
}

/// Revoke every token of a user (the "revoke tokens" option of a reset). Returns how many.
pub fn revoke_user_tokens(cfg: &mut Config, user: &str) -> usize {
    let labels: Vec<String> = cfg.tokens.iter().filter(|t| t.user == user).map(|t| t.label.clone()).collect();
    for l in &labels {
        forget_token_meta(cfg, l);
    }
    cfg.tokens.retain(|t| t.user != user);
    labels.len()
}

// ---- list ---------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UserSummary {
    pub name: String,
    pub role: Role,
    pub status: UserStatus,
    pub display_name: Option<String>,
    pub has_password: bool,
    pub grants: usize,
    pub tokens: usize,
    pub open_invites: usize,
    pub created_at: Option<u64>,
    pub quota_mb: Option<u64>,
}

pub fn list_users(cfg: &Config, store: &InviteStore, now: u64) -> Vec<UserSummary> {
    cfg.users
        .iter()
        .map(|u| UserSummary {
            name: u.name.clone(),
            role: u.role,
            status: u.status,
            display_name: u.display_name.clone(),
            has_password: u.password_hash.is_some(),
            grants: u.grants.len(),
            tokens: cfg.tokens.iter().filter(|t| t.user == u.name).count(),
            open_invites: store.invites.iter().filter(|i| i.user == u.name && i.state(now) == invites::InviteState::Open).count(),
            created_at: u.created_at,
            quota_mb: u.quota_mb,
        })
        .collect()
}

// ---- idempotency --------------------------------------------------------------------------

const IDEM_FILE: &str = "admin-idempotency.json";
/// Stored results live 24 hours.
pub const IDEM_TTL_SECS: u64 = 86_400;
/// At most this many stored results (oldest dropped first).
pub const IDEM_CAP: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdemEntry {
    at: u64,
    /// sha256 of the request, so a reused key with another request is caught.
    request: String,
    result: Value,
}

/// What `IdempotencyStore::check` found.
#[derive(Debug, Clone, PartialEq)]
pub enum Replay {
    /// New key: do the work, then `put` the result.
    Fresh,
    /// Same key, same request: return this stored result.
    Stored(Value),
    /// Same key with a different request: refuse (`conflict`).
    Mismatch,
}

/// `<data>/admin-idempotency.json`: results of admin writes by `Idempotency-Key`. Results must be
/// stored WITHOUT secrets (an invite replay returns the same invite id and
/// `{"link": null, "secret_already_shown": true}`); this store cannot tell and does not check.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdempotencyStore {
    entries: HashMap<String, IdemEntry>,
}

/// Stable fingerprint of a request value for `check` and `put`.
pub fn request_fingerprint(req: &Value) -> String {
    sha256_hex(req.to_string().as_bytes())
}

impl IdempotencyStore {
    /// Missing or damaged file: empty store (the worst case is one repeated write).
    pub fn load(data_dir: &Path) -> IdempotencyStore {
        fs::read_to_string(data_dir.join(IDEM_FILE)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn check(&self, key: &str, request: &Value, now: u64) -> Replay {
        match self.entries.get(key) {
            Some(e) if now < e.at + IDEM_TTL_SECS => {
                if e.request == request_fingerprint(request) {
                    Replay::Stored(e.result.clone())
                } else {
                    Replay::Mismatch
                }
            }
            _ => Replay::Fresh,
        }
    }

    pub fn put(&mut self, key: &str, request: &Value, result: Value, now: u64) {
        self.entries.retain(|_, e| now < e.at + IDEM_TTL_SECS);
        while self.entries.len() >= IDEM_CAP {
            let oldest = self.entries.iter().min_by_key(|(_, e)| e.at).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.entries.remove(&k),
                None => break,
            };
        }
        self.entries.insert(key.to_string(), IdemEntry { at: now, request: request_fingerprint(request), result });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Atomic write (temp file 0600, fsync, rename).
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = data_dir.join(IDEM_FILE);
        let text = serde_json::to_string(self).map_err(|e| VaultError::internal(format!("idempotency store: {e}")))?;
        let tmp = data_dir.join(format!(".{IDEM_FILE}.{}.tmp", b64url(&random_bytes::<6>())));
        let result = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::internal(format!("idempotency store {}: {e}", path.display())));
        }
        Ok(())
    }
}
