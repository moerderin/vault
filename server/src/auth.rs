//! Human login: argon2id password hashes, server-side sessions, CSRF, and login throttling.
//!
//! - `POST /login` accepts a form (`username`, `password`, `csrf`, optional `next`) or JSON
//!   (`username`, `password`). Form posts need the CSRF cookie and matching `csrf` field.
//!   JSON posts are not form-submittable cross-site without a CORS preflight, so they skip CSRF.
//!   The body is capped at 8 KiB.
//! - Every successful login gets a new random session id (no fixation): any session cookie the
//!   request carried is dropped first. Only sha256(id) is stored.
//! - Session cookie: `shelf_session`, HttpOnly, SameSite=Lax, Secure when https. A session ends
//!   after 8 h without use or 14 days after login (both configurable), when the user's password
//!   hash changes, when the user is removed, and at logout (deleted server-side).
//! - Throttling (X2a/PH1, X6a), in memory: an attempt slot is RESERVED under one lock before any
//!   password work, so a parallel burst cannot exceed a limit. Per client IP (an IPv6 /64 counts
//!   as one): 20 attempts per minute. Per (account name, client IP): the first 5 failures in 15
//!   minutes are free, after that every failure sets a delay of 1 s, doubling to 15 min. The
//!   delay belongs to the pair, so an anonymous client failing on `alice` from its own address
//!   delays only itself, never the owner on another address (SR6 #3). During a pair's delay even
//!   the right password is refused (429 with Retry-After), but nothing is ever blocked for good.
//!   Across all addresses, 40 failures in 15 minutes on one account add a short global delay
//!   (at most 30 s) for addresses that never logged in to that account successfully; an address
//!   that did (the owner's known devices, at most 8 per account, in memory) is never held by it.
//!   At most 4 password hashes run at once; more get 429 at once, without work.
//! - Unknown user, user without a password, and wrong password all run one argon2 verify and
//!   give the same response.
//! - Argon2id is pinned to m=19456 KiB, t=2, p=1. Parameters live inside each PHC hash, so
//!   older or stronger hashes still verify, and a weaker hash is rehashed on the next login.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
};

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    audit,
    config::{ct_eq, sha256_hex, Config},
    error::{Result, ShelfError},
    http::{AppState, Peer, Session, MAP_CAP},
    util::{b64url, cookie_value, ip_bucket, is_https, now_secs, random_bytes, rfc3339},
    view,
};

pub const SESSION_COOKIE: &str = "shelf_session";
pub const CSRF_COOKIE: &str = "shelf_csrf";
pub const SESSION_TTL: u64 = 14 * 86_400;
pub const MIN_PASSWORD_LEN: usize = 8;
/// Failures in the window that are free; the next one starts the delay.
pub const USER_FREE_FAILURES: usize = 5;
pub const FAILURE_WINDOW_MS: u64 = 15 * 60_000;
pub const MAX_DELAY_MS: u64 = 15 * 60_000;
/// Failures on one account, from all addresses together, in the window before the global delay starts.
pub const GLOBAL_FREE_FAILURES: usize = 40;
/// Longest global per-account delay.
pub const GLOBAL_MAX_DELAY_MS: u64 = 30_000;
/// Addresses remembered per account as "known" (they logged in with the right password).
pub const KNOWN_IPS_PER_ACCOUNT: usize = 8;
pub const IP_MAX_ATTEMPTS: usize = 20;
pub const IP_WINDOW_MS: u64 = 60_000;
/// Password hashes running at the same time.
pub const MAX_CONCURRENT_VERIFIES: usize = 4;
/// Longest user name that is tracked or compared.
pub const MAX_NAME_LEN: usize = 64;
/// Login body cap (bytes).
pub const LOGIN_BODY_LIMIT: usize = 8 * 1024;

pub const ARGON2_M_KIB: u32 = 19_456;
pub const ARGON2_T: u32 = 2;
pub const ARGON2_P: u32 = 1;

fn argon2() -> Argon2<'static> {
    let params = Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, None).expect("fixed argon2 parameters are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Argon2id hash (m=19456 KiB, t=2, p=1) with a fresh 16-byte salt, as a PHC string. The
/// parameters are part of the string.
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::encode_b64(&random_bytes::<16>())
        .map_err(|e| ShelfError::internal(format!("salt: {e}")))?;
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ShelfError::internal(format!("hash: {e}")))
}

/// Verify against a PHC string. The parameters come from the hash itself, so hashes made with
/// other parameters (older, stronger, or pasted from another tool) verify.
pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

/// True when `hash` is weaker than the pinned parameters (or not argon2id) and should be
/// replaced after a successful login. Stronger hashes are left alone.
pub fn needs_rehash(hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else { return false };
    if parsed.algorithm.as_str() != "argon2id" {
        return true;
    }
    match Params::try_from(&parsed) {
        Ok(p) => p.m_cost() < ARGON2_M_KIB || p.t_cost() < ARGON2_T || p.p_cost() < ARGON2_P,
        Err(_) => true,
    }
}

/// Fingerprint of a user's stored hash. Sessions carry it, so changing the password (or
/// removing the user) ends the user's sessions.
pub fn pw_fingerprint(hash: Option<&str>) -> String {
    sha256_hex(hash.unwrap_or("").as_bytes())
}

#[derive(Deserialize, Default)]
pub struct LoginIn {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub csrf: String,
    #[serde(default)]
    pub next: String,
}

#[derive(Deserialize, Default)]
pub struct NextQuery {
    #[serde(default)]
    pub next: String,
}

/// Only same-site relative paths may be used as redirect targets.
pub fn safe_next(next: &str) -> String {
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.starts_with("/\\")
        && !next.chars().any(|c| c.is_control() || c == '\\');
    if ok && !next.is_empty() {
        next.to_string()
    } else {
        "/view/".to_string()
    }
}

fn csrf_cookie_value(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, CSRF_COOKIE).filter(|v| !v.is_empty())
}

/// True when the form's csrf field matches the CSRF cookie (constant-time).
pub fn csrf_ok(headers: &HeaderMap, form_token: &str) -> bool {
    match csrf_cookie_value(headers) {
        Some(c) => !form_token.is_empty() && ct_eq(c.as_bytes(), form_token.as_bytes()),
        None => false,
    }
}

fn csrf_cookie(token: &str, secure: bool) -> String {
    format!(
        "{CSRF_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}",
        if secure { "; Secure" } else { "" }
    )
}

fn session_cookie(id: &str, secure: bool, max_age: u64) -> String {
    format!(
        "{SESSION_COOKIE}={id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}

fn clear_session_cookie(secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

/// How often a session's `last_seen` is written back (and persisted), at most.
const TOUCH_SECS: u64 = 300;

/// May this token grant access requests? Only with the token flag `answer_access` (ACCESS-REQUESTS.md
/// D8). Even then a grant needs the confirmation code the user reads in the viewer
/// (`access::answer`).
pub fn token_may_answer(cfg: &Config, token: &crate::config::Token) -> bool {
    cfg.token_answer_access.contains(&token.label)
}

/// The user name behind the request's session cookie, if the session is live (inside both the
/// idle and the absolute limit), the user still exists, and the user's password hash is the
/// one the session was made under.
pub fn session_user(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let id = cookie_value(headers, SESSION_COOKIE)?;
    let key = sha256_hex(id.as_bytes());
    let cfg = state.config();
    let now = now_secs();
    let mut map = state.sessions.lock().unwrap_or_else(|p| p.into_inner());
    let Some(s) = map.get(&key).cloned() else { return None };
    let idle_gone = now.saturating_sub(s.last_seen) >= cfg.session_idle_secs;
    let user = cfg.user(&s.user);
    let fp_ok = user.is_some_and(|u| s.pw_fp == pw_fingerprint(u.password_hash.as_deref()));
    if now >= s.expires_at || idle_gone || !fp_ok {
        map.remove(&key);
        save_sessions(&state.data_dir, &map);
        return None;
    }
    let touch = TOUCH_SECS.min((cfg.session_idle_secs / 4).max(1));
    if now.saturating_sub(s.last_seen) >= touch {
        if let Some(live) = map.get_mut(&key) {
            live.last_seen = now;
        }
        save_sessions(&state.data_dir, &map);
    }
    user.map(|u| u.name.clone())
}

/// Throttling state (see the module comment). One lock guards both maps, so reserving a slot
/// is a check and an update in one step.
#[derive(Default)]
pub struct LoginGuard {
    /// Attempt times (ms) per IP bucket, inside the last `IP_WINDOW_MS`.
    ip: HashMap<String, Vec<u64>>,
    /// Per (account, IP bucket): see `pair_key`.
    accounts: HashMap<String, Acct>,
    /// Per account, all addresses together.
    global: HashMap<String, Global>,
    /// Addresses that logged in to an account with the right password, newest last.
    known: HashMap<String, Vec<String>>,
}

#[derive(Default)]
struct Global {
    fails: Vec<u64>,
    next_allowed_ms: u64,
}

fn pair_key(ip_key: &str, user_key: &str) -> String {
    format!("{user_key}\u{1f}{ip_key}")
}

/// Global delay after `fails` failures on one account (all addresses).
pub fn global_delay_ms(fails: usize) -> u64 {
    if fails < GLOBAL_FREE_FAILURES {
        return 0;
    }
    (1000u64 << ((fails - GLOBAL_FREE_FAILURES).min(10) as u32)).min(GLOBAL_MAX_DELAY_MS)
}

#[derive(Default, Clone)]
struct Acct {
    /// Failure times (ms) inside the last `FAILURE_WINDOW_MS`.
    fails: Vec<u64>,
    /// Attempts reserved and not yet finished.
    inflight: u32,
    /// No attempt may start before this time (ms).
    next_allowed_ms: u64,
    last_ms: u64,
}

/// Why an attempt was refused before any password work.
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// The client IP used up its attempts for this minute.
    Ip { retry_secs: u64 },
    /// The account is in a delay (or the allowed in-flight attempts are used up).
    Delayed { retry_secs: u64 },
    /// All password-hash workers are busy.
    Busy,
}

impl Reject {
    pub fn retry_secs(&self) -> u64 {
        match self {
            Reject::Ip { retry_secs } | Reject::Delayed { retry_secs } => (*retry_secs).max(1),
            Reject::Busy => 1,
        }
    }
    pub fn audit_result(&self) -> &'static str {
        match self {
            Reject::Ip { .. } => "rate_limited",
            Reject::Delayed { .. } => "locked",
            Reject::Busy => "busy",
        }
    }
}

/// Delay after `fails` failures in the window: nothing for the first `USER_FREE_FAILURES`,
/// then 1 s doubling up to `MAX_DELAY_MS`.
pub fn delay_ms(fails: usize) -> u64 {
    if fails < USER_FREE_FAILURES {
        return 0;
    }
    let exp = (fails - USER_FREE_FAILURES).min(20) as u32;
    (1000u64 << exp).min(MAX_DELAY_MS)
}

fn secs_up(ms: u64) -> u64 {
    ms.div_ceil(1000)
}

impl LoginGuard {
    /// Reserve one attempt for (`ip_key`, `user_key`) or say why not. A reservation must be
    /// ended with `finish` (or `refund`).
    pub fn reserve(&mut self, ip_key: &str, user_key: &str, now: u64) -> std::result::Result<(), Reject> {
        // Per IP.
        let hits = self.ip.entry(ip_key.to_string()).or_default();
        hits.retain(|t| now.saturating_sub(*t) < IP_WINDOW_MS);
        if hits.len() >= IP_MAX_ATTEMPTS {
            let oldest = hits.first().copied().unwrap_or(now);
            return Err(Reject::Ip { retry_secs: secs_up((oldest + IP_WINDOW_MS).saturating_sub(now)) });
        }
        // Per account, all addresses: a short delay, never for an address that is known to be the owner's.
        if let Some(g) = self.global.get_mut(user_key) {
            g.fails.retain(|t| now.saturating_sub(*t) < FAILURE_WINDOW_MS);
            let known = self.known.get(user_key).is_some_and(|k| k.iter().any(|i| i == ip_key));
            if !known && now < g.next_allowed_ms {
                return Err(Reject::Delayed { retry_secs: secs_up(g.next_allowed_ms - now) });
            }
        }
        // Per (account, address).
        let pk = pair_key(ip_key, user_key);
        let a = self.accounts.entry(pk).or_default();
        a.fails.retain(|t| now.saturating_sub(*t) < FAILURE_WINDOW_MS);
        let busy = a.inflight as usize;
        let refuse = if a.fails.len() < USER_FREE_FAILURES {
            // Free attempts left: failures so far plus attempts in flight must stay under 5.
            (a.fails.len() + busy >= USER_FREE_FAILURES).then_some(1_000)
        } else if busy > 0 {
            Some(1_000)
        } else if now < a.next_allowed_ms {
            Some(a.next_allowed_ms - now)
        } else {
            None
        };
        if let Some(wait) = refuse {
            self.prune_idle(ip_key, &pair_key(ip_key, user_key));
            return Err(Reject::Delayed { retry_secs: secs_up(wait) });
        }
        a.inflight += 1;
        a.last_ms = now;
        let hits = self.ip.entry(ip_key.to_string()).or_default();
        hits.push(now);
        self.evict(now);
        Ok(())
    }

    /// End a reservation after the password check. A failure counts and may start a delay; a
    /// success clears the account's failures.
    pub fn finish(&mut self, ip_key: &str, user_key: &str, success: bool, now: u64) {
        if success {
            self.global.remove(user_key);
            let k = self.known.entry(user_key.to_string()).or_default();
            k.retain(|i| i != ip_key);
            k.push(ip_key.to_string());
            if k.len() > KNOWN_IPS_PER_ACCOUNT {
                k.remove(0);
            }
        } else {
            let g = self.global.entry(user_key.to_string()).or_default();
            g.fails.retain(|t| now.saturating_sub(*t) < FAILURE_WINDOW_MS);
            g.fails.push(now);
            if g.fails.len() > 256 {
                let drop = g.fails.len() - 256;
                g.fails.drain(..drop);
            }
            g.next_allowed_ms = now + global_delay_ms(g.fails.len());
        }
        let pk = pair_key(ip_key, user_key);
        let user_key = pk.as_str();
        let Some(a) = self.accounts.get_mut(user_key) else { return };
        a.inflight = a.inflight.saturating_sub(1);
        if success {
            a.fails.clear();
            a.next_allowed_ms = 0;
        } else {
            a.fails.retain(|t| now.saturating_sub(*t) < FAILURE_WINDOW_MS);
            a.fails.push(now);
            if a.fails.len() > 64 {
                let drop = a.fails.len() - 64;
                a.fails.drain(..drop);
            }
            a.next_allowed_ms = now + delay_ms(a.fails.len());
        }
        a.last_ms = now;
        if a.fails.is_empty() && a.inflight == 0 {
            self.accounts.remove(user_key);
        }
    }

    /// Give a reservation back unused (no password work happened).
    pub fn refund(&mut self, ip_key: &str, user_key: &str) {
        if let Some(h) = self.ip.get_mut(ip_key) {
            h.pop();
        }
        let pk = pair_key(ip_key, user_key);
        if let Some(a) = self.accounts.get_mut(&pk) {
            a.inflight = a.inflight.saturating_sub(1);
            if a.fails.is_empty() && a.inflight == 0 {
                self.accounts.remove(&pk);
            }
        }
    }

    /// Drop the entries a refused lookup created, so lookups alone never grow the maps.
    fn prune_idle(&mut self, ip_key: &str, user_key: &str) {
        if self.ip.get(ip_key).is_some_and(Vec::is_empty) {
            self.ip.remove(ip_key);
        }
        if self.accounts.get(user_key).is_some_and(|a| a.fails.is_empty() && a.inflight == 0) {
            self.accounts.remove(user_key);
        }
    }

    /// Keep both maps at most `MAP_CAP` keys: expired keys first, then the least recently used.
    fn evict(&mut self, now: u64) {
        if self.ip.len() > MAP_CAP {
            self.ip.retain(|_, v| v.last().is_some_and(|t| now.saturating_sub(*t) < IP_WINDOW_MS));
            while self.ip.len() > MAP_CAP {
                let oldest = self.ip.iter().min_by_key(|(_, v)| v.last().copied().unwrap_or(0)).map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => self.ip.remove(&k),
                    None => break,
                };
            }
        }
        if self.global.len() > MAP_CAP {
            self.global.retain(|_, g| g.fails.last().is_some_and(|t| now.saturating_sub(*t) < FAILURE_WINDOW_MS));
            if self.global.len() > MAP_CAP {
                self.global.clear();
            }
        }
        if self.known.len() > MAP_CAP {
            self.known.clear();
        }
        if self.accounts.len() > MAP_CAP {
            self.accounts.retain(|_, a| a.inflight > 0 || a.fails.last().is_some_and(|t| now.saturating_sub(*t) < FAILURE_WINDOW_MS));
            while self.accounts.len() > MAP_CAP {
                let oldest = self
                    .accounts
                    .iter()
                    .filter(|(_, a)| a.inflight == 0)
                    .min_by_key(|(_, a)| a.last_ms)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => self.accounts.remove(&k),
                    None => break,
                };
            }
        }
    }

    #[cfg(test)]
    fn sizes(&self) -> (usize, usize) {
        (self.ip.len(), self.accounts.len())
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Insert a session, keeping the map at most `MAP_CAP` entries: expired sessions go first,
/// then the one that expires soonest (the oldest, since every session lives the same time).
fn insert_session(map: &mut HashMap<String, Session>, key: String, s: Session, now: u64, cap: usize) {
    map.retain(|_, x| now < x.expires_at);
    while map.len() >= cap {
        let oldest = map.iter().min_by_key(|(_, x)| x.expires_at).map(|(k, _)| k.clone());
        match oldest {
            Some(k) => map.remove(&k),
            None => break,
        };
    }
    map.insert(key, s);
}

/// Sessions saved by `save_sessions` (hashed ids only), minus expired ones. A missing or
/// unreadable file means no sessions.
pub fn load_sessions(data_dir: &Path) -> HashMap<String, Session> {
    let now = now_secs();
    let Ok(text) = fs::read_to_string(data_dir.join("sessions.json")) else { return HashMap::new() };
    let mut map: HashMap<String, Session> = serde_json::from_str(&text).unwrap_or_default();
    map.retain(|_, s| now < s.expires_at);
    map
}

/// Atomic write (temp file, fsync, rename) of `<data>/sessions.json`, mode 0600. Failures are
/// logged; the in-memory sessions still work, they just would not survive a restart.
pub fn save_sessions(data_dir: &Path, map: &HashMap<String, Session>) {
    use std::os::unix::fs::OpenOptionsExt;
    let result = (|| -> std::io::Result<()> {
        let text = serde_json::to_string(map).map_err(std::io::Error::other)?;
        let tmp = data_dir.join("sessions.json.tmp");
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, data_dir.join("sessions.json"))
    })();
    if let Err(e) = result {
        eprintln!("shelf: cannot save sessions: {e}");
    }
}

/// Serializes the config rewrite done by a rehash.
pub(crate) static CONFIG_REWRITE: Mutex<()> = Mutex::new(());

/// Replace `old` by `new` as `user`'s password hash in `shelf.toml`, only if the file still
/// holds `old` (a concurrent `set-password` wins). Failures are logged, never fatal.
pub(crate) fn store_rehash(data_dir: &Path, user: &str, old: &str, new: &str) -> bool {
    let _g = CONFIG_REWRITE.lock().unwrap_or_else(|p| p.into_inner());
    let path = data_dir.join("shelf.toml");
    let result = (|| -> Result<bool> {
        let _lock = Config::lock(&path)?;
        let mut cfg = Config::load(&path)?;
        let Some(u) = cfg.users.iter_mut().find(|u| u.name == user) else { return Ok(false) };
        if u.password_hash.as_deref() != Some(old) {
            return Ok(false);
        }
        u.password_hash = Some(new.to_string());
        cfg.save(&path)?;
        Ok(true)
    })();
    match result {
        Ok(done) => done,
        Err(e) => {
            eprintln!("shelf: cannot store rehashed password for {user}: {}", e.message);
            false
        }
    }
}

enum Outcome {
    Success { id: String, user: String, expires_at: u64, max_age: u64 },
    Invalid,
}

/// Verify the password (one argon2 run whatever the user name) and on success create a new
/// session. Runs on a blocking thread; the caller holds a reservation and a worker permit.
fn attempt(state: &AppState, username: &str, password: &str, old_cookie: Option<&str>) -> Outcome {
    let cfg = state.config();
    let user = cfg.user(username);
    let ok = match user.and_then(|u| u.password_hash.as_deref()) {
        Some(h) => verify_password(h, password),
        None => {
            // Same work for unknown users, so response time does not reveal the name.
            let _ = verify_password(&state.dummy_hash, password);
            false
        }
    };
    let Some(user) = user.filter(|_| ok) else { return Outcome::Invalid };

    // Weak parameters: store a fresh hash made from the password we just checked.
    let mut hash_now = user.password_hash.clone().unwrap_or_default();
    let old_hash = hash_now.clone();
    let mut rehashed = false;
    if needs_rehash(&old_hash) {
        if let Ok(new) = hash_password(password) {
            if store_rehash(&state.data_dir, &user.name, &old_hash, &new) {
                hash_now = new;
                rehashed = true;
            }
        }
    }
    let new_fp = pw_fingerprint(Some(&hash_now));

    let now = now_secs();
    let id = b64url(&random_bytes::<32>());
    let mut map = state.sessions.lock().unwrap_or_else(|p| p.into_inner());
    if rehashed {
        // The same password under a new hash: this user's other sessions stay valid.
        let old_fp = pw_fingerprint(Some(&old_hash));
        for s in map.values_mut().filter(|s| s.user == user.name && s.pw_fp == old_fp) {
            s.pw_fp = new_fp.clone();
        }
    }
    // Fixation defence: the old session (if any) dies, and the new id is unrelated to it.
    if let Some(old) = old_cookie {
        map.remove(&sha256_hex(old.as_bytes()));
    }
    let max_age = cfg.session_max_secs;
    let expires_at = now + max_age;
    insert_session(
        &mut map,
        sha256_hex(id.as_bytes()),
        Session { user: user.name.clone(), expires_at, last_seen: now, pw_fp: new_fp },
        now,
        MAP_CAP,
    );
    save_sessions(&state.data_dir, &map);
    drop(map);
    Outcome::Success { id, user: user.name.clone(), expires_at, max_age }
}

/// `GET /login`: the form, with a CSRF cookie and matching hidden field.
pub async fn login_page(headers: HeaderMap, Query(q): Query<NextQuery>) -> Response {
    let secure = is_https(&headers);
    let (token, fresh) = match csrf_cookie_value(&headers) {
        Some(t) => (t, false),
        None => (b64url(&random_bytes::<24>()), true),
    };
    let mut extra = Vec::new();
    if fresh {
        extra.push(("set-cookie", csrf_cookie(&token, secure)));
    }
    view::respond(
        StatusCode::OK,
        view::login_html(&safe_next(&q.next), &token, None),
        &extra,
    )
}

/// The 429 for a refused attempt. Same text for every reason, so a client learns nothing about
/// accounts (the status and Retry-After are the only signals).
fn too_many(is_json: bool, retry_secs: u64) -> Response {
    let msg = "Too many login attempts. Try again later.";
    let mut resp = if is_json {
        json_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited", msg)
    } else {
        view::respond(StatusCode::TOO_MANY_REQUESTS, view::text_page("Too many attempts", msg), &[])
    };
    if let Ok(v) = header::HeaderValue::from_str(&retry_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

fn login_audit(state: &AppState, actor: &str, result: &str, ip: &str) {
    audit::record(
        &state.data_dir,
        &audit::Event { action: "login", actor, via: "login", path: None, result, ip },
    );
}

/// `POST /login` (form or JSON).
pub async fn login_post(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let cfg = state.config();
    let secure = is_https(&headers) || cfg.public_https;
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let parsed: std::result::Result<LoginIn, String> = if is_json {
        serde_json::from_slice(&body).map_err(|e| format!("invalid JSON: {e}"))
    } else {
        serde_urlencoded::from_bytes(&body).map_err(|e| format!("invalid form: {e}"))
    };
    let input = match parsed {
        Ok(p) => p,
        Err(msg) => {
            return if is_json {
                json_error(StatusCode::BAD_REQUEST, "bad_request", &msg)
            } else {
                view::respond(StatusCode::BAD_REQUEST, view::text_page("Bad request", &msg), &[])
            };
        }
    };
    if !is_json && !csrf_ok(&headers, &input.csrf) {
        login_audit(&state, &input.username, "csrf_failed", &ip);
        return view::respond(StatusCode::FORBIDDEN, view::text_page("Forbidden", "The form expired. Reload the login page and try again."), &[]);
    }
    let old = cookie_value(&headers, SESSION_COOKIE);
    let next = safe_next(&input.next);
    let token = csrf_cookie_value(&headers).unwrap_or_default();

    // 1. Reserve a slot (atomic), 2. get a worker permit, 3. only then run argon2.
    let ip_key = ip_bucket(&ip);
    let user_key: String = input.username.chars().take(MAX_NAME_LEN).collect();
    let reserved = state.guard.lock().unwrap_or_else(|p| p.into_inner()).reserve(&ip_key, &user_key, now_ms());
    if let Err(reject) = reserved {
        login_audit(&state, &input.username, reject.audit_result(), &ip);
        return too_many(is_json, reject.retry_secs());
    }
    let permit = match state.login_sem.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            state.guard.lock().unwrap_or_else(|p| p.into_inner()).refund(&ip_key, &user_key);
            login_audit(&state, &input.username, "busy", &ip);
            return too_many(is_json, 1);
        }
    };

    let st = state.clone();
    let username = user_key.clone();
    let password = input.password.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A name longer than the cap can never match a user.
        attempt(&st, &username, &password, old.as_deref())
    })
    .await;
    let outcome = match outcome {
        Ok(o) if input.username.chars().count() <= MAX_NAME_LEN => o,
        Ok(_) => Outcome::Invalid,
        Err(_) => Outcome::Invalid,
    };
    let success = matches!(outcome, Outcome::Success { .. });
    state.guard.lock().unwrap_or_else(|p| p.into_inner()).finish(&ip_key, &user_key, success, now_ms());
    match outcome {
        Outcome::Success { id, user, expires_at, max_age } => {
            login_audit(&state, &user, "ok", &ip);
            let cookie = session_cookie(&id, secure, max_age);
            if is_json {
                let mut resp = Json(json!({ "user": user, "expires_at": rfc3339(expires_at) })).into_response();
                resp.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap_or_else(|_| header::HeaderValue::from_static("")));
                resp
            } else {
                view::respond(StatusCode::SEE_OTHER, String::new(), &[("set-cookie", cookie), ("location", next)])
            }
        }
        Outcome::Invalid => {
            login_audit(&state, &input.username, "failed", &ip);
            if is_json {
                json_error(StatusCode::UNAUTHORIZED, "unauthorized", "invalid username or password")
            } else {
                view::respond(
                    StatusCode::UNAUTHORIZED,
                    view::login_html(&next, &token, Some("Invalid username or password.")),
                    &[],
                )
            }
        }
    }
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": code, "message": message }))).into_response()
}

/// `POST /logout` (form with csrf). Drops the session and clears its cookie.
pub async fn logout_post(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let secure = is_https(&headers);
    let form: LoginIn = serde_urlencoded::from_bytes(&body).unwrap_or_default();
    if !csrf_ok(&headers, &form.csrf) {
        return view::respond(StatusCode::FORBIDDEN, view::text_page("Forbidden", "Missing or wrong CSRF token."), &[]);
    }
    let user = session_user(&state, &headers);
    if let Some(id) = cookie_value(&headers, SESSION_COOKIE) {
        let st = state.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let mut map = st.sessions.lock().unwrap_or_else(|p| p.into_inner());
            if map.remove(&sha256_hex(id.as_bytes())).is_some() {
                save_sessions(&st.data_dir, &map);
            }
        })
        .await;
    }
    audit::record(
        &state.data_dir,
        &audit::Event {
            action: "logout",
            actor: user.as_deref().unwrap_or("-"),
            via: "session",
            path: None,
            result: "ok",
            ip: &ip,
        },
    );
    view::respond(
        StatusCode::SEE_OTHER,
        String::new(),
        &[("set-cookie", clear_session_cookie(secure)), ("location", "/login".to_string())],
    )
}

/// Longest new password accepted (characters). Argon2 time does not depend on length, but the
/// body is read and hashed, so it stays bounded.
pub const MAX_PASSWORD_LEN: usize = 512;

#[derive(Deserialize, Default)]
pub struct PasswordIn {
    #[serde(default)]
    pub current_password: String,
    #[serde(default)]
    pub new_password: String,
    /// Form only: must equal `new_password` when present.
    #[serde(default)]
    pub confirm_password: Option<String>,
    #[serde(default)]
    pub csrf: String,
}

/// What a password change did, for the response.
enum PwOutcome {
    Changed,
    WrongCurrent,
    Raced,
}

/// `POST /account/password`: a logged-in user changes their own password.
///
/// Form (`current_password`, `new_password`, `confirm_password`, `csrf`) or JSON
/// (`current_password`, `new_password`; JSON needs no CSRF token, like login, because a
/// cross-site page cannot send it without a preflight). Needs the session cookie. The current
/// password must be right; the attempt is counted in the login throttle under its own key
/// (`pwchange:<user>`), so a stolen session cannot be used to guess the password quickly, and
/// the same per-IP limit and worker cap apply. The new hash is argon2id. Every other session of
/// the user ends; the one that made the change stays valid. Tokens are not touched (they are
/// not derived from the password).
pub async fn password_post(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let fail = |status: StatusCode, code: &str, msg: &str, user: &str| -> Response {
        if is_json {
            json_error(status, code, msg)
        } else {
            view::account_response(&state, &headers, user, status, Some((false, msg)), "")
        }
    };
    let parsed: std::result::Result<PasswordIn, String> = if is_json {
        serde_json::from_slice(&body).map_err(|e| format!("invalid JSON: {e}"))
    } else {
        serde_urlencoded::from_bytes(&body).map_err(|e| format!("invalid form: {e}"))
    };
    let Some(user) = session_user(&state, &headers) else {
        return if is_json {
            json_error(StatusCode::UNAUTHORIZED, "unauthorized", "log in first")
        } else {
            view::respond(StatusCode::SEE_OTHER, String::new(), &[("location", "/login?next=%2Faccount".to_string())])
        };
    };
    let input = match parsed {
        Ok(p) => p,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, "bad_request", &msg, &user),
    };
    if !is_json && !csrf_ok(&headers, &input.csrf) {
        pw_audit(&state, &user, "csrf_failed", &ip);
        return view::respond(StatusCode::FORBIDDEN, view::text_page("Forbidden", "The form expired. Reload the account page and try again."), &[]);
    }
    let n = input.new_password.chars().count();
    if n < MIN_PASSWORD_LEN {
        return fail(StatusCode::BAD_REQUEST, "bad_request", &format!("the new password must be at least {MIN_PASSWORD_LEN} characters"), &user);
    }
    if n > MAX_PASSWORD_LEN {
        return fail(StatusCode::BAD_REQUEST, "bad_request", &format!("the new password may be at most {MAX_PASSWORD_LEN} characters"), &user);
    }
    if input.confirm_password.as_deref().is_some_and(|c| c != input.new_password) {
        return fail(StatusCode::BAD_REQUEST, "bad_request", "the new password and its confirmation differ", &user);
    }
    if input.new_password == input.current_password {
        return fail(StatusCode::BAD_REQUEST, "bad_request", "the new password must differ from the current one", &user);
    }
    // 1. Reserve a slot (own key), 2. get a worker permit, 3. only then run argon2.
    let ip_key = ip_bucket(&ip);
    let user_key = format!("pwchange:{user}");
    let reserved = state.guard.lock().unwrap_or_else(|p| p.into_inner()).reserve(&ip_key, &user_key, now_ms());
    if let Err(reject) = reserved {
        pw_audit(&state, &user, reject.audit_result(), &ip);
        let mut resp = fail(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Too many attempts. Try again later.", &user);
        if let Ok(v) = header::HeaderValue::from_str(&reject.retry_secs().to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }
    let permit = match state.login_sem.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            state.guard.lock().unwrap_or_else(|p| p.into_inner()).refund(&ip_key, &user_key);
            pw_audit(&state, &user, "busy", &ip);
            let mut resp = fail(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "The server is busy. Try again in a moment.", &user);
            resp.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
            return resp;
        }
    };
    let session_id = cookie_value(&headers, SESSION_COOKIE).unwrap_or_default();
    let (st, u, cur, new) = (state.clone(), user.clone(), input.current_password.clone(), input.new_password.clone());
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        change_password(&st, &u, &cur, &new, &session_id)
    })
    .await;
    let outcome = outcome.unwrap_or_else(|_| Err(ShelfError::internal("request worker failed")));
    let ok = matches!(outcome, Ok(PwOutcome::Changed));
    state.guard.lock().unwrap_or_else(|p| p.into_inner()).finish(&ip_key, &user_key, ok, now_ms());
    match outcome {
        Ok(PwOutcome::Changed) => {
            pw_audit(&state, &user, "ok", &ip);
            if is_json {
                Json(json!({ "ok": true, "user": user })).into_response()
            } else {
                view::respond(StatusCode::SEE_OTHER, String::new(), &[("location", "/account?changed=1".to_string())])
            }
        }
        Ok(PwOutcome::WrongCurrent) => {
            pw_audit(&state, &user, "failed", &ip);
            fail(StatusCode::FORBIDDEN, "forbidden", "The current password is not right.", &user)
        }
        Ok(PwOutcome::Raced) => {
            pw_audit(&state, &user, "conflict", &ip);
            fail(StatusCode::CONFLICT, "conflict", "The password was changed at the same time. Try again.", &user)
        }
        Err(e) => {
            pw_audit(&state, &user, "error", &ip);
            fail(StatusCode::INTERNAL_SERVER_ERROR, "internal", &e.message, &user)
        }
    }
}

fn pw_audit(state: &AppState, user: &str, result: &str, ip: &str) {
    audit::record(
        &state.data_dir,
        &audit::Event { action: "password.change", actor: user, via: "session", path: None, result, ip },
    );
}

/// Blocking part: verify the current password, store the new hash (only if the file still holds
/// the hash we checked), end the user's other sessions and keep this one.
fn change_password(state: &AppState, user: &str, current: &str, new: &str, session_id: &str) -> Result<PwOutcome> {
    let cfg = state.config();
    let Some(old_hash) = cfg.user(user).and_then(|u| u.password_hash.clone()) else {
        let _ = verify_password(&state.dummy_hash, current);
        return Ok(PwOutcome::WrongCurrent);
    };
    if !verify_password(&old_hash, current) {
        return Ok(PwOutcome::WrongCurrent);
    }
    let new_hash = hash_password(new)?;
    if !store_rehash(&state.data_dir, user, &old_hash, &new_hash) {
        return Ok(PwOutcome::Raced);
    }
    let new_fp = pw_fingerprint(Some(&new_hash));
    let keep = sha256_hex(session_id.as_bytes());
    let mut map = state.sessions.lock().unwrap_or_else(|p| p.into_inner());
    map.retain(|k, s| s.user != user || *k == keep);
    if let Some(s) = map.get_mut(&keep) {
        s.pw_fp = new_fp;
    }
    save_sessions(&state.data_dir, &map);
    Ok(PwOutcome::Changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_targets_must_be_local_paths() {
        assert_eq!(safe_next("/view/a.md"), "/view/a.md");
        assert_eq!(safe_next("https://evil.example/"), "/view/");
        assert_eq!(safe_next("//evil.example"), "/view/");
        assert_eq!(safe_next("/\\evil"), "/view/");
        assert_eq!(safe_next("/a\r\nSet-Cookie: x"), "/view/");
        assert_eq!(safe_next(""), "/view/");
    }

    #[test]
    fn session_map_is_bounded_and_evicts_the_oldest() {
        let mk = |e| Session { user: "u".into(), expires_at: e, last_seen: 0, pw_fp: String::new() };
        let mut sessions = HashMap::new();
        for i in 0..50u64 {
            insert_session(&mut sessions, format!("s{i}"), mk(1000 + i), 10, 20);
            assert!(sessions.len() <= 20);
        }
        assert!(sessions.contains_key("s49") && !sessions.contains_key("s0"));
        // Expired sessions are dropped before live ones are evicted.
        let mut m = HashMap::new();
        insert_session(&mut m, "old".into(), mk(5), 1, 2);
        insert_session(&mut m, "live".into(), mk(500), 1, 2);
        insert_session(&mut m, "new".into(), mk(600), 10, 2);
        assert!(m.contains_key("live") && m.contains_key("new") && !m.contains_key("old"));
    }

    #[test]
    fn delay_doubles_from_one_second_to_fifteen_minutes() {
        assert_eq!(delay_ms(4), 0);
        assert_eq!(delay_ms(5), 1000);
        assert_eq!(delay_ms(6), 2000);
        assert_eq!(delay_ms(7), 4000);
        assert_eq!(delay_ms(40), MAX_DELAY_MS);
    }

    #[test]
    fn reservations_are_atomic_and_never_block_for_good() {
        let mut g = LoginGuard::default();
        let t0 = 1_000_000;
        // 5 reservations fit before any result is known; the 6th is refused.
        for _ in 0..5 {
            assert!(g.reserve("ip", "alice", t0).is_ok());
        }
        assert!(matches!(g.reserve("ip", "alice", t0), Err(Reject::Delayed { .. })));
        for _ in 0..5 {
            g.finish("ip", "alice", false, t0);
        }
        // 5 failures from "ip": a 1 s delay for that pair, even for a right password.
        assert!(matches!(g.reserve("ip", "alice", t0 + 500), Err(Reject::Delayed { retry_secs: 1 })));
        // ... but another address is not held by it (SR6 #3).
        assert!(g.reserve("ip2", "alice", t0 + 500).is_ok());
        g.refund("ip2", "alice");
        assert!(g.reserve("ip", "alice", t0 + 1000).is_ok());
        g.finish("ip", "alice", false, t0 + 1000); // 6th failure: 2 s
        assert!(g.reserve("ip", "alice", t0 + 2500).is_err());
        assert!(g.reserve("ip", "alice", t0 + 3000).is_ok());
        g.finish("ip", "alice", true, t0 + 3000); // right password after the delay: clean slate
        assert!(g.reserve("ip", "alice", t0 + 3001).is_ok());
        // Failures age out of the 15 minute window.
        let mut g = LoginGuard::default();
        for _ in 0..5 {
            g.reserve("ip", "bob", t0).unwrap();
            g.finish("ip", "bob", false, t0);
        }
        assert!(g.reserve("ip", "bob", t0 + FAILURE_WINDOW_MS + 1).is_ok());
    }

    #[test]
    fn ip_limit_is_20_per_minute_and_maps_stay_bounded() {
        let mut g = LoginGuard::default();
        for i in 0..20 {
            g.reserve("ip", &format!("n{i}"), 5_000).unwrap();
            g.finish("ip", &format!("n{i}"), false, 5_000);
        }
        assert!(matches!(g.reserve("ip", "x", 5_001), Err(Reject::Ip { .. })));
        assert!(g.reserve("ip", "x", 5_000 + IP_WINDOW_MS).is_ok());
        let mut g = LoginGuard::default();
        for i in 0..(MAP_CAP + 500) {
            let _ = g.reserve(&format!("ip{i}"), &format!("user{i}"), 10_000 + i as u64);
            g.finish(&format!("ip{i}"), &format!("user{i}"), false, 10_000 + i as u64);
        }
        let (ips, accts) = g.sizes();
        assert!(ips <= MAP_CAP && accts <= MAP_CAP, "{ips} {accts}");
    }

    #[test]
    fn argon2_parameters_are_pinned_and_weak_hashes_are_flagged() {
        let h = hash_password("pin-me-please").unwrap();
        assert!(h.contains("m=19456,t=2,p=1"), "{h}");
        assert!(!needs_rehash(&h));
        // A hash made with weaker parameters still verifies and is flagged.
        let weak_params = Params::new(8, 1, 1, None).unwrap();
        let salt = SaltString::encode_b64(&random_bytes::<16>()).unwrap();
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, weak_params)
            .hash_password(b"pin-me-please", &salt)
            .unwrap()
            .to_string();
        assert!(verify_password(&weak, "pin-me-please"));
        assert!(needs_rehash(&weak));
        // A stronger hash verifies and is left alone.
        let strong_params = Params::new(32_768, 3, 1, None).unwrap();
        let strong = Argon2::new(Algorithm::Argon2id, Version::V0x13, strong_params)
            .hash_password(b"pin-me-please", &salt)
            .unwrap()
            .to_string();
        assert!(verify_password(&strong, "pin-me-please"));
        assert!(!needs_rehash(&strong));
    }

    #[test]
    fn password_hash_round_trip() {
        let h = hash_password("correct horse").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(&h, "correct horse"));
        assert!(!verify_password(&h, "wrong"));
        assert!(!verify_password("not-a-phc-string", "x"));
    }
}
