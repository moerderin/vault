//! Config file (`<data>/shelf.toml`): users (role, password hash, grants), agent tokens
//! (stored as sha256), and the `trust_proxy` flag. Missing file means no users and no tokens,
//! so everything is denied (default deny).
//!
//! Grant rule for tokens: a token's effective grants are the pairwise intersection of its own
//! grants and its user's grants (see `intersect`). A token can therefore narrow its user but
//! never widen it, whatever the file says. Creation (`shelf add-token`) also refuses a wider grant.

use std::{collections::HashSet, fs, io::Write, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::{Result, ShelfError},
    paths,
    util::Cidr,
};

/// Default session limits: idle 8 hours, absolute 14 days.
pub const DEFAULT_SESSION_IDLE_SECS: u64 = 8 * 3600;
pub const DEFAULT_SESSION_MAX_SECS: u64 = 14 * 86_400;

/// Ordered so that `ReadWrite > Read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    ReadWrite,
}

/// `admin` or `user`. The only effect: once any admin exists, the CLI user and grant
/// management commands need `--as <admin>` (`Config::require_admin`). There is no web or API admin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    #[default]
    User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grant {
    /// Normalized folder prefix. "" is the whole notes root.
    pub folder: String,
    pub access: Access,
}

#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub role: Role,
    /// Argon2id PHC string. `None` means the user cannot log in with a password.
    pub password_hash: Option<String>,
    pub grants: Vec<Grant>,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub label: String,
    pub user: String,
    /// Lowercase hex sha256 of the bearer token (empty for synthetic principals).
    pub sha256: String,
    /// Effective grants when returned by `Config::authenticate`; declared grants otherwise.
    pub grants: Vec<Grant>,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Addresses and ranges of reverse proxies whose `CF-Connecting-IP` / `X-Forwarded-For`
    /// headers are believed (only when the TCP peer is one of them). Empty: trust nothing.
    pub trust_proxy: Vec<Cidr>,
    /// Force `Secure` cookies and HSTS even when no proxy header says https.
    pub public_https: bool,
    /// Seconds without use after which a browser session ends (default 8 h).
    pub session_idle_secs: u64,
    /// Seconds after login at which a browser session ends regardless of use (default 14 days).
    pub session_max_secs: u64,
    pub users: Vec<User>,
    pub tokens: Vec<Token>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            trust_proxy: Vec::new(),
            public_https: false,
            session_idle_secs: DEFAULT_SESSION_IDLE_SECS,
            session_max_secs: DEFAULT_SESSION_MAX_SECS,
            users: Vec::new(),
            tokens: Vec::new(),
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `trust_proxy` is a list of addresses or CIDR ranges. `false` or `[]` mean none; `true` is
/// refused on purpose (it used to mean "trust everyone", which lets any client forge its IP).
fn de_trust_proxy<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Flag(bool),
        List(Vec<String>),
    }
    match Raw::deserialize(d)? {
        Raw::Flag(false) => Ok(Vec::new()),
        Raw::Flag(true) => Err(serde::de::Error::custom(
            "trust_proxy must be a list of proxy addresses or CIDR ranges, for example [\"192.0.2.5/32\"]; `true` is no longer accepted",
        )),
        Raw::List(l) => Ok(l),
    }
}

#[derive(Serialize, Deserialize, Default)]
struct RawFile {
    #[serde(default, deserialize_with = "de_trust_proxy", skip_serializing_if = "Vec::is_empty")]
    trust_proxy: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    public_https: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_idle_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_max_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    users: Vec<RawUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tokens: Vec<RawToken>,
}

#[derive(Serialize, Deserialize)]
struct RawUser {
    name: String,
    #[serde(default)]
    role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    grants: Vec<RawGrant>,
}

#[derive(Serialize, Deserialize)]
struct RawToken {
    label: String,
    user: String,
    sha256: String,
    #[serde(default)]
    grants: Vec<RawGrant>,
}

#[derive(Serialize, Deserialize, Clone)]
struct RawGrant {
    folder: String,
    access: Access,
}

/// Constant-time byte comparison (no early exit on the first mismatch).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Shortest token `shelf hash-token` accepts (characters). Tokens made by `shelf new-token` and
/// `shelf add-token` are 256-bit random values, far above this. Unsalted SHA-256 is acceptable
/// for such tokens (nothing to brute-force, and a lookup table is useless), unlike passwords,
/// which use argon2id.
pub const MIN_TOKEN_LEN: usize = 32;

/// Refuse a human-chosen weak token before it is hashed into a config.
pub fn check_token_strength(token: &str) -> std::result::Result<(), String> {
    if token.chars().count() < MIN_TOKEN_LEN {
        return Err(format!(
            "token must be at least {MIN_TOKEN_LEN} characters; use `shelf new-token` for a random one"
        ));
    }
    Ok(())
}

/// Hash a bearer token for storage or lookup.
pub fn hash_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Pairwise intersection of two grant sets. For every pair of related folders the result has
/// the deeper folder and the lower access. For any path this gives
/// `min(max access of a, max access of b)`, which is exactly the access both sets allow.
pub fn intersect(a: &[Grant], b: &[Grant]) -> Vec<Grant> {
    let mut out = Vec::new();
    for x in a {
        for y in b {
            if paths::related(&x.folder, &y.folder) {
                let folder = if paths::covers(&x.folder, &y.folder) {
                    y.folder.clone()
                } else {
                    x.folder.clone()
                };
                out.push(Grant { folder, access: x.access.min(y.access) });
            }
        }
    }
    out
}

/// True when `user_grants` allow `wanted` on its whole folder subtree.
pub fn allows(user_grants: &[Grant], wanted: &Grant) -> bool {
    user_grants
        .iter()
        .any(|g| paths::covers(&g.folder, &wanted.folder) && g.access >= wanted.access)
}

fn to_raw(grants: &[Grant]) -> Vec<RawGrant> {
    grants
        .iter()
        .map(|g| RawGrant { folder: g.folder.clone(), access: g.access })
        .collect()
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let invalid = |m: String| ShelfError::internal(format!("invalid config: {m}"));
        // Only the message and position: toml's Display quotes the offending source line, which
        // can be a `password_hash = ...` line, and that must not reach logs.
        let raw: RawFile = toml::from_str(text).map_err(|e| {
            let at = e
                .span()
                .map(|s| format!(" (line {})", text[..s.start.min(text.len())].matches('\n').count() + 1))
                .unwrap_or_default();
            invalid(format!("{}{at}", e.message()))
        })?;
        let mut trust_proxy = Vec::new();
        for c in &raw.trust_proxy {
            trust_proxy.push(Cidr::parse(c).map_err(|m| invalid(format!("trust_proxy: {m}")))?);
        }
        let mut names = HashSet::new();
        let mut users = Vec::new();
        for u in raw.users {
            if !names.insert(u.name.clone()) {
                return Err(invalid(format!("duplicate user '{}'", u.name)));
            }
            let mut grants = Vec::new();
            for g in u.grants {
                let folder = paths::normalize(&g.folder).map_err(|e| invalid(e.message))?;
                grants.push(Grant { folder, access: g.access });
            }
            users.push(User { name: u.name, role: u.role, password_hash: u.password_hash, grants });
        }
        let mut labels = HashSet::new();
        let mut tokens = Vec::new();
        for t in raw.tokens {
            if !labels.insert(t.label.clone()) {
                return Err(invalid(format!("duplicate token label '{}'", t.label)));
            }
            if !names.contains(&t.user) {
                return Err(invalid(format!("token '{}' names unknown user '{}'", t.label, t.user)));
            }
            let hash_ok = t.sha256.len() == 64
                && t.sha256.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
            if !hash_ok {
                return Err(invalid(format!("token '{}' sha256 must be 64 lowercase hex chars", t.label)));
            }
            let mut grants = Vec::new();
            for g in t.grants {
                let folder = paths::normalize(&g.folder).map_err(|e| invalid(e.message))?;
                grants.push(Grant { folder, access: g.access });
            }
            tokens.push(Token { label: t.label, user: t.user, sha256: t.sha256, grants });
        }
        Ok(Config {
            trust_proxy,
            public_https: raw.public_https,
            session_idle_secs: raw.session_idle_secs.unwrap_or(DEFAULT_SESSION_IDLE_SECS).max(1),
            session_max_secs: raw.session_max_secs.unwrap_or(DEFAULT_SESSION_MAX_SECS).max(1),
            users,
            tokens,
        })
    }

    pub fn load(path: &Path) -> Result<Config> {
        match fs::read_to_string(path) {
            Ok(text) => Config::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Write the config back (atomic: temp file, fsync, rename). Comments in the old file are lost.
    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = RawFile {
            trust_proxy: self.trust_proxy.iter().map(|c| c.to_string()).collect(),
            public_https: self.public_https,
            session_idle_secs: Some(self.session_idle_secs).filter(|v| *v != DEFAULT_SESSION_IDLE_SECS),
            session_max_secs: Some(self.session_max_secs).filter(|v| *v != DEFAULT_SESSION_MAX_SECS),
            users: self
                .users
                .iter()
                .map(|u| RawUser {
                    name: u.name.clone(),
                    role: u.role,
                    password_hash: u.password_hash.clone(),
                    grants: to_raw(&u.grants),
                })
                .collect(),
            tokens: self
                .tokens
                .iter()
                .map(|t| RawToken {
                    label: t.label.clone(),
                    user: t.user.clone(),
                    sha256: t.sha256.clone(),
                    grants: to_raw(&t.grants),
                })
                .collect(),
        };
        let text = toml::to_string(&raw).map_err(|e| ShelfError::internal(format!("serialize config: {e}")))?;
        let tmp = path.with_extension("toml.tmp");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Gate for CLI user/grant management. With no admin in the config anyone with host access
    /// may bootstrap; once an admin exists the caller must name one with `--as`. This is a
    /// policy marker, not a security boundary: whoever can run the CLI can also edit the file.
    pub fn require_admin(&self, acting: Option<&str>) -> std::result::Result<(), String> {
        if !self.users.iter().any(|u| u.role == Role::Admin) {
            return Ok(());
        }
        match acting.and_then(|n| self.user(n)) {
            Some(u) if u.role == Role::Admin => Ok(()),
            _ => Err("this server has an admin user: pass --as <admin name> (the name of an admin)".to_string()),
        }
    }

    pub fn user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }

    /// Principal for a logged-in browser session: the user's own grants, no token.
    pub fn session_principal(&self, name: &str) -> Option<Token> {
        let user = self.user(name)?;
        Some(Token {
            label: format!("session:{name}"),
            user: name.to_string(),
            sha256: String::new(),
            grants: user.grants.clone(),
        })
    }

    /// Look up the token whose stored sha256 matches `bearer`. Every stored hash is compared
    /// in constant time and the loop never exits early, so timing does not reveal which
    /// token matched or how many matched. The returned token carries effective grants:
    /// its own grants intersected with its user's grants.
    pub fn authenticate(&self, bearer: &str) -> Option<Token> {
        let h = hash_token(bearer);
        let mut found = None;
        for t in &self.tokens {
            if ct_eq(t.sha256.as_bytes(), h.as_bytes()) && found.is_none() {
                found = Some(t);
            }
        }
        let t = found?;
        let user = self.user(&t.user)?;
        let mut effective = t.clone();
        effective.grants = intersect(&t.grants, &user.grants);
        Some(effective)
    }
}
