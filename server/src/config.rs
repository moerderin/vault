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
};

/// Ordered so that `ReadWrite > Read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    ReadWrite,
}

/// `admin` or `user`. Phase 2 stores the role; it has no web or API effect yet (ASSUMPTIONS.md).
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

#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Trust `X-Forwarded-For` (first hop) for client IPs in the audit log and rate limits.
    pub trust_proxy: bool,
    pub users: Vec<User>,
    pub tokens: Vec<Token>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize, Deserialize, Default)]
struct RawFile {
    #[serde(default, skip_serializing_if = "is_false")]
    trust_proxy: bool,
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
        let raw: RawFile = toml::from_str(text).map_err(|e| invalid(e.to_string()))?;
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
        Ok(Config { trust_proxy: raw.trust_proxy, users, tokens })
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
            trust_proxy: self.trust_proxy,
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
            let mut f = fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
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
