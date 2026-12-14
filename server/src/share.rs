//! Share links: read-only access to one note or one folder subtree, without a login.
//!
//! - Records live in `<data>/shares.toml`. Only the sha256 of the secret is stored.
//! - Secret: `shl_` + 32 random bytes (base64url). It is shown once, at creation, as `?share=`.
//! - Creator must be able to read the target (`Store::share_target`). Read-only principals
//!   (no readwrite grant anywhere, which includes share links themselves) cannot create links.
//! - Lifetime: 1 to 90 days, default 14. Revocation is checked on every use.
//! - Only the creator (same user name) can revoke or list their links.

use std::{fs, io::Write, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    config::{ct_eq, sha256_hex, Access, Grant, Token},
    error::{Result, ShelfError},
    store::Store,
    util::{b64url, now_secs, random_bytes, rfc3339},
};

pub const DEFAULT_DAYS: u64 = 14;
pub const MAX_DAYS: u64 = 90;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRecord {
    pub id: String,
    pub secret_sha256: String,
    pub target: String,
    pub kind: String,
    pub created_by: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Default)]
struct ShareFile {
    #[serde(default)]
    shares: Vec<ShareRecord>,
}

pub fn load(data_dir: &Path) -> Result<Vec<ShareRecord>> {
    match fs::read_to_string(data_dir.join("shares.toml")) {
        Ok(text) => {
            let f: ShareFile = toml::from_str(&text)
                .map_err(|e| ShelfError::internal(format!("invalid shares.toml: {e}")))?;
            Ok(f.shares)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

fn save(data_dir: &Path, shares: &[ShareRecord]) -> Result<()> {
    let text = toml::to_string(&ShareFile { shares: shares.to_vec() })
        .map_err(|e| ShelfError::internal(format!("serialize shares: {e}")))?;
    let path = data_dir.join("shares.toml");
    let tmp = data_dir.join("shares.toml.tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// The record for a presented secret, if it exists and is neither revoked nor expired.
pub fn find_active(shares: &[ShareRecord], secret: &str, now: u64) -> Option<ShareRecord> {
    let h = sha256_hex(secret.as_bytes());
    let mut found = None;
    for s in shares {
        if ct_eq(s.secret_sha256.as_bytes(), h.as_bytes()) && found.is_none() {
            found = Some(s.clone());
        }
    }
    found.filter(|s| s.revoked_at.is_none() && now < s.expires_at)
}

/// Principal used when someone opens a share link: read on exactly the target.
pub fn principal(rec: &ShareRecord) -> Token {
    Token {
        label: format!("share:{}", rec.id),
        user: rec.created_by.clone(),
        sha256: String::new(),
        grants: vec![Grant { folder: rec.target.clone(), access: Access::Read }],
    }
}

fn read_only(token: &Token) -> bool {
    !token.grants.iter().any(|g| g.access == Access::ReadWrite)
}

pub fn create(store: &Store, token: &Token, path: &str, days: Option<u64>) -> Result<Value> {
    if read_only(token) {
        return Err(ShelfError::forbidden(
            "read-only principals cannot create share links (no readwrite grant)",
        ));
    }
    let days = days.unwrap_or(DEFAULT_DAYS);
    if days == 0 || days > MAX_DAYS {
        return Err(ShelfError::bad_request(format!("expires_in_days must be 1 to {MAX_DAYS}")));
    }
    let (target, kind) = store.share_target(token, path)?;
    let now = now_secs();
    let secret = format!("shl_{}", b64url(&random_bytes::<32>()));
    let id = format!("shl_{}", b64url(&random_bytes::<8>()));
    let rec = ShareRecord {
        id: id.clone(),
        secret_sha256: sha256_hex(secret.as_bytes()),
        target: target.clone(),
        kind: kind.to_string(),
        created_by: token.user.clone(),
        created_at: now,
        expires_at: now + days * 86_400,
        revoked_at: None,
    };
    let mut all = load(store.data_dir())?;
    all.push(rec.clone());
    save(store.data_dir(), &all)?;
    Ok(json!({
        "id": id,
        "target": target,
        "kind": kind,
        "url": format!("/view/{target}?share={secret}"),
        "expires_at": rfc3339(rec.expires_at),
        "created_by": token.user,
    }))
}

pub fn revoke(store: &Store, token: &Token, id: &str) -> Result<Value> {
    let mut all = load(store.data_dir())?;
    let rec = all
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or_else(|| ShelfError::not_found(format!("no share '{id}'")))?;
    if rec.created_by != token.user {
        return Err(ShelfError::not_found(format!("no share '{id}'")));
    }
    if rec.revoked_at.is_none() {
        rec.revoked_at = Some(now_secs());
    }
    let out = json!({ "id": id, "target": rec.target, "revoked": true });
    save(store.data_dir(), &all)?;
    Ok(out)
}

pub fn list(store: &Store, token: &Token) -> Result<Value> {
    let now = now_secs();
    let rows: Vec<Value> = load(store.data_dir())?
        .into_iter()
        .filter(|s| s.created_by == token.user)
        .map(|s| {
            let state = if s.revoked_at.is_some() {
                "revoked"
            } else if now >= s.expires_at {
                "expired"
            } else {
                "active"
            };
            json!({
                "id": s.id,
                "target": s.target,
                "kind": s.kind,
                "state": state,
                "created_at": rfc3339(s.created_at),
                "expires_at": rfc3339(s.expires_at),
            })
        })
        .collect();
    Ok(json!({ "shares": rows }))
}
