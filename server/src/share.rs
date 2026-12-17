//! Share links: read-only access to one note or one folder subtree, without a login.
//!
//! - Records live in `<data>/shares.toml`. Only the sha256 of the secret is stored.
//! - Secret: `shl_` + 32 random bytes (base64url). It is shown once, at creation, as `?share=`.
//! - Creator must hold readwrite on the target through the creating token's own scope
//!   (`Store::share_target` checks read; `create` checks readwrite). Read-only principals cannot
//!   create links. At every use the link is clamped to the creator's CURRENT grants.
//! - Lifetime: `expires_in_days` (1 or more, no maximum), default 14 when nothing is said, or
//!   `never: true` for a link with no expiry. Revocation is checked on every use.
//! - Only the creator (same user name) can revoke or list their links, and only through a token
//!   that covers the target (list: read; revoke: readwrite), so tokens never exceed their scope.
//! - Updates take `SHARES_LOCK` and write through a unique temp file (mode 0600).

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    config::{ct_eq, intersect, sha256_hex, Access, Config, Grant, Token},
    error::{Result, VaultError},
    store::Store,
    util::{b64url, file_stamp, now_secs, random_bytes, rfc3339, stamp_trusted, FileStamp},
};

pub const DEFAULT_DAYS: u64 = 14;
/// Most links one user may hold (active or not yet pruned), SR6 #14.
pub const MAX_SHARES_PER_USER: usize = 500;
/// Expired and revoked records are dropped this long after they ended, when a link is created.
const PRUNE_AFTER_SECS: u64 = 30 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRecord {
    pub id: String,
    pub secret_sha256: String,
    pub target: String,
    pub kind: String,
    pub created_by: String,
    /// Label of the agent token that made the link. The link dies with that token. Empty on
    /// records made before X2a (those fall back to the creator's own grants).
    #[serde(default)]
    pub created_via_token: String,
    pub created_at: u64,
    /// Unix seconds; ignored when `never_expires`.
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub never_expires: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize, Deserialize, Default)]
struct ShareFile {
    #[serde(default)]
    shares: Vec<ShareRecord>,
}

type CacheEntry = (Option<FileStamp>, u64, Arc<Vec<ShareRecord>>);

/// Parsed `shares.toml` per data dir, valid while the file's stamp is unchanged (SR6 #2): a
/// flood of `?share=` requests no longer reads and parses the file each time.
static CACHE: Mutex<Option<HashMap<PathBuf, CacheEntry>>> = Mutex::new(None);

/// The records, from the cache when `shares.toml` has not changed.
pub fn load_cached(data_dir: &Path) -> Result<Arc<Vec<ShareRecord>>> {
    let path = data_dir.join("shares.toml");
    let stamp = file_stamp(&path);
    let now = now_secs();
    {
        let g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((st, at, recs)) = g.as_ref().and_then(|m| m.get(&path)) {
            if stamp_trusted(*st, stamp, *at) {
                return Ok(recs.clone());
            }
        }
    }
    let recs = Arc::new(parse_file(&path)?);
    let mut g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() >= 64 {
        m.clear();
    }
    m.insert(path, (stamp, now, recs.clone()));
    Ok(recs)
}

fn parse_file(path: &Path) -> Result<Vec<ShareRecord>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let f: ShareFile = toml::from_str(&text).map_err(|e| {
                // The toml error quotes the offending line, which can hold a secret hash: only
                // the position is logged, and the caller gets a generic error (SR6 #14).
                let line = e.span().map(|s| text[..s.start.min(text.len())].matches('\n').count() + 1).unwrap_or(0);
                eprintln!("vault: shares.toml is invalid near line {line}: {}", e.message());
                VaultError::internal("share storage is unavailable")
            })?;
            Ok(f.shares)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

pub fn load(data_dir: &Path) -> Result<Vec<ShareRecord>> {
    Ok(load_cached(data_dir)?.as_ref().clone())
}

/// Held across every read-modify-write of `shares.toml`, so a concurrent create and revoke
/// cannot overwrite each other (a lost revoke would leave a link alive).
static SHARES_LOCK: Mutex<()> = Mutex::new(());
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn save(data_dir: &Path, shares: &[ShareRecord]) -> Result<()> {
    let text = toml::to_string(&ShareFile { shares: shares.to_vec() })
        .map_err(|e| VaultError::internal(format!("serialize shares: {e}")))?;
    let path = data_dir.join("shares.toml");
    // Unique temp name, so two writers (even without the lock) never share a temp file.
    let tmp = data_dir.join(format!(
        "shares.toml.{}.{}.tmp",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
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
    found.filter(|s| s.revoked_at.is_none() && (s.never_expires || now < s.expires_at))
}

/// Principal used when someone opens a share link: read on the target, but only as far as the
/// creator may read it NOW. The creator's current grants (clamped by the creating token's own
/// grants when the link records one) are intersected with the target on every use. `None`
/// means the link is dead: creator removed, creating token removed or moved to another user,
/// or the creator no longer has read access to the target. This holds for never-expiring links
/// as well, because nothing here looks at the expiry.
pub fn principal(rec: &ShareRecord, cfg: &Config) -> Option<Token> {
    let user = cfg.user(&rec.created_by)?;
    let base = if rec.created_via_token.is_empty() {
        user.grants.clone()
    } else {
        let t = cfg
            .tokens
            .iter()
            .find(|t| t.label == rec.created_via_token && t.user == rec.created_by)?;
        intersect(&t.grants, &user.grants)
    };
    let target = [Grant { folder: rec.target.clone(), access: Access::Read }];
    let grants: Vec<Grant> = intersect(&target, &base);
    if grants.is_empty() {
        return None;
    }
    Some(Token {
        label: format!("share:{}", rec.id),
        user: rec.created_by.clone(),
        sha256: String::new(),
        grants,
        private: crate::config::Private::for_user(cfg, &rec.created_by),
    })
}

/// True when some grant gives readwrite on the whole target.
fn can_share(token: &Token, target: &str) -> bool {
    token
        .grants
        .iter()
        .any(|g| g.access == Access::ReadWrite && crate::paths::covers(&g.folder, target))
}

pub fn create(store: &Store, token: &Token, path: &str, days: Option<u64>, never: bool) -> Result<Value> {
    // Read-only principals (including share links themselves) never create links.
    if !token.grants.iter().any(|g| g.access == Access::ReadWrite) {
        return Err(VaultError::forbidden(
            "read-only principals cannot create share links (no readwrite grant)",
        ));
    }
    if never && days.is_some() {
        return Err(VaultError::bad_request("give either expires_in_days or never=true, not both"));
    }
    let days = days.unwrap_or(DEFAULT_DAYS);
    if days == 0 {
        return Err(VaultError::bad_request("expires_in_days must be 1 or more"));
    }
    let (target, kind) = store.share_target(token, path)?;
    // The creator must hold readwrite on the target through THIS token's scope, so a token
    // that is read-only for a folder cannot mint a public link to it.
    if !can_share(token, &target) {
        return Err(VaultError::forbidden(format!(
            "creating a share link for '{target}' needs a readwrite grant covering it"
        )));
    }
    let now = now_secs();
    let secret = format!("shl_{}", b64url(&random_bytes::<32>()));
    let id = format!("shl_{}", b64url(&random_bytes::<8>()));
    let rec = ShareRecord {
        id: id.clone(),
        secret_sha256: sha256_hex(secret.as_bytes()),
        target: target.clone(),
        kind: kind.to_string(),
        created_by: token.user.clone(),
        created_via_token: token.label.clone(),
        created_at: now,
        expires_at: if never { 0 } else { now.saturating_add(days.saturating_mul(86_400)) },
        never_expires: never,
        revoked_at: None,
    };
    {
        let _guard = SHARES_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut all = load(store.data_dir())?;
        // Old dead records go first, so the cap counts only what still matters.
        all.retain(|s| {
            let ended = if let Some(r) = s.revoked_at {
                Some(r)
            } else if !s.never_expires {
                Some(s.expires_at)
            } else {
                None
            };
            ended.is_none_or(|e| now < e.saturating_add(PRUNE_AFTER_SECS))
        });
        if all.iter().filter(|s| s.created_by == token.user).count() >= MAX_SHARES_PER_USER {
            return Err(VaultError::too_large(format!(
                "share link limit reached ({MAX_SHARES_PER_USER} per user): revoke links you no longer need"
            )));
        }
        all.push(rec.clone());
        save(store.data_dir(), &all)?;
    }
    Ok(json!({
        "id": id,
        "target": target,
        "kind": kind,
        "url": format!("/view/{}?share={secret}", crate::render::encode_path(&target)),
        "expires_at": if never { Value::Null } else { json!(rfc3339(rec.expires_at)) },
        "never_expires": never,
        "created_by": token.user,
    }))
}

pub fn revoke(store: &Store, token: &Token, id: &str) -> Result<Value> {
    let _guard = SHARES_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut all = load(store.data_dir())?;
    let rec = all
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or_else(|| VaultError::not_found(format!("no share '{id}'")))?;
    // The link must be the caller's own AND inside what this token may write (SR6 #4), so a
    // read-only or folder-scoped token cannot cut off links it could not have made. The
    // refusal looks like an unknown id.
    if rec.created_by != token.user || !can_share(token, &rec.target) {
        return Err(VaultError::not_found(format!("no share '{id}'")));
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
        .filter(|s| s.created_by == token.user && crate::store::access_for(token, &s.target).is_some())
        .map(|s| {
            let state = if s.revoked_at.is_some() {
                "revoked"
            } else if !s.never_expires && now >= s.expires_at {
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
                "expires_at": if s.never_expires { Value::Null } else { json!(rfc3339(s.expires_at)) },
                "never_expires": s.never_expires,
            })
        })
        .collect();
    Ok(json!({ "shares": rows }))
}
