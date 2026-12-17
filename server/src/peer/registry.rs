//! Federation: peer registry and invites (PROTOCOL section 2), persisted in `<data>/peers.toml`.
//!
//! Holds public keys and fingerprints only. No private key, no peer password, no note content.
//! Invites keep only the SHA-256 of the nonce; a consumed or expired invite is deleted.
//! Functions take `now` (unix seconds) so tests need no real clock.

use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    error::{Result, VaultError},
    peer::identity,
    util,
};

/// How long an invite lives by default (PROTOCOL section 2).
pub const INVITE_TTL_SECS: u64 = 24 * 3600;

/// Path of the registry file under a data dir.
pub fn registry_path(data_dir: &Path) -> PathBuf {
    data_dir.join("peers.toml")
}

/// Peer lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerStatus {
    Pending,
    Active,
    Revoked,
    /// Known only through an access request (ACCESS-REQUESTS.md section 8): pinned key, no admin
    /// approval. May send `access/*` messages and act as a user holding a delegated grant; its
    /// access is capped at `read`. An older binary that meets this value fails closed.
    Introduced,
}

impl PeerStatus {
    pub const OPTIONS: &'static [&'static str] = &["pending", "active", "revoked", "introduced"];

    pub fn as_str(self) -> &'static str {
        match self {
            PeerStatus::Pending => "pending",
            PeerStatus::Active => "active",
            PeerStatus::Revoked => "revoked",
            PeerStatus::Introduced => "introduced",
        }
    }

    /// Parse a status name; anything else is rejected with the list of valid names.
    pub fn parse(s: &str) -> Result<PeerStatus> {
        match s {
            "pending" => Ok(PeerStatus::Pending),
            "active" => Ok(PeerStatus::Active),
            "revoked" => Ok(PeerStatus::Revoked),
            "introduced" => Ok(PeerStatus::Introduced),
            other => Err(VaultError::bad_request(format!(
                "unknown status {other:?}; valid options: {}",
                Self::OPTIONS.join(", ")
            ))),
        }
    }
}

/// Invite lifetime, chosen from a fixed set (never longer than the 24 h the protocol allows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteExpiry {
    OneHour,
    SixHours,
    TwentyFourHours,
}

impl InviteExpiry {
    pub const OPTIONS: &'static [&'static str] = &["1h", "6h", "24h"];

    pub fn secs(self) -> u64 {
        match self {
            InviteExpiry::OneHour => 3600,
            InviteExpiry::SixHours => 6 * 3600,
            InviteExpiry::TwentyFourHours => INVITE_TTL_SECS,
        }
    }

    pub fn parse(s: &str) -> Result<InviteExpiry> {
        match s {
            "1h" => Ok(InviteExpiry::OneHour),
            "6h" => Ok(InviteExpiry::SixHours),
            "24h" => Ok(InviteExpiry::TwentyFourHours),
            other => Err(VaultError::bad_request(format!(
                "unknown invite expiry {other:?}; valid options: {}",
                Self::OPTIONS.join(", ")
            ))),
        }
    }
}

/// A key a peer used before (or an overlap-window key), with its validity window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    /// base64url raw public key
    pub public: String,
    pub fingerprint: String,
    pub valid_from: u64,
    pub valid_until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    /// The peer's server name (its public host).
    pub name: String,
    /// Current key, base64url raw public key.
    pub public: String,
    /// 64 lowercase hex chars.
    pub fingerprint: String,
    pub status: PeerStatus,
    /// Local mount name (`@alias/...`). Never sent on the wire.
    pub alias: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_history: Vec<KeyRecord>,
    /// Introduced peers only (ACCESS-REQUESTS.md 6.1): when, through which request id, and for
    /// which local user the record was made, whether that user confirmed the key out of band,
    /// and how the mount alias is scoped (`"user"`: visible to `introduced_for` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced_via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced_for: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_confirmed_by_user: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_scope: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    /// SHA-256 of the nonce string, lowercase hex. The nonce itself is never stored.
    pub nonce_hash: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default, rename = "peer", skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<Peer>,
    #[serde(default, rename = "invite", skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<Invite>,
}

fn storage_err(path: &Path, e: impl std::fmt::Display) -> VaultError {
    eprintln!("vault: peers registry {}: {e}", path.display());
    VaultError::internal("storage error")
}

/// `[a-z0-9-]{2,32}`, the shape of user names and aliases.
pub fn valid_alias(s: &str) -> bool {
    (2..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A server name: a lowercase DNS host (labels of 1-63 characters, no leading or trailing dash
/// or dot, no empty label), optionally with `:port` (1-65535). No brackets, userinfo or paths.
/// Whether the name may be CONNECTED to is a separate policy (`client::check_peer_target`).
pub fn valid_peer_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 || !s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':') {
        return false;
    }
    let (host, port) = match s.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) || !(1..=65535).contains(&p.parse::<u32>().unwrap_or(0)) {
            return false;
        }
    }
    !host.is_empty() && host.split('.').all(|l| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-'))
}

/// A fresh invite nonce: 128 random bits, base64url.
pub fn new_nonce() -> String {
    util::b64url(&util::random_bytes::<16>())
}

fn hash_nonce(nonce: &str) -> String {
    crate::config::sha256_hex(nonce.as_bytes())
}

/// What identifies one state of `peers.toml` on disk: modification time, size and inode (every
/// save is a rename of a fresh file, so a save always changes the inode or the time).
type Stamp = (i64, i64, u64, u64);

/// `peers.toml` kept in memory between calls, re-read only when the file changed. Lets the
/// unauthenticated peer routes look a peer up without a disk read and parse per request
/// (SR5 #5). A change by `save` (or by hand) is seen on the next call, so a revocation applies
/// at once.
#[derive(Default)]
pub struct RegistryCache {
    inner: std::sync::Mutex<Option<(Stamp, std::sync::Arc<Registry>)>>,
}

impl RegistryCache {
    pub fn load(&self, data_dir: &Path) -> Result<std::sync::Arc<Registry>> {
        use std::os::unix::fs::MetadataExt;
        let path = registry_path(data_dir);
        let stamp = match fs::metadata(&path) {
            Ok(m) => Some((m.mtime(), m.mtime_nsec(), m.len(), m.ino())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(storage_err(&path, e)),
        };
        let Some(stamp) = stamp else { return Ok(std::sync::Arc::new(Registry::default())) };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((s, r)) = g.as_ref() {
            if *s == stamp {
                return Ok(r.clone());
            }
        }
        let reg = std::sync::Arc::new(Registry::load(data_dir)?);
        *g = Some((stamp, reg.clone()));
        Ok(reg)
    }
}

impl Registry {
    /// Load `peers.toml`; a missing file is an empty registry. A damaged file is an error.
    pub fn load(data_dir: &Path) -> Result<Registry> {
        let path = registry_path(data_dir);
        match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|e| storage_err(&path, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
            Err(e) => Err(storage_err(&path, e)),
        }
    }

    /// Write `peers.toml` atomically (temp file 0600, fsync, rename).
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let path = registry_path(data_dir);
        let text = toml::to_string_pretty(self).map_err(|e| storage_err(&path, e))?;
        let tmp = data_dir.join(format!(".peers.toml.{}.tmp", util::b64url(&util::random_bytes::<6>())));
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

    pub fn peer(&self, name: &str) -> Option<&Peer> {
        self.peers.iter().find(|p| p.name == name)
    }

    pub fn peer_by_alias(&self, alias: &str) -> Option<&Peer> {
        self.peers.iter().find(|p| p.alias == alias)
    }

    fn peer_mut(&mut self, name: &str) -> Result<&mut Peer> {
        self.peers.iter_mut().find(|p| p.name == name).ok_or_else(|| VaultError::not_found(format!("no peer named {name}")))
    }

    // ---- invites --------------------------------------------------------------------------

    /// Drop expired invites.
    pub fn prune_invites(&mut self, now: u64) {
        self.invites.retain(|i| i.expires_at > now);
    }

    /// Create an invite with the default 24 h life. Returns the plain nonce (shown once, never
    /// stored).
    pub fn create_invite(&mut self, now: u64) -> String {
        self.create_invite_with(now, InviteExpiry::TwentyFourHours)
    }

    pub fn create_invite_with(&mut self, now: u64, expiry: InviteExpiry) -> String {
        self.prune_invites(now);
        let nonce = new_nonce();
        self.invites.push(Invite { nonce_hash: hash_nonce(&nonce), created_at: now, expires_at: now + expiry.secs() });
        nonce
    }

    /// Use up an invite. An unknown, already used or expired nonce fails; the record is deleted
    /// either way when it exists.
    pub fn consume_invite(&mut self, nonce: &str, now: u64) -> Result<()> {
        let h = hash_nonce(nonce);
        let pos = self.invites.iter().position(|i| i.nonce_hash == h);
        let Some(pos) = pos else {
            self.prune_invites(now);
            return Err(VaultError::forbidden("invite is unknown or already used"));
        };
        let inv = self.invites.remove(pos);
        self.prune_invites(now);
        if inv.expires_at <= now {
            return Err(VaultError::forbidden("invite has expired"));
        }
        Ok(())
    }

    // ---- peers ----------------------------------------------------------------------------

    /// Check an alias: shape, not equal to a local user name, not used by another peer.
    pub fn check_alias(&self, alias: &str, local_users: &[String], except_peer: Option<&str>) -> Result<()> {
        if !valid_alias(alias) {
            return Err(VaultError::bad_request("alias must be 2-32 characters of a-z, 0-9 and -"));
        }
        if local_users.iter().any(|u| u == alias) {
            return Err(VaultError::conflict(format!("alias {alias:?} is the name of a local user")));
        }
        if self.peers.iter().any(|p| p.alias == alias && Some(p.name.as_str()) != except_peer) {
            return Err(VaultError::conflict(format!("alias {alias:?} is already used by another peer")));
        }
        Ok(())
    }

    /// Record a peer that completed a handshake, as `pending`. `public` is base64url.
    /// Re-adding a revoked peer starts a fresh record (old keys kept in `key_history`).
    /// A pending or active peer with the same name must present the same key
    /// (`key_mismatch` otherwise); the same key again is a conflict.
    pub fn add_pending(&mut self, name: &str, public: &str, alias: Option<&str>, local_users: &[String], now: u64) -> Result<&Peer> {
        if !valid_peer_name(name) {
            return Err(VaultError::bad_request("peer name must be a lowercase DNS host"));
        }
        let key = identity::decode_public(public)?;
        let public = base64_url(&key.to_bytes());
        let fingerprint = identity::fingerprint_hex(&key.to_bytes());
        let alias = match alias {
            Some(a) => a.to_string(),
            None => default_alias(name),
        };
        let revoked_idx = match self.peer(name) {
            Some(p) if p.status != PeerStatus::Revoked => {
                if p.public != public {
                    return Err(VaultError::key_mismatch(format!("peer {name} is already known with a different key")).with_peer(name));
                }
                return Err(VaultError::conflict(format!("peer {name} is already {}", p.status.as_str())));
            }
            Some(_) => self.peers.iter().position(|p| p.name == name),
            None => None,
        };
        let except = revoked_idx.map(|_| name);
        self.check_alias(&alias, local_users, except)?;
        let mut history = Vec::new();
        if let Some(i) = revoked_idx {
            let old = self.peers.remove(i);
            history = old.key_history;
            history.push(KeyRecord { public: old.public, fingerprint: old.fingerprint, valid_from: old.created_at, valid_until: now });
        }
        self.peers.push(Peer {
            name: name.to_string(),
            public,
            fingerprint,
            status: PeerStatus::Pending,
            alias,
            created_at: now,
            approved_at: None,
            approved_by: None,
            last_seen: None,
            key_history: history,
            introduced_at: None,
            introduced_via: None,
            introduced_for: None,
            key_confirmed_by_user: false,
            alias_scope: None,
        });
        Ok(self.peers.last().expect("just pushed"))
    }

    /// Record a server met through an access request, as `introduced` (pinned key, alias scoped
    /// to `for_user`). The caller has already proven the key (signature plus `.well-known`). A
    /// known peer (any status but `revoked`) must present the same key and is returned
    /// unchanged; a different key is `key_mismatch`. A revoked peer cannot be introduced again.
    pub fn add_introduced(&mut self, name: &str, public: &str, alias: Option<&str>, local_users: &[String], for_user: &str, via: &str, now: u64) -> Result<&Peer> {
        if !valid_peer_name(name) {
            return Err(VaultError::bad_request("peer name must be a lowercase DNS host"));
        }
        let key = identity::decode_public(public)?;
        let public = base64_url(&key.to_bytes());
        if let Some(p) = self.peer(name) {
            if p.status == PeerStatus::Revoked {
                return Err(VaultError::forbidden(format!("peer {name} is revoked")).with_peer(name));
            }
            if p.public != public {
                return Err(VaultError::key_mismatch(format!("peer {name} is already known with a different key")).with_peer(name));
            }
            return Ok(self.peer(name).expect("exists"));
        }
        let alias = match alias {
            Some(a) => a.to_string(),
            None => default_alias(name),
        };
        self.check_alias(&alias, local_users, None)?;
        let fingerprint = identity::fingerprint_hex(&key.to_bytes());
        self.peers.push(Peer {
            name: name.to_string(),
            public,
            fingerprint,
            status: PeerStatus::Introduced,
            alias,
            created_at: now,
            approved_at: None,
            approved_by: None,
            last_seen: None,
            key_history: Vec::new(),
            introduced_at: Some(now),
            introduced_via: Some(via.to_string()),
            introduced_for: Some(for_user.to_string()),
            key_confirmed_by_user: false,
            alias_scope: Some("user".to_string()),
        });
        Ok(self.peers.last().expect("just pushed"))
    }

    /// The user ticked "I verified the key out of band" (advisory; needed for readwrite).
    pub fn set_key_confirmed(&mut self, name: &str) -> Result<()> {
        self.peer_mut(name)?.key_confirmed_by_user = true;
        Ok(())
    }

    /// Admin approval: `pending` becomes `active`.
    pub fn approve(&mut self, name: &str, by: &str, now: u64) -> Result<&Peer> {
        let p = self.peer_mut(name)?;
        if !matches!(p.status, PeerStatus::Pending | PeerStatus::Introduced) {
            return Err(VaultError::conflict(format!("peer {name} is {}, only pending or introduced peers can be approved", p.status.as_str())));
        }
        p.status = PeerStatus::Active;
        p.alias_scope = None;
        p.approved_at = Some(now);
        p.approved_by = Some(by.to_string());
        Ok(self.peer(name).expect("exists"))
    }

    /// Revoke a peer (pending or active). Revoked is final; pairing again needs a new invite.
    pub fn revoke(&mut self, name: &str) -> Result<&Peer> {
        let p = self.peer_mut(name)?;
        if p.status == PeerStatus::Revoked {
            return Err(VaultError::conflict(format!("peer {name} is already revoked")));
        }
        p.status = PeerStatus::Revoked;
        Ok(self.peer(name).expect("exists"))
    }

    /// Change a peer's local alias.
    pub fn set_alias(&mut self, name: &str, alias: &str, local_users: &[String]) -> Result<()> {
        self.peer(name).ok_or_else(|| VaultError::not_found(format!("no peer named {name}")))?;
        self.check_alias(alias, local_users, Some(name))?;
        self.peer_mut(name)?.alias = alias.to_string();
        Ok(())
    }

    /// Record that the peer was heard from.
    pub fn touch(&mut self, name: &str, now: u64) -> Result<()> {
        self.peer_mut(name)?.last_seen = Some(now);
        Ok(())
    }

    /// Replace an active peer's key after a signed rotation (the check is the caller's). The old
    /// key moves to `key_history` with `valid_until = now + overlap_secs`.
    pub fn replace_key(&mut self, name: &str, new_public: &str, now: u64, overlap_secs: u64) -> Result<()> {
        let key = identity::decode_public(new_public)?;
        let p = self.peer_mut(name)?;
        if !matches!(p.status, PeerStatus::Active | PeerStatus::Introduced) {
            return Err(VaultError::conflict(format!("peer {name} is {}, only active or introduced peers can rotate", p.status.as_str())));
        }
        let new_b64 = base64_url(&key.to_bytes());
        if new_b64 == p.public {
            return Err(VaultError::conflict("new key equals the current key"));
        }
        p.key_history.push(KeyRecord {
            public: std::mem::replace(&mut p.public, new_b64),
            fingerprint: std::mem::replace(&mut p.fingerprint, identity::fingerprint_hex(&key.to_bytes())),
            valid_from: p.approved_at.unwrap_or(p.created_at),
            valid_until: now + overlap_secs,
        });
        Ok(())
    }
}

fn base64_url(raw: &[u8]) -> String {
    util::b64url(raw)
}

/// Default alias for a peer: its host with dots replaced by dashes, trimmed to the alias shape.
fn default_alias(name: &str) -> String {
    let host = name.split(':').next().unwrap_or(name);
    let mut a: String = host.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    a.truncate(32);
    let a = a.trim_matches('-').to_string();
    if a.len() < 2 {
        format!("peer-{a}").trim_end_matches('-').to_string()
    } else {
        a
    }
}
