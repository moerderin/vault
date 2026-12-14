//! Federation: server identity and discovery (PROTOCOL section 1).
//!
//! One Ed25519 keypair per server, created on first use and stored outside the notes tree at
//! `<data>/keys/server.ed25519` (mode 0600). The file holds the 32-byte seed as base64url text.

use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    error::{Result, ShelfError},
    http::AppState,
};

/// Path of the private key file under a data dir.
pub fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("keys").join("server.ed25519")
}

/// This server's keypair plus the values derived from the public key.
#[derive(Clone)]
pub struct Identity {
    signing: SigningKey,
}

impl std::fmt::Debug for Identity {
    // Never print the private key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity(kid={})", self.kid())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of the raw 32-byte public key, lowercase hex (64 chars).
pub fn fingerprint_hex(public: &[u8; 32]) -> String {
    hex(&Sha256::digest(public))
}

/// First 16 hex chars of the fingerprint.
pub fn kid_of(public: &[u8; 32]) -> String {
    fingerprint_hex(public)[..16].to_string()
}

/// Fingerprint in 16 groups of 4 characters separated by spaces (what humans compare).
pub fn fingerprint_groups(public: &[u8; 32]) -> String {
    group4(&fingerprint_hex(public))
}

/// Split a hex string into space-separated groups of four.
pub fn group4(hex: &str) -> String {
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Compare a fingerprint typed by a human (spaces, dashes, upper case allowed) with a stored one.
pub fn fingerprints_match(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    let (a, b) = (norm(a), norm(b));
    a.len() == 64 && a == b
}

/// Decode a base64url (no padding) raw Ed25519 public key.
pub fn decode_public(b64: &str) -> Result<VerifyingKey> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|_| ShelfError::bad_request("public key is not base64url"))?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| ShelfError::bad_request("public key must be 32 bytes"))?;
    let key = VerifyingKey::from_bytes(&arr).map_err(|_| ShelfError::bad_request("public key is not a valid Ed25519 key"))?;
    // Small-order (weak) keys verify signatures for many messages; no honest server has one.
    if key.is_weak() {
        return Err(ShelfError::bad_request("public key is a weak (small-order) Ed25519 key"));
    }
    Ok(key)
}

impl Identity {
    /// Fresh random identity (not saved).
    pub fn generate() -> Identity {
        Identity { signing: SigningKey::generate(&mut OsRng) }
    }

    /// Identity from a 32-byte seed (tests, known vectors).
    pub fn from_seed(seed: [u8; 32]) -> Identity {
        Identity { signing: SigningKey::from_bytes(&seed) }
    }

    /// Load `<data>/keys/server.ed25519`, creating it (directory 0700, file 0600) when absent.
    /// A file that is not a valid key is an error; it is never overwritten.
    pub fn load_or_create(data_dir: &Path) -> Result<Identity> {
        let path = key_path(data_dir);
        match fs::read_to_string(&path) {
            Ok(text) => {
                let ident = Identity::parse(&text)?;
                // A key file that someone loosened is tightened again.
                if let Ok(meta) = fs::metadata(&path) {
                    if meta.permissions().mode() & 0o077 != 0 {
                        eprintln!("shelf: tightening permissions on {}", path.display());
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                    }
                }
                Ok(ident)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let ident = Identity::generate();
                ident.write_new(&path)?;
                Ok(ident)
            }
            Err(e) => {
                eprintln!("shelf: cannot read {}: {e}", path.display());
                Err(ShelfError::internal("storage error"))
            }
        }
    }

    fn parse(text: &str) -> Result<Identity> {
        let raw = URL_SAFE_NO_PAD
            .decode(text.trim())
            .map_err(|_| ShelfError::internal("server key file is damaged"))?;
        let seed: [u8; 32] = raw.try_into().map_err(|_| ShelfError::internal("server key file is damaged"))?;
        Ok(Identity::from_seed(seed))
    }

    /// Create the key file exclusively (fails if it appeared meanwhile; the caller re-reads).
    fn write_new(&self, path: &Path) -> Result<()> {
        let io = |e: std::io::Error| {
            eprintln!("shelf: cannot write {}: {e}", path.display());
            ShelfError::internal("storage error")
        };
        let dir = path.parent().unwrap_or(Path::new("."));
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(io)?;
        let tmp = dir.join(format!(".server.ed25519.{}.tmp", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(io)?;
        f.write_all(format!("{}\n", URL_SAFE_NO_PAD.encode(self.signing.to_bytes())).as_bytes()).map_err(io)?;
        f.sync_all().map_err(io)?;
        drop(f);
        // hard_link fails if the target exists, so two racing starters cannot clobber a key.
        let linked = fs::hard_link(&tmp, path);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(io(e)),
        }
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Public key, base64url without padding.
    pub fn public_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_bytes())
    }

    pub fn kid(&self) -> String {
        kid_of(&self.public_bytes())
    }

    /// 64 lowercase hex chars.
    pub fn fingerprint(&self) -> String {
        fingerprint_hex(&self.public_bytes())
    }

    /// Fingerprint in groups of four, for humans.
    pub fn fingerprint_groups(&self) -> String {
        fingerprint_groups(&self.public_bytes())
    }

    /// The discovery document for `server` (PROTOCOL section 1).
    pub fn well_known_json(&self, server: &str) -> serde_json::Value {
        json!({
            "protocol": "shelf/1",
            "server": server,
            "key": {
                "alg": "Ed25519",
                "kid": self.kid(),
                "public": self.public_b64(),
                "fingerprint": self.fingerprint_groups(),
            }
        })
    }
}

/// `GET /.well-known/shelf`. Unauthenticated; discovery only, never trusted on its own.
/// The server name is `[peer] host`; the `Host` header is never believed on its own. Without
/// `[peer] host` the document is refused (`peer_host_unset`), except in loopback test mode
/// (`allow_http_loopback`) where a loopback `Host` is used. A request whose `Host` is not this
/// server's name is refused too (`authority_mismatch`). Per-IP limited; the key file is read off
/// the async threads.
pub async fn well_known(State(state): State<Arc<AppState>>, peer: crate::http::Peer, headers: HeaderMap) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    if let Err(e) = state.ip_gate.admit(&ip) {
        return crate::http::error_response(e);
    }
    let st = state.clone();
    let out = tokio::task::spawn_blocking(move || -> crate::error::Result<serde_json::Value> {
        let cfg = st.config();
        crate::peer::handshake::check_authority(&cfg, &headers)?;
        let host = crate::peer::handshake::own_name(&cfg, &headers)?;
        Ok(Identity::load_or_create(&st.data_dir)?.well_known_json(&host))
    })
    .await;
    match out {
        Ok(Ok(doc)) => {
            let mut resp = (StatusCode::OK, Json(doc)).into_response();
            resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
            resp
        }
        Ok(Err(e)) => {
            state.ip_gate.failed(&ip);
            crate::http::error_response(e)
        }
        Err(_) => crate::http::error_response(crate::error::ShelfError::internal("request worker failed")),
    }
}
