use std::fmt;

use serde_json::{json, Value};

/// Typed error kinds. `code()` is the wire value; `status()` the HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    BadRequest,
    TooLarge,
    /// A write would exceed the user's notes quota (`quota_mb`). HTTP 507.
    QuotaExceeded,
    Internal,
    // Federation codes (PROTOCOL section 7). They use the nested wire shape, see `to_json`.
    BadSignature,
    KeyMismatch,
    Expired,
    Replayed,
    RateLimited,
    Overloaded,
    PeerUnreachable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultError {
    pub kind: Kind,
    pub message: String,
    /// Host of the peer that produced or refused this, when the error came from a peer.
    pub peer: Option<String>,
    /// `not_applied`, `applied` or `unknown`. `None` means the kind's default (see `outcome`).
    pub outcome: Option<&'static str>,
    /// Overrides the kind's default `retryable`.
    pub retryable: Option<bool>,
    /// Extra fields (`current_checksum`, `retry_after`, `cause`, `reason`, ...).
    pub details: Option<Value>,
}

impl VaultError {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), peer: None, outcome: None, retryable: None, details: None }
    }
    pub fn unauthorized(m: impl Into<String>) -> Self {
        Self::new(Kind::Unauthorized, m)
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(Kind::Forbidden, m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(Kind::NotFound, m)
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(Kind::Conflict, m)
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(Kind::BadRequest, m)
    }
    pub fn too_large(m: impl Into<String>) -> Self {
        Self::new(Kind::TooLarge, m)
    }
    pub fn quota_exceeded(m: impl Into<String>) -> Self {
        Self::new(Kind::QuotaExceeded, m)
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(Kind::Internal, m)
    }

    pub fn bad_signature(m: impl Into<String>) -> Self {
        Self::new(Kind::BadSignature, m)
    }
    pub fn key_mismatch(m: impl Into<String>) -> Self {
        Self::new(Kind::KeyMismatch, m)
    }
    pub fn expired(m: impl Into<String>) -> Self {
        Self::new(Kind::Expired, m)
    }
    pub fn replayed(m: impl Into<String>) -> Self {
        Self::new(Kind::Replayed, m)
    }
    pub fn rate_limited(retry_after_secs: u64, m: impl Into<String>) -> Self {
        Self::new(Kind::RateLimited, m).with_details(json!({ "retry_after": retry_after_secs }))
    }
    pub fn overloaded(m: impl Into<String>) -> Self {
        Self::new(Kind::Overloaded, m)
    }
    /// `cause` is `timeout`, `dns`, `tls` or `refused`.
    pub fn peer_unreachable(peer: impl Into<String>, cause: &str, m: impl Into<String>) -> Self {
        Self::new(Kind::PeerUnreachable, m)
            .with_peer(peer)
            .with_details(json!({ "cause": cause }))
    }

    pub fn with_peer(mut self, peer: impl Into<String>) -> Self {
        self.peer = Some(peer.into());
        self
    }
    pub fn with_outcome(mut self, outcome: &'static str) -> Self {
        self.outcome = Some(outcome);
        self
    }
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = Some(retryable);
        self
    }
    /// Merge `details` (a JSON object) into any existing details.
    pub fn with_details(mut self, details: Value) -> Self {
        match (&mut self.details, details) {
            (Some(Value::Object(a)), Value::Object(b)) => a.extend(b),
            (slot, d) => *slot = Some(d),
        }
        self
    }

    /// True for the federation codes and for any error that carries peer metadata.
    fn nested(&self) -> bool {
        matches!(
            self.kind,
            Kind::BadSignature
                | Kind::KeyMismatch
                | Kind::Expired
                | Kind::Replayed
                | Kind::RateLimited
                | Kind::Overloaded
                | Kind::PeerUnreachable
        ) || self.peer.is_some()
            || self.outcome.is_some()
            || self.retryable.is_some()
            || self.details.is_some()
    }

    /// Whether repeating the same request later can succeed.
    pub fn is_retryable(&self) -> bool {
        self.retryable.unwrap_or(matches!(
            self.kind,
            Kind::RateLimited | Kind::Overloaded | Kind::PeerUnreachable
        ))
    }

    /// `not_applied` unless set; `unknown` for `peer_unreachable` (a write may have landed).
    pub fn outcome(&self) -> &'static str {
        self.outcome.unwrap_or(match self.kind {
            Kind::PeerUnreachable => "unknown",
            _ => "not_applied",
        })
    }

    /// Wire body. The original codes keep the flat `{"error":code,"message":text}` (existing
    /// clients and tests depend on it). The federation codes, and any error carrying peer
    /// metadata, use PROTOCOL section 7: `{"error":{code,message,retryable,outcome[,peer][,details]}}`.
    pub fn to_json(&self) -> Value {
        if !self.nested() {
            return json!({ "error": self.code(), "message": self.message });
        }
        let mut e = serde_json::Map::new();
        e.insert("code".into(), json!(self.code()));
        e.insert("message".into(), json!(self.message));
        e.insert("retryable".into(), json!(self.is_retryable()));
        if let Some(p) = &self.peer {
            e.insert("peer".into(), json!(p));
        }
        e.insert("outcome".into(), json!(self.outcome()));
        if let Some(d) = &self.details {
            e.insert("details".into(), d.clone());
        }
        json!({ "error": Value::Object(e) })
    }

    /// `retry_after` seconds when this error carries one (for the `Retry-After` header).
    pub fn retry_after(&self) -> Option<u64> {
        self.details.as_ref()?.get("retry_after")?.as_u64()
    }

    pub fn code(&self) -> &'static str {
        match self.kind {
            Kind::Unauthorized => "unauthorized",
            Kind::Forbidden => "forbidden",
            Kind::NotFound => "not_found",
            Kind::Conflict => "conflict",
            Kind::BadRequest => "bad_request",
            Kind::TooLarge => "too_large",
            Kind::QuotaExceeded => "quota_exceeded",
            Kind::Internal => "internal",
            Kind::BadSignature => "bad_signature",
            Kind::KeyMismatch => "key_mismatch",
            Kind::Expired => "expired",
            Kind::Replayed => "replayed",
            Kind::RateLimited => "rate_limited",
            Kind::Overloaded => "overloaded",
            Kind::PeerUnreachable => "peer_unreachable",
        }
    }

    pub fn status(&self) -> u16 {
        match self.kind {
            Kind::Unauthorized => 401,
            Kind::Forbidden => 403,
            Kind::NotFound => 404,
            Kind::Conflict => 409,
            Kind::BadRequest => 400,
            Kind::TooLarge => 413,
            Kind::QuotaExceeded => 507,
            Kind::Internal => 500,
            Kind::BadSignature | Kind::KeyMismatch | Kind::Expired | Kind::Replayed => 401,
            Kind::RateLimited => 429,
            Kind::Overloaded => 503,
            Kind::PeerUnreachable => 502,
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        // The detail (which may name absolute paths) stays in the server log; clients get a
        // generic message (security review finding 9).
        eprintln!("vault: io error: {e}");
        Self::internal("storage error")
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;
