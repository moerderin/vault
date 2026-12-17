//! Federation: token-bucket rate limits (PROTOCOL section 12).
//!
//! Three kinds of bucket, in the order PROTOCOL applies them:
//! 1. per peer, all acting users together: 120/min, burst 40;
//! 2. per (peer, acting user) and operation class: reads 120/min, writes 30/min,
//!    search 20/min, `share.*` 5/min;
//! 3. per agent token on the grantee's server: 120/min, burst 30.
//!
//! A call is checked against all buckets that apply and only then charged, so a refused call
//! costs nothing. A refusal is `rate_limited` carrying `retry_after` (whole seconds, at least 1).
//! Time comes from a `Clock` so tests can drive it.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Instant,
};

use crate::error::{Result, VaultError};

/// Monotonic millisecond clock.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Real time since the first call in this process (monotonic).
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }
}

/// A clock that only moves when told to.
#[derive(Default)]
pub struct FakeClock(AtomicU64);

impl FakeClock {
    pub fn new() -> FakeClock {
        FakeClock(AtomicU64::new(0))
    }
    pub fn advance_ms(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
    pub fn advance_secs(&self, s: u64) {
        self.advance_ms(s * 1000);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Operation class for the per-acting-user bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpClass {
    Read,
    Write,
    Search,
    Share,
    /// `access/*` messages (ACCESS-REQUESTS.md 7.1): not an operation on a folder, so it has no
    /// `of_op` name; the access routes charge it directly.
    Access,
}

impl OpClass {
    pub const CLASS_OPTIONS: &'static [&'static str] = &["read", "write", "search", "share", "access"];
    /// Operation names accepted by `of_op` (PROTOCOL section 6).
    pub const OP_OPTIONS: &'static [&'static str] =
        &["whoami", "grants", "list", "read", "write", "edit", "append", "move", "delete", "search", "share.create", "share.revoke"];

    pub fn name(self) -> &'static str {
        match self {
            OpClass::Read => "read",
            OpClass::Write => "write",
            OpClass::Search => "search",
            OpClass::Share => "share",
            OpClass::Access => "access",
        }
    }

    /// Class of an operation name. Unknown names are rejected with the list of valid ones.
    pub fn of_op(op: &str) -> Result<OpClass> {
        match op {
            "whoami" | "grants" | "list" | "read" => Ok(OpClass::Read),
            "write" | "edit" | "append" | "move" | "delete" => Ok(OpClass::Write),
            "search" => Ok(OpClass::Search),
            "share.create" | "share.revoke" => Ok(OpClass::Share),
            other => Err(VaultError::bad_request(format!(
                "unknown operation {other:?}; valid options: {}",
                Self::OP_OPTIONS.join(", ")
            ))),
        }
    }

    /// Parse a class name (`read`, `write`, `search`, `share`).
    pub fn parse(name: &str) -> Result<OpClass> {
        match name {
            "read" => Ok(OpClass::Read),
            "write" => Ok(OpClass::Write),
            "search" => Ok(OpClass::Search),
            "share" => Ok(OpClass::Share),
            "access" => Ok(OpClass::Access),
            other => Err(VaultError::bad_request(format!(
                "unknown operation class {other:?}; valid options: {}",
                Self::CLASS_OPTIONS.join(", ")
            ))),
        }
    }
}

/// Refill rate and capacity of one bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub per_min: u32,
    pub burst: u32,
}

/// All limits. `Default` is PROTOCOL section 12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitConfig {
    pub peer: Rate,
    pub read: Rate,
    pub write: Rate,
    pub search: Rate,
    pub share: Rate,
    /// `access/*` messages per (peer, acting user): 10 per minute (ACCESS-REQUESTS.md 7.1).
    pub access: Rate,
    pub token: Rate,
    /// Most buckets kept per kind. When full, idle (full) buckets are dropped first; if none can
    /// be dropped the call is refused with `overloaded` (fail closed).
    pub max_entries: usize,
}

impl Default for LimitConfig {
    fn default() -> Self {
        // ASSUMPTION: PROTOCOL gives a burst only for the peer and token buckets; the per-class
        // buckets hold one minute's worth of calls.
        LimitConfig {
            peer: Rate { per_min: 120, burst: 40 },
            read: Rate { per_min: 120, burst: 120 },
            write: Rate { per_min: 30, burst: 30 },
            search: Rate { per_min: 20, burst: 20 },
            share: Rate { per_min: 5, burst: 5 },
            access: Rate { per_min: 10, burst: 10 },
            token: Rate { per_min: 120, burst: 30 },
            max_entries: 10_000,
        }
    }
}

impl LimitConfig {
    fn class(&self, c: OpClass) -> Rate {
        match c {
            OpClass::Read => self.read,
            OpClass::Write => self.write,
            OpClass::Search => self.search,
            OpClass::Share => self.share,
            OpClass::Access => self.access,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_ms: u64,
}

impl Bucket {
    fn full(rate: Rate, now: u64) -> Bucket {
        Bucket { tokens: rate.burst as f64, last_ms: now }
    }

    fn refill(&mut self, rate: Rate, now: u64) {
        let dt = now.saturating_sub(self.last_ms);
        self.tokens = (self.tokens + dt as f64 * rate.per_min as f64 / 60_000.0).min(rate.burst as f64);
        self.last_ms = self.last_ms.max(now);
    }

    /// Milliseconds until one token is available (0 if there is one now). Call after `refill`.
    fn wait_ms(&self, rate: Rate) -> u64 {
        if self.tokens >= 1.0 {
            0
        } else if rate.per_min == 0 {
            u64::MAX
        } else {
            ((1.0 - self.tokens) * 60_000.0 / rate.per_min as f64).ceil() as u64
        }
    }

    fn is_idle_full(&self, rate: Rate, now: u64) -> bool {
        let mut b = *self;
        b.refill(rate, now);
        b.tokens >= rate.burst as f64
    }
}

#[derive(Default)]
struct Inner {
    peers: HashMap<String, Bucket>,
    users: HashMap<(String, String, OpClass), Bucket>,
    tokens: HashMap<String, Bucket>,
}

/// Rate limiter shared by the peer routes and the agent-facing routes.
pub struct Limiter {
    clock: Arc<dyn Clock>,
    cfg: LimitConfig,
    inner: Mutex<Inner>,
}

/// Make room for `key` in `map` (see `LimitConfig::max_entries`).
fn ensure_room<K: std::hash::Hash + Eq + Clone>(map: &mut HashMap<K, Bucket>, key: &K, rate_of: impl Fn(&K) -> Rate, max: usize, now: u64) -> Result<()> {
    if map.contains_key(key) || map.len() < max {
        return Ok(());
    }
    map.retain(|k, b| !b.is_idle_full(rate_of(k), now));
    if map.len() < max {
        Ok(())
    } else {
        Err(VaultError::overloaded("too many active rate-limit buckets"))
    }
}

fn denied(wait_ms: u64, what: &str) -> VaultError {
    let secs = if wait_ms == u64::MAX { 3600 } else { wait_ms.div_ceil(1000).max(1) };
    VaultError::rate_limited(secs, format!("rate limit reached ({what}); retry in {secs} s"))
}

impl Limiter {
    pub fn new(clock: Arc<dyn Clock>, cfg: LimitConfig) -> Limiter {
        Limiter { clock, cfg, inner: Mutex::new(Inner::default()) }
    }

    /// Default limits on the real clock.
    pub fn with_defaults() -> Limiter {
        Limiter::new(Arc::new(SystemClock), LimitConfig::default())
    }

    pub fn config(&self) -> &LimitConfig {
        &self.cfg
    }

    /// Check and charge one peer call: the per-peer bucket, then the `(peer, acting user, class)`
    /// bucket. Both must have a token or neither is charged. For calls without an acting user
    /// (handshake, established), use `check_peer_only`.
    pub fn check_peer_call(&self, peer: &str, acting_user: &str, class: OpClass) -> Result<()> {
        let now = self.clock.now_ms();
        let cfg = &self.cfg;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ukey = (peer.to_string(), acting_user.to_string(), class);
        ensure_room(&mut g.peers, &peer.to_string(), |_| cfg.peer, cfg.max_entries, now)?;
        ensure_room(&mut g.users, &ukey, |k| cfg.class(k.2), cfg.max_entries, now)?;
        let (pr, ur) = (cfg.peer, cfg.class(class));
        let mut pb = g.peers.get(peer).copied().unwrap_or_else(|| Bucket::full(pr, now));
        let mut ub = g.users.get(&ukey).copied().unwrap_or_else(|| Bucket::full(ur, now));
        pb.refill(pr, now);
        ub.refill(ur, now);
        let (pw, uw) = (pb.wait_ms(pr), ub.wait_ms(ur));
        if pw > 0 || uw > 0 {
            // Store the refilled state but charge nothing.
            g.peers.insert(peer.to_string(), pb);
            g.users.insert(ukey, ub);
            let what = if pw >= uw { "peer".to_string() } else { format!("acting user, {}", class.name()) };
            return Err(denied(pw.max(uw), &what).with_peer(peer));
        }
        pb.tokens -= 1.0;
        ub.tokens -= 1.0;
        g.peers.insert(peer.to_string(), pb);
        g.users.insert(ukey, ub);
        Ok(())
    }

    /// Per-peer bucket only (calls that carry no acting user).
    pub fn check_peer_only(&self, peer: &str) -> Result<()> {
        let now = self.clock.now_ms();
        let cfg = &self.cfg;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ensure_room(&mut g.peers, &peer.to_string(), |_| cfg.peer, cfg.max_entries, now)?;
        let mut b = g.peers.get(peer).copied().unwrap_or_else(|| Bucket::full(cfg.peer, now));
        b.refill(cfg.peer, now);
        let w = b.wait_ms(cfg.peer);
        if w > 0 {
            g.peers.insert(peer.to_string(), b);
            return Err(denied(w, "peer").with_peer(peer));
        }
        b.tokens -= 1.0;
        g.peers.insert(peer.to_string(), b);
        Ok(())
    }

    /// Per agent token bucket (on the grantee's server). `token_id` is the token label or its
    /// hash, never the secret.
    pub fn check_token(&self, token_id: &str) -> Result<()> {
        let now = self.clock.now_ms();
        let cfg = &self.cfg;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ensure_room(&mut g.tokens, &token_id.to_string(), |_| cfg.token, cfg.max_entries, now)?;
        let mut b = g.tokens.get(token_id).copied().unwrap_or_else(|| Bucket::full(cfg.token, now));
        b.refill(cfg.token, now);
        let w = b.wait_ms(cfg.token);
        if w > 0 {
            g.tokens.insert(token_id.to_string(), b);
            return Err(denied(w, "agent token"));
        }
        b.tokens -= 1.0;
        g.tokens.insert(token_id.to_string(), b);
        Ok(())
    }

    /// Buckets currently held: (peers, peer-user-class, tokens). For tests and status output.
    pub fn sizes(&self) -> (usize, usize, usize) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (g.peers.len(), g.users.len(), g.tokens.len())
    }
}

// ---- pre-authentication limits per client IP (SR5 #5, PUBLIC-HARDENING item 9) ---------------------

/// Limits per client IP for routes that are reachable without credentials (`/v1/peer/*`,
/// `/v1/admin/*`, `/.well-known/vault`):
/// - `all`: every request costs one token (a ceiling on how often one address can ask at all);
/// - `fail`: every failed authentication costs one token; with no token left the address is
///   refused (`rate_limited`) until it refills, whatever it sends. A real peer whose calls succeed
///   never touches this bucket, so a flood of bad signatures from one address does not slow it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpLimits {
    pub all: Rate,
    pub fail: Rate,
    /// Most addresses tracked per bucket kind. When full, idle (full) buckets are dropped; if
    /// none can be dropped, new addresses are refused with `overloaded` (fail closed).
    pub max_entries: usize,
}

impl Default for IpLimits {
    fn default() -> Self {
        IpLimits { all: Rate { per_min: 600, burst: 150 }, fail: Rate { per_min: 12, burst: 20 }, max_entries: 20_000 }
    }
}

#[derive(Default)]
struct IpInner {
    all: HashMap<String, Bucket>,
    fail: HashMap<String, Bucket>,
}

pub struct IpGate {
    clock: Arc<dyn Clock>,
    cfg: IpLimits,
    inner: Mutex<IpInner>,
}

impl IpGate {
    pub fn new(clock: Arc<dyn Clock>, cfg: IpLimits) -> IpGate {
        IpGate { clock, cfg, inner: Mutex::new(IpInner::default()) }
    }

    pub fn with_defaults() -> IpGate {
        IpGate::new(Arc::new(SystemClock), IpLimits::default())
    }

    /// Charge one request of `ip` (IPv6 addresses share a bucket per /64). Refused when the
    /// request bucket is empty or the failure bucket has run dry.
    pub fn admit(&self, ip: &str) -> Result<()> {
        let key = crate::util::ip_bucket(ip);
        let now = self.clock.now_ms();
        let cfg = &self.cfg;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(fb) = g.fail.get(&key).copied() {
            let mut fb = fb;
            fb.refill(cfg.fail, now);
            g.fail.insert(key.clone(), fb);
            if fb.tokens < 1.0 {
                return Err(denied(fb.wait_ms(cfg.fail), "too many failed requests from this address"));
            }
        }
        ensure_room(&mut g.all, &key, |_| cfg.all, cfg.max_entries, now)?;
        let mut b = g.all.get(&key).copied().unwrap_or_else(|| Bucket::full(cfg.all, now));
        b.refill(cfg.all, now);
        let w = b.wait_ms(cfg.all);
        if w > 0 {
            g.all.insert(key, b);
            return Err(denied(w, "too many requests from this address"));
        }
        b.tokens -= 1.0;
        g.all.insert(key, b);
        Ok(())
    }

    /// Record a failed authentication from `ip`.
    pub fn failed(&self, ip: &str) {
        let key = crate::util::ip_bucket(ip);
        let now = self.clock.now_ms();
        let cfg = &self.cfg;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if ensure_room(&mut g.fail, &key, |_| cfg.fail, cfg.max_entries, now).is_err() {
            return;
        }
        let mut b = g.fail.get(&key).copied().unwrap_or_else(|| Bucket::full(cfg.fail, now));
        b.refill(cfg.fail, now);
        b.tokens = (b.tokens - 1.0).max(0.0);
        g.fail.insert(key, b);
    }

    /// Addresses tracked: (request buckets, failure buckets). For tests.
    pub fn sizes(&self) -> (usize, usize) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (g.all.len(), g.fail.len())
    }
}
