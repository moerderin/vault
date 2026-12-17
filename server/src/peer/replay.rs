//! Federation: replay cache (PROTOCOL section 3, "Replay cache policy").
//!
//! Keyed by `(keyid, nonce)`. An entry lives until `expires + 30` (clock skew). Capacity is
//! 5,000 entries per peer and 50,000 in total. A full per-peer cache answers `rate_limited`;
//! a full total cache answers `overloaded`. The cache never accepts a request it cannot
//! remember (fail closed). It is in memory only; `verify.rs` closes the restart window with the
//! `boot_time` rule.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Mutex,
};

use crate::error::{Result, VaultError};

/// Seconds an entry outlives the signature's `expires` (covers clock skew).
pub const SKEW_SECS: u64 = 30;
pub const PER_PEER_CAP: usize = 5_000;
pub const TOTAL_CAP: usize = 50_000;

#[derive(Default)]
struct Inner {
    seen: HashSet<(String, String)>,
    /// Min-heap on the time an entry may be forgotten.
    by_expiry: BinaryHeap<Reverse<(u64, String, String, String)>>,
    per_peer: HashMap<String, usize>,
}

/// Thread-safe replay cache. Time is passed in (unix seconds) so tests need no clock.
pub struct ReplayCache {
    inner: Mutex<Inner>,
    per_peer_cap: usize,
    total_cap: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        ReplayCache::new()
    }
}

impl ReplayCache {
    pub fn new() -> ReplayCache {
        ReplayCache::with_caps(PER_PEER_CAP, TOTAL_CAP)
    }

    /// Smaller caps for tests.
    pub fn with_caps(per_peer_cap: usize, total_cap: usize) -> ReplayCache {
        ReplayCache { inner: Mutex::new(Inner::default()), per_peer_cap, total_cap }
    }

    /// Number of entries held after dropping the ones past their time.
    pub fn len(&self, now: u64) -> usize {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        prune(&mut g, now);
        g.seen.len()
    }

    pub fn is_empty(&self, now: u64) -> bool {
        self.len(now) == 0
    }

    /// Remember `(keyid, nonce)` of `peer` until `sig_expires + 30`. Errors:
    /// `replayed` when seen before, `rate_limited` when the peer's share is full,
    /// `overloaded` when the whole cache is full. On any error nothing is stored.
    pub fn check_and_insert(&self, peer: &str, keyid: &str, nonce: &str, sig_expires: u64, now: u64) -> Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        prune(&mut g, now);
        let key = (keyid.to_string(), nonce.to_string());
        if g.seen.contains(&key) {
            return Err(VaultError::replayed("this nonce was already used").with_peer(peer));
        }
        if g.per_peer.get(peer).copied().unwrap_or(0) >= self.per_peer_cap {
            return Err(VaultError::rate_limited(1, "too many recent requests from this peer").with_peer(peer));
        }
        if g.seen.len() >= self.total_cap {
            return Err(VaultError::overloaded("replay cache is full; refusing requests it cannot check"));
        }
        let until = sig_expires.saturating_add(SKEW_SECS);
        g.by_expiry.push(Reverse((until, peer.to_string(), key.0.clone(), key.1.clone())));
        g.seen.insert(key);
        *g.per_peer.entry(peer.to_string()).or_insert(0) += 1;
        Ok(())
    }
}

fn prune(g: &mut Inner, now: u64) {
    while let Some(Reverse((until, _, _, _))) = g.by_expiry.peek() {
        if *until >= now {
            break;
        }
        let Reverse((_, peer, keyid, nonce)) = g.by_expiry.pop().expect("peeked");
        g.seen.remove(&(keyid, nonce));
        if let Some(c) = g.per_peer.get_mut(&peer) {
            *c -= 1;
            if *c == 0 {
                g.per_peer.remove(&peer);
            }
        }
    }
}
