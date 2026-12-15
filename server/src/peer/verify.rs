//! Federation: verification of signed peer requests (PROTOCOL section 3, "Callee verification").
//!
//! The steps run in the protocol's order and stop at the first failure with a typed error:
//!
//! 1. the `keyid` host names an `active` peer (`forbidden`: `peer_unknown`, `peer_revoked`)
//! 2. its `kid` is the peer's current key or one inside an overlap window (`key_mismatch`)
//! 3. the signature verifies over the covered components (`bad_signature`)
//! 4. `content-digest` matches the body (`bad_signature`)
//! 5. timing: `now <= expires`, `created <= now + 30`, `created >= boot_time` (`expired`; no slack, SR5 #3)
//! 6. replay: `(keyid, authority, nonce)` unseen (`replayed`; cache full: `rate_limited` / `overloaded`)
//! 7. `shelf-acting-user` host equals the peer's name (`forbidden`: `acting_user_foreign_host`)
//!
//! Step 8 (grants) belongs to the operation handlers. A failure code always carries `peer` when
//! the peer is known, and a `reason` in `details` for the `forbidden` family.

use ed25519_dalek::VerifyingKey;
use serde_json::json;

use crate::{
    error::{Result, ShelfError},
    peer::{
        identity,
        registry::{valid_alias, PeerStatus, Registry},
        replay::ReplayCache,
        sig::{self, Msg},
    },
};

/// Allowed clock skew in seconds (PROTOCOL section 3).
pub const SKEW_SECS: u64 = 30;

/// What a verified request proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The peer's server name (host part of `keyid`).
    pub peer: String,
    pub keyid: String,
    pub kid: String,
    pub nonce: String,
    pub created: u64,
    /// `name@peerhost` when the request covered `shelf-acting-user`.
    pub acting_user: Option<String>,
}

/// Verifier with its replay cache. One per server process.
pub struct Verifier {
    replay: ReplayCache,
    /// Unix seconds when this process started; older signatures are refused (see step 5).
    boot_time: u64,
}

fn forbidden(peer: &str, reason: &str, msg: &str) -> ShelfError {
    ShelfError::forbidden(msg).with_peer(peer).with_details(json!({ "reason": reason }))
}

impl Verifier {
    pub fn new(boot_time: u64) -> Verifier {
        Verifier::with_cache(boot_time, ReplayCache::new())
    }

    pub fn with_cache(boot_time: u64, replay: ReplayCache) -> Verifier {
        Verifier { replay, boot_time }
    }

    pub fn boot_time(&self) -> u64 {
        self.boot_time
    }

    pub fn replay_cache(&self) -> &ReplayCache {
        &self.replay
    }

    /// Steps 1 and 2 only (the keyid names an active peer and one of its current keys). No
    /// signature work, no replay slot: the cheap gate the op route runs before it reads a body.
    pub fn precheck(&self, reg: &Registry, msg: &Msg, now: u64) -> Result<()> {
        let parsed = parse_headers(msg)?;
        let keyid = parsed.params.keyid.clone().unwrap_or_default();
        self.find_key(reg, &keyid, now).map(|_| ())
    }

    fn find_key(&self, reg: &Registry, keyid: &str, now: u64) -> Result<(String, VerifyingKey)> {
        let Some((host, kid)) = sig::split_keyid(keyid) else {
            return Err(ShelfError::bad_signature("keyid must be <host>:<kid>"));
        };
        // Step 1.
        let peer = match reg.peer(host) {
            None => return Err(forbidden(host, "peer_unknown", "unknown peer")),
            Some(p) => p,
        };
        match peer.status {
            PeerStatus::Active | PeerStatus::Introduced => {}
            PeerStatus::Revoked => return Err(forbidden(host, "peer_revoked", "peer is revoked")),
            PeerStatus::Pending => return Err(forbidden(host, "peer_unknown", "peer is not active")),
        }
        // Step 2: the current key, or a key still inside its overlap window.
        let mut candidates = vec![peer.public.clone()];
        candidates.extend(peer.key_history.iter().filter(|k| k.valid_until >= now).map(|k| k.public.clone()));
        for c in candidates {
            if let Ok(k) = identity::decode_public(&c) {
                if identity::kid_of(&k.to_bytes()) == kid {
                    return Ok((host.to_string(), k));
                }
            }
        }
        Err(ShelfError::key_mismatch("the signing key is not the pinned key of this peer").with_peer(host))
    }

    /// Steps 1-7 against the registry. `acting_user_required` is true on folder operations.
    pub fn verify(&self, reg: &Registry, msg: &Msg, body: &[u8], now: u64, acting_user_required: bool) -> Result<Verified> {
        let parsed = parse_headers(msg)?;
        let keyid = parsed.params.keyid.clone().unwrap_or_default();
        let (host, key) = self.find_key(reg, &keyid, now)?;
        self.finish(&host, &key, msg, body, &parsed, now, acting_user_required, true)
    }

    /// Steps 2-7 against a key the caller already trusts for `host` (handshake: the key in the
    /// body; established: the key pinned from the invite). Step 1 is the caller's decision.
    pub fn verify_with_key(
        &self,
        host: &str,
        key: &VerifyingKey,
        msg: &Msg,
        body: &[u8],
        now: u64,
        acting_user_required: bool,
    ) -> Result<Verified> {
        let parsed = parse_headers(msg)?;
        let keyid = parsed.params.keyid.clone().unwrap_or_default();
        let Some((khost, kid)) = sig::split_keyid(&keyid) else {
            return Err(ShelfError::bad_signature("keyid must be <host>:<kid>"));
        };
        if khost != host {
            return Err(forbidden(khost, "peer_unknown", "keyid host does not match the expected peer"));
        }
        if kid != identity::kid_of(&key.to_bytes()) {
            return Err(ShelfError::key_mismatch("the signing key is not the expected key").with_peer(host));
        }
        self.finish(host, key, msg, body, &parsed, now, acting_user_required, true)
    }

    /// Steps 3-5 against `key` WITHOUT touching the replay cache: for a request whose key is not
    /// trusted yet (the handshake carries its own key). Anyone can make such a request, so it
    /// must not take a replay slot; the invite it names is single use and is what stops a
    /// replay (SR5 #1). Returns the signature's `created` time.
    pub fn verify_self_signed(&self, host: &str, key: &VerifyingKey, msg: &Msg, body: &[u8], now: u64) -> Result<Verified> {
        self.verify_self_signed_acting(host, key, msg, body, now, false)
    }

    /// `verify_self_signed` for a message that carries `shelf-acting-user` (access requests from
    /// a server that is not known yet; the key is proven separately by its discovery document).
    pub fn verify_self_signed_acting(&self, host: &str, key: &VerifyingKey, msg: &Msg, body: &[u8], now: u64, acting_user_required: bool) -> Result<Verified> {
        let parsed = parse_headers(msg)?;
        let keyid = parsed.params.keyid.clone().unwrap_or_default();
        let Some((khost, kid)) = sig::split_keyid(&keyid) else {
            return Err(ShelfError::bad_signature("keyid must be <host>:<kid>"));
        };
        if khost != host {
            return Err(forbidden(khost, "peer_unknown", "keyid host does not match the expected peer"));
        }
        if kid != identity::kid_of(&key.to_bytes()) {
            return Err(ShelfError::key_mismatch("the signing key is not the expected key").with_peer(host));
        }
        self.finish(host, key, msg, body, &parsed, now, acting_user_required, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        host: &str,
        key: &VerifyingKey,
        msg: &Msg,
        body: &[u8],
        parsed: &sig::ParsedSignature,
        now: u64,
        acting_user_required: bool,
        use_replay: bool,
    ) -> Result<Verified> {
        let peer_err = |e: ShelfError| e.with_peer(host);
        // Steps 3 and 4.
        sig::validate_shelf(parsed, acting_user_required).map_err(peer_err)?;
        sig::verify_request(msg, body, parsed, key).map_err(peer_err)?;
        // `validate_shelf` guarantees these are present.
        let created = parsed.params.created.unwrap_or(0);
        let expires = parsed.params.expires.unwrap_or(0);
        let nonce = parsed.params.nonce.clone().unwrap_or_default();
        let keyid = parsed.params.keyid.clone().unwrap_or_default();
        // Step 5.
        if now > expires {
            return Err(peer_err(ShelfError::expired("the signature has expired")));
        }
        if created > now + SKEW_SECS {
            return Err(peer_err(ShelfError::expired("the signature was created in the future")));
        }
        if created < self.boot_time {
            return Err(peer_err(ShelfError::expired("the signature predates this server's start")));
        }
        // Step 6.
        // The slot is keyed by authority too: a signed request replayed to another server name
        // (same nonce) is a different slot, and the own-name check refuses it first.
        if use_replay {
            let slot = format!("{}|{nonce}", msg.authority.to_ascii_lowercase());
            self.replay.check_and_insert(host, &keyid, &slot, expires, now)?;
        }
        // Step 7.
        let acting_user = if acting_user_required {
            let v = msg.header(sig::ACTING_USER).ok_or_else(|| peer_err(ShelfError::bad_signature("shelf-acting-user is missing")))?;
            Some(check_acting_user(host, &v)?)
        } else {
            None
        };
        Ok(Verified {
            peer: host.to_string(),
            kid: sig::split_keyid(&keyid).map(|(_, k)| k.to_string()).unwrap_or_default(),
            keyid,
            nonce,
            created,
            acting_user,
        })
    }
}

fn parse_headers(msg: &Msg) -> Result<sig::ParsedSignature> {
    let input = msg.header("signature-input").ok_or_else(|| ShelfError::bad_signature("Signature-Input header is missing"))?;
    let signature = msg.header("signature").ok_or_else(|| ShelfError::bad_signature("Signature header is missing"))?;
    sig::parse(&input, &signature, sig::LABEL)
}

/// Step 7: `name@host` where host is the verified peer's name.
fn check_acting_user(peer: &str, value: &str) -> Result<String> {
    let Some((name, host)) = value.rsplit_once('@') else {
        return Err(ShelfError::bad_request("shelf-acting-user must be name@host")
            .with_peer(peer)
            .with_details(json!({ "reason": "acting_user_malformed" })));
    };
    if !valid_alias(name) {
        return Err(ShelfError::bad_request("shelf-acting-user name is malformed")
            .with_peer(peer)
            .with_details(json!({ "reason": "acting_user_malformed" })));
    }
    if host != peer {
        return Err(forbidden(peer, "acting_user_foreign_host", "a peer may only act for its own users"));
    }
    Ok(value.to_string())
}
