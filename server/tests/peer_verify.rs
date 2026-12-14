//! F4: verification pipeline (PROTOCOL section 3). In-memory registry, fake time, no network.

use shelf::{
    error::{Kind, ShelfError},
    peer::{
        identity::Identity,
        registry::Registry,
        replay::ReplayCache,
        sig::{self, Msg},
        verify::{Verified, Verifier},
    },
};

const ME: &str = "me.example";
const BRO: &str = "bob.example";
const PATH: &str = "/v1/peer/op/read";
const BODY: &[u8] = br#"{"path":"projects/demo/a.md"}"#;
const T0: u64 = 1_765_600_000;
const BOOT: u64 = T0 - 1000;

fn id(n: u8) -> Identity {
    Identity::from_seed([n; 32])
}

fn registry_with(peer: &str, key: &Identity, active: bool) -> Registry {
    let mut r = Registry::default();
    r.add_pending(peer, &key.public_b64(), None, &[], T0 - 500).unwrap();
    if active {
        r.approve(peer, "admin", T0 - 400).unwrap();
    }
    r
}

#[allow(clippy::too_many_arguments)]
fn request(key: &Identity, signer_host: &str, path: &str, body: &[u8], acting: Option<&str>, created: u64, nonce: &str) -> Msg {
    let h = sig::sign_shelf_request(key.signing_key(), signer_host, "POST", ME, path, None, body, acting, created, nonce).unwrap();
    let mut m = Msg::new("POST", ME, path, None)
        .with_header("content-digest", &h.content_digest)
        .with_header("signature-input", &h.signed.signature_input)
        .with_header("signature", &h.signed.signature);
    if let Some(u) = &h.shelf_acting_user {
        m = m.with_header(sig::ACTING_USER, u);
    }
    m
}

fn good(key: &Identity, nonce: &str) -> Msg {
    request(key, BRO, PATH, BODY, Some("bob@bob.example"), T0, nonce)
}

fn v() -> Verifier {
    Verifier::new(BOOT)
}

fn reason(e: &ShelfError) -> String {
    e.details.as_ref().and_then(|d| d.get("reason")).and_then(|r| r.as_str()).unwrap_or("").to_string()
}

fn expect_err(r: Result<Verified, ShelfError>, kind: Kind) -> ShelfError {
    match r {
        Ok(v) => panic!("expected {kind:?}, got Ok({v:?})"),
        Err(e) => {
            assert_eq!(e.kind, kind, "{e:?}");
            e
        }
    }
}

#[test]
fn valid_request_passes_all_steps() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let out = v().verify(&reg, &good(&k, "n1"), BODY, T0 + 5, true).unwrap();
    assert_eq!(out.peer, BRO);
    assert_eq!(out.acting_user.as_deref(), Some("bob@bob.example"));
    assert_eq!(out.nonce, "n1");
    assert_eq!(out.kid, shelf::peer::identity::kid_of(&k.public_bytes()));
    assert_eq!(out.keyid, format!("{BRO}:{}", out.kid));
}

#[test]
fn request_without_acting_user_passes_when_not_required_and_fails_when_required() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let m = request(&k, BRO, "/v1/peer/handshake", b"{}", None, T0, "h1");
    let out = v().verify(&reg, &m, b"{}", T0, false).unwrap();
    assert_eq!(out.acting_user, None);
    // Same request on a folder operation: the signature does not cover the acting user.
    let e = expect_err(v().verify(&reg, &m, b"{}", T0, true), Kind::BadSignature);
    assert_eq!(e.peer.as_deref(), Some(BRO));
}

#[test]
fn missing_signature_headers_are_bad_signature() {
    let reg = registry_with(BRO, &id(1), true);
    let m = Msg::new("POST", ME, PATH, None);
    expect_err(v().verify(&reg, &m, b"", T0, true), Kind::BadSignature);
}

// ---- step 1 --------------------------------------------------------------------------------

#[test]
fn step1_unknown_pending_and_revoked_peers_are_forbidden_with_a_reason() {
    let k = id(1);
    let m = good(&k, "n1");
    let e = expect_err(v().verify(&Registry::default(), &m, BODY, T0, true), Kind::Forbidden);
    assert_eq!(reason(&e), "peer_unknown");
    let e = expect_err(v().verify(&registry_with(BRO, &k, false), &good(&k, "n2"), BODY, T0, true), Kind::Forbidden);
    assert_eq!(reason(&e), "peer_unknown");
    let mut reg = registry_with(BRO, &k, true);
    reg.revoke(BRO).unwrap();
    let e = expect_err(v().verify(&reg, &good(&k, "n3"), BODY, T0, true), Kind::Forbidden);
    assert_eq!(reason(&e), "peer_revoked");
    assert_eq!(e.peer.as_deref(), Some(BRO));
}

#[test]
fn step1_comes_before_signature_check() {
    // Unknown peer AND a broken signature: the answer is forbidden, not bad_signature.
    let k = id(1);
    let mut m = good(&k, "n1");
    m.path = "/other".into();
    expect_err(v().verify(&Registry::default(), &m, BODY, T0, true), Kind::Forbidden);
}

// ---- step 2 --------------------------------------------------------------------------------

#[test]
fn step2_other_key_is_key_mismatch_and_comes_before_bad_signature() {
    let pinned = id(1);
    let reg = registry_with(BRO, &pinned, true);
    let other = id(2);
    let e = expect_err(v().verify(&reg, &good(&other, "n1"), BODY, T0, true), Kind::KeyMismatch);
    assert_eq!(e.peer.as_deref(), Some(BRO));
}

#[test]
fn step2_old_key_works_inside_the_overlap_window_only() {
    let old = id(1);
    let new = id(2);
    let mut reg = registry_with(BRO, &old, true);
    reg.replace_key(BRO, &new.public_b64(), T0, 3600).unwrap();
    // New key works; old key works inside the window; old key fails after it.
    v().verify(&reg, &good(&new, "n1"), BODY, T0 + 10, true).unwrap();
    v().verify(&reg, &good(&old, "n2"), BODY, T0 + 10, true).unwrap();
    let late = request(&old, BRO, PATH, BODY, Some("bob@bob.example"), T0 + 3590, "n3");
    v().verify(&reg, &late, BODY, T0 + 3600, true).unwrap();
    let later = request(&old, BRO, PATH, BODY, Some("bob@bob.example"), T0 + 3650, "n4");
    expect_err(v().verify(&reg, &later, BODY, T0 + 3660, true), Kind::KeyMismatch);
}

// ---- steps 3 and 4 -------------------------------------------------------------------------

#[test]
fn step3_tampered_components_and_forged_signature_are_bad_signature() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let mut m = good(&k, "n1");
    m.path = "/v1/peer/op/write".into();
    expect_err(v().verify(&reg, &m, BODY, T0, true), Kind::BadSignature);
    let mut m = good(&k, "n2");
    m.authority = "evil.example".into();
    expect_err(v().verify(&reg, &m, BODY, T0, true), Kind::BadSignature);
    let mut m = good(&k, "n3");
    m.method = "GET".into();
    expect_err(v().verify(&reg, &m, BODY, T0, true), Kind::BadSignature);
    // Acting user changed after signing.
    let mut m = good(&k, "n4");
    for h in m.headers.iter_mut().filter(|(n, _)| n == sig::ACTING_USER) {
        h.1 = "carol@bob.example".into();
    }
    expect_err(v().verify(&reg, &m, BODY, T0, true), Kind::BadSignature);
    // Signed by another key but claiming the pinned key's kid.
    let other = id(2);
    let h = sig::sign_shelf_request(other.signing_key(), BRO, "POST", ME, PATH, None, BODY, Some("bob@bob.example"), T0, "n5").unwrap();
    let genuine = good(&k, "n5");
    let forged_input = genuine.header("signature-input").unwrap();
    let forged = Msg::new("POST", ME, PATH, None)
        .with_header("content-digest", &h.content_digest)
        .with_header(sig::ACTING_USER, "bob@bob.example")
        .with_header("signature-input", &forged_input)
        .with_header("signature", &h.signed.signature);
    expect_err(v().verify(&reg, &forged, BODY, T0, true), Kind::BadSignature);
}

#[test]
fn step4_body_that_does_not_match_the_digest_is_bad_signature() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    expect_err(v().verify(&reg, &good(&k, "n1"), br#"{"path":"secret.md"}"#, T0, true), Kind::BadSignature);
}

// ---- step 5 --------------------------------------------------------------------------------

#[test]
fn step5_timing_window() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    // Exactly at expires is fine; one second later is not.
    v().verify(&reg, &good(&k, "n1"), BODY, T0 + 60, true).unwrap();
    expect_err(v().verify(&reg, &good(&k, "n2"), BODY, T0 + 61, true), Kind::Expired);
    // Created up to 30 s in the future is tolerated; 31 s is not.
    let fut = request(&k, BRO, PATH, BODY, Some("bob@bob.example"), T0 + 30, "n3");
    v().verify(&reg, &fut, BODY, T0, true).unwrap();
    let fut = request(&k, BRO, PATH, BODY, Some("bob@bob.example"), T0 + 31, "n4");
    expect_err(v().verify(&reg, &fut, BODY, T0, true), Kind::Expired);
}

#[test]
fn step5_boot_time_rule_rejects_signatures_older_than_this_process() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let verifier = Verifier::new(T0 + 100);
    // created = T0, boot = T0 + 100 -> created < boot: expired even though the clock is fine.
    // (expires = T0 + 60 would also fail here, so move `now` back in time to isolate the rule.)
    let e = expect_err(verifier.verify(&reg, &good(&k, "n1"), BODY, T0 + 10, true), Kind::Expired);
    assert!(e.message.contains("start"), "{}", e.message);
    // SR5 #3: no slack. One second before boot is refused, created at boot is accepted.
    let verifier = Verifier::new(T0 + 1);
    expect_err(verifier.verify(&reg, &good(&k, "n2"), BODY, T0 + 30, true), Kind::Expired);
    let verifier = Verifier::new(T0);
    verifier.verify(&reg, &good(&k, "n3"), BODY, T0 + 30, true).unwrap();
}

#[test]
fn bad_signature_is_reported_before_expired() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let mut m = good(&k, "n1");
    m.path = "/changed".into();
    expect_err(v().verify(&reg, &m, BODY, T0 + 1000, true), Kind::BadSignature);
}

// ---- step 6 --------------------------------------------------------------------------------

#[test]
fn step6_same_nonce_twice_is_replayed() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let verifier = v();
    let m = good(&k, "same");
    verifier.verify(&reg, &m, BODY, T0, true).unwrap();
    let e = expect_err(verifier.verify(&reg, &m, BODY, T0 + 1, true), Kind::Replayed);
    assert_eq!(e.peer.as_deref(), Some(BRO));
    // A different nonce is fine.
    verifier.verify(&reg, &good(&k, "other"), BODY, T0 + 1, true).unwrap();
}

#[test]
fn expired_is_reported_before_replayed() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let verifier = v();
    let m = good(&k, "n1");
    verifier.verify(&reg, &m, BODY, T0, true).unwrap();
    expect_err(verifier.verify(&reg, &m, BODY, T0 + 70, true), Kind::Expired);
}

#[test]
fn per_peer_cap_is_rate_limited_and_total_cap_fails_closed_with_overloaded() {
    let a = id(1);
    let b = id(2);
    let mut reg = registry_with(BRO, &a, true);
    reg.add_pending("sis.example", &b.public_b64(), None, &[], T0 - 500).unwrap();
    reg.approve("sis.example", "admin", T0 - 400).unwrap();
    let verifier = Verifier::with_cache(BOOT, ReplayCache::with_caps(3, 5));
    for i in 0..3 {
        verifier.verify(&reg, &good(&a, &format!("a{i}")), BODY, T0, true).unwrap();
    }
    let e = expect_err(verifier.verify(&reg, &good(&a, "a3"), BODY, T0, true), Kind::RateLimited);
    assert!(e.retry_after().is_some());
    // The other peer still has room until the total (5) is reached.
    let sis = |n: &str| request(&b, "sis.example", PATH, BODY, Some("x1@sis.example"), T0, n);
    verifier.verify(&reg, &sis("b0"), BODY, T0, true).unwrap();
    verifier.verify(&reg, &sis("b1"), BODY, T0, true).unwrap();
    let e = expect_err(verifier.verify(&reg, &sis("b2"), BODY, T0, true), Kind::Overloaded);
    assert_eq!(e.status(), 503);
    // The refused request was not stored: after the entries age out there is room again.
    assert_eq!(verifier.replay_cache().len(T0), 5);
    let later = request(&a, BRO, PATH, BODY, Some("bob@bob.example"), T0 + 100, "a9");
    verifier.verify(&reg, &later, BODY, T0 + 100, true).unwrap();
    assert_eq!(verifier.replay_cache().len(T0 + 100), 1);
}

#[test]
fn replay_entries_live_until_expires_plus_30() {
    let cache = ReplayCache::new();
    cache.check_and_insert("p", "p:0123456789abcdef", "n", 1000, 1000).unwrap();
    assert!(cache.check_and_insert("p", "p:0123456789abcdef", "n", 1000, 1030).is_err());
    // After expires + 30 the entry is gone (the timing check already refuses such a request).
    cache.check_and_insert("p", "p:0123456789abcdef", "n", 1000, 1031).unwrap();
}

// ---- step 7 --------------------------------------------------------------------------------

#[test]
fn step7_foreign_acting_user_host_after_a_valid_signature_is_forbidden() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let m = request(&k, BRO, PATH, BODY, Some("sam@me.example"), T0, "n1");
    let e = expect_err(v().verify(&reg, &m, BODY, T0, true), Kind::Forbidden);
    assert_eq!(reason(&e), "acting_user_foreign_host");
    assert_eq!(e.peer.as_deref(), Some(BRO));
    // A suffix trick does not pass either.
    let m = request(&k, BRO, PATH, BODY, Some("sam@evil.bob.example"), T0, "n2");
    assert_eq!(reason(&expect_err(v().verify(&reg, &m, BODY, T0, true), Kind::Forbidden)), "acting_user_foreign_host");
}

#[test]
fn step7_runs_after_replay_so_a_resent_foreign_request_is_replayed() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    let verifier = v();
    let m = request(&k, BRO, PATH, BODY, Some("sam@me.example"), T0, "n1");
    expect_err(verifier.verify(&reg, &m, BODY, T0, true), Kind::Forbidden);
    expect_err(verifier.verify(&reg, &m, BODY, T0, true), Kind::Replayed);
}

#[test]
fn step7_malformed_acting_user_is_refused() {
    let k = id(1);
    let reg = registry_with(BRO, &k, true);
    for (i, bad) in ["bob", "@bob.example", "BRO@bob.example", "a@bob.example"].iter().enumerate() {
        let m = request(&k, BRO, PATH, BODY, Some(bad), T0, &format!("m{i}"));
        let e = expect_err(v().verify(&reg, &m, BODY, T0, true), Kind::BadRequest);
        assert_eq!(reason(&e), "acting_user_malformed", "{bad}");
    }
}

// ---- verify_with_key (handshake / established) --------------------------------------------

#[test]
fn verify_with_key_checks_host_kid_signature_and_replay() {
    let k = id(1);
    let verifier = v();
    let m = request(&k, BRO, "/v1/peer/handshake", b"{}", None, T0, "h1");
    let key = k.verifying_key();
    let out = verifier.verify_with_key(BRO, &key, &m, b"{}", T0, false).unwrap();
    assert_eq!(out.peer, BRO);
    expect_err(verifier.verify_with_key(BRO, &key, &m, b"{}", T0, false), Kind::Replayed);
    // Wrong expected host.
    let m2 = request(&k, BRO, "/v1/peer/handshake", b"{}", None, T0, "h2");
    expect_err(verifier.verify_with_key("other.example", &key, &m2, b"{}", T0, false), Kind::Forbidden);
    // Expected key differs from the signer's.
    let m3 = request(&k, BRO, "/v1/peer/handshake", b"{}", None, T0, "h3");
    expect_err(verifier.verify_with_key(BRO, &id(2).verifying_key(), &m3, b"{}", T0, false), Kind::KeyMismatch);
    // Body swapped.
    let m4 = request(&k, BRO, "/v1/peer/handshake", b"{}", None, T0, "h4");
    expect_err(verifier.verify_with_key(BRO, &key, &m4, b"{\"x\":1}", T0, false), Kind::BadSignature);
}
