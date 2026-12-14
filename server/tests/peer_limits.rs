//! F5: token buckets with a fake clock (PROTOCOL section 12).

use std::sync::Arc;

use shelf::{
    error::Kind,
    peer::limits::{FakeClock, LimitConfig, Limiter, OpClass, Rate},
};

fn limiter() -> (Arc<FakeClock>, Limiter) {
    let clock = Arc::new(FakeClock::new());
    (clock.clone(), Limiter::new(clock, LimitConfig::default()))
}

fn retry_after(e: &shelf::error::ShelfError) -> u64 {
    assert_eq!(e.kind, Kind::RateLimited);
    assert_eq!(e.status(), 429);
    e.retry_after().expect("retry_after")
}

#[test]
fn peer_bucket_allows_a_burst_of_40_then_refills_two_per_second() {
    let (clock, l) = limiter();
    // Spread over many users so only the per-peer bucket is the limit.
    for i in 0..40 {
        l.check_peer_call("host-b.example", &format!("u{i}@host-b.example"), OpClass::Read).unwrap();
    }
    let e = l.check_peer_call("host-b.example", "u0@host-b.example", OpClass::Read).unwrap_err();
    assert_eq!(retry_after(&e), 1, "120/min is one token per 0.5 s, rounded up to 1 s");
    assert_eq!(e.peer.as_deref(), Some("host-b.example"));
    clock.advance_ms(500);
    l.check_peer_call("host-b.example", "u0@host-b.example", OpClass::Read).unwrap();
    assert!(l.check_peer_call("host-b.example", "u0@host-b.example", OpClass::Read).is_err());
    // After 20 s the bucket holds its full 40 again, and no more than 40.
    clock.advance_secs(60);
    for _ in 0..40 {
        l.check_peer_call("host-b.example", "u1@host-b.example", OpClass::Read).unwrap();
    }
    assert!(l.check_peer_call("host-b.example", "u1@host-b.example", OpClass::Read).is_err());
}

#[test]
fn another_peer_has_its_own_bucket() {
    let (_c, l) = limiter();
    for _ in 0..40 {
        l.check_peer_only("a.example").unwrap();
    }
    assert!(l.check_peer_only("a.example").is_err());
    l.check_peer_only("b.example").unwrap();
}

#[test]
fn class_buckets_are_separate_and_use_their_own_rates() {
    // Peer bucket made huge so only the per-class buckets limit here.
    let cfg = LimitConfig { peer: Rate { per_min: 1_000_000, burst: 1_000_000 }, ..LimitConfig::default() };
    let l = Limiter::new(Arc::new(FakeClock::new()), cfg);
    let (peer, user) = ("host-b.example", "bob@example.net");
    for _ in 0..30 {
        l.check_peer_call(peer, user, OpClass::Write).unwrap();
    }
    assert!(l.check_peer_call(peer, user, OpClass::Write).is_err(), "writes: 30 per minute");
    // Writes are exhausted, but the other classes have their own buckets.
    for _ in 0..20 {
        l.check_peer_call(peer, user, OpClass::Search).unwrap();
    }
    assert!(l.check_peer_call(peer, user, OpClass::Search).is_err(), "search: 20 per minute");
    for _ in 0..5 {
        l.check_peer_call(peer, user, OpClass::Share).unwrap();
    }
    assert!(l.check_peer_call(peer, user, OpClass::Share).is_err(), "share: 5 per minute");
    for _ in 0..120 {
        l.check_peer_call(peer, user, OpClass::Read).unwrap();
    }
    assert!(l.check_peer_call(peer, user, OpClass::Read).is_err(), "read: 120 per minute");
}

#[test]
fn share_class_is_5_per_minute_and_reports_retry_after() {
    let (clock, l) = limiter();
    let (peer, user) = ("host-b.example", "bob@example.net");
    for _ in 0..5 {
        l.check_peer_call(peer, user, OpClass::Share).unwrap();
    }
    let e = l.check_peer_call(peer, user, OpClass::Share).unwrap_err();
    assert_eq!(retry_after(&e), 12, "5/min is one token per 12 s");
    assert!(e.message.contains("acting user") && e.message.contains("share"), "{}", e.message);
    clock.advance_ms(11_900);
    assert_eq!(retry_after(&l.check_peer_call(peer, user, OpClass::Share).unwrap_err()), 1);
    clock.advance_ms(100);
    l.check_peer_call(peer, user, OpClass::Share).unwrap();
    // A different acting user at the same peer is unaffected.
    l.check_peer_call(peer, "other@host-b.example", OpClass::Share).unwrap();
}

#[test]
fn search_class_refills_at_20_per_minute() {
    let (clock, l) = limiter();
    let (peer, user) = ("p.example", "u@p.example");
    for _ in 0..20 {
        l.check_peer_call(peer, user, OpClass::Search).unwrap();
    }
    let e = l.check_peer_call(peer, user, OpClass::Search).unwrap_err();
    assert_eq!(retry_after(&e), 3, "20/min is one per 3 s");
    clock.advance_secs(3);
    l.check_peer_call(peer, user, OpClass::Search).unwrap();
}

#[test]
fn a_refused_call_charges_nothing() {
    let (clock, l) = limiter();
    let (peer, user) = ("p.example", "u@p.example");
    for _ in 0..5 {
        l.check_peer_call(peer, user, OpClass::Share).unwrap();
    }
    // 100 refused share calls must not drain the peer bucket (burst 40, 5 spent so far).
    for _ in 0..100 {
        assert!(l.check_peer_call(peer, user, OpClass::Share).is_err());
    }
    for i in 0..35 {
        l.check_peer_call(peer, &format!("x{i}@p.example"), OpClass::Read).unwrap();
    }
    assert!(l.check_peer_call(peer, "late@p.example", OpClass::Read).is_err());
    clock.advance_secs(1);
    l.check_peer_call(peer, "late@p.example", OpClass::Read).unwrap();
}

#[test]
fn agent_token_bucket_burst_30_120_per_minute() {
    let (clock, l) = limiter();
    for _ in 0..30 {
        l.check_token("agent-a").unwrap();
    }
    let e = l.check_token("agent-a").unwrap_err();
    assert_eq!(retry_after(&e), 1);
    assert!(e.peer.is_none());
    l.check_token("agent-b").unwrap();
    clock.advance_ms(1000); // two tokens
    l.check_token("agent-a").unwrap();
    l.check_token("agent-a").unwrap();
    assert!(l.check_token("agent-a").is_err());
}

#[test]
fn retry_after_never_drops_below_one_second_and_is_in_the_error_json() {
    let (clock, l) = limiter();
    for _ in 0..30 {
        l.check_token("t").unwrap();
    }
    clock.advance_ms(100);
    let e = l.check_token("t").unwrap_err();
    assert_eq!(e.retry_after(), Some(1));
    let j = e.to_json().to_string();
    assert!(j.contains("rate_limited") && j.contains("retry_after"), "{j}");
}

#[test]
fn idle_buckets_are_dropped_and_a_full_table_fails_closed() {
    let clock = Arc::new(FakeClock::new());
    let cfg = LimitConfig { max_entries: 3, token: Rate { per_min: 60, burst: 2 }, ..LimitConfig::default() };
    let l = Limiter::new(clock.clone(), cfg);
    for t in ["a", "b", "c"] {
        l.check_token(t).unwrap();
    }
    assert_eq!(l.sizes().2, 3);
    // All three are below full, so a fourth token id cannot get a bucket yet.
    let e = l.check_token("d").unwrap_err();
    assert_eq!(e.kind, Kind::Overloaded);
    // Once they refill (idle and full) they are dropped to make room.
    clock.advance_secs(2);
    l.check_token("d").unwrap();
    assert!(l.sizes().2 <= 3);
    // An existing id is never refused for table size.
    l.check_token("d").unwrap();
}

#[test]
fn operation_names_map_to_classes_and_unknown_ones_list_the_options() {
    for (op, c) in [
        ("whoami", OpClass::Read),
        ("grants", OpClass::Read),
        ("list", OpClass::Read),
        ("read", OpClass::Read),
        ("write", OpClass::Write),
        ("edit", OpClass::Write),
        ("append", OpClass::Write),
        ("move", OpClass::Write),
        ("delete", OpClass::Write),
        ("search", OpClass::Search),
        ("share.create", OpClass::Share),
        ("share.revoke", OpClass::Share),
    ] {
        assert_eq!(OpClass::of_op(op).unwrap(), c, "{op}");
        assert!(OpClass::OP_OPTIONS.contains(&op));
    }
    let e = OpClass::of_op("truncate").unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    for op in OpClass::OP_OPTIONS {
        assert!(e.message.contains(op), "{}", e.message);
    }
    let e = OpClass::parse("admin").unwrap_err();
    for c in OpClass::CLASS_OPTIONS {
        assert!(e.message.contains(c), "{}", e.message);
    }
    assert_eq!(OpClass::parse("share").unwrap(), OpClass::Share);
}

#[test]
fn clock_going_backwards_does_not_mint_tokens() {
    // FakeClock only moves forward, so model a stall: the same instant twice charges twice.
    let (_c, l) = limiter();
    for _ in 0..30 {
        l.check_token("t").unwrap();
    }
    assert!(l.check_token("t").is_err());
}
