//! F10a: pure RRF merge, cursor and `sources[]` assembly. No I/O.

use serde_json::{json, Value};
use vault::peer::fanout::*;

fn hits(source: &str, paths: &[&str]) -> Vec<Hit> {
    paths.iter().map(|p| Hit { path: p.to_string(), item: json!({"path": p, "source": source}) }).collect()
}

fn paths(v: &[Value]) -> Vec<String> {
    v.iter().map(|x| format!("{}:{}", x["source"].as_str().unwrap(), x["path"].as_str().unwrap())).collect()
}

fn local(p: &[&str], next: Option<&str>) -> SourceResult {
    SourceResult::ok("local", hits("local", p), next.map(String::from))
}

fn bob(p: &[&str], next: Option<&str>) -> SourceResult {
    SourceResult::ok("bob@h", hits("bob@h", p), next.map(String::from)).with_mount("@bob/")
}

#[test]
fn known_ranks_give_a_known_fused_order() {
    // rank 1: local a, bob x (tie, source order: bob@h < local); rank 2: local b, bob y; ...
    let page = merge(&Cursor::start(), 10, &[local(&["a", "b", "c"], None), bob(&["x", "y"], None)]).unwrap();
    assert_eq!(paths(&page.results), ["bob@h:x", "local:a", "bob@h:y", "local:b", "local:c"]);
    // Scores are 1/(60+rank).
    assert!((page.results[0]["rrf"].as_f64().unwrap() - 1.0 / 61.0).abs() < 1e-12);
    assert!((page.results[4]["rrf"].as_f64().unwrap() - 1.0 / 63.0).abs() < 1e-12);
    assert!(!page.partial && page.next_cursor.is_none());
    assert_eq!(page.sources.len(), 2);
    assert_eq!(page.sources[0].count, 3);
}

#[test]
fn the_order_of_the_answers_does_not_change_the_result() {
    let a = merge(&Cursor::start(), 10, &[local(&["a", "b"], None), bob(&["x", "y"], None)]).unwrap();
    let b = merge(&Cursor::start(), 10, &[bob(&["x", "y"], None), local(&["a", "b"], None)]).unwrap();
    assert_eq!(paths(&a.results), paths(&b.results));
    // Ties inside one rank also break on path when sources are equal-ranked copies.
    let c = merge(&Cursor::start(), 10, &[SourceResult::ok("s", hits("s", &["q"]), None), SourceResult::ok("s", hits("s", &["p"]), None)]).unwrap();
    assert_eq!(paths(&c.results), ["s:p", "s:q"]);
}

#[test]
fn offset_window_and_next_cursor() {
    let l: Vec<String> = (0..10).map(|i| format!("l{i}")).collect();
    let l: Vec<&str> = l.iter().map(String::as_str).collect();
    let all = merge(&Cursor::start(), 100, &[local(&l, None)]).unwrap();
    assert_eq!(all.results.len(), 10);
    let p1 = merge(&Cursor::start(), 4, &[local(&l[..4], Some("L4"))]).unwrap();
    assert_eq!(paths(&p1.results), ["local:l0", "local:l1", "local:l2", "local:l3"]);
    let cur = decode_cursor(p1.next_cursor.as_deref().unwrap()).unwrap();
    assert_eq!(cur.offset, 4);
    assert_eq!(cur.state("local").unwrap().c.as_deref(), Some("L4"));
    // Page 2: the sources were asked for offset+limit = 8 hits; the window is [4, 8).
    assert_eq!(per_source_want(cur.offset, 4), 8);
    let p2 = merge(&cur, 4, &[local(&l[..8], Some("L8"))]).unwrap();
    assert_eq!(paths(&p2.results), ["local:l4", "local:l5", "local:l6", "local:l7"]);
    let cur = decode_cursor(p2.next_cursor.as_deref().unwrap()).unwrap();
    let p3 = merge(&cur, 4, &[local(&l, None)]).unwrap();
    assert_eq!(paths(&p3.results), ["local:l8", "local:l9"]);
    assert!(p3.next_cursor.is_none(), "nothing left, nothing failed");
}

#[test]
fn a_failed_source_keeps_its_cursor_and_is_reported() {
    // Page 1 with both sources ok, bob has more.
    let p1 = merge(&Cursor::start(), 2, &[local(&["a", "b"], None), bob(&["x", "y"], Some("B2"))]).unwrap();
    let cur = decode_cursor(p1.next_cursor.as_deref().unwrap()).unwrap();
    assert_eq!(cur.state("bob@h").unwrap().c.as_deref(), Some("B2"));
    assert!(cur.state("local").unwrap().done);
    // Page 2: bob is down.
    let down = SourceResult::failed("bob@h", SourceStatus::PeerUnreachable, Some("timeout")).with_mount("@bob/");
    let p2 = merge(&cur, 2, &[local(&["a", "b", "c"], None), down]).unwrap();
    assert!(p2.partial);
    let row = p2.sources.iter().find(|s| s.source == "bob@h").unwrap();
    assert_eq!(row.status, SourceStatus::PeerUnreachable);
    assert_eq!(row.cause.as_deref(), Some("timeout"));
    assert_eq!(row.count, 0);
    let j = row.to_json();
    assert_eq!(j["status"], "peer_unreachable");
    assert_eq!(j["mount"], "@bob/");
    assert_eq!(j["cause"], "timeout");
    // The cursor for page 3 still holds bob's old state, so the retry resumes where it was,
    // and a next page exists although local ran dry.
    let next = decode_cursor(p2.next_cursor.as_deref().expect("retry cursor")).unwrap();
    assert_eq!(next.state("bob@h"), cur.state("bob@h"));
    // A source that failed on the first page has no state: it retries from the start.
    let first = merge(&Cursor::start(), 5, &[local(&["a"], None), SourceResult::failed("bob@h", SourceStatus::Forbidden, None)]).unwrap();
    let c = decode_cursor(first.next_cursor.as_deref().unwrap()).unwrap();
    assert!(c.state("bob@h").is_none());
    assert_eq!(first.to_json()["sources"][1]["status"], "forbidden");
    assert_eq!(first.to_json()["partial"], true);
}

#[test]
fn all_sources_failing_gives_no_results_but_a_cursor() {
    let p = merge(&Cursor::start(), 5, &[SourceResult::failed("bob@h", SourceStatus::RateLimited, Some("slow down"))]).unwrap();
    assert!(p.results.is_empty() && p.partial && p.next_cursor.is_some());
}

#[test]
fn the_thousand_result_cap() {
    let many: Vec<String> = (0..1500).map(|i| format!("n{i:04}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let mut cur = Cursor::start();
    cur.offset = 950;
    let p = merge(&cur, 100, &[local(&refs, Some("more"))]).unwrap();
    assert_eq!(p.results.len(), 50, "the window stops at the cap");
    assert!(p.next_cursor.is_none(), "no page beyond 1,000 even though the source has more");
    assert_eq!(per_source_want(990, 100), MAX_MERGED);
    // A cursor claiming an offset beyond the cap is refused.
    let bad = encode_cursor(&Cursor { offset: 1001, ..Cursor::start() });
    assert!(decode_cursor(&bad).unwrap_err().message.contains("cap"));
}

#[test]
fn cursor_round_trip_and_garbage() {
    let mut c = Cursor::start();
    c.offset = 40;
    c.sources.insert("local".into(), SourceState { c: Some("x".into()), done: false });
    c.sources.insert("bob@h".into(), SourceState { c: None, done: true });
    let text = encode_cursor(&c);
    assert!(text.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'), "{text}");
    assert_eq!(decode_cursor(&text).unwrap(), c);
    for bad in ["", "!!!", "e30", "bm90LWpzb24", &"A".repeat(MAX_CURSOR_LEN + 1)] {
        let e = decode_cursor(bad).unwrap_err();
        assert!(e.message.starts_with("invalid cursor"), "{bad}: {e:?}");
    }
}

#[test]
fn named_options_are_checked() {
    assert_eq!(check_limit(None).unwrap(), 20);
    assert!(check_limit(Some(0)).unwrap_err().message.contains("between 1 and 100"));
    assert!(check_limit(Some(101)).is_err());
    assert_eq!(SourceStatus::parse("rate_limited").unwrap(), SourceStatus::RateLimited);
    let e = SourceStatus::parse("down").unwrap_err();
    assert!(e.message.contains("ok, peer_unreachable, forbidden, rate_limited, invalid"), "{e:?}");
    assert_eq!(merge(&Cursor::start(), 0, &[]).unwrap_err().kind, vault::error::Kind::BadRequest);
}
