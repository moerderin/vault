//! `max_note_kb` (hard per-note size limit) and the `skipped` report of `search`.
mod common;

use axum::http::StatusCode;
use common::*;
use shelf::{config::Config, error::Kind, store::Limits};
use std::fs;

fn with_cfg(name: &str, extra: &str) -> std::path::PathBuf {
    let dir = web_setup(name);
    let t = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    fs::write(dir.join("shelf.toml"), format!("{extra}\n{t}")).unwrap();
    dir
}

#[test]
fn max_note_kb_has_a_default_a_named_range_and_survives_save() {
    assert_eq!(Config::default().max_note_kb, 2048);
    assert_eq!(Config::parse("").unwrap().max_note_kb, 2048);
    assert_eq!(Config::parse("max_note_kb = 64\n").unwrap().max_note_kb, 64);
    assert_eq!(Config::parse("max_note_kb = 1\n").unwrap().max_note_kb, 1);
    assert_eq!(Config::parse("max_note_kb = 2048\n").unwrap().max_note_kb, 2048);
    for bad in ["max_note_kb = 0\n", "max_note_kb = 2049\n", "max_note_kb = 4096\n"] {
        let e = Config::parse(bad).unwrap_err();
        assert_eq!(e.kind, Kind::Internal);
        assert!(e.message.contains("max_note_kb must be between 1 and 2048"), "{bad}: {}", e.message);
    }
    assert!(Config::parse("max_note_kb = -1\n").is_err());
    assert!(Config::parse("max_note_kb = \"big\"\n").is_err());
    // Round trip through `save` keeps a non-default value and leaves the default out.
    let dir = test_root().join("note_limit_save");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut c = Config::parse("max_note_kb = 100\n").unwrap();
    c.save(&dir.join("shelf.toml")).unwrap();
    assert_eq!(Config::load(&dir.join("shelf.toml")).unwrap().max_note_kb, 100);
    c.max_note_kb = 2048;
    c.save(&dir.join("shelf.toml")).unwrap();
    assert!(!fs::read_to_string(dir.join("shelf.toml")).unwrap().contains("max_note_kb"));
}

#[test]
fn a_lower_limit_refuses_big_writes_and_reads_with_the_limit_in_the_message() {
    let dir = with_cfg("note_limit_store", "max_note_kb = 4\n");
    let (store, cfg) = open(&dir);
    store.set_limits(Limits::from_config(&cfg));
    let alice = token(&cfg, "alice-rw");
    store.write(alice, "projects/ok.md", &"a".repeat(4096), false, None).unwrap();
    let e = store.write(alice, "projects/big.md", &"a".repeat(4097), false, None).unwrap_err();
    assert_eq!(e.kind, Kind::TooLarge);
    assert!(e.message.contains("larger than 4 KiB"), "{}", e.message);
    // A note made outside Shelf, over the limit: read refuses, append refuses.
    seed(&dir, "projects/outside.md", &"b".repeat(5000));
    assert_eq!(store.read(alice, "projects/outside.md").unwrap_err().kind, Kind::TooLarge);
    assert_eq!(store.write(alice, "projects/outside.md", "x", true, None).unwrap_err().kind, Kind::TooLarge);
    // The default limit message still says MiB.
    store.set_limits(Limits::default());
    seed(&dir, "projects/huge.md", &"c".repeat(2 * 1024 * 1024 + 1));
    let e = store.read(alice, "projects/huge.md").unwrap_err();
    assert!(e.message.contains("larger than 2 MiB"), "{}", e.message);
}

#[test]
fn search_reports_the_notes_it_skipped() {
    let dir = with_cfg("note_limit_search", "max_note_kb = 4\n");
    seed(&dir, "projects/small.md", "needle here\n");
    seed(&dir, "projects/long.md", &format!("needle\n{}", "x".repeat(6000)));
    let mut bin = b"needle ".to_vec();
    bin.extend_from_slice(&[0xff, 0xfe, 0x00]);
    fs::write(dir.join("notes/projects/binary.md"), bin).unwrap();
    let (store, cfg) = open(&dir);
    store.set_limits(Limits::from_config(&cfg));
    let alice = token(&cfg, "alice-rw");
    let r = store.search(alice, "needle", None).unwrap();
    assert!(r.hits.iter().any(|h| h.path == "projects/small.md"));
    assert!(!r.hits.iter().any(|h| h.path == "projects/long.md"));
    assert_eq!(r.skipped_count, 2);
    let mut got: Vec<_> = r.skipped.iter().map(|s| (s.path.as_str(), s.reason)).collect();
    got.sort();
    assert_eq!(got, vec![("projects/binary.md", "not_utf8"), ("projects/long.md", "too_large")]);

    // Notes the caller cannot read are never named, even when they are too large.
    seed(&dir, "secret/huge.md", &"y".repeat(9000));
    let r = store.search(alice, "needle", None).unwrap();
    assert!(r.skipped.iter().all(|s| s.path.starts_with("projects/")), "{:?}", r.skipped);

    // Nothing skipped: the fields are absent from the JSON.
    let bob = token(&cfg, "bob-ro");
    let v = serde_json::to_value(store.search(bob, "bee", None).unwrap()).unwrap();
    assert!(v.get("skipped").is_none() && v.get("skipped_count").is_none(), "{v}");
}

#[test]
fn the_count_is_exact_and_the_list_is_capped() {
    let dir = with_cfg("note_limit_cap", "max_note_kb = 1\n");
    for i in 0..30 {
        seed(&dir, &format!("projects/big{i:02}.md"), &"z".repeat(2000));
    }
    let (store, cfg) = open(&dir);
    store.set_limits(Limits::from_config(&cfg));
    let r = store.search(token(&cfg, "alice-rw"), "z", None).unwrap();
    assert_eq!(r.skipped_count, 30);
    assert_eq!(r.skipped.len(), shelf::store::MAX_SKIPPED_LISTED);
}

#[tokio::test]
async fn api_mcp_and_viewer_show_the_skipped_notes() {
    let dir = with_cfg("note_limit_surfaces", "max_note_kb = 4\n");
    seed(&dir, "projects/small.md", "needle\n");
    seed(&dir, "projects/long.md", &format!("needle\n{}", "x".repeat(6000)));
    let app = shelf::http::app(&dir).unwrap();
    let auth = ("authorization", format!("Bearer {ALICE}"));

    let r = send(&app, "POST", "/api/search", &[auth.clone()], r#"{"q":"needle"}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["skipped_count"], 1);
    assert_eq!(v["skipped"][0]["path"], "projects/long.md");
    assert_eq!(v["skipped"][0]["reason"], "too_large");

    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"needle"}}}"#;
    let r = send(&app, "POST", "/mcp", &[auth.clone(), ("content-type", "application/json".into())], call).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("skipped_count") && r.body.contains("projects/long.md"), "{}", r.body);
    let tools = send(&app, "POST", "/mcp", &[auth, ("content-type", "application/json".into())], r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).await;
    assert!(tools.body.contains("skipped_count"), "the search tool description names the field");

    let sess = login(&app, "alice", PW, "10.40.0.1").await;
    let page = send(&app, "GET", "/search?q=needle", &[cookie_header(&sess)], "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("1 note(s) were not searched") && page.body.contains("projects/long.md"), "{}", page.body);
}

#[test]
fn a_config_change_applies_to_the_running_limit() {
    // The server reloads shelf.toml on change and hands the new limits to the store.
    let dir = with_cfg("note_limit_live", "max_note_kb = 2\n");
    let (app, state) = shelf::http::app_with_state(&dir, std::sync::Arc::new(shelf::peer::limits::SystemClock)).unwrap();
    drop(app);
    assert_eq!(state.store.limits().max_note_bytes, 2048);
    let t = fs::read_to_string(dir.join("shelf.toml")).unwrap().replace("max_note_kb = 2", "max_note_kb = 8");
    fs::write(dir.join("shelf.toml"), t).unwrap();
    state.config();
    assert_eq!(state.store.limits().max_note_bytes, 8192);
}
