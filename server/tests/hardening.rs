mod common;

use std::{collections::HashSet, fs};

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use common::{open, read_raw, seed, setup, token, ALICE};
use vault::config::{ct_eq, sha256_hex};
use vault::error::Kind;
use tower::ServiceExt;

#[test]
fn constant_time_compare_is_correct() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
    assert!(!ct_eq(b"", b"x"));
}

#[test]
fn concurrent_appends_all_land() {
    let dir = setup("hard_concurrent_append");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    const THREADS: usize = 8;
    const PER_THREAD: usize = 10;

    std::thread::scope(|s| {
        for t in 0..THREADS {
            let store = &store;
            s.spawn(move || {
                for i in 0..PER_THREAD {
                    store
                        .write(alice, "projects/log.md", &format!("t{t}-{i}\n"), true, None)
                        .unwrap();
                }
            });
        }
    });

    let text = read_raw(&dir, "projects/log.md");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), THREADS * PER_THREAD, "lost appends");
    let unique: HashSet<&str> = lines.iter().copied().collect();
    assert_eq!(unique.len(), THREADS * PER_THREAD, "duplicated or torn appends");
}

#[test]
fn concurrent_edits_with_same_checksum_have_exactly_one_winner() {
    let dir = setup("hard_concurrent_edit");
    seed(&dir, "projects/race.md", "base text");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let start = store.read(alice, "projects/race.md").unwrap().checksum;

    let results: Vec<Result<_, _>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..12)
            .map(|i| {
                let store = &store;
                let start = start.clone();
                s.spawn(move || {
                    store.edit(alice, "projects/race.md", "base", &format!("won-{i}"), Some(&start))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let wins = results.iter().filter(|r| r.is_ok()).count();
    let conflicts = results
        .iter()
        .filter(|r| matches!(r, Err(e) if e.kind == Kind::Conflict))
        .count();
    assert_eq!(wins, 1, "exactly one edit may win");
    assert_eq!(conflicts, 11, "all others must see a conflict, not silently overwrite");
    let text = read_raw(&dir, "projects/race.md");
    assert!(text.starts_with("won-"), "{text}");
}

#[test]
fn non_utf8_note_gives_typed_error_everywhere() {
    let dir = setup("hard_non_utf8");
    fs::create_dir_all(dir.join("notes/projects")).unwrap();
    fs::write(dir.join("notes/projects/bin.md"), [0xff, 0xfe, 0x00, b'a']).unwrap();
    seed(&dir, "projects/ok.md", "plain text");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");

    let e = store.read(alice, "projects/bin.md").unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert!(e.message.contains("UTF-8"), "{e}");

    let e = store.edit(alice, "projects/bin.md", "a", "b", None).unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert!(e.message.contains("UTF-8"), "{e}");

    // Search skips the binary note instead of failing the whole call.
    let r = store.search(alice, "plain", None).unwrap();
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].path, "projects/ok.md");

    // Over HTTP it is a 400 with a typed error, not a 500.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let app = vault::http::app(&dir).unwrap();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/read")
                    .header(header::AUTHORIZATION, format!("Bearer {ALICE}"))
                    .body(Body::from(r#"{"path":"projects/bin.md"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    });
}

#[test]
fn broken_or_missing_config_denies_everything_and_recovers() {
    let dir = setup("hard_config_reload");
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let app = vault::http::app(&dir).unwrap();
        let call = |app: axum::Router| async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/whoami")
                    .header(header::AUTHORIZATION, format!("Bearer {ALICE}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        };
        assert_eq!(call(app.clone()).await, StatusCode::OK);

        let good = fs::read_to_string(dir.join("vault.toml")).unwrap();

        // Broken TOML: fail closed (security review finding 1), never the last good config.
        fs::write(dir.join("vault.toml"), "this is = = not toml [[").unwrap();
        assert_eq!(call(app.clone()).await, StatusCode::UNAUTHORIZED);

        // Config file removed: deny-all too.
        fs::remove_file(dir.join("vault.toml")).unwrap();
        assert_eq!(call(app.clone()).await, StatusCode::UNAUTHORIZED);

        // Recovery: a valid file works again.
        fs::write(dir.join("vault.toml"), &good).unwrap();
        assert_eq!(call(app.clone()).await, StatusCode::OK);

        // A valid config without alice revokes her token at once.
        let other = sha256_hex(b"someone-else");
        fs::write(
            dir.join("vault.toml"),
            format!(
                "[[users]]\nname = \"zed\"\n[[tokens]]\nlabel = \"z\"\nuser = \"zed\"\nsha256 = \"{other}\"\ngrants = []\n"
            ),
        )
        .unwrap();
        assert_eq!(call(app.clone()).await, StatusCode::UNAUTHORIZED);
    });
}
