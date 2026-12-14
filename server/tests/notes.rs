mod common;

use std::fs;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use common::{open, read_raw, seed, setup, token, ALICE};
use shelf::error::Kind;
use tower::ServiceExt;

fn trash_files(dir: &std::path::Path) -> Vec<String> {
    let t = dir.join(".trash");
    if !t.exists() {
        return vec![];
    }
    fs::read_dir(t)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn delete_goes_to_trash_and_is_invisible_everywhere() {
    let dir = setup("notes_trash");
    seed(&dir, "projects/d.md", "gone soon needle");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");

    store.delete(alice, "projects/d.md").unwrap();

    assert_eq!(store.read(alice, "projects/d.md").unwrap_err().kind, Kind::NotFound);
    let names: Vec<String> = store
        .list(alice, "projects")
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(!names.contains(&"d.md".to_string()));
    assert!(store.search(alice, "needle", None).unwrap().hits.is_empty());

    // The content is kept in the trash, outside the notes root.
    let trashed = trash_files(&dir);
    assert_eq!(trashed.len(), 1, "{trashed:?}");
    assert!(trashed[0].ends_with("-d.md"), "{trashed:?}");
    assert_eq!(fs::read_to_string(dir.join(".trash").join(&trashed[0])).unwrap(), "gone soon needle");

    // Trash is not reachable by any path (dot names are rejected, and it is outside notes/).
    for p in [".trash/x.md", ".trash/d.md", "../.trash/x.md"] {
        let e = store.read(alice, p).unwrap_err();
        assert_eq!(e.kind, Kind::BadRequest, "{p}: {e}");
    }
    assert!(store.list(alice, "../.trash").is_err());
}

#[test]
fn move_keeps_content_and_enforces_both_grants() {
    let dir = setup("notes_move");
    seed(&dir, "projects/a.md", "alpha body\n");
    seed(&dir, "projects/taken.md", "old taken\n");
    seed(&dir, "shared/s.md", "shared\n");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let bob = token(&cfg, "bob-ro");

    let m = store.move_note(alice, "projects/a.md", "projects/b", false).unwrap();
    assert_eq!(m.to, "projects/b.md");
    assert!(!m.overwritten);
    assert_eq!(read_raw(&dir, "projects/b.md"), "alpha body\n");
    assert!(!dir.join("notes/projects/a.md").exists());

    // Destination outside alice's grant: forbidden, source untouched.
    let e = store.move_note(alice, "projects/b.md", "shared/b.md", false).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden, "{e}");
    assert_eq!(read_raw(&dir, "projects/b.md"), "alpha body\n");

    // Source outside alice's grant: forbidden.
    let e = store.move_note(alice, "shared/s.md", "projects/s.md", false).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden, "{e}");

    // Read-only token cannot move.
    let e = store.move_note(bob, "shared/s.md", "shared/t.md", false).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden, "{e}");
    assert!(dir.join("notes/shared/s.md").exists());

    // Existing destination: refused without overwrite.
    let e = store.move_note(alice, "projects/b.md", "projects/taken.md", false).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict, "{e}");
    assert_eq!(read_raw(&dir, "projects/taken.md"), "old taken\n");
    assert_eq!(read_raw(&dir, "projects/b.md"), "alpha body\n");

    // With overwrite, the replaced note goes to trash.
    let m = store.move_note(alice, "projects/b.md", "projects/taken.md", true).unwrap();
    assert!(m.overwritten);
    assert_eq!(read_raw(&dir, "projects/taken.md"), "alpha body\n");
    let trashed = trash_files(&dir);
    assert_eq!(trashed.len(), 1, "{trashed:?}");
    assert_eq!(fs::read_to_string(dir.join(".trash").join(&trashed[0])).unwrap(), "old taken\n");

    // Same source and destination is a bad request.
    let e = store.move_note(alice, "projects/taken.md", "projects/taken", false).unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
}

#[test]
fn frontmatter_is_parsed_but_content_is_stored_exactly() {
    let dir = setup("notes_frontmatter");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");

    let original = "---\ntitle: \"Plan Q1\"\ntags: work\n---\n# Heading\n\n  keep   spacing\r\n";
    store.write(alice, "projects/fm.md", original, false, None).unwrap();
    assert_eq!(read_raw(&dir, "projects/fm.md"), original, "write must not rewrite");

    let r = store.read(alice, "projects/fm.md").unwrap();
    assert_eq!(r.content, original);
    assert_eq!(r.frontmatter.get("title").map(String::as_str), Some("Plan Q1"));
    assert_eq!(r.frontmatter.get("tags").map(String::as_str), Some("work"));
    assert_eq!(r.body, "# Heading\n\n  keep   spacing\r\n");

    // No frontmatter: body is the whole content, fields empty.
    store.write(alice, "projects/plain.md", "just text", false, None).unwrap();
    let r = store.read(alice, "projects/plain.md").unwrap();
    assert!(r.frontmatter.is_empty());
    assert_eq!(r.body, "just text");

    // Unclosed frontmatter is not parsed.
    store.write(alice, "projects/open.md", "---\ntitle: x\nno end", false, None).unwrap();
    let r = store.read(alice, "projects/open.md").unwrap();
    assert!(r.frontmatter.is_empty());
    assert_eq!(r.body, "---\ntitle: x\nno end");
}

#[tokio::test]
async fn move_and_delete_over_http() {
    let dir = setup("notes_http_move");
    seed(&dir, "projects/h.md", "http body");
    let app = shelf::http::app(&dir).unwrap();
    let call = |op: &'static str, body: &'static str| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/{op}"))
                    .header(header::AUTHORIZATION, format!("Bearer {ALICE}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(call("move", r#"{"path":"projects/h","to":"projects/h2"}"#).await, StatusCode::OK);
    assert_eq!(call("move", r#"{"path":"projects/h2","destination":"projects/h2"}"#).await, StatusCode::BAD_REQUEST);
    assert_eq!(call("move", r#"{"path":"projects/h2"}"#).await, StatusCode::BAD_REQUEST);
    assert_eq!(call("delete", r#"{"path":"projects/h2"}"#).await, StatusCode::OK);
    assert_eq!(call("delete", r#"{"path":"projects/h2"}"#).await, StatusCode::NOT_FOUND);
}
