mod common;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use common::{open, seed, setup, token, ALICE};
use serde_json::{json, Value};
use vault::error::Kind;
use vault::note::{wikilinks, WikiLink};
use tower::ServiceExt;

fn link_json(v: &impl serde::Serialize) -> Value {
    serde_json::to_value(v).unwrap()
}

#[test]
fn wikilink_forms_are_extracted() {
    let links = wikilinks("see [[Alpha]], [[beta|B]], [[gamma#Intro]], [[ ]], [[a\nb]], ![[delta]] [[open [[epsilon]]");
    let got: Vec<WikiLink> = links;
    assert_eq!(got.len(), 5, "{got:?}");
    assert_eq!(got[0], WikiLink { target: "Alpha".into(), alias: None, heading: None });
    assert_eq!(got[1], WikiLink { target: "beta".into(), alias: Some("B".into()), heading: None });
    assert_eq!(got[2], WikiLink { target: "gamma".into(), alias: None, heading: Some("Intro".into()) });
    assert_eq!(got[3].target, "delta");
    assert_eq!(got[4].target, "epsilon");
}

#[test]
fn read_resolves_links_and_marks_unresolved() {
    let dir = setup("links_read");
    seed(&dir, "projects/a.md", "links [[b]] [[nowhere]] [[b#Part|bee]]");
    seed(&dir, "projects/b.md", "I am b");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");

    let r = store.read(alice, "projects/a.md").unwrap();
    assert_eq!(r.links.len(), 3);
    assert_eq!(r.links[0].status, "resolved");
    assert_eq!(r.links[0].path.as_deref(), Some("projects/b.md"));
    assert_eq!(r.links[1].status, "unresolved");
    assert!(r.links[1].candidates.is_empty());
    assert_eq!(r.links[2].status, "resolved");
    assert_eq!(r.links[2].heading.as_deref(), Some("Part"));
    assert_eq!(r.links[2].alias.as_deref(), Some("bee"));
}

#[test]
fn link_to_note_outside_grant_is_unresolved_and_does_not_leak() {
    // Same link, once with the hidden note present and once with it absent.
    let with = setup("links_leak_with");
    seed(&with, "projects/a.md", "see [[secret-note]]");
    seed(&with, "secret/secret-note.md", "top secret");
    let (store, cfg) = open(&with);
    let with_links = link_json(&store.read(token(&cfg, "alice-rw"), "projects/a.md").unwrap().links);

    let without = setup("links_leak_without");
    seed(&without, "projects/a.md", "see [[secret-note]]");
    let (store, cfg) = open(&without);
    let without_links = link_json(&store.read(token(&cfg, "alice-rw"), "projects/a.md").unwrap().links);

    assert_eq!(with_links, without_links, "existence of a hidden note must not change the answer");
    assert_eq!(with_links[0]["status"], "unresolved");
    assert_eq!(with_links[0]["candidates"], json!([]));

    // And backlinks from the hidden side do not leak either.
    let (store, cfg) = open(&with);
    let alice = token(&cfg, "alice-rw");
    assert_eq!(store.read(alice, "secret/secret-note.md").unwrap_err().kind, Kind::Forbidden);
}

#[test]
fn ambiguous_names_list_only_readable_candidates() {
    let dir = setup("links_ambiguous");
    seed(&dir, "projects/x/one.md", "x");
    seed(&dir, "projects/y/one.md", "y");
    seed(&dir, "secret/one.md", "hidden twin");
    seed(&dir, "projects/ref.md", "[[one]]");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");

    let r = store.read(alice, "projects/ref.md").unwrap();
    assert_eq!(r.links[0].status, "ambiguous");
    assert_eq!(r.links[0].path, None);
    assert_eq!(r.links[0].candidates, vec!["projects/x/one.md", "projects/y/one.md"]);
}

#[test]
fn title_and_path_forms_resolve_case_insensitively() {
    let dir = setup("links_title");
    seed(&dir, "projects/z.md", "---\ntitle: Zeta Plan\n---\nbody");
    seed(&dir, "projects/deep/n.md", "n");
    seed(&dir, "projects/ref.md", "[[zeta plan]] [[PROJECTS/DEEP/N]] [[N.md]]");
    let (store, cfg) = open(&dir);
    let r = store.read(token(&cfg, "alice-rw"), "projects/ref.md").unwrap();
    assert_eq!(r.links[0].path.as_deref(), Some("projects/z.md"));
    assert_eq!(r.links[1].path.as_deref(), Some("projects/deep/n.md"));
    assert_eq!(r.links[2].path.as_deref(), Some("projects/deep/n.md"));
}

#[test]
fn backlinks_list_only_readable_linking_notes() {
    let dir = setup("links_backlinks");
    seed(&dir, "projects/b.md", "target note");
    seed(&dir, "projects/a.md", "points at [[b]]");
    seed(&dir, "projects/c.md", "also [[b|bee]] and [[b]]");
    seed(&dir, "projects/none.md", "no links here");
    seed(&dir, "secret/s.md", "hidden [[b]]");
    seed(&dir, "shared/t.md", "bob side [[b]]");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let bob = token(&cfg, "bob-ro");

    let bl = store.backlinks(alice, "projects/b").unwrap();
    let paths: Vec<&str> = bl.backlinks.iter().map(|b| b.path.as_str()).collect();
    assert_eq!(paths, vec!["projects/a.md", "projects/c.md"], "{paths:?}");
    assert!(bl.backlinks.iter().all(|b| !b.ambiguous));

    assert!(store.backlinks(alice, "projects/none.md").unwrap().backlinks.is_empty());
    // Bob cannot read the target, so he gets forbidden, not a list.
    assert_eq!(store.backlinks(bob, "projects/b.md").unwrap_err().kind, Kind::Forbidden);
    // Alice cannot read the shared note either.
    assert_eq!(store.backlinks(alice, "shared/t.md").unwrap_err().kind, Kind::Forbidden);
}

#[tokio::test]
async fn backlinks_over_http() {
    let dir = setup("links_http");
    seed(&dir, "projects/b.md", "target");
    seed(&dir, "projects/a.md", "[[b]]");
    let app = vault::http::app(&dir).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/backlinks")
                .header(header::AUTHORIZATION, format!("Bearer {ALICE}"))
                .body(Body::from(r#"{"identifier":"projects/b"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["backlinks"][0]["path"], "projects/a.md");
}
