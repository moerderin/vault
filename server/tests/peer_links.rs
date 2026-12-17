//! F12: cross-server wikilinks `[[alias:note]]` resolved at read time (PROTOCOL 14).
//!
//! Two in-process servers on 127.0.0.1:0: the OWNER (real router, notes on disk, a peer grant for
//! `sam@alice-host.example`) and the GRANTEE (real router, agent tokens, the owner as peer `bob`).
//! Temp dirs only, no outward network, never a live vault.

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{
    body::Body,
    http::{header, Request},
    Router,
};
use serde_json::{json, Value};
use vault::{
    config::{hash_token, Access},
    peer::{identity::Identity, links, mounts, ops::PeerGrants, registry::Registry},
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
pub const GRANTEE_HOST: &str = "alice-host.example";
pub const SAM: &str = "sam@alice-host.example";
const T_SCOPED: &str = "scoped-token-read-infinity-0123456789";
const T_RW: &str = "rw-token-infinity-0123456789";
const T_ALL: &str = "root-read-token-0123456789";

#[allow(dead_code)]
struct Pair {
    owner_dir: PathBuf,
    owner_host: String,
    grantee_dir: PathBuf,
    grantee: Router,
}

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-mounts-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    host
}

/// `grant_access`: what the owner grants `sam@alice-host.example` on `projects/demo/`.
async fn pair(label: &str, grant_access: Access) -> Pair {
    let owner_dir = tmp(&format!("{label}-owner"));
    let grantee_dir = tmp(&format!("{label}-grantee"));
    for (p, text) in [
        ("projects/demo/a.md", "# A\nthe needle is here\n"),
        ("projects/demo/plan.md", "# Plan\n"),
        ("projects/other/c.md", "# C\nneedle in a folder nobody granted\n"),
    ] {
        let f = owner_dir.join("notes").join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, text).unwrap();
    }
    fs::write(owner_dir.join("vault.toml"), "[peer]\nallow_http_loopback = true\n").unwrap();
    // The owner knows the grantee's server (by the key its data dir will load) and grants a folder.
    let now = util::now_secs();
    let grantee_id = Identity::load_or_create(&grantee_dir).unwrap();
    let mut reg = Registry::default();
    reg.add_pending(GRANTEE_HOST, &grantee_id.public_b64(), None, &[], now - 100).unwrap();
    reg.approve(GRANTEE_HOST, "test", now - 90).unwrap();
    reg.save(&owner_dir).unwrap();
    let mut g = PeerGrants::load(&owner_dir).unwrap();
    g.add(SAM, "projects/demo", grant_access, "root", now, None).unwrap();
    g.save(&owner_dir).unwrap();
    let owner_host = serve(vault::http::app(&owner_dir).unwrap()).await;

    // The grantee: user sam, three agent tokens, the owner as active peer `bob`.
    fs::write(
        grantee_dir.join("vault.toml"),
        format!(
            r#"[peer]
allow_http_loopback = true
host = "{GRANTEE_HOST}"

[[users]]
name = "sam"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "scoped"
user = "sam"
sha256 = "{a}"
grants = [{{ folder = "@bob/projects/demo", access = "read" }}]

[[tokens]]
label = "rw"
user = "sam"
sha256 = "{b}"
grants = [{{ folder = "@bob/projects/demo", access = "readwrite" }}]

[[tokens]]
label = "all"
user = "sam"
sha256 = "{c}"
grants = [{{ folder = "", access = "read" }}]
"#,
            a = hash_token(T_SCOPED),
            b = hash_token(T_RW),
            c = hash_token(T_ALL),
        ),
    )
    .unwrap();
    let mut reg = Registry::default();
    reg.add_pending(&owner_host, &Identity::from_seed([7; 32]).public_b64(), Some("bob"), &[], now - 100).unwrap();
    reg.approve(&owner_host, "test", now - 90).unwrap();
    // A peer nobody listens to, and one that was revoked.
    reg.add_pending("127.0.0.1:1", &Identity::from_seed([8; 32]).public_b64(), Some("dead"), &[], now - 100).unwrap();
    reg.approve("127.0.0.1:1", "test", now - 90).unwrap();
    reg.add_pending("old.example", &Identity::from_seed([9; 32]).public_b64(), Some("old"), &[], now - 100).unwrap();
    reg.approve("old.example", "test", now - 90).unwrap();
    reg.revoke("old.example").unwrap();
    reg.save(&grantee_dir).unwrap();
    let grantee = vault::http::app(&grantee_dir).unwrap();
    Pair { owner_dir, owner_host, grantee_dir, grantee }
}

async fn call(app: &Router, token: &str, op: &str, body: Value) -> (u16, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/{op}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[allow(dead_code)]
fn code(v: &Value) -> String {
    match &v["error"] {
        Value::String(s) => s.clone(),
        e => e["code"].as_str().unwrap_or("").to_string(),
    }
}


fn local_note(p: &Pair, text: &str) {
    let f = p.grantee_dir.join("notes/local/n.md");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, text).unwrap();
}

fn by_target<'a>(v: &'a Value, target: &str) -> &'a Value {
    v["peer_links"].as_array().unwrap_or_else(|| panic!("no peer_links in {v}")).iter().find(|l| l["target"] == target).unwrap_or_else(|| panic!("no {target} in {v}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_four_render_states() {
    let p = pair("states", Access::Read).await;
    local_note(
        &p,
        "see [[bob:projects/demo/plan|the plan]], [[bob:projects/demo/missing]], [[bob:projects/other/c]],\n[[dead:projects/demo/plan]] and [[old:x]]\n",
    );
    let (s, v) = call(&p.grantee, T_ALL, "read", json!({ "path": "local/n.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["content"].as_str().unwrap().contains("[[bob:projects/demo/plan|the plan]]"), "the text is stored as written");

    let ok = by_target(&v, "bob:projects/demo/plan");
    assert_eq!(ok["state"], "resolved");
    assert_eq!(ok["label"], "the plan");
    assert_eq!(ok["href"], "/view/@bob/projects/demo/plan.md");
    assert!(ok.get("text").is_none() && ok.get("content").is_none());

    // Missing inside the grant, and a note outside every grant: the owner says not_found for both.
    let missing = by_target(&v, "bob:projects/demo/missing");
    let outside = by_target(&v, "bob:projects/other/c");
    assert_eq!(missing["state"], "not_found");
    assert_eq!(outside["state"], "not_found");
    assert_eq!(missing["text"], outside["text"]);
    assert!(missing.get("href").is_none());

    let dead = by_target(&v, "dead:projects/demo/plan");
    assert_eq!(dead["state"], "peer_unreachable");
    assert_eq!(dead["cause"], "refused");
    assert!(dead["text"].as_str().unwrap().contains("unreachable"));

    // A revoked peer is shown as forbidden, same text as not_found.
    let old = by_target(&v, "old:x");
    assert_eq!(old["state"], "forbidden");
    assert_eq!(old["text"], missing["text"]);
    // Nothing was copied into the tree.
    assert!(!p.grantee_dir.join("notes/@bob").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn forbidden_by_token_scope_has_the_same_text_as_not_found_and_makes_no_call() {
    let p = pair("scope", Access::Read).await;
    // The scoped token may read only @bob/projects/demo.
    local_note(&p, "[[bob:projects/other/c]] [[bob:projects/demo/nothing-here]]\n");
    // The scoped token has no local grants, so resolve through the library with it.
    let cfg = vault::config::Config::load(&p.grantee_dir.join("vault.toml")).unwrap();
    let token = cfg.authenticate(T_SCOPED).unwrap();
    let store = vault::store::Store::open(&p.grantee_dir).unwrap();
    let before = mounts::forwarded_calls(&p.grantee_dir);
    let out = links::resolve_text(&store, &token, "[[bob:projects/other/c]]").unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].state, links::LinkState::Forbidden);
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), before, "refused before any call");
    let nf = links::resolve_text(&store, &token, "[[bob:projects/demo/nothing-here]]").unwrap();
    assert_eq!(nf[0].state, links::LinkState::NotFound);
    assert_eq!(out[0].text, nf[0].text);
    assert_eq!(out[0].text.as_deref(), Some(links::UNAVAILABLE_TEXT));
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_and_unknown_alias_links_never_call_a_peer() {
    let p = pair("plain", Access::Read).await;
    local_note(
        &p,
        "[[plain note]] [[note:with colon]] [[Bad:alias]] [[nobody:x]] [[https://example.com]]\n```\n[[bob:projects/demo/plan]]\n```\n",
    );
    let before = mounts::forwarded_calls(&p.grantee_dir);
    let (s, v) = call(&p.grantee, T_ALL, "read", json!({ "path": "local/n.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v.get("peer_links").is_none(), "{v}");
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir), before, "no peer call for local links");
}

#[tokio::test(flavor = "multi_thread")]
async fn links_are_distinct_capped_and_state_names_are_listed() {
    let p = pair("cap", Access::Read).await;
    let mut text = String::from("[[bob:projects/demo/plan]] [[bob:projects/demo/plan]]\n");
    for i in 0..30 {
        text.push_str(&format!("[[bob:projects/demo/n{i}]] "));
    }
    local_note(&p, &text);
    let before = mounts::forwarded_calls(&p.grantee_dir);
    let (_, v) = call(&p.grantee, T_ALL, "read", json!({ "path": "local/n.md" })).await;
    assert_eq!(v["peer_links"].as_array().unwrap().len(), links::MAX_PEER_LINKS);
    assert_eq!(mounts::forwarded_calls(&p.grantee_dir) - before, links::MAX_PEER_LINKS as u64);
    let e = links::LinkState::parse("broken").unwrap_err();
    assert!(e.message.contains("valid options: resolved, not_found, forbidden, peer_unreachable"), "{}", e.message);
}
