//! F13: share links and the viewer across mounts (PROTOCOL 8, 16.1, 16.6).
//!
//! Two in-process servers on 127.0.0.1:0: the GRANTEE (local users with passwords, agent tokens,
//! a mount `@bob`) and the OWNER (`bob`, files and peer grants). Temp dirs only, no outward
//! network. Each test builds its own world, because share operations are rate limited per
//! (peer, acting user).

mod common;

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{http::StatusCode, Router};
use common::{cookie_header, login, send, Resp, PW};
use serde_json::{json, Value};
use shelf::{
    config::{hash_token, Access},
    error::Kind,
    peer::{client::PeerClient, identity::Identity, mounts, ops::PeerGrants, registry::Registry, viewer::ShareExpiry},
    share, util,
};

static N: AtomicU32 = AtomicU32::new(0);
const GRANTEE_HOST: &str = "alice-host.example";
const SAM: &str = "sam@alice-host.example";
const KIM: &str = "kim@alice-host.example";
const T_SAM: &str = "sam-viewer-token-0123456789";
const T_KIM: &str = "kim-viewer-token-0123456789";

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shelf-viewer-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

fn seed(dir: &PathBuf, rel: &str, text: &str) {
    let f = dir.join("notes").join(rel);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, text).unwrap();
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    host
}

const NOTE_A: &str = "---\ntitle: Alpha plan\n---\n# A\nowner-note-body <script>alert(1)</script>\n";

struct World {
    owner_dir: PathBuf,
    owner: Router,
    bro_host: String,
    grantee_dir: PathBuf,
    grantee: Router,
    dead_host: String,
}

async fn world(label: &str) -> World {
    let grantee_dir = tmp(&format!("{label}-grantee"));
    seed(&grantee_dir, "local/mine.md", "# Mine\n");
    let gid = Identity::load_or_create(&grantee_dir).unwrap().public_b64();

    let owner_dir = tmp(&format!("{label}-owner"));
    seed(&owner_dir, "projects/demo/a.md", NOTE_A);
    seed(&owner_dir, "projects/demo/b.md", "# B\nsibling-body\n");
    seed(&owner_dir, "projects/demo/sub/c.md", "# C\nsub-body\n");
    seed(&owner_dir, "projects/other/x.md", "# X\nungranted-body\n");
    fs::write(owner_dir.join("shelf.toml"), "[peer]\nallow_http_loopback = true\n").unwrap();
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(GRANTEE_HOST, &gid, None, &[], now - 100).unwrap();
    reg.approve(GRANTEE_HOST, "test", now - 90).unwrap();
    reg.save(&owner_dir).unwrap();
    let mut g = PeerGrants::load(&owner_dir).unwrap();
    g.add(SAM, "projects/demo", Access::ReadWrite, "root", now, None).unwrap();
    g.add(KIM, "projects/demo", Access::Read, "root", now, None).unwrap();
    g.save(&owner_dir).unwrap();
    let owner = shelf::http::app(&owner_dir).unwrap();
    let bro_host = serve(owner.clone()).await;

    // A port nothing listens on (the dead mount).
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_host = l.local_addr().unwrap().to_string();
    drop(l);

    let h = shelf::auth::hash_password(PW).unwrap();
    fs::write(
        grantee_dir.join("shelf.toml"),
        format!(
            r#"trust_proxy = ["127.0.0.1"]

[peer]
allow_http_loopback = true
host = "{GRANTEE_HOST}"

[[users]]
name = "sam"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "kim"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "tim"
password_hash = "{h}"
grants = [{{ folder = "local", access = "readwrite" }}]

[[tokens]]
label = "sam-rw"
user = "sam"
sha256 = "{a}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "kim-rw"
user = "kim"
sha256 = "{b}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
            a = hash_token(T_SAM),
            b = hash_token(T_KIM),
        ),
    )
    .unwrap();
    let mut reg = Registry::default();
    reg.add_pending(&bro_host, &Identity::from_seed([7; 32]).public_b64(), Some("bob"), &[], now - 100).unwrap();
    reg.approve(&bro_host, "test", now - 90).unwrap();
    reg.add_pending(&dead_host, &Identity::from_seed([8; 32]).public_b64(), Some("dead"), &[], now - 100).unwrap();
    reg.approve(&dead_host, "test", now - 90).unwrap();
    reg.add_pending("gone.example", &Identity::from_seed([9; 32]).public_b64(), Some("gone"), &[], now - 100).unwrap();
    reg.approve("gone.example", "test", now - 90).unwrap();
    reg.revoke("gone.example").unwrap();
    reg.save(&grantee_dir).unwrap();
    let grantee = shelf::http::app(&grantee_dir).unwrap();
    World { owner_dir, owner, bro_host, grantee_dir, grantee, dead_host }
}

fn ip() -> String {
    format!("10.9.{}.{}", N.fetch_add(1, Ordering::SeqCst) % 250, 7)
}

async fn session(w: &World, user: &str) -> String {
    login(&w.grantee, user, PW, &ip()).await
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Resp {
    match cookie {
        Some(c) => send(app, "GET", uri, &[cookie_header(c)], "").await,
        None => send(app, "GET", uri, &[], "").await,
    }
}

async fn api(app: &Router, token: &str, op: &str, body: Value) -> (StatusCode, Value) {
    let r = send(app, "POST", &format!("/api/{op}"), &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())], &body.to_string()).await;
    let v = serde_json::from_str(&r.body).unwrap_or(Value::Null);
    (r.status, v)
}

/// `/view/...?share=...` of a share URL, for the owner's router.
fn local_part(url: &str, host: &str) -> String {
    url.strip_prefix(&format!("http://{host}")).unwrap_or_else(|| panic!("{url} is not on {host}")).to_string()
}

fn peer_audit(dir: &PathBuf) -> Vec<Value> {
    fs::read_to_string(dir.join("peer-audit.log")).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

// ---- the viewer ------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_logged_in_human_sees_a_remote_note_fetched_as_the_acting_user() {
    let w = world("view").await;
    let sam = session(&w, "sam").await;

    let r = get(&w.grantee, "/view/@bob/projects/demo/a.md", Some(&sam)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("owner-note-body"), "{}", r.body);
    assert!(r.body.contains("Alpha plan"), "frontmatter title is used: {}", r.body);
    assert!(r.body.contains("Remote content from") && r.body.contains(&w.bro_host), "{}", r.body);
    // The remote text is untrusted: raw HTML is escaped, the CSP is the viewer's own.
    assert!(!r.body.contains("<script>alert"), "{}", r.body);
    assert!(r.header("content-security-policy").contains("script-src 'none'"));
    assert!(r.body.contains("href=\"/view/@bob/projects/demo/a.md?raw=1\""), "{}", r.body);

    // ?raw=1 is the stored text, as text/plain.
    let raw = get(&w.grantee, "/view/@bob/projects/demo/a.md?raw=1", Some(&sam)).await;
    assert_eq!(raw.status, StatusCode::OK);
    assert!(raw.header("content-type").starts_with("text/plain"), "{}", raw.header("content-type"));
    assert_eq!(raw.body, NOTE_A);

    // Folders, with and without the trailing slash, and the mount root (the granted folders).
    for uri in ["/view/@bob/projects/demo/", "/view/@bob/projects/demo"] {
        let l = get(&w.grantee, uri, Some(&sam)).await;
        assert_eq!(l.status, StatusCode::OK, "{uri}: {}", l.body);
        assert!(l.body.contains("href=\"/view/@bob/projects/demo/a.md\""), "{}", l.body);
        assert!(l.body.contains("href=\"/view/@bob/projects/demo/sub/\""), "{}", l.body);
        assert!(!l.body.contains("projects/other"), "{}", l.body);
    }
    let sub = get(&w.grantee, "/view/@bob/projects/demo/sub", Some(&sam)).await;
    assert!(sub.body.contains("href=\"/view/@bob/projects/demo/sub/c.md\""), "{}", sub.body);
    let root = get(&w.grantee, "/view/@bob/", Some(&sam)).await;
    assert_eq!(root.status, StatusCode::OK, "{}", root.body);
    assert!(root.body.contains("href=\"/view/@bob/projects/demo/\""), "{}", root.body);
    assert!(!root.body.contains("other"), "{}", root.body);

    // The owner saw the call as the acting user, with a grant.
    let log = peer_audit(&w.owner_dir);
    let hit = log.iter().find(|l| l["op"] == "read" && l["path"] == "projects/demo/a.md").expect("owner audited the read");
    assert_eq!(hit["actor"], SAM);
    assert_eq!(hit["result"], "ok");
    assert!(hit["grant_id"].is_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_without_a_grant_gets_the_same_page_as_a_missing_note() {
    let w = world("nogrant").await;
    let sam = session(&w, "sam").await;
    let tim = session(&w, "tim").await;

    // On the owner but outside the grant / missing on the owner / alias that does not exist.
    let denied = get(&w.grantee, "/view/@bob/projects/other/x.md", Some(&sam)).await;
    let missing = get(&w.grantee, "/view/@bob/projects/demo/nope.md", Some(&sam)).await;
    let unknown = get(&w.grantee, "/view/@nobody/projects/demo/a.md", Some(&sam)).await;
    for r in [&denied, &missing, &unknown] {
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    }
    assert_eq!(denied.body, missing.body);
    assert_eq!(denied.body, unknown.body);
    assert!(!denied.body.contains("ungranted-body"));
    // A folder outside the grant looks the same too.
    let folder = get(&w.grantee, "/view/@bob/projects/other/", Some(&sam)).await;
    assert_eq!((folder.status, &folder.body), (StatusCode::NOT_FOUND, &denied.body));

    // A local user whose own grants do not reach the mount: the same page, and no peer is asked.
    let before = mounts::forwarded_calls(&w.grantee_dir);
    let tim_page = get(&w.grantee, "/view/@bob/projects/demo/a.md", Some(&tim)).await;
    assert_eq!(tim_page.status, StatusCode::NOT_FOUND);
    assert_eq!(tim_page.body, denied.body);
    assert!(!tim_page.body.contains("owner-note-body"));
    let tim_root = get(&w.grantee, "/view/@bob/", Some(&tim)).await;
    assert_eq!((tim_root.status, &tim_root.body), (StatusCode::NOT_FOUND, &denied.body));
    assert_eq!(mounts::forwarded_calls(&w.grantee_dir), before, "refused before any network call");

    // Anonymous visitors go to the login page; a share secret never opens a mount here.
    let anon = get(&w.grantee, "/view/@bob/projects/demo/a.md", None).await;
    assert_eq!(anon.status, StatusCode::SEE_OTHER);
    assert!(!anon.body.contains("owner-note-body"));
    let fake = get(&w.grantee, "/view/@bob/projects/demo/a.md?share=shl_not-a-real-secret", None).await;
    assert_eq!(fake.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_and_unreachable_mounts_render_a_status_page_not_a_blank() {
    let w = world("status").await;
    let sam = session(&w, "sam").await;
    let dead = get(&w.grantee, "/view/@dead/projects/demo/a.md", Some(&sam)).await;
    assert_eq!(dead.status, StatusCode::BAD_GATEWAY, "{}", dead.body);
    assert!(dead.body.contains("peer_unreachable") && dead.body.contains("refused"), "{}", dead.body);
    let gone = get(&w.grantee, "/view/@gone/x.md", Some(&sam)).await;
    assert_eq!(gone.status, StatusCode::FORBIDDEN, "{}", gone.body);
    assert!(gone.body.contains("peer_revoked"), "{}", gone.body);
    let _ = w.dead_host;
}

// ---- share links -----------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn share_create_on_a_mount_returns_the_owners_url_and_the_link_reads_exactly_its_target() {
    let w = world("share").await;
    let before = mounts::forwarded_calls(&w.grantee_dir);
    let (s, v) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(mounts::forwarded_calls(&w.grantee_dir), before + 1);
    let url = v["url"].as_str().unwrap().to_string();
    // The URL host is the OWNER's, not the grantee's.
    assert!(url.starts_with(&format!("http://{}/view/projects/demo/a.md?share=shl_", w.bro_host)), "{url}");
    assert!(!url.contains(GRANTEE_HOST));
    assert_eq!(v["target"], "@bob/projects/demo/a.md");
    assert_eq!(v["remote_target"], "projects/demo/a.md");
    assert_eq!(v["kind"], "note");
    assert_eq!(v["never_expires"], false);
    assert_eq!(v["created_by"], SAM);
    assert!(v["expires_at"].is_string() && v["id"].as_str().unwrap().starts_with("shl_"));
    // The grantee keeps nothing about the link.
    assert!(!w.grantee_dir.join("shares.toml").exists());

    // The link, opened on the owner without any login: exactly its target, read only.
    let rel = local_part(&url, &w.bro_host);
    let page = get(&w.owner, &rel, None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("owner-note-body") && page.body.contains("Shared view (read only)"), "{}", page.body);
    let secret = rel.split("share=").nth(1).unwrap().to_string();
    let raw = get(&w.owner, &format!("/view/projects/demo/a.md?raw=1&share={secret}"), None).await;
    assert_eq!(raw.status, StatusCode::OK);
    assert_eq!(raw.body, NOTE_A);
    for other in ["/view/projects/demo/b.md", "/view/projects/demo/sub/c.md", "/view/projects/other/x.md", "/view/projects/demo/", "/view/"] {
        let r = get(&w.owner, &format!("{other}?share={secret}"), None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{other}: {}", r.body);
        assert!(!r.body.contains("sibling-body") && !r.body.contains("ungranted-body") && !r.body.contains("sub-body"));
    }
    // A share has no search, and the grantee does not know the secret at all.
    let s = get(&w.owner, &format!("/search?q=owner&share={secret}"), None).await;
    assert_eq!(s.status, StatusCode::SEE_OTHER);
    let g = get(&w.grantee, &format!("/view/projects/demo/a.md?share={secret}"), None).await;
    assert_eq!(g.status, StatusCode::NOT_FOUND);

    // A folder link covers the folder and nothing else.
    let (s, f) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/sub" })).await;
    assert_eq!(s, StatusCode::OK, "{f}");
    assert_eq!(f["kind"], "folder");
    let frel = local_part(f["url"].as_str().unwrap(), &w.bro_host);
    let inside = get(&w.owner, &frel.replace("/view/projects/demo/sub", "/view/projects/demo/sub/c.md"), None).await;
    assert_eq!(inside.status, StatusCode::OK, "{}", inside.body);
    let fsecret = frel.split("share=").nth(1).unwrap();
    let outside = get(&w.owner, &format!("/view/projects/demo/a.md?share={fsecret}"), None).await;
    assert_eq!(outside.status, StatusCode::NOT_FOUND);

    // The creator revokes through the mount; the link is dead at once.
    let (s, rv) = api(&w.grantee, T_SAM, "share_revoke", json!({ "id": v["id"], "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, StatusCode::OK, "{rv}");
    assert_eq!(rv["revoked"], true);
    let dead = get(&w.owner, &rel, None).await;
    assert_eq!(dead.status, StatusCode::NOT_FOUND);
    // The audit trail names the acting user for each call.
    let log = peer_audit(&w.owner_dir);
    assert!(log.iter().any(|l| l["op"] == "share.create" && l["actor"] == SAM && l["result"] == "ok"), "{log:?}");
    assert!(log.iter().any(|l| l["op"] == "share.revoke" && l["actor"] == SAM && l["result"] == "ok"), "{log:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn share_expiry_is_a_list_of_named_options_and_never_is_allowed() {
    let w = world("expiry").await;
    let before = mounts::forwarded_calls(&w.grantee_dir);
    // Anything outside 1, 14, 90 days is refused with the list, before a call leaves.
    for bad in [0u64, 7, 30, 365] {
        let (s, v) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/a.md", "expires_in_days": bad })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
        let msg = v["message"].as_str().or_else(|| v["error"]["message"].as_str()).unwrap_or("");
        assert!(msg.contains("valid options: 1, 14 (default), 90"), "{msg}");
    }
    let (s, v) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/a.md", "expires_in_days": 3, "never": true })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(mounts::forwarded_calls(&w.grantee_dir), before, "refused before any network call");

    // never, 1 day and the default (14 days) all work; the owner's records show the real lifetime.
    let (s, never) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/a.md", "never": true })).await;
    assert_eq!(s, StatusCode::OK, "{never}");
    assert_eq!(never["never_expires"], true);
    assert!(never["expires_at"].is_null());
    let (s, one) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/b.md", "expires_in_days": 1 })).await;
    assert_eq!(s, StatusCode::OK, "{one}");
    let (s, dflt) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/demo/sub/c.md" })).await;
    assert_eq!(s, StatusCode::OK, "{dflt}");
    let recs = share::load(&w.owner_dir).unwrap();
    let find = |v: &Value| recs.iter().find(|r| Some(r.id.as_str()) == v["id"].as_str()).unwrap().clone();
    let (rn, r1, r14) = (find(&never), find(&one), find(&dflt));
    assert!(rn.never_expires);
    assert_eq!(r1.expires_at - r1.created_at, 86_400);
    assert_eq!(r14.expires_at - r14.created_at, 14 * 86_400);
    assert_eq!(r14.created_by, SAM);
    // The never-expiring link still opens.
    let rel = local_part(never["url"].as_str().unwrap(), &w.bro_host);
    assert_eq!(get(&w.owner, &rel, None).await.status, StatusCode::OK);

    // The owner's own check: named options on the wire, and the access level is a list too.
    let me = Identity::load_or_create(&w.grantee_dir).unwrap();
    let client = PeerClient::new(me, GRANTEE_HOST, true);
    let e = client.call(&w.bro_host, "share.create", SAM, &json!({ "path": "projects/demo/a.md", "expires": "7d" })).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert!(e.message.contains("valid options: 1d, 14d (default), 90d, never"), "{}", e.message);
    let e = client.call(&w.bro_host, "share.create", SAM, &json!({ "path": "projects/demo/a.md", "access": "readwrite" })).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert!(e.message.contains("valid options: read"), "{}", e.message);
}

#[test]
fn share_expiry_options_parse_and_reject_the_rest_with_the_list() {
    assert_eq!(ShareExpiry::OPTIONS, ["1d", "14d", "90d", "never"]);
    assert_eq!(ShareExpiry::parse("14d").unwrap(), ShareExpiry::DEFAULT);
    assert_eq!(ShareExpiry::parse("never").unwrap(), ShareExpiry::Never);
    for bad in ["", "7d", "14", "forever", "NEVER", "1 day"] {
        let e = ShareExpiry::parse(bad).unwrap_err();
        assert!(e.message.contains("1d, 14d (default), 90d, never"), "{bad}: {}", e.message);
    }
    assert_eq!(ShareExpiry::from_agent_args(None, None).unwrap(), ShareExpiry::DEFAULT);
    assert_eq!(ShareExpiry::from_agent_args(Some(90), Some(false)).unwrap().name(), "90d");
    assert!(ShareExpiry::from_agent_args(Some(2), None).is_err());
    assert!(ShareExpiry::from_agent_args(Some(14), Some(true)).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_grantee_cannot_create_a_link_and_an_ungranted_path_is_not_found() {
    let w = world("readonly").await;
    let (s, v) = api(&w.grantee, T_KIM, "share_create", json!({ "path": "@bob/projects/demo/a.md" })).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "forbidden", "{v}");
    assert_eq!(v["error"]["details"]["required"], "readwrite", "{v}");
    assert!(share::load(&w.owner_dir).unwrap().is_empty(), "no link was made");
    // Outside every grant the owner answers not_found (no existence leak).
    let (s, v) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob/projects/other/x.md" })).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // The root of a mount is never shared.
    let (s, _) = api(&w.grantee, T_SAM, "share_create", json!({ "path": "@bob" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(share::load(&w.owner_dir).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_dies_with_the_grant_and_with_the_peer() {
    let w = world("dies").await;
    let make = |path: &'static str| {
        let app = w.grantee.clone();
        async move {
            let (s, v) = api(&app, T_SAM, "share_create", json!({ "path": path })).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            v["url"].as_str().unwrap().to_string()
        }
    };
    let url1 = make("@bob/projects/demo/a.md").await;
    let rel1 = local_part(&url1, &w.bro_host);
    assert_eq!(get(&w.owner, &rel1, None).await.status, StatusCode::OK);

    // The owner revokes the grant: the link is dead on its next use, no cache.
    let now = util::now_secs();
    let mut g = PeerGrants::load(&w.owner_dir).unwrap();
    let ids: Vec<String> = g.grants.iter().filter(|x| x.grantee == SAM).map(|x| x.id.clone()).collect();
    for id in &ids {
        g.revoke(id, now).unwrap();
    }
    g.save(&w.owner_dir).unwrap();
    assert_eq!(get(&w.owner, &rel1, None).await.status, StatusCode::NOT_FOUND);

    // A new grant does not resurrect the old link's reach... a fresh link works again.
    let mut g = PeerGrants::load(&w.owner_dir).unwrap();
    g.add(SAM, "projects/demo", Access::ReadWrite, "root", now, None).unwrap();
    g.save(&w.owner_dir).unwrap();
    let url2 = make("@bob/projects/demo/b.md").await;
    let rel2 = local_part(&url2, &w.bro_host);
    assert_eq!(get(&w.owner, &rel2, None).await.status, StatusCode::OK);

    // The owner revokes the peer: every link made through it is dead.
    let mut reg = Registry::load(&w.owner_dir).unwrap();
    reg.revoke(GRANTEE_HOST).unwrap();
    reg.save(&w.owner_dir).unwrap();
    assert_eq!(get(&w.owner, &rel2, None).await.status, StatusCode::NOT_FOUND);
}
