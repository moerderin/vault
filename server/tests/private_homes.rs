//! Private homes (docs/PRIVATE-HOMES.md): the folder `<user>/` is reachable only by that user,
//! whatever root grant anyone else holds. One test per family of entry points; each proves the
//! root-grant admin `sam` is refused in `nick/` and `nick` himself is allowed.
mod common;

use std::fs;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use common::{cookie_header, login, send, test_root};
use serde_json::{json, Value};
use vault::config::{hash_token, Access, Config, Grant, Private};
use tower::ServiceExt;

const SAM: &str = "sam-root-token-private-homes-0001";
const NICK: &str = "nick-own-token-private-homes-0001";
const NICK_INBOX: &str = "nick-inbox-token-private-homes-0001";
const PW: &str = "correct-horse-battery";

fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = test_root().join(format!("ph-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    let cfg = format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "sam"
role = "admin"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite", delegate = true }}]

[[users]]
name = "nick"
password_hash = "{h}"
grants = [
  {{ folder = "inbox/to-sam", access = "readwrite" }},
  {{ folder = "inbox/to-nick", access = "readwrite" }},
  {{ folder = "nick", access = "readwrite", delegate = true }},
]

[[tokens]]
label = "sam-root"
user = "sam"
sha256 = "{s}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "nick-own"
user = "nick"
sha256 = "{n}"
grants = [{{ folder = "nick", access = "readwrite" }}, {{ folder = "inbox/to-sam", access = "readwrite" }}]

[[tokens]]
label = "nick-inbox"
user = "nick"
sha256 = "{ni}"
grants = [{{ folder = "inbox/to-sam", access = "readwrite" }}, {{ folder = "inbox/to-nick", access = "readwrite" }}]
"#,
        s = hash_token(SAM),
        n = hash_token(NICK),
        ni = hash_token(NICK_INBOX),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    common::seed(&dir, "nick/secret.md", "---\ntitle: Bob Diary\n---\nneedle-nick links [[shared-note]]\n");
    common::seed(&dir, "nick/mail-archive/old.md", "archived needle-nick\n");
    common::seed(&dir, "nick/sub/deep.md", "deep needle-nick\n");
    common::seed(&dir, "sam/own.md", "sam own needle-sam\n");
    common::seed(&dir, "shared/shared-note.md", "shared body needle-shared\n");
    common::seed(&dir, "inbox/to-sam/m.md", "---\nfrom: nick\ndate: 2026-01-02\ntype: fyi\nurgent: false\n---\nhello sam\n");
    common::seed(&dir, "inbox/to-nick/n.md", "---\nfrom: sam\ndate: 2026-01-02\ntype: fyi\nurgent: false\n---\nhello nick\n");
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

async fn api(app: &Router, token: &str, op: &str, body: Value) -> (StatusCode, Value) {
    let r = send(
        app,
        "POST",
        &format!("/api/{op}"),
        &[("authorization", format!("Bearer {token}")), ("content-type", "application/json".into())],
        &body.to_string(),
    )
    .await;
    (r.status, serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

async fn rpc(app: &Router, token: &str, msg: Value) -> Value {
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(msg.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

/// (is_error, payload) of one MCP tool call.
async fn tool(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let v = rpc(app, token, json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
    let result = &v["result"];
    let text = result["content"][0]["text"].as_str().unwrap_or("{}");
    (result["isError"].as_bool().unwrap_or(true), serde_json::from_str(text).unwrap_or(Value::Null))
}

/// True when some `"path":"…"` in the JSON text starts inside nick's home.
fn names_nick_home(v: &Value) -> bool {
    let t = v.to_string().to_lowercase();
    t.contains("\"path\":\"nick/") || t.contains("\"path\":\"nick\"") || t.contains("\"nick/secret") || t.contains("archived needle") || t.contains("deep needle") || t.contains("nick diary")
}

fn entry_paths(v: &Value) -> Vec<String> {
    v["entries"].as_array().map(|a| a.iter().map(|e| e["path"].as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

fn config_text(dir: &std::path::Path) -> String {
    fs::read_to_string(dir.join("vault.toml")).unwrap()
}

#[tokio::test]
async fn api_ops_deny_sam_in_nicks_home_and_allow_nick() {
    let (dir, app) = fixture("api");
    for p in ["nick/secret.md", "Bob/secret.md", "NICK/sub/deep.md", "nick/mail-archive/old.md"] {
        let (s, v) = api(&app, SAM, "read", json!({"path": p})).await;
        assert!(s == StatusCode::FORBIDDEN || s == StatusCode::NOT_FOUND, "read {p}: {s} {v}");
        assert!(!v.to_string().contains("needle-nick"), "{v}");
    }
    // list: the home is neither listable nor shown in the root listing.
    for f in ["nick", "nick/sub", "Bob"] {
        let (s, _) = api(&app, SAM, "list", json!({"folder": f})).await;
        assert!(s.is_client_error(), "list {f}: {s}");
    }
    let (s, v) = api(&app, SAM, "list", json!({"folder": ""})).await;
    assert_eq!(s, StatusCode::OK);
    let root = entry_paths(&v);
    assert!(root.contains(&"sam".to_string()) && root.contains(&"inbox".to_string()) && root.contains(&"shared".to_string()), "{root:?}");
    assert!(!root.iter().any(|p| p.eq_ignore_ascii_case("nick")), "{root:?}");
    // search, find, backlinks.
    let (_, v) = api(&app, SAM, "search", json!({"query": "needle-nick"})).await;
    assert!(!names_nick_home(&v), "search leaked: {v}");
    assert!(!v.to_string().contains("Bob Diary"), "{v}");
    let (_, v) = api(&app, SAM, "find", json!({"glob": "**/*.md"})).await;
    assert!(!names_nick_home(&v), "find leaked: {v}");
    assert!(v.to_string().contains("sam/own.md"), "sam keeps his own home: {v}");
    let (s, _) = api(&app, SAM, "find", json!({"folder": "nick"})).await;
    assert!(s.is_client_error());
    let (s, _) = api(&app, SAM, "backlinks", json!({"path": "nick/secret.md"})).await;
    assert!(s.is_client_error());
    // A note in nick's home links to a shared note: sam's backlinks of it must not name nick's note.
    let (s, v) = api(&app, SAM, "backlinks", json!({"path": "shared/shared-note.md"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!names_nick_home(&v), "backlinks leaked: {v}");
    // Writes, edits, moves (both ends), deletes, shares.
    let before = fs::read_to_string(dir.join("notes/nick/secret.md")).unwrap();
    let attempts = [
        ("write", json!({"path": "nick/new.md", "content": "x"})),
        ("write", json!({"path": "nick/secret.md", "content": "overwritten"})),
        ("write", json!({"path": "nick/secret.md", "content": "more", "append": true})),
        ("edit", json!({"path": "nick/secret.md", "old": "needle-nick", "new": "pwned"})),
        ("move", json!({"path": "nick/secret.md", "to": "shared/stolen.md"})),
        ("move", json!({"path": "shared/shared-note.md", "to": "nick/planted.md"})),
        ("move", json!({"path": "sam/own.md", "to": "NICK/planted.md"})),
        ("delete", json!({"path": "nick/secret.md"})),
        ("share_create", json!({"path": "nick/secret.md"})),
        ("share_create", json!({"path": "nick/sub"})),
    ];
    for (op, body) in attempts {
        let (s, v) = api(&app, SAM, op, body.clone()).await;
        assert!(s.is_client_error(), "{op} {body}: {s} {v}");
    }
    assert_eq!(fs::read_to_string(dir.join("notes/nick/secret.md")).unwrap(), before);
    assert!(!dir.join("notes/nick/new.md").exists() && !dir.join("notes/nick/planted.md").exists());
    assert!(!dir.join("notes/shared/stolen.md").exists() && dir.join("notes/shared/shared-note.md").exists());

    // The home's owner (token and nothing else) is allowed everywhere in it.
    let (s, v) = api(&app, NICK, "read", json!({"path": "nick/secret.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.to_string().contains("needle-nick"));
    let (s, v) = api(&app, NICK, "list", json!({"folder": "nick"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(entry_paths(&v).contains(&"nick/secret.md".to_string()));
    let (s, v) = api(&app, NICK, "search", json!({"query": "needle-nick"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v.to_string().contains("nick/secret.md"), "{v}");
    let (s, _) = api(&app, NICK, "write", json!({"path": "nick/new.md", "content": "mine"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, NICK, "move", json!({"path": "nick/new.md", "to": "nick/sub/new.md"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, NICK, "delete", json!({"path": "nick/sub/new.md"})).await;
    assert_eq!(s, StatusCode::OK);
    // Bob cannot reach sam's home either.
    let (s, _) = api(&app, NICK, "read", json!({"path": "sam/own.md"})).await;
    assert!(s.is_client_error());
    // Everything else sam could do before still works.
    for p in ["shared/shared-note.md", "sam/own.md", "inbox/to-nick/n.md", "inbox/to-sam/m.md"] {
        let (s, v) = api(&app, SAM, "read", json!({"path": p})).await;
        assert_eq!(s, StatusCode::OK, "{p}: {v}");
    }
    let (s, _) = api(&app, SAM, "write", json!({"path": "shared/new.md", "content": "ok"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, SAM, "write", json!({"path": "sam/mail-archive/m.md", "content": "ok"})).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn mcp_tools_follow_the_same_rule() {
    let (_d, app) = fixture("mcp");
    for (name, args) in [
        ("read", json!({"path": "nick/secret.md"})),
        ("list", json!({"folder": "nick"})),
        ("backlinks", json!({"path": "nick/secret.md"})),
        ("write", json!({"path": "nick/x.md", "content": "x"})),
        ("edit", json!({"path": "nick/secret.md", "old": "needle", "new": "n"})),
        ("move", json!({"path": "nick/secret.md", "to": "shared/s.md"})),
        ("delete", json!({"path": "nick/secret.md"})),
        ("share_create", json!({"path": "nick/secret.md"})),
    ] {
        let (err, v) = tool(&app, SAM, name, args).await;
        assert!(err, "{name} must be refused: {v}");
    }
    let (err, v) = tool(&app, SAM, "search", json!({"query": "needle-nick"})).await;
    assert!(!err);
    assert!(!names_nick_home(&v), "{v}");
    let (err, v) = tool(&app, SAM, "find", json!({"glob": "**"})).await;
    assert!(!err);
    assert!(!names_nick_home(&v), "{v}");
    let (err, v) = tool(&app, NICK, "read", json!({"path": "nick/secret.md"})).await;
    assert!(!err, "{v}");
    let (err, _) = tool(&app, NICK, "share_create", json!({"path": "nick/secret.md"})).await;
    assert!(!err);
}

#[tokio::test]
async fn viewer_routes_and_share_links() {
    let (dir, app) = fixture("viewer");
    let sam = login(&app, "sam", PW, "10.0.0.1").await;
    let nick = login(&app, "nick", PW, "10.0.0.2").await;
    for uri in ["/view/nick/secret.md", "/view/nick/secret.md?raw=1", "/view/nick/", "/view/nick/sub/deep.md", "/view/Bob/secret.md"] {
        let r = send(&app, "GET", uri, &[cookie_header(&sam)], "").await;
        assert!(r.status.is_client_error(), "{uri}: {}", r.status);
        assert!(!r.body.contains("needle-nick") && !r.body.contains("Bob Diary"), "{uri} leaked");
    }
    let root = send(&app, "GET", "/view/", &[cookie_header(&sam)], "").await;
    assert_eq!(root.status, StatusCode::OK);
    assert!(!root.body.contains("href=\"/view/nick"), "root page names nick's home");
    assert!(root.body.contains("shared"));
    let search = send(&app, "GET", "/search?q=needle-nick", &[cookie_header(&sam)], "").await;
    assert!(!search.body.contains("nick/secret") && !search.body.contains("Bob Diary"), "search page leaked");
    let own = send(&app, "GET", "/view/nick/secret.md", &[cookie_header(&nick)], "").await;
    assert_eq!(own.status, StatusCode::OK);
    assert!(own.body.contains("needle-nick"));

    // Share links: nick may share his own note (anonymous reads it); sam may not.
    let (s, v) = api(&app, NICK, "share_create", json!({"path": "nick/secret.md"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = v["url"].as_str().unwrap().to_string();
    let r = send(&app, "GET", &url, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("needle-nick"));
    let (s, _) = api(&app, SAM, "share_create", json!({"path": "nick/secret.md"})).await;
    assert!(s.is_client_error());

    // A link sam made by other means (a stored record for a path inside nick's home) is dead.
    let cfg = Config::load(&dir.join("vault.toml")).unwrap();
    let rec = vault::share::ShareRecord {
        id: "shl_forged".into(),
        secret_sha256: vault::config::sha256_hex(b"shl_forged_secret"),
        target: "nick".into(),
        kind: "folder".into(),
        created_by: "sam".into(),
        created_via_token: String::new(),
        created_at: 1,
        expires_at: 0,
        never_expires: true,
        revoked_at: None,
    };
    let p = vault::share::principal(&rec, &cfg).expect("sam's root grant still intersects the target");
    let store = vault::store::Store::open(&dir).unwrap();
    assert!(store.read(&p, "nick/secret.md").is_err());
    assert!(store.list(&p, "nick").is_err());
}

#[tokio::test]
async fn admin_cannot_grant_or_issue_access_to_a_home() {
    let (dir, app) = fixture("admin");
    let before = config_text(&dir);
    for (name, args) in [
        ("admin_set_grant", json!({"name": "sam", "folder": "nick/sub", "access": "read"})),
        ("admin_set_grant", json!({"name": "nick", "folder": "sam/x", "access": "read"})),
        ("admin_new_token", json!({"name": "nick", "label": "grab", "grants": [{"folder": "nick", "access": "read"}]})),
        ("admin_new_token", json!({"name": "sam", "label": "viaother", "grants": [{"folder": "nick/sub", "access": "read"}]})),
    ] {
        let (err, v) = tool(&app, SAM, name, args.clone()).await;
        assert!(err, "{name} {args} must be refused: {v}");
    }
    assert_eq!(config_text(&dir), before, "a refused call changed the config");
    // New users with a grant inside someone's home, and a name that would capture a used folder.
    let (err, _) = tool(&app, SAM, "admin_create_users", json!({"users": [{"name": "kim", "grants": [{"folder": "nick/sub", "access": "read"}]}], "dry_run": false})).await;
    assert!(err);
    let (err, _) = tool(&app, SAM, "admin_create_users", json!({"users": [{"name": "inbox"}], "dry_run": false})).await;
    assert!(err, "a user called inbox would take the shared inbox folder as a private home");
    assert_eq!(config_text(&dir), before);

    // What stays allowed: a token for nick without his home; sam's own root token for himself;
    // a grant of nick's own home to nick.
    let (err, v) = tool(&app, SAM, "admin_new_token", json!({"name": "nick", "label": "inboxonly", "grants": [{"folder": "inbox/to-sam", "access": "readwrite"}]})).await;
    assert!(!err, "{v}");
    let (err, v) = tool(&app, SAM, "admin_new_token", json!({"name": "sam", "label": "sam-second"})).await;
    assert!(!err, "{v}");
    let (err, v) = tool(&app, SAM, "admin_set_grant", json!({"name": "nick", "folder": "nick/extra", "access": "readwrite"})).await;
    assert!(!err, "{v}");
    // The new token of sam opens sam's home but not nick's.
    let tok = tool(&app, SAM, "admin_new_token", json!({"name": "sam", "label": "sam-third"})).await.1["token"].as_str().unwrap().to_string();
    let (s, _) = api(&app, &tok, "read", json!({"path": "sam/own.md"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, &tok, "read", json!({"path": "nick/secret.md"})).await;
    assert!(s.is_client_error());
}

#[test]
fn config_load_and_save_refuse_foreign_home_grants() {
    let live_like = r#"
[[users]]
name = "sam"
role = "admin"
grants = [{ folder = "", access = "readwrite" }]
[[users]]
name = "nick"
grants = [{ folder = "inbox/to-sam", access = "readwrite" }, { folder = "inbox/to-nick", access = "readwrite" }, { folder = "nick/mail-archive", access = "readwrite" }]
[[tokens]]
label = "nick-inbox"
user = "nick"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
grants = [{ folder = "inbox/to-sam", access = "readwrite" }]
"#;
    let cfg = Config::parse(live_like).expect("the live shape must still load");
    let tmp = test_root().join("ph-cfgsave");
    fs::create_dir_all(&tmp).unwrap();
    cfg.save(&tmp.join("vault.toml")).unwrap();

    let bad_user = live_like.replace("grants = [{ folder = \"\", access = \"readwrite\" }]", "grants = [{ folder = \"\", access = \"readwrite\" }, { folder = \"nick/secret\", access = \"read\" }]");
    let e = Config::parse(&bad_user).unwrap_err();
    assert!(e.message.contains("private home of user 'nick'"), "{}", e.message);
    let bad_token = live_like.replace("grants = [{ folder = \"inbox/to-sam\", access = \"readwrite\" }]\n", "grants = [{ folder = \"sam/x\", access = \"read\" }]\n");
    let e = Config::parse(&bad_token).unwrap_err();
    assert!(e.message.contains("token 'nick-inbox'") && e.message.contains("'sam'"), "{}", e.message);
    // Case-insensitive home names.
    let e = Config::parse(&live_like.replace("nick/mail-archive", "Alice/mail-archive")).unwrap_err();
    assert!(e.message.contains("private home"), "{}", e.message);
    // A mutation that slips past the checks is still caught when it is written.
    let mut c2 = cfg.clone();
    c2.users[0].grants.push(Grant { folder: "nick/x".into(), access: Access::Read });
    assert!(c2.save(&tmp.join("vault2.toml")).is_err());
    assert!(!tmp.join("vault2.toml").exists());
}

#[test]
fn private_rule_unit_cases() {
    let cfg = Config::parse(
        r#"
[[users]]
name = "sam"
[[users]]
name = "Bob"
"#,
    )
    .unwrap();
    let sam = Private::for_user(&cfg, "sam");
    assert!(sam.blocks("nick") && sam.blocks("NICK/x/y.md") && sam.blocks("nick/"));
    assert!(!sam.blocks("sam/x.md") && !sam.blocks("SAM/x.md") && !sam.blocks("shared/nick.md") && !sam.blocks("nickname/x.md") && !sam.blocks(""));
    assert!(sam.hides_dir("nick") && sam.hides_dir("nick/sub") && !sam.hides_dir("") && !sam.hides_dir("sam"));
    assert_eq!(sam.redact("nick/secret/title.md"), "nick/(private)");
    assert_eq!(sam.redact("shared/a.md"), "shared/a.md");
    // Peer principals: only a home's own delegation, only inside the delegated prefix.
    use vault::peer::ops::{peer_private, PeerGrant};
    let row = |folder: &str, by: Option<&str>| PeerGrant {
        id: "pg_x".into(),
        grantee: "kid@s1.example".into(),
        folder: folder.into(),
        access: Access::Read,
        created_by: by.unwrap_or("sam").into(),
        created_at: 1,
        expires_at: None,
        revoked_at: None,
        granted_by: by.map(str::to_string),
        request_id: None,
        delegated: by.is_some(),
    };
    let p = peer_private(&cfg, &[row("", None), row("nick/pub", Some("nick")), row("sam/x", Some("nick"))]);
    assert!(!p.blocks("nick/pub/a.md") && p.blocks("nick/other.md") && p.blocks("nick/pubx/a.md"));
    assert!(p.blocks("sam/anything.md"), "a row nick delegated on sam's home must not open it");
    assert!(!p.blocks("shared/a.md"));
    let whole_tree = peer_private(&cfg, &[row("", None), row("", Some("sam"))]);
    assert!(whole_tree.blocks("sam/own.md") && whole_tree.blocks("nick/x.md"), "a whole-tree row never opens a home");
}

#[tokio::test]
async fn audit_log_does_not_record_paths_inside_homes() {
    let (dir, app) = fixture("audit");
    let (s, _) = api(&app, NICK, "write", json!({"path": "nick/very-private-title.md", "content": "x"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, SAM, "write", json!({"path": "nick/another-private-title.md", "content": "x"})).await;
    assert!(s.is_client_error());
    let (s, _) = api(&app, SAM, "move", json!({"path": "sam/own.md", "to": "nick/leak-title.md"})).await;
    assert!(s.is_client_error());
    let (s, _) = api(&app, SAM, "write", json!({"path": "shared/visible-title.md", "content": "x"})).await;
    assert_eq!(s, StatusCode::OK);
    let log = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(!log.contains("private-title") && !log.contains("leak-title"), "audit log names a path inside a home:\n{log}");
    assert!(log.contains("nick/(private)"), "{log}");
    assert!(log.contains("shared/visible-title.md"), "other paths are still logged");
}

#[tokio::test]
async fn inbox_flow_keeps_working_without_touching_homes() {
    let (dir, app) = fixture("inbox");
    // Bob's inbox token sends mail to sam and reads his own mailbox.
    let (s, v) = api(&app, NICK_INBOX, "write", json!({"path": "inbox/to-sam/new.md", "content": "status: ok"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(fs::read_to_string(dir.join("notes/inbox/to-sam/new.md")).unwrap().contains("from: nick"));
    // Alice files and archives into his own home; nick's archive is nick's alone.
    let (s, _) = api(&app, SAM, "move", json!({"path": "inbox/to-sam/m.md", "to": "sam/mail-archive/m.md"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, SAM, "move", json!({"path": "inbox/to-sam/new.md", "to": "nick/mail-archive/new.md"})).await;
    assert!(s.is_client_error());
    let (s, _) = api(&app, NICK, "move", json!({"path": "inbox/to-sam/new.md", "to": "nick/mail-archive/new.md"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&app, NICK, "read", json!({"path": "nick/mail-archive/new.md"})).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn user_page_warns_about_reset_links_and_audits_them() {
    let (dir, app) = fixture("page");
    let sam = login(&app, "sam", PW, "10.0.0.3").await;
    let page = send(&app, "GET", "/admin/users/nick", &[cookie_header(&sam)], "").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("can sign in as this user and read their private folder"), "warning missing");
    let list = send(&app, "GET", "/admin/users", &[cookie_header(&sam)], "").await;
    assert!(list.body.contains("not even admins can open it"), "{}", list.body);
    assert!(list.body.contains("disk or its config file"));
    // The admin's own page says the same for the password link; the reset itself is audited by
    // the existing `invite.new` event (tests/admin_users_view.rs).
    let _ = dir;
}

// ---- peer-delegated reads (a signed peer call against a real router) ---------------------------

mod peer {
    use super::*;
    use std::{net::SocketAddr, time::Duration};
    use vault::{
        peer::{client::PeerClient, identity::Identity, ops::PeerGrants, registry::Registry},
        util,
    };

    const PEER: &str = "bob.example";
    const BRO: &str = "bob@bob.example";

    fn identity() -> Identity {
        Identity::from_seed([42; 32])
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn peers_reach_a_home_only_through_its_owners_own_delegation() {
        let dir = test_root().join("ph-peer");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("notes")).unwrap();
        fs::write(
            dir.join("vault.toml"),
            r#"[peer]
allow_http_loopback = true

[[users]]
name = "sam"
role = "admin"
grants = [{ folder = "", access = "readwrite", delegate = true }]

[[users]]
name = "nick"
grants = [{ folder = "nick", access = "readwrite", delegate = true }]
"#,
        )
        .unwrap();
        for (p, t) in [
            ("nick/pub/a.md", "nick public needle\n"),
            ("nick/other.md", "nick other needle\n"),
            ("sam/own.md", "sam own needle\n"),
            ("shared/s.md", "shared needle\n"),
        ] {
            common::seed(&dir, p, t);
        }
        let now = util::now_secs();
        let mut reg = Registry::default();
        reg.add_pending(PEER, &identity().public_b64(), None, &[], now - 100).unwrap();
        reg.approve(PEER, "test", now - 90).unwrap();
        reg.save(&dir).unwrap();
        // An admin row on the whole tree, a row sam delegated on nick's pub folder (not his to
        // give), and a row nick delegated himself on nick/pub.
        let mut t = PeerGrants::load(&dir).unwrap();
        t.add(BRO, "", vault::config::Access::Read, "sam", now - 50, None).unwrap();
        t.add_delegated(BRO, "nick/pub", vault::config::Access::Read, "sam", None, now - 50, None).unwrap();
        t.save(&dir).unwrap();
        let app = vault::http::app(&dir).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
        let client = PeerClient::new(identity(), PEER, true).with_timeouts(Duration::from_secs(5), Duration::from_secs(8));
        let call = |op: &'static str, body: Value| {
            let (client, url) = (&client, url.clone());
            async move { client.call_url(&url, op, BRO, &body).await }
        };
        // Whole-tree row and sam's delegation: shared is readable, no home is.
        assert!(call("read", json!({"path": "shared/s.md"})).await.is_ok());
        for p in ["nick/pub/a.md", "nick/other.md", "sam/own.md"] {
            assert!(call("read", json!({"path": p})).await.is_err(), "{p} must stay closed");
        }
        let v = call("search", json!({"query": "needle"})).await.unwrap().to_string();
        assert!(v.contains("shared/s.md") && !v.contains("nick/") && !v.contains("sam/own"), "{v}");
        let v = call("list", json!({"folder": ""})).await.unwrap().to_string();
        assert!(!v.contains("\"nick") && !v.contains("\"sam"), "{v}");
        {
            let v = call("list", json!({"folder": "nick"})).await.map(|v| v.to_string()).unwrap_or_default();
            assert!(!v.contains("pub") && !v.contains("other"), "{v}");
        }
        assert!(call("write", json!({"path": "nick/pub/w.md", "content": "x", "absent": true})).await.is_err());

        // Bob delegates his pub folder himself: that prefix opens, nothing else in his home.
        let mut t = PeerGrants::load(&dir).unwrap();
        t.add_delegated(BRO, "nick/pub", vault::config::Access::Read, "nick", None, now - 40, None).unwrap();
        t.save(&dir).unwrap();
        let v = call("read", json!({"path": "nick/pub/a.md"})).await.unwrap().to_string();
        assert!(v.contains("nick public needle"), "{v}");
        for p in ["nick/other.md", "sam/own.md"] {
            assert!(call("read", json!({"path": p})).await.is_err(), "{p} must stay closed");
        }
        let v = call("search", json!({"query": "needle"})).await.unwrap().to_string();
        assert!(v.contains("nick/pub/a.md") && !v.contains("nick/other") && !v.contains("sam/own"), "{v}");
    }
}
