//! A4: admin MCP tools (`admin_*`): visible and callable only for an admin user's full-access token.
mod common;

use std::fs;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use common::test_root;
use serde_json::{json, Value};
use vault::config::hash_token;
use tower::ServiceExt;

const ADMIN: &str = "sam-admin-token-full-scope";
const ALICE_ROOT: &str = "alice-user-role-root-token";
const EVE_NARROW: &str = "eve-admin-narrow-token";
const PW: &str = "correct-horse-battery";

fn fixture(name: &str, second_admin: bool) -> (std::path::PathBuf, Router) {
    let dir = test_root().join(format!("a4-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes/projects")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    let root = r#"[{ folder = "", access = "readwrite" }]"#;
    let eve = if second_admin {
        format!(
            r#"
[[users]]
name = "eve"
role = "admin"
password_hash = "{h}"
grants = {root}

[[tokens]]
label = "eve-narrow"
user = "eve"
sha256 = "{e}"
grants = [{{ folder = "projects", access = "read" }}]
"#,
            e = hash_token(EVE_NARROW)
        )
    } else {
        String::new()
    };
    let cfg = format!(
        r#"[[users]]
name = "sam"
role = "admin"
password_hash = "{h}"
grants = {root}

[[users]]
name = "alice"
password_hash = "{h}"
grants = {root}

[[tokens]]
label = "sam-admin"
user = "sam"
sha256 = "{a}"
grants = {root}

[[tokens]]
label = "alice-root"
user = "alice"
sha256 = "{l}"
grants = {root}
{eve}"#,
        a = hash_token(ADMIN),
        l = hash_token(ALICE_ROOT),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

async fn rpc(app: &Router, token: Option<&str>, msg: Value) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = app.clone().oneshot(req.body(Body::from(msg.to_string())).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn tool(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let (s, v) = rpc(app, Some(token), json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let result = &v["result"];
    let text = result["content"][0]["text"].as_str().unwrap();
    (result["isError"].as_bool().unwrap(), serde_json::from_str(text).unwrap())
}

async fn ok(app: &Router, name: &str, args: Value) -> Value {
    let (err, v) = tool(app, ADMIN, name, args).await;
    assert!(!err, "{name} failed: {v}");
    v
}

async fn names(app: &Router, token: &str) -> Vec<String> {
    let (_, v) = rpc(app, Some(token), json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
}

fn code(v: &Value) -> &str {
    v["error"].as_str().or_else(|| v["error"]["code"].as_str()).unwrap_or("")
}

fn config_text(dir: &std::path::Path) -> String {
    fs::read_to_string(dir.join("vault.toml")).unwrap()
}

#[tokio::test]
async fn only_admin_capable_tokens_see_admin_tools() {
    let (_d, app) = fixture("list", true);
    let admin = names(&app, ADMIN).await;
    for t in vault::mcp::ADMIN_TOOLS {
        assert!(admin.iter().any(|n| n == t), "admin token misses {t}");
    }
    assert!(admin.iter().any(|n| n == "read"));
    for token in [ALICE_ROOT, EVE_NARROW] {
        let n = names(&app, token).await;
        assert!(n.iter().any(|n| n == "read"));
        assert!(!n.iter().any(|n| n.starts_with("admin_")), "{token} sees admin tools: {n:?}");
    }
    let (s, _) = rpc(&app, None, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn other_tokens_cannot_call_admin_tools() {
    let (dir, app) = fixture("deny", true);
    let before = config_text(&dir);
    for token in [ALICE_ROOT, EVE_NARROW] {
        for (name, args) in [
            ("admin_list_users", json!({})),
            ("admin_create_users", json!({"users":[{"name":"mallory"}], "dry_run": false})),
            ("admin_new_token", json!({"name":"alice","label":"x"})),
            ("admin_update_user", json!({"name":"alice","role":"admin"})),
        ] {
            let (err, v) = tool(&app, token, name, args).await;
            assert!(err, "{name} must be refused for {token}");
            assert_eq!(code(&v), "forbidden", "{v}");
        }
    }
    assert_eq!(config_text(&dir), before, "a refused call changed the config");
    assert!(!dir.join("invites.json").exists() || !fs::read_to_string(dir.join("invites.json")).unwrap().contains("mallory"));
    // An unknown tool is still a protocol error.
    let (_, v) = rpc(&app, Some(ADMIN), json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"admin_bogus","arguments":{}}})).await;
    assert_eq!(v["error"]["code"], -32602);
}

#[tokio::test]
async fn bulk_create_is_a_dry_run_unless_told_otherwise() {
    let (dir, app) = fixture("dry", false);
    let users = json!([{"name":"newbie"}, {"name":"nora","grants":[{"folder":"projects","access":"read"}]}]);

    let v = ok(&app, "admin_create_users", json!({"users": users})).await;
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["committed"], false);
    assert_eq!(v["all_ok"], true);
    assert!(v["lines"].as_array().unwrap().iter().all(|l| l["link"].is_null()), "{v}");
    assert!(!config_text(&dir).contains("newbie"));

    // One bad line: rejected as a whole, nothing created.
    let (err, v) = tool(&app, ADMIN, "admin_create_users", json!({"users":[{"name":"okuser"},{"name":"alice"}], "dry_run": false})).await;
    assert!(err);
    assert_eq!(code(&v), "bad_request");
    assert!(!config_text(&dir).contains("okuser"));

    let v = ok(&app, "admin_create_users", json!({"users": users, "dry_run": false})).await;
    assert_eq!(v["committed"], true);
    let links: Vec<String> = v["lines"].as_array().unwrap().iter().map(|l| l["link"].as_str().unwrap().to_string()).collect();
    assert_eq!(links.len(), 2);
    assert!(links.iter().all(|l| l.contains("/invite/")));
    let cfg = config_text(&dir);
    assert!(cfg.contains("newbie") && cfg.contains("nora"));
}

#[tokio::test]
async fn invite_link_and_token_are_shown_once() {
    let (dir, app) = fixture("secret", false);
    ok(&app, "admin_create_users", json!({"users":[{"name":"newbie"}], "dry_run": false})).await;

    let key = "invite-key-0001";
    let v = ok(&app, "admin_new_invite", json!({"name":"newbie","idempotency_key":key})).await;
    let link = v["link"].as_str().unwrap().to_string();
    assert!(link.contains("/invite/"));
    assert_eq!(v["secret_already_shown"], false);
    let secret = link.split("/invite/").nth(1).unwrap().to_string();

    // Replay: same invite id, no secret.
    let again = ok(&app, "admin_new_invite", json!({"name":"newbie","idempotency_key":key})).await;
    assert_eq!(again["id"], v["id"]);
    assert!(again["link"].is_null());
    assert_eq!(again["secret_already_shown"], true);
    assert_eq!(again["idempotent_replay"], true);
    // Same key, other arguments: conflict.
    let (err, c) = tool(&app, ADMIN, "admin_new_invite", json!({"name":"sam","idempotency_key":key})).await;
    assert!(err);
    assert_eq!(code(&c), "conflict");

    // Listings never carry the secret.
    let detail = ok(&app, "admin_list_users", json!({"name":"newbie"})).await.to_string();
    assert!(!detail.contains(&secret));

    // Token: shown once.
    let t = ok(&app, "admin_new_token", json!({"name":"alice","label":"alice-agent","grants":[{"folder":"shared","access":"read"}],"expires_in_days":30,"idempotency_key":"token-key-0001"})).await;
    let tok = t["token"].as_str().unwrap().to_string();
    assert!(tok.len() >= 20);
    let replay = ok(&app, "admin_new_token", json!({"name":"alice","label":"alice-agent","grants":[{"folder":"shared","access":"read"}],"expires_in_days":30,"idempotency_key":"token-key-0001"})).await;
    assert!(replay["token"].is_null());
    assert_eq!(replay["secret_already_shown"], true);
    let list = ok(&app, "admin_list_tokens", json!({})).await.to_string();
    assert!(list.contains("alice-agent") && !list.contains(&tok));
    // The new token works and is a plain (non-admin) user token.
    let (_, who) = tool(&app, &tok, "whoami", json!({})).await;
    assert_eq!(who["user"], "alice");
    assert!(!names(&app, &tok).await.iter().any(|n| n.starts_with("admin_")));

    // Secrets never reach the audit log; actions and the actor do.
    let log = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(!log.contains(&secret) && !log.contains(&tok));
    assert!(log.contains("invite.new") && log.contains("token.new") && log.contains("user.create"));
    assert!(log.contains("token:sam-admin"));

    // Revoke both.
    let id = v["id"].as_str().unwrap();
    let r = ok(&app, "admin_revoke_invite", json!({"id": id})).await;
    assert_eq!(r["invite"]["state"], "revoked");
    ok(&app, "admin_revoke_token", json!({"label":"alice-agent"})).await;
    let (s, _) = rpc(&app, Some(&tok), json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn last_admin_is_protected() {
    let (dir, app) = fixture("last", false);
    for (name, args) in [
        ("admin_disable_user", json!({"name":"sam"})),
        ("admin_update_user", json!({"name":"sam","role":"user"})),
        ("admin_update_user", json!({"name":"sam","status":"disabled"})),
    ] {
        let (err, v) = tool(&app, ADMIN, name, args).await;
        assert!(err, "{name} should be refused");
        assert_eq!(code(&v), "conflict", "{v}");
        assert!(v.to_string().contains("last_admin") || v.to_string().contains("last"), "{v}");
    }
    assert!(config_text(&dir).contains(r#"role = "admin""#));
    // Failures are audited.
    assert!(fs::read_to_string(dir.join("audit.log")).unwrap().contains("conflict"));
}

#[tokio::test]
async fn users_grants_and_audit_through_mcp() {
    let (dir, app) = fixture("crud", false);
    let v = ok(&app, "admin_list_users", json!({})).await;
    assert_eq!(v["users"].as_array().unwrap().len(), 2);
    let v = ok(&app, "admin_list_users", json!({"role":"admin"})).await;
    assert_eq!(v["users"].as_array().unwrap().len(), 1);

    ok(&app, "admin_create_users", json!({"users":[{"name":"bob","home_folder":false}], "dry_run": false})).await;
    let g = ok(&app, "admin_set_grant", json!({"name":"bob","folder":"shared","access":"read"})).await;
    assert_eq!(g["grants"][0]["folder"], "shared");
    let g = ok(&app, "admin_remove_grant", json!({"name":"bob","folder":"shared"})).await;
    assert!(g["grants"].as_array().unwrap().is_empty());
    let (err, v) = tool(&app, ADMIN, "admin_set_grant", json!({"name":"bob","folder":"","access":"read"})).await;
    assert!(err, "root grant needs confirm_root: {v}");

    ok(&app, "admin_update_user", json!({"name":"bob","display_name":"Bob B"})).await;
    let d = ok(&app, "admin_disable_user", json!({"name":"bob"})).await;
    assert_eq!(d["status"], "disabled");
    let (err, v) = tool(&app, ADMIN, "admin_delete_user", json!({"name":"bob","confirm_name":"nope"})).await;
    assert!(err, "{v}");
    ok(&app, "admin_enable_user", json!({"name":"bob"})).await;
    ok(&app, "admin_disable_user", json!({"name":"bob"})).await;
    let r = ok(&app, "admin_delete_user", json!({"name":"bob","confirm_name":"bob"})).await;
    assert_eq!(r["deleted"], "bob");
    assert!(!config_text(&dir).contains("name = \"bob\""));

    let a = ok(&app, "admin_user_audit", json!({"limit": 50})).await;
    let actions: Vec<&str> = a["events"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for want in ["user.create", "grant.add", "grant.rm", "user.disable", "user.delete"] {
        assert!(actions.contains(&want), "audit lacks {want}: {actions:?}");
    }
}

#[test]
fn every_admin_tool_is_defined_documented_and_marks_secrets() {
    let defs = vault::mcp::tool_defs();
    let all: Vec<&str> = defs.as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for t in vault::mcp::ADMIN_TOOLS {
        assert!(all.contains(&t), "{t} not in tool_defs");
    }
    let user: Value = vault::mcp::user_tool_defs();
    assert!(!user.to_string().contains("admin_"));
    let skill = vault::docs::render("x");
    for t in vault::mcp::ADMIN_TOOLS {
        assert!(skill.contains(&format!("`{t}`")), "docs lack {t}");
    }
    for t in defs.as_array().unwrap() {
        let n = t["name"].as_str().unwrap();
        let d = t["description"].as_str().unwrap();
        if vault::mcp::ADMIN_TOOLS.contains(&n) {
            assert!(d.starts_with("ADMIN ONLY"), "{n}");
        }
        if matches!(n, "admin_new_invite" | "admin_new_token" | "admin_create_users") {
            assert!(d.contains("SECRET") && d.contains("once"), "{n} must mark its secret");
        }
    }
}

#[tokio::test]
async fn admin_create_users_refuses_case_variants_of_existing_names() {
    let (dir, app) = fixture("case", false);
    let before = config_text(&dir);
    for users in [json!([{"name":"Alice"}]), json!([{"name":"SAM"}]), json!([{"name":"okuser"},{"name":"Okuser"}])] {
        let (err, v) = tool(&app, ADMIN, "admin_create_users", json!({"users": users, "dry_run": false})).await;
        assert!(err, "{v}");
    }
    assert_eq!(config_text(&dir), before);
    ok(&app, "admin_create_users", json!({"users":[{"name":"okuser"}], "dry_run": false})).await;
    assert!(config_text(&dir).contains("okuser"));
}
