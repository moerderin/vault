//! A2: the JSON user-management routes (`/v1/admin/users*`) and the public `/invite/{token}` page.
mod common;

use std::fs;

use axum::{http::StatusCode, Router};
use common::*;
use serde_json::{json, Value};
use vault::{
    config::hash_token,
    invites::InviteStore,
};

const ADMIN: &str = "sam-admin-token-full-scope";
const ALICE_ROOT: &str = "alice-user-role-root-token";
const EVE_NARROW: &str = "eve-admin-narrow-token";
const CARL: &str = "carl-admin-token-full";
const PW2: &str = "a-brand-new-password";
const HOST: &str = "vault.test";

fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = test_root().join(format!("a2-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes/projects")).unwrap();
    let h = vault::auth::hash_password(PW).unwrap();
    let root = r#"[{ folder = "", access = "readwrite" }]"#;
    let cfg = format!(
        r#"trust_proxy = ["127.0.0.1"]

[[users]]
name = "sam"
role = "admin"
password_hash = "{h}"
grants = {root}

[[users]]
name = "carl"
role = "admin"
password_hash = "{h}"
grants = {root}

[[users]]
name = "eve"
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
label = "carl-admin"
user = "carl"
sha256 = "{c}"
grants = {root}

[[tokens]]
label = "alice-root"
user = "alice"
sha256 = "{l}"
grants = {root}

[[tokens]]
label = "eve-narrow"
user = "eve"
sha256 = "{e}"
grants = [{{ folder = "projects", access = "read" }}]
"#,
        a = hash_token(ADMIN),
        c = hash_token(CARL),
        l = hash_token(ALICE_ROOT),
        e = hash_token(EVE_NARROW),
    );
    fs::write(dir.join("vault.toml"), cfg).unwrap();
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

struct J {
    status: StatusCode,
    v: Value,
    raw: Resp,
}

async fn call(app: &Router, token: Option<&str>, method: &str, uri: &str, body: &str, extra: &[(&str, &str)]) -> J {
    let mut h = vec![
        ("content-type", "application/json".to_string()),
        ("x-forwarded-for", "10.40.0.1".to_string()),
        ("host", HOST.to_string()),
    ];
    if let Some(t) = token {
        h.push(("authorization", format!("Bearer {t}")));
    }
    for (k, v) in extra {
        h.retain(|(hk, _)| hk != k);
        h.push((*k, v.to_string()));
    }
    let raw = send(app, method, uri, &h, body).await;
    J { status: raw.status, v: serde_json::from_str(&raw.body).unwrap_or(Value::Null), raw }
}

async fn adm(app: &Router, method: &str, uri: &str, body: Value) -> J {
    let b = if body.is_null() { String::new() } else { body.to_string() };
    call(app, Some(ADMIN), method, uri, &b, &[]).await
}

fn token_of(link: &str) -> String {
    link.split("/invite/").nth(1).unwrap().to_string()
}

fn audit_log(dir: &std::path::Path) -> String {
    fs::read_to_string(dir.join("audit.log")).unwrap_or_default()
}

async fn invite_get(app: &Router, token: &str, ip: &str) -> Resp {
    send(app, "GET", &format!("/invite/{token}"), &[("x-forwarded-for", ip.to_string()), ("host", HOST.to_string())], "").await
}

async fn invite_post(app: &Router, token: &str, pw: &str, pw2: &str, ip: &str) -> Resp {
    let body = format!("csrf={CSRF}&password={pw}&password_confirm={pw2}");
    send(app, "POST", &format!("/invite/{token}"), &form_headers(vec![("x-forwarded-for", ip.to_string()), ("host", HOST.to_string())]), &body).await
}

// ---- authentication and authorization ----------------------------------------------------------

#[tokio::test]
async fn every_admin_route_refuses_anonymous_non_admin_and_narrow_tokens() {
    let (_dir, app) = fixture("auth");
    let routes = [
        ("GET", "/v1/admin/users"),
        ("POST", "/v1/admin/users"),
        ("POST", "/v1/admin/users/bulk"),
        ("GET", "/v1/admin/users/audit"),
        ("GET", "/v1/admin/users/alice"),
        ("PATCH", "/v1/admin/users/alice"),
        ("DELETE", "/v1/admin/users/alice"),
        ("GET", "/v1/admin/users/alice/grants"),
        ("POST", "/v1/admin/users/alice/grants"),
        ("DELETE", "/v1/admin/users/alice/grants?folder=x"),
        ("GET", "/v1/admin/users/alice/invites"),
        ("POST", "/v1/admin/users/alice/invites"),
        ("GET", "/v1/admin/users/alice/tokens"),
        ("POST", "/v1/admin/users/alice/tokens"),
        ("POST", "/v1/admin/invites/inv_x/revoke"),
        ("POST", "/v1/admin/tokens/alice-root/revoke"),
    ];
    for (n, (m, u)) in routes.into_iter().enumerate() {
        let ip = format!("10.60.{n}.1");
        let ip2 = format!("10.60.{n}.2");
        assert_eq!(call(&app, None, m, u, "{}", &[("x-forwarded-for", &ip)]).await.status, StatusCode::UNAUTHORIZED, "{m} {u} anonymous");
        assert_eq!(call(&app, Some("nope"), m, u, "{}", &[("x-forwarded-for", &ip2)]).await.status, StatusCode::UNAUTHORIZED, "{m} {u} bad token");
        let ip3 = format!("10.60.{n}.3");
        let r = call(&app, Some(ALICE_ROOT), m, u, "{}", &[("x-forwarded-for", &ip3)]).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {u} non-admin user with a root token: {}", r.raw.body);
        let ip4 = format!("10.60.{n}.4");
        let r = call(&app, Some(EVE_NARROW), m, u, "{}", &[("x-forwarded-for", &ip4)]).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {u} admin user, narrow token");
        assert_eq!(r.v["error"]["details"]["reason"], "token_scope");
    }
    // A refused call changed nothing.
    let list = adm(&app, "GET", "/v1/admin/users", Value::Null).await;
    assert_eq!(list.v["users"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn a_disabled_admin_token_stops_working() {
    let (_dir, app) = fixture("disabled-admin");
    assert_eq!(call(&app, Some(CARL), "GET", "/v1/admin/users", "", &[]).await.status, StatusCode::OK);
    let r = adm(&app, "PATCH", "/v1/admin/users/carl", json!({ "status": "disabled" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw.body);
    assert_eq!(call(&app, Some(CARL), "GET", "/v1/admin/users", "", &[]).await.status, StatusCode::UNAUTHORIZED);
}

// ---- create, list, get -------------------------------------------------------------------------

#[tokio::test]
async fn create_list_get_and_validation() {
    let (dir, app) = fixture("create");
    let r = adm(&app, "POST", "/v1/admin/users", json!({ "name": "nick", "display_name": "Bob N", "quota_mb": 50, "grants": [{ "folder": "shared", "access": "read", "delegate": true }] })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw.body);
    let link = r.v["link"].as_str().unwrap();
    assert!(link.starts_with("http://vault.test/invite/inv_"), "{link}");
    assert_eq!(r.v["secret_already_shown"], false);
    assert_eq!(r.v["kind"], "set-password");
    assert_eq!(r.v["user"]["name"], "nick");
    assert_eq!(r.v["user"]["has_password"], false);
    assert!(!r.raw.body.contains("password_hash") && !r.raw.body.contains("secret_sha256"));
    // Default deny plus the home folder; grants as given.
    let grants = r.v["user"]["grants"].as_array().unwrap();
    assert!(grants.iter().any(|g| g["folder"] == "shared" && g["access"] == "read" && g["delegate"] == true));
    assert!(grants.iter().any(|g| g["folder"] == "nick" && g["access"] == "readwrite"));
    assert!(fs::read_to_string(dir.join("vault.toml")).unwrap().contains("nick"));

    let l = adm(&app, "GET", "/v1/admin/users", Value::Null).await;
    let nick = l.v["users"].as_array().unwrap().iter().find(|u| u["name"] == "nick").unwrap().clone();
    assert_eq!((nick["role"].as_str(), nick["status"].as_str(), nick["open_invites"].as_u64()), (Some("user"), Some("active"), Some(1)));
    assert_eq!(adm(&app, "GET", "/v1/admin/users?role=admin", Value::Null).await.v["users"].as_array().unwrap().len(), 3);
    assert_eq!(adm(&app, "GET", "/v1/admin/users?status=disabled", Value::Null).await.v["users"].as_array().unwrap().len(), 0);
    let d = adm(&app, "GET", "/v1/admin/users/nick", Value::Null).await;
    assert_eq!(d.v["display_name"], "Bob N");
    assert_eq!(d.v["quota_mb"], 50);
    assert_eq!(d.v["created_by"], "sam");
    assert_eq!(d.v["invites"].as_array().unwrap().len(), 1);
    assert!(!d.raw.body.contains("inv_") || d.v["invites"][0]["id"].as_str().unwrap().starts_with("inv_"));
    assert!(!d.raw.body.contains(&token_of(link)), "no secret in a later read");

    let dup = adm(&app, "POST", "/v1/admin/users", json!({ "name": "nick" })).await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    assert_eq!(dup.v["error"]["details"]["reason"], "user_exists");
    for bad in [json!({ "name": "Bad Name" }), json!({ "name": "vault" }), json!({ "name": "bulk" }), json!({ "name": "audit" }), json!({}), json!({ "name": "zed", "role": "king" }), json!({ "name": "zed", "surprise": 1 }), json!({ "name": "zed", "grants": [{ "folder": "../x", "access": "read" }] }), json!({ "name": "zed", "grants": [{ "folder": "", "access": "read" }] }), json!({ "name": "zed", "invite_ttl_hours": 0 })] {
        let r = adm(&app, "POST", "/v1/admin/users", bad.clone()).await;
        assert!(matches!(r.status, StatusCode::BAD_REQUEST | StatusCode::CONFLICT), "{bad}: {} {}", r.status, r.raw.body);
    }
    assert!(adm(&app, "GET", "/v1/admin/users/zed", Value::Null).await.status == StatusCode::NOT_FOUND, "a refused create left nothing behind");
    // The whole tree needs confirm_root.
    let root = adm(&app, "POST", "/v1/admin/users", json!({ "name": "rooty", "grants": [{ "folder": "", "access": "read" }], "confirm_root": true })).await;
    assert_eq!(root.status, StatusCode::CREATED, "{}", root.raw.body);
    assert_eq!(adm(&app, "POST", "/v1/admin/users", Value::String("x".into())).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, Some(ADMIN), "POST", "/v1/admin/users", "not json", &[]).await.status, StatusCode::BAD_REQUEST);
}

// ---- invite flow --------------------------------------------------------------------------------

#[tokio::test]
async fn invite_sets_a_password_once_and_every_bad_link_looks_the_same() {
    let (dir, app) = fixture("invite");
    let made = adm(&app, "POST", "/v1/admin/users", json!({ "name": "nick" })).await;
    let token = token_of(made.v["link"].as_str().unwrap());

    // A garbage link, for comparison of every later refusal.
    let garbage = invite_get(&app, "inv_zzzzzzzzzzz.notasecret", "10.41.0.1").await;
    assert_eq!(garbage.status, StatusCode::GONE);

    let page = invite_get(&app, &token, "10.41.0.2").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("nick") && page.body.contains("name=\"csrf\"") && page.body.contains("vault.test"));
    assert!(page.set_cookies().iter().any(|c| c.starts_with("vault_csrf=") && c.contains("SameSite=Strict")));
    assert_eq!(page.header("cache-control"), "no-store");
    assert_eq!(page.header("referrer-policy"), "no-referrer");
    assert!(page.header("content-security-policy").contains("script-src 'none'"));
    assert!(!page.body.contains(&token), "the secret is not echoed into the page");

    // CSRF: no cookie, wrong value, none: all 403 and the invite stays usable.
    let r = send(&app, "POST", &format!("/invite/{token}"), &[("content-type", "application/x-www-form-urlencoded".into()), ("x-forwarded-for", "10.41.0.3".into())], &format!("csrf={CSRF}&password={PW2}&password_confirm={PW2}")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(&app, "POST", &format!("/invite/{token}"), &form_headers(vec![("x-forwarded-for", "10.41.0.3".into())]), &format!("csrf=wrong&password={PW2}&password_confirm={PW2}")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Form errors do not use the invite up.
    let r = invite_post(&app, &token, PW2, "different-password", "10.41.0.4").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("not the same"));
    let r = invite_post(&app, &token, "short", "short", "10.41.0.4").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("at least 8"));

    let ok = invite_post(&app, &token, PW2, PW2, "10.41.0.5").await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.body.contains("/login"));
    assert!(session_pair(&ok).is_none(), "no session is started");
    // The new password logs in.
    let _ = login(&app, "nick", PW2, "10.41.0.6").await;
    assert!(fs::read_to_string(dir.join("vault.toml")).unwrap().contains("$argon2id$"));
    assert!(!fs::read_to_string(dir.join("vault.toml")).unwrap().contains(PW2));

    // Used: same 410 as garbage, for GET and POST.
    let again = invite_get(&app, &token, "10.41.0.7").await;
    let again_post = invite_post(&app, &token, "another-new-password", "another-new-password", "10.41.0.8").await;
    for r in [&again, &again_post] {
        assert_eq!(r.status, StatusCode::GONE);
        assert_eq!(r.body, garbage.body, "used link must look like a garbage link");
    }
    // The first password still works, the second was never set.
    assert_eq!(send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.41.0.9".into())]), &format!("username=nick&password=another-new-password&csrf={CSRF}&next=/view/")).await.status, StatusCode::UNAUTHORIZED);

    // The log has the id and the result, never the secret or a password.
    let log = audit_log(&dir);
    assert!(log.contains("\"action\":\"invite.use\""));
    let secret = token.split('.').nth(1).unwrap();
    assert!(!log.contains(secret) && !log.contains(PW2) && !log.contains(&token));
}

#[tokio::test]
async fn expired_and_revoked_invites_give_the_same_410() {
    let (dir, app) = fixture("expired");
    let garbage = invite_get(&app, "inv_zzzzzzzzzzz.notasecret", "10.42.0.1").await;
    let a = adm(&app, "POST", "/v1/admin/users", json!({ "name": "aaa", "invite_ttl_hours": 1 })).await;
    let b = adm(&app, "POST", "/v1/admin/users", json!({ "name": "bbb" })).await;
    let (ta, tb) = (token_of(a.v["link"].as_str().unwrap()), token_of(b.v["link"].as_str().unwrap()));
    // Expire a (edit the store: the server re-reads it on every request).
    let mut store = InviteStore::load(&dir).unwrap();
    store.invites.iter_mut().find(|i| i.user == "aaa").unwrap().expires_at = 1;
    store.save(&dir).unwrap();
    for (n, t) in [("expired", &ta)] {
        let g = invite_get(&app, t, "10.42.0.2").await;
        let p = invite_post(&app, t, PW2, PW2, "10.42.0.3").await;
        assert_eq!((g.status, p.status), (StatusCode::GONE, StatusCode::GONE), "{n}");
        assert_eq!((g.body.as_str(), p.body.as_str()), (garbage.body.as_str(), garbage.body.as_str()), "{n}");
    }
    // Revoke b by id; revoking twice is fine; a used invite cannot be revoked.
    let id = b.v["id"].as_str().unwrap();
    let r = adm(&app, "POST", &format!("/v1/admin/invites/{id}/revoke"), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw.body);
    assert_eq!(r.v["invite"]["state"], "revoked");
    assert_eq!(adm(&app, "POST", &format!("/v1/admin/invites/{id}/revoke"), json!({})).await.status, StatusCode::OK);
    let g = invite_get(&app, &tb, "10.42.0.4").await;
    let p = invite_post(&app, &tb, PW2, PW2, "10.42.0.5").await;
    assert_eq!((g.status, p.status), (StatusCode::GONE, StatusCode::GONE));
    assert_eq!((g.body.as_str(), p.body.as_str()), (garbage.body.as_str(), garbage.body.as_str()));
    assert_eq!(adm(&app, "POST", "/v1/admin/invites/inv_nonexistent/revoke", json!({})).await.status, StatusCode::NOT_FOUND);

    let c = adm(&app, "POST", "/v1/admin/users", json!({ "name": "ccc" })).await;
    let tc = token_of(c.v["link"].as_str().unwrap());
    assert_eq!(invite_post(&app, &tc, PW2, PW2, "10.42.0.6").await.status, StatusCode::OK);
    assert_eq!(adm(&app, "POST", &format!("/v1/admin/invites/{}/revoke", c.v["id"].as_str().unwrap()), json!({})).await.status, StatusCode::CONFLICT);
    // Disabling the user kills an open invite too (no way in through a disabled account).
    let d = adm(&app, "POST", "/v1/admin/users", json!({ "name": "ddd" })).await;
    adm(&app, "PATCH", "/v1/admin/users/ddd", json!({ "status": "disabled" })).await;
    assert_eq!(invite_get(&app, &token_of(d.v["link"].as_str().unwrap()), "10.42.0.7").await.status, StatusCode::GONE);
}

#[tokio::test]
async fn invite_form_tries_and_addresses_are_limited() {
    let (_dir, app) = fixture("redeem-limits");
    let made = adm(&app, "POST", "/v1/admin/users", json!({ "name": "nick" })).await;
    let token = token_of(made.v["link"].as_str().unwrap());
    // Five wrong forms on one invite, then even a right form waits (429), whatever the address.
    for i in 0..5 {
        let r = invite_post(&app, &token, "short", "short", &format!("10.43.1.{i}")).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "try {i}");
    }
    let r = invite_post(&app, &token, PW2, PW2, "10.43.1.99").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.get("retry-after").is_some());
    // A garbage id gets the same treatment for form errors (no oracle on whether the invite exists).
    for i in 0..5 {
        assert_eq!(invite_post(&app, "inv_garbage1.zz", "short", "short", &format!("10.43.2.{i}")).await.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(invite_post(&app, "inv_garbage1.zz", PW2, PW2, "10.43.2.99").await.status, StatusCode::TOO_MANY_REQUESTS);

    // Ten POSTs per address, then 429 even for a perfect request.
    let (_d2, app2) = fixture("redeem-ip");
    let mut limited = None;
    for i in 0..14 {
        let r = invite_post(&app2, &format!("inv_nothing{i}.zz"), PW2, PW2, "10.43.3.1").await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(i);
            break;
        }
        assert_eq!(r.status, StatusCode::GONE);
    }
    assert_eq!(limited, Some(10), "the 11th POST from one address is refused");
    assert_eq!(invite_post(&app2, "inv_other.zz", PW2, PW2, "10.43.3.2").await.status, StatusCode::GONE, "another address is not affected");
}

#[tokio::test]
async fn reset_invite_changes_the_password_and_can_revoke_tokens() {
    let (_dir, app) = fixture("reset");
    // alice has a password: the default kind is a reset; set-password is refused.
    assert_eq!(adm(&app, "POST", "/v1/admin/users/alice/invites", json!({ "kind": "set-password" })).await.status, StatusCode::CONFLICT);
    let r = adm(&app, "POST", "/v1/admin/users/alice/invites", json!({ "revoke_tokens": true, "ttl_hours": 2 })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw.body);
    assert_eq!(r.v["kind"], "reset-password");
    assert_eq!(r.v["tokens_revoked"], 1);
    assert_eq!(call(&app, Some(ALICE_ROOT), "POST", "/api/whoami", "{}", &[]).await.status, StatusCode::UNAUTHORIZED, "token revoked");
    let old_session = login(&app, "alice", PW, "10.44.0.1").await;
    let t = token_of(r.v["link"].as_str().unwrap());
    assert_eq!(invite_post(&app, &t, PW2, PW2, "10.44.0.2").await.status, StatusCode::OK);
    assert_eq!(send(&app, "GET", "/view/", &[cookie_header(&old_session)], "").await.status, StatusCode::SEE_OTHER, "old session ended by the new hash");
    let _ = login(&app, "alice", PW2, "10.44.0.3").await;
    // revoke_tokens only fits a reset; a bad kind is refused; the list shows state, never a secret.
    assert_eq!(adm(&app, "POST", "/v1/admin/users/nick/invites", json!({})).await.status, StatusCode::NOT_FOUND);
    let l = adm(&app, "GET", "/v1/admin/users/alice/invites", Value::Null).await;
    assert_eq!(l.v["invites"][0]["state"], "used");
    assert!(!l.raw.body.contains(&t) && !l.raw.body.contains("secret"));
    assert_eq!(adm(&app, "POST", "/v1/admin/users/sam/invites", json!({ "kind": "bogus" })).await.status, StatusCode::BAD_REQUEST);
}

// ---- idempotency --------------------------------------------------------------------------------

#[tokio::test]
async fn idempotent_replay_returns_the_same_result_without_secrets() {
    let (dir, app) = fixture("idem");
    let key = ("idempotency-key", "key-1111-2222-3333-4444-555555555555");
    let body = json!({ "name": "nick" }).to_string();
    let first = call(&app, Some(ADMIN), "POST", "/v1/admin/users", &body, &[key]).await;
    assert_eq!(first.status, StatusCode::CREATED);
    assert!(first.v["link"].is_string());
    let replay = call(&app, Some(ADMIN), "POST", "/v1/admin/users", &body, &[key]).await;
    assert_eq!(replay.status, StatusCode::CREATED);
    assert_eq!(replay.raw.header("idempotent-replay"), "true");
    assert_eq!(replay.v["id"], first.v["id"]);
    assert!(replay.v["link"].is_null());
    assert_eq!(replay.v["secret_already_shown"], true);
    assert!(!replay.raw.body.contains(&token_of(first.v["link"].as_str().unwrap())));
    // Nothing was done twice.
    assert_eq!(adm(&app, "GET", "/v1/admin/users/nick", Value::Null).await.v["invites"].as_array().unwrap().len(), 1);
    // Same key, different request: refused, and without the key the duplicate is a plain conflict.
    let other = call(&app, Some(ADMIN), "POST", "/v1/admin/users", &json!({ "name": "other" }).to_string(), &[key]).await;
    assert_eq!(other.status, StatusCode::CONFLICT);
    assert_eq!(other.v["error"]["details"]["reason"], "idempotency_mismatch");
    assert_eq!(call(&app, Some(ADMIN), "POST", "/v1/admin/users", &body, &[]).await.status, StatusCode::CONFLICT);
    // A key is per admin: another admin with the same key and body is a fresh request.
    let carl = call(&app, Some(CARL), "POST", "/v1/admin/users", &body, &[key]).await;
    assert_eq!(carl.status, StatusCode::CONFLICT, "fresh for carl, so the real duplicate check answers");
    assert_eq!(carl.v["error"]["details"]["reason"], "user_exists");
    // Bad keys are refused.
    assert_eq!(call(&app, Some(ADMIN), "POST", "/v1/admin/users", &body, &[("idempotency-key", "short")]).await.status, StatusCode::BAD_REQUEST);
    // Tokens: the same.
    let tk = ("idempotency-key", "token-key-0001-abcdef");
    let tbody = json!({ "label": "ci" }).to_string();
    let t1 = call(&app, Some(ADMIN), "POST", "/v1/admin/users/nick/tokens", &tbody, &[tk]).await;
    assert_eq!(t1.status, StatusCode::CREATED, "{}", t1.raw.body);
    let t2 = call(&app, Some(ADMIN), "POST", "/v1/admin/users/nick/tokens", &tbody, &[tk]).await;
    assert!(t2.v["token"].is_null() && t2.v["secret_already_shown"] == true && t2.raw.header("idempotent-replay") == "true");
    // The store holds no secret.
    let store = fs::read_to_string(dir.join("admin-idempotency.json")).unwrap();
    assert!(!store.contains(t1.v["token"].as_str().unwrap()) && !store.contains(&token_of(first.v["link"].as_str().unwrap())));
}

// ---- bulk ---------------------------------------------------------------------------------------

#[tokio::test]
async fn bulk_dry_run_commit_and_all_or_nothing() {
    let (_dir, app) = fixture("bulk");
    let text = "# new people\nanna role=member display=\"Anna A\" grant=shared:read\nben quota=10 home=no\n\ncara grant=docs:readwrite:delegate\n";
    let dry = adm(&app, "POST", "/v1/admin/users/bulk", json!({ "lines": text, "dry_run": true })).await;
    assert_eq!(dry.status, StatusCode::OK, "{}", dry.raw.body);
    assert_eq!((dry.v["dry_run"].clone(), dry.v["committed"].clone(), dry.v["all_ok"].clone()), (json!(true), json!(false), json!(true)));
    assert_eq!(dry.v["lines"].as_array().unwrap().len(), 3);
    assert!(dry.v["lines"].as_array().unwrap().iter().all(|l| l["ok"] == true && l["link"].is_null()));
    assert_eq!(adm(&app, "GET", "/v1/admin/users", Value::Null).await.v["users"].as_array().unwrap().len(), 4, "a dry run writes nothing");

    // One bad line: dry run reports it per line; a real run is refused and writes nothing.
    let bad = format!("{text}dup\nsam\nWRONG NAME role=wat\n");
    let dry_bad = adm(&app, "POST", "/v1/admin/users/bulk", json!({ "lines": bad, "dry_run": true })).await;
    assert_eq!(dry_bad.status, StatusCode::OK);
    assert_eq!(dry_bad.v["all_ok"], false);
    let errs: Vec<&Value> = dry_bad.v["lines"].as_array().unwrap().iter().filter(|l| l["ok"] == false).collect();
    assert_eq!(errs.len(), 2);
    assert!(errs.iter().any(|l| l["name"] == "sam"));
    let real_bad = adm(&app, "POST", "/v1/admin/users/bulk", json!({ "lines": bad })).await;
    assert_eq!(real_bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(adm(&app, "GET", "/v1/admin/users", Value::Null).await.v["users"].as_array().unwrap().len(), 4, "all or nothing");
    assert!(real_bad.v["error"]["details"]["lines"].as_array().unwrap().iter().all(|l| l["link"].is_null()));

    // Commit, with a replayable key.
    let key = ("idempotency-key", "bulk-key-000001");
    let real = call(&app, Some(ADMIN), "POST", "/v1/admin/users/bulk", &json!({ "lines": text }).to_string(), &[key]).await;
    assert_eq!(real.status, StatusCode::OK, "{}", real.raw.body);
    assert_eq!(real.v["committed"], true);
    let lines = real.v["lines"].as_array().unwrap();
    assert!(lines.iter().all(|l| l["link"].as_str().is_some_and(|k| k.starts_with("http://vault.test/invite/inv_")) && l["expires_at"].is_u64()));
    let users = adm(&app, "GET", "/v1/admin/users", Value::Null).await;
    assert_eq!(users.v["users"].as_array().unwrap().len(), 7);
    let cara = adm(&app, "GET", "/v1/admin/users/cara", Value::Null).await;
    assert!(cara.v["grants"].as_array().unwrap().iter().any(|g| g["folder"] == "docs" && g["delegate"] == true));
    assert_eq!(adm(&app, "GET", "/v1/admin/users/ben", Value::Null).await.v["grants"].as_array().unwrap().len(), 0);
    // Every link works once.
    for l in lines {
        let t = token_of(l["link"].as_str().unwrap());
        assert_eq!(invite_get(&app, &t, "10.45.0.1").await.status, StatusCode::OK);
    }
    // Replay: same lines, no links, flagged.
    let replay = call(&app, Some(ADMIN), "POST", "/v1/admin/users/bulk", &json!({ "lines": text }).to_string(), &[key]).await;
    assert!(replay.v["lines"].as_array().unwrap().iter().all(|l| l["link"].is_null() && l["secret_already_shown"] == true && l["invite_id"].is_string()));
    assert_eq!(adm(&app, "GET", "/v1/admin/users", Value::Null).await.v["users"].as_array().unwrap().len(), 7);

    // `users` objects, a 100-line cap, and shape errors.
    let objs = adm(&app, "POST", "/v1/admin/users/bulk", json!({ "users": [{ "name": "dora", "role": "member", "grants": [{ "folder": "x", "access": "read" }] }], "dry_run": true })).await;
    assert_eq!(objs.status, StatusCode::OK, "{}", objs.raw.body);
    assert_eq!(objs.v["all_ok"], true);
    let many: Vec<String> = (0..101).map(|i| format!("user{i:03}")).collect();
    assert_eq!(adm(&app, "POST", "/v1/admin/users/bulk", json!({ "lines": many, "dry_run": true })).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(adm(&app, "POST", "/v1/admin/users/bulk", json!({ "dry_run": true })).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(adm(&app, "POST", "/v1/admin/users/bulk", json!({ "lines": "x", "users": [] })).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(adm(&app, "POST", "/v1/admin/users/bulk", json!({ "lines": "bulk\naudit", "dry_run": true })).await.status, StatusCode::BAD_REQUEST);
}

// ---- role, status, delete, last admin ------------------------------------------------------------

#[tokio::test]
async fn patch_role_status_and_the_last_admin_is_protected() {
    let (_dir, app) = fixture("patch");
    // alice becomes admin and back; display name and quota change; null clears them.
    let r = adm(&app, "PATCH", "/v1/admin/users/alice", json!({ "role": "owner", "display_name": "Al", "quota_mb": 0 })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw.body);
    assert_eq!((r.v["role"].as_str(), r.v["display_name"].as_str(), r.v["quota_mb"].as_u64()), (Some("admin"), Some("Al"), Some(0)));
    let r = adm(&app, "PATCH", "/v1/admin/users/alice", json!({ "role": "member", "display_name": null, "quota_mb": null })).await;
    assert_eq!((r.v["role"].as_str(), r.v["display_name"].is_null(), r.v["quota_mb"].is_null()), (Some("user"), true, true));
    for bad in [json!({}), json!({ "role": "x" }), json!({ "status": "gone" }), json!({ "nope": 1 }), json!({ "display_name": "x".repeat(65) })] {
        assert_eq!(adm(&app, "PATCH", "/v1/admin/users/alice", bad.clone()).await.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/ghost", json!({ "role": "user" })).await.status, StatusCode::NOT_FOUND);

    // Three admins: demote two (even self), then the last one is protected.
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/eve", json!({ "role": "user" })).await.status, StatusCode::OK);
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/carl", json!({ "status": "disabled" })).await.status, StatusCode::OK);
    for (m, u, b) in [
        ("PATCH", "/v1/admin/users/sam", json!({ "role": "user" })),
        ("PATCH", "/v1/admin/users/sam", json!({ "status": "disabled" })),
    ] {
        let r = adm(&app, m, u, b.clone()).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{b}: {}", r.raw.body);
        assert_eq!(r.v["error"]["details"]["reason"], "last_admin");
    }
    let r = adm(&app, "DELETE", "/v1/admin/users/sam?confirm_name=sam", Value::Null).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "an active user is not deleted");
    // Still the admin.
    assert_eq!(adm(&app, "GET", "/v1/admin/users/sam", Value::Null).await.v["role"], "admin");
    // A disabled admin does not count: enabling carl makes sam demotable.
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/carl", json!({ "status": "active" })).await.status, StatusCode::OK);
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/sam", json!({ "role": "user" })).await.status, StatusCode::OK);
}

#[tokio::test]
async fn disable_ends_sessions_and_delete_needs_disabled_and_the_name() {
    let (dir, app) = fixture("disable-delete");
    let session = login(&app, "alice", PW, "10.46.0.1").await;
    assert_eq!(send(&app, "GET", "/view/", &[cookie_header(&session)], "").await.status, StatusCode::OK);
    adm(&app, "POST", "/v1/admin/users/alice/tokens", json!({ "label": "t1", "grants": [{ "folder": "shared", "access": "read" }] })).await;

    let r = adm(&app, "PATCH", "/v1/admin/users/alice", json!({ "status": "disabled" })).await;
    assert_eq!(r.v["status"], "disabled");
    assert_eq!(send(&app, "GET", "/view/", &[cookie_header(&session)], "").await.status, StatusCode::SEE_OTHER, "session ended");
    assert!(!fs::read_to_string(dir.join("sessions.json")).unwrap_or_default().contains("alice"), "session record purged");
    assert_eq!(call(&app, Some(ALICE_ROOT), "POST", "/api/whoami", "{}", &[]).await.status, StatusCode::UNAUTHORIZED);
    // Disabling again is a no-op; enabling restores.
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/alice", json!({ "status": "disabled" })).await.status, StatusCode::OK);

    // Delete: wrong or missing confirmation, then the right one.
    for u in ["/v1/admin/users/alice", "/v1/admin/users/alice?confirm_name=bob"] {
        assert_eq!(adm(&app, "DELETE", u, Value::Null).await.status, StatusCode::BAD_REQUEST, "{u}");
    }
    let r = adm(&app, "DELETE", "/v1/admin/users/alice?confirm_name=alice", Value::Null).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw.body);
    assert_eq!(r.v["tokens_removed"], 2);
    assert_eq!(adm(&app, "GET", "/v1/admin/users/alice", Value::Null).await.status, StatusCode::NOT_FOUND);
    let toml = fs::read_to_string(dir.join("vault.toml")).unwrap();
    assert!(!toml.contains("alice-root") && !toml.contains("\"alice\""));
    // An unconfirmed delete of an active user is refused.
    assert_eq!(adm(&app, "DELETE", "/v1/admin/users/eve?confirm_name=eve", Value::Null).await.status, StatusCode::CONFLICT);

    let again = adm(&app, "PATCH", "/v1/admin/users/eve", json!({ "status": "disabled" })).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/eve", json!({ "status": "active" })).await.v["status"], "active");
}

// ---- grants -------------------------------------------------------------------------------------

#[tokio::test]
async fn grants_add_change_remove() {
    let (_dir, app) = fixture("grants");
    adm(&app, "POST", "/v1/admin/users", json!({ "name": "nick", "home_folder": false })).await;
    let g = adm(&app, "GET", "/v1/admin/users/nick/grants", Value::Null).await;
    assert_eq!(g.v["grants"].as_array().unwrap().len(), 0, "default deny");
    let r = adm(&app, "POST", "/v1/admin/users/nick/grants", json!({ "folder": "projects/a", "access": "read" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw.body);
    assert_eq!(r.v["grants"][0], json!({ "folder": "projects/a", "access": "read", "delegate": false }));
    let r = adm(&app, "POST", "/v1/admin/users/nick/grants", json!({ "folder": "projects/a/", "access": "readwrite", "delegate": true })).await;
    assert_eq!(r.v["grants"].as_array().unwrap().len(), 1, "same folder: changed, not duplicated");
    assert_eq!(r.v["grants"][0], json!({ "folder": "projects/a", "access": "readwrite", "delegate": true }));
    for bad in [json!({ "folder": "../etc", "access": "read" }), json!({ "folder": "/abs", "access": "read" }), json!({ "folder": "x", "access": "admin" }), json!({ "folder": "x" }), json!({ "access": "read" }), json!({ "folder": "", "access": "read" })] {
        assert_eq!(adm(&app, "POST", "/v1/admin/users/nick/grants", bad.clone()).await.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(adm(&app, "POST", "/v1/admin/users/nick/grants", json!({ "folder": "", "access": "read", "confirm_root": true })).await.status, StatusCode::OK);
    assert_eq!(adm(&app, "DELETE", "/v1/admin/users/nick/grants?folder=", Value::Null).await.status, StatusCode::OK, "whole tree removed with an empty folder");
    assert_eq!(adm(&app, "DELETE", "/v1/admin/users/nick/grants", Value::Null).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(adm(&app, "DELETE", "/v1/admin/users/nick/grants?folder=nothing", Value::Null).await.status, StatusCode::NOT_FOUND);
    let r = adm(&app, "DELETE", "/v1/admin/users/nick/grants?folder=projects%2Fa", Value::Null).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.v["grants"].as_array().unwrap().len(), 0);
    assert_eq!(adm(&app, "POST", "/v1/admin/users/ghost/grants", json!({ "folder": "x", "access": "read" })).await.status, StatusCode::NOT_FOUND);
}

// ---- tokens -------------------------------------------------------------------------------------

#[tokio::test]
async fn tokens_issue_list_use_and_revoke() {
    let (dir, app) = fixture("tokens");
    adm(&app, "POST", "/v1/admin/users", json!({ "name": "nick", "grants": [{ "folder": "shared", "access": "read" }] })).await;
    let r = adm(&app, "POST", "/v1/admin/users/nick/tokens", json!({ "label": "agent", "grants": [{ "folder": "shared", "access": "read" }], "expires_in_days": 30, "answer_access": true })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw.body);
    let token = r.v["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("vault_at_"));
    assert_eq!(r.v["secret_already_shown"], false);
    assert_eq!((r.v["answer_access"].clone(), r.v["expires_at"].is_u64()), (json!(true), true));
    // The token works for its user and no more than its grants.
    assert_eq!(call(&app, Some(&token), "POST", "/api/whoami", "{}", &[]).await.status, StatusCode::OK);
    assert_eq!(call(&app, Some(&token), "GET", "/v1/admin/users", "", &[]).await.status, StatusCode::FORBIDDEN);
    // Lists never carry a token or hash.
    let l = adm(&app, "GET", "/v1/admin/users/nick/tokens", Value::Null).await;
    assert_eq!(l.v["tokens"].as_array().unwrap().len(), 1);
    assert!(!l.raw.body.contains(&token) && !l.raw.body.contains(&hash_token(&token)));
    assert!(!adm(&app, "GET", "/v1/admin/users/nick", Value::Null).await.raw.body.contains(&token));
    // A token cannot exceed its user; duplicate labels and bad labels are refused.
    assert_eq!(adm(&app, "POST", "/v1/admin/users/nick/tokens", json!({ "label": "big", "grants": [{ "folder": "shared", "access": "readwrite" }] })).await.status, StatusCode::FORBIDDEN);
    assert_eq!(adm(&app, "POST", "/v1/admin/users/nick/tokens", json!({ "label": "agent" })).await.status, StatusCode::CONFLICT);
    for bad in [json!({ "label": "has space" }), json!({}), json!({ "label": "x", "expires_at": 5 }), json!({ "label": "x", "expires_in_days": 0 }), json!({ "label": "x", "expires_in_days": 2, "expires_at": 99999999999u64 })] {
        assert_eq!(adm(&app, "POST", "/v1/admin/users/nick/tokens", bad.clone()).await.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Default grants are the user's own.
    let d = adm(&app, "POST", "/v1/admin/users/nick/tokens", json!({ "label": "dflt" })).await;
    assert!(d.v["grants"].as_array().unwrap().iter().any(|g| g["folder"] == "shared"));
    // Revoke by label.
    let rv = adm(&app, "POST", "/v1/admin/tokens/agent/revoke", json!({})).await;
    assert_eq!((rv.status, rv.v["user"].as_str()), (StatusCode::OK, Some("nick")));
    assert_eq!(call(&app, Some(&token), "POST", "/api/whoami", "{}", &[]).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(adm(&app, "POST", "/v1/admin/tokens/agent/revoke", json!({})).await.status, StatusCode::NOT_FOUND);
    assert_eq!(adm(&app, "POST", "/v1/admin/users/ghost/tokens", json!({ "label": "x" })).await.status, StatusCode::NOT_FOUND);
    // The plain token is nowhere on disk or in the log.
    assert!(!fs::read_to_string(dir.join("vault.toml")).unwrap().contains(&token));
    assert!(!audit_log(&dir).contains(&token));
}

// ---- audit --------------------------------------------------------------------------------------

#[tokio::test]
async fn every_change_and_failure_is_audited_without_secrets() {
    let (dir, app) = fixture("audit");
    let made = adm(&app, "POST", "/v1/admin/users", json!({ "name": "nick" })).await;
    let link = made.v["link"].as_str().unwrap().to_string();
    adm(&app, "POST", "/v1/admin/users/nick/grants", json!({ "folder": "docs", "access": "read" })).await;
    let t = adm(&app, "POST", "/v1/admin/users/nick/tokens", json!({ "label": "k1" })).await;
    adm(&app, "POST", "/v1/admin/tokens/k1/revoke", json!({})).await;
    adm(&app, "DELETE", "/v1/admin/users/nick/grants?folder=docs", Value::Null).await;
    adm(&app, "PATCH", "/v1/admin/users/nick", json!({ "role": "owner" })).await;
    adm(&app, "PATCH", "/v1/admin/users/nick", json!({ "status": "disabled" })).await;
    adm(&app, "PATCH", "/v1/admin/users/nick", json!({ "status": "active" })).await;
    adm(&app, "POST", &format!("/v1/admin/invites/{}/revoke", made.v["id"].as_str().unwrap()), json!({})).await;
    adm(&app, "POST", "/v1/admin/users/bulk", json!({ "lines": "zed1\nzed2" })).await;
    adm(&app, "PATCH", "/v1/admin/users/nick", json!({ "status": "disabled" })).await;
    adm(&app, "DELETE", "/v1/admin/users/nick?confirm_name=nick", Value::Null).await;
    // Failures: duplicate, unknown user, not allowed.
    adm(&app, "POST", "/v1/admin/users", json!({ "name": "sam" })).await;
    adm(&app, "PATCH", "/v1/admin/users/ghost", json!({ "role": "user" })).await;
    call(&app, Some(ALICE_ROOT), "GET", "/v1/admin/users", "", &[]).await;

    let log = audit_log(&dir);
    for action in ["user.create", "invite.new", "grant.add", "grant.rm", "token.new", "token.revoke", "user.role", "user.disable", "user.enable", "invite.revoke", "user.bulk", "user.delete"] {
        assert!(log.contains(&format!("\"action\":\"{action}\"")), "missing {action} in:\n{log}");
    }
    let line = log.lines().find(|l| l.contains("\"action\":\"user.create\"")).unwrap();
    let v: Value = serde_json::from_str(line).unwrap();
    assert_eq!((v["actor"].as_str(), v["path"].as_str(), v["result"].as_str(), v["via"].as_str()), (Some("sam"), Some("nick"), Some("ok"), Some("token:sam-admin")));
    assert!(log.lines().any(|l| l.contains("\"action\":\"user.create\"") && l.contains("\"result\":\"conflict\"")), "failure audited");
    assert!(log.lines().any(|l| l.contains("\"action\":\"user.update\"") && l.contains("\"result\":\"not_found\"")));
    assert!(log.lines().any(|l| l.contains("\"action\":\"auth\"") && l.contains("admin-api") && l.contains("forbidden")));
    // No secrets.
    for secret in [token_of(&link).split('.').nth(1).unwrap().to_string(), t.v["token"].as_str().unwrap().to_string(), PW.to_string(), ADMIN.to_string(), "argon2".to_string()] {
        assert!(!log.contains(&secret), "{secret} reached the audit log");
    }

    // The JSON view filters and limits.
    let all = adm(&app, "GET", "/v1/admin/users/audit?limit=500", Value::Null).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.raw.body);
    let events = all.v["events"].as_array().unwrap();
    assert!(events.len() >= 12);
    assert!(events.iter().all(|e| ["user.", "invite.", "grant.", "token.", "login", "access."].iter().any(|p| e["action"].as_str().unwrap().starts_with(p))));
    assert!(!all.raw.body.contains(ADMIN));
    let only = adm(&app, "GET", "/v1/admin/users/audit?action=grant.add", Value::Null).await;
    assert_eq!(only.v["events"].as_array().unwrap().len(), 1);
    assert_eq!(adm(&app, "GET", "/v1/admin/users/audit?limit=2", Value::Null).await.v["events"].as_array().unwrap().len(), 2);
    assert_eq!(adm(&app, "GET", "/v1/admin/users/audit?actor=nobody", Value::Null).await.v["events"].as_array().unwrap().len(), 0);
    assert_eq!(adm(&app, "GET", "/v1/admin/users/audit?since=99999999999", Value::Null).await.v["events"].as_array().unwrap().len(), 0);
    assert_eq!(adm(&app, "GET", "/v1/admin/users/audit?limit=0", Value::Null).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(adm(&app, "GET", "/v1/admin/users/audit?since=yesterday", Value::Null).await.status, StatusCode::BAD_REQUEST);
}

// ---- limits -------------------------------------------------------------------------------------

#[tokio::test]
async fn admin_writes_and_bulk_calls_are_rate_limited() {
    let (_dir, app) = fixture("limits");
    // 60 writes a minute per admin; reads are not counted.
    let mut first_429 = None;
    for i in 0..70 {
        let r = adm(&app, "POST", "/v1/admin/users", json!({ "name": format!("u{i:03}") })).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            first_429 = Some(i);
            assert!(r.raw.headers.get("retry-after").is_some());
            assert_eq!(r.v["error"]["code"], "rate_limited");
            break;
        }
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw.body);
    }
    assert_eq!(first_429, Some(60));
    assert_eq!(adm(&app, "GET", "/v1/admin/users", Value::Null).await.status, StatusCode::OK, "reads still work");
    // The limit is per admin: carl still writes.
    let r = call(&app, Some(CARL), "POST", "/v1/admin/users", &json!({ "name": "fromcarl" }).to_string(), &[]).await;
    assert_eq!(r.status, StatusCode::CREATED);

    // 10 bulk calls an hour per admin (dry runs count).
    let (_d2, app2) = fixture("limits-bulk");
    let mut first = None;
    for i in 0..14 {
        let r = adm(&app2, "POST", "/v1/admin/users/bulk", json!({ "lines": "x1", "dry_run": true })).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            first = Some(i);
            break;
        }
        assert_eq!(r.status, StatusCode::OK);
    }
    assert_eq!(first, Some(10));
}

#[tokio::test]
async fn failed_admin_auth_is_throttled_per_address() {
    let (_dir, app) = fixture("auth-throttle");
    let mut limited = false;
    for _ in 0..80 {
        let r = send(&app, "GET", "/v1/admin/users", &[("authorization", "Bearer wrong".to_string()), ("x-forwarded-for", "10.47.0.1".to_string())], "").await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "bad tokens from one address were never limited");
    // A valid admin from another address is unaffected.
    assert_eq!(call(&app, Some(ADMIN), "GET", "/v1/admin/users", "", &[]).await.status, StatusCode::OK);
}
