//! Q12 follow-ups: a failed save never burns an invite without a user, and user names are unique
//! ignoring case on every creation path.
mod common;

use std::fs;

use axum::{http::StatusCode, Router};
use common::*;

const HOSTN: &str = "vault.test";
const PW2: &str = "a-new-long-password";

fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = web_setup(name);
    let h = vault::auth::hash_password(PW).unwrap();
    let p = dir.join("vault.toml");
    let t = fs::read_to_string(&p).unwrap();
    fs::write(&p, format!("{t}\n[[users]]\nname = \"sam\"\nrole = \"admin\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n")).unwrap();
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

fn hs(session: &str, ip: &str) -> Vec<(&'static str, String)> {
    let cookie = if session.is_empty() { format!("vault_csrf={CSRF}") } else { format!("vault_csrf={CSRF}; {session}") };
    vec![
        ("content-type", "application/x-www-form-urlencoded".to_string()),
        ("cookie", cookie),
        ("x-forwarded-for", ip.to_string()),
        ("host", HOSTN.to_string()),
    ]
}

async fn get(app: &Router, session: &str, ip: &str, uri: &str) -> Resp {
    send(app, "GET", uri, &hs(session, ip), "").await
}

async fn post(app: &Router, session: &str, ip: &str, uri: &str, body: &str) -> Resp {
    send(app, "POST", uri, &hs(session, ip), &format!("csrf={CSRF}&{body}")).await
}

fn cfg_of(dir: &std::path::Path) -> vault::config::Config {
    vault::config::Config::load(&dir.join("vault.toml")).unwrap()
}

fn invite_in(r: &Resp) -> String {
    let i = r.body.find("/invite/inv_").unwrap_or_else(|| panic!("no invite link in {}", r.body));
    let rest = &r.body[i + "/invite/".len()..];
    rest[..rest.find('"').unwrap()].to_string()
}

/// Admin session with the password already confirmed.
async fn admin(app: &Router, ip: &str) -> String {
    let sam = login(app, "sam", PW, ip).await;
    let r = post(app, &sam, ip, "/admin/reauth", &format!("password={PW}&next=%2Fadmin%2Fusers")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    sam
}

async fn make_invite(app: &Router, sam: &str, ip: &str) -> String {
    let r = post(app, sam, ip, "/admin/users/new", "mode=invite-link").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    invite_in(&r)
}

async fn invite_get(app: &Router, ip: &str, token: &str) -> Resp {
    send(app, "GET", &format!("/invite/{token}"), &[("x-forwarded-for", ip.to_string()), ("host", HOSTN.to_string())], "").await
}

async fn redeem(app: &Router, ip: &str, token: &str, name: &str, pw: &str) -> Resp {
    let body = format!("csrf={CSRF}&name={name}&password={pw}&password_confirm={pw}");
    send(app, "POST", &format!("/invite/{token}"), &form_headers(vec![("x-forwarded-for", ip.to_string()), ("host", HOSTN.to_string())]), &body).await
}

/// The text of the error paragraph.

fn config_text(dir: &std::path::Path) -> String {
    fs::read_to_string(dir.join("vault.toml")).unwrap()
}

fn open_invites(dir: &std::path::Path) -> usize {
    vault::invites::InviteStore::load(dir).unwrap().invites.iter().filter(|i| i.used_at.is_none() && i.revoked_at.is_none()).count()
}

#[tokio::test]
async fn failed_invite_save_leaves_no_user_and_the_link_redeemable() {
    let (dir, app) = fixture("q12fix_inv_fail");
    let sam = admin(&app, "10.140.0.1").await;
    let token = make_invite(&app, &sam, "10.140.0.1").await;
    let before = config_text(&dir);
    vault::util::fault_arm(&dir, "invites", 1);
    let r = redeem(&app, "10.140.0.2", &token, "newbie", PW2).await;
    assert!(r.status.is_server_error(), "{} {}", r.status, r.body);
    // The config was written first and then put back: no user, same file content, link still open.
    assert!(cfg_of(&dir).user("newbie").is_none());
    assert_eq!(config_text(&dir), before);
    assert_eq!(open_invites(&dir), 1);
    assert_eq!(invite_get(&app, "10.140.0.2", &token).await.status, StatusCode::OK);
    // The same link works once the disk is fine again, exactly once.
    let ok = redeem(&app, "10.140.0.3", &token, "newbie", PW2).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(cfg_of(&dir).user("newbie").is_some());
    assert_eq!(open_invites(&dir), 0);
    assert_eq!(redeem(&app, "10.140.0.4", &token, "again", PW2).await.status, StatusCode::GONE);
    assert!(cfg_of(&dir).user("again").is_none());
}

#[tokio::test]
async fn failed_config_save_leaves_no_user_and_the_link_redeemable() {
    let (dir, app) = fixture("q12fix_cfg_fail");
    let sam = admin(&app, "10.141.0.1").await;
    let token = make_invite(&app, &sam, "10.141.0.1").await;
    let before = config_text(&dir);
    vault::util::fault_arm(&dir, "config", 1);
    let r = redeem(&app, "10.141.0.2", &token, "newbie", PW2).await;
    assert!(r.status.is_server_error(), "{} {}", r.status, r.body);
    assert!(cfg_of(&dir).user("newbie").is_none());
    assert_eq!(config_text(&dir), before);
    assert_eq!(open_invites(&dir), 1, "the invite was not burned");
    let ok = redeem(&app, "10.141.0.3", &token, "newbie", PW2).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(cfg_of(&dir).user("newbie").is_some());
}

#[tokio::test]
async fn set_password_redeem_has_the_same_guarantee() {
    let (dir, app) = fixture("q12fix_setpw");
    let sam = admin(&app, "10.142.0.1").await;
    let r = post(&app, &sam, "10.142.0.1", "/admin/users/new", "mode=single&name=oldway").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let token = invite_in(&r);
    for what in ["invites", "config"] {
        vault::util::fault_arm(&dir, what, 1);
        let r = redeem(&app, "10.142.0.2", &token, "", PW2).await;
        assert!(r.status.is_server_error(), "{what}: {} {}", r.status, r.body);
        assert!(cfg_of(&dir).user("oldway").unwrap().password_hash.is_none(), "{what}: password must not be set");
        assert_eq!(open_invites(&dir), 1, "{what}: invite must stay open");
    }
    let ok = redeem(&app, "10.142.0.3", &token, "", PW2).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(cfg_of(&dir).user("oldway").unwrap().password_hash.is_some());
    assert_eq!(open_invites(&dir), 0);
    assert_eq!(login(&app, "oldway", PW2, "10.142.0.4").await.is_empty(), false);
}

#[tokio::test]
async fn names_differing_only_in_case_are_refused_on_the_web_paths() {
    let (dir, app) = fixture("q12fix_case_web");
    let sam = admin(&app, "10.143.0.1").await;
    let n = cfg_of(&dir).users.len();
    // Admin-typed name (single).
    for name in ["Alice", "ALICE", "Alice"] {
        let r = post(&app, &sam, "10.143.0.1", "/admin/users/new", &format!("mode=single&name={name}")).await;
        assert!(!r.body.contains("/invite/inv_"), "{name}: {}", r.body);
        assert!(r.body.contains("already exists"), "{name}: {}", r.body);
    }
    // Bulk, also inside one batch.
    let r = post(&app, &sam, "10.143.0.1", "/admin/users/new", "mode=commit&lines=BOB%0Afresh").await;
    assert!(!r.body.contains("/invite/inv_"), "{}", r.body);
    let r = post(&app, &sam, "10.143.0.1", "/admin/users/new", "mode=commit&lines=Zed%0Azed").await;
    assert!(!r.body.contains("/invite/inv_"), "{}", r.body);
    assert_eq!(cfg_of(&dir).users.len(), n, "nothing was created");
    // Name-less invite.
    let token = make_invite(&app, &sam, "10.143.0.1").await;
    let r = redeem(&app, "10.143.0.2", &token, "SAM", PW2).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(cfg_of(&dir).users.len(), n);
    // Lowercase flows still work, and lookup stays exact.
    let r = post(&app, &sam, "10.143.0.1", "/admin/users/new", "mode=single&name=fresh").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(redeem(&app, "10.143.0.3", &token, "zed", PW2).await.status, StatusCode::OK);
    let c = cfg_of(&dir);
    assert!(c.user("fresh").is_some() && c.user("zed").is_some());
    assert!(c.user("Alice").is_none(), "lookup is still exact");
}

#[test]
fn library_creation_paths_refuse_case_variants() {
    use vault::users_admin::{self as ua, CreateCtx, NewUser};
    let dir = web_setup("q12fix_case_lib");
    let mut cfg = cfg_of(&dir);
    let ctx = CreateCtx { actor: None, now: 1, reserved_names: vec![], confirm_root: false };
    let e = ua::create_user(&mut cfg, &NewUser::new("Alice"), &ctx).unwrap_err();
    assert!(e.message.contains("already exists"), "{}", e.message);
    let e = ua::create_user_with_hash(&mut cfg, "BOB", vault::config::Role::User, "x".into(), None, 1).unwrap_err();
    assert!(e.message.contains("already exists"), "{}", e.message);
    let n = cfg.users.len();
    ua::create_user(&mut cfg, &NewUser::new("dora"), &ctx).unwrap();
    assert!(ua::create_user(&mut cfg, &NewUser::new("Dora"), &ctx).is_err());
    ua::create_user_with_hash(&mut cfg, "erin", vault::config::Role::User, "x".into(), None, 1).unwrap();
    assert!(ua::name_taken(&cfg, "ERIN") && !ua::name_taken(&cfg, "erin2"));
    assert_eq!(cfg.users.len(), n + 2);
    let mut store = vault::invites::InviteStore::default();
    let rep = ua::bulk_create(&mut cfg, &mut store, "Frank\nfrank\n", &ctx, false, None).unwrap();
    assert!(!rep.committed && cfg.users.len() == n + 2);
}
