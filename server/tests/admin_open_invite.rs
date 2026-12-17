//! Q12: name-less "new user" invites. The admin presses one button; the invitee chooses their own
//! name and password on `/invite/{token}`; the account is created when they submit.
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
fn error_text(r: &Resp) -> String {
    let i = r.body.find("<p class=\"error\" role=\"alert\">").unwrap_or_else(|| panic!("no error in {}", r.body));
    let rest = &r.body[i + "<p class=\"error\" role=\"alert\">".len()..];
    rest[..rest.find("</p>").unwrap()].to_string()
}

fn expire_all(dir: &std::path::Path) {
    let mut s = vault::invites::InviteStore::load(dir).unwrap();
    for i in &mut s.invites {
        i.expires_at = 1;
    }
    s.save(dir).unwrap();
}

#[tokio::test]
async fn new_page_is_one_button_and_makes_a_nameless_invite_shown_once() {
    let (dir, app) = fixture("q12_create");
    let sam = admin(&app, "10.120.0.1").await;
    let page = get(&app, &sam, "10.120.0.1", "/admin/users/new").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Create invite link") && page.body.contains("value=\"invite-link\""), "{}", page.body);
    assert!(!page.body.contains("name=\"name\""), "no name field");
    assert!(page.body.contains("choose their own name and password"));
    assert!(page.header("content-security-policy").contains("script-src 'none'") && page.header("cache-control").contains("no-store"));
    assert!(!page.body.contains("<script"));
    // Without a recent password confirmation it asks and creates nothing.
    let other = login(&app, "sam", PW, "10.120.0.2").await;
    let r = post(&app, &other, "10.120.0.2", "/admin/users/new", "mode=invite-link").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("type=\"password\"") && !r.body.contains("/invite/inv_"));
    let users_before = cfg_of(&dir).users.len();
    let c = post(&app, &sam, "10.120.0.1", "/admin/users/new", "mode=invite-link").await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    assert!(c.header("cache-control").contains("no-store") && c.header("pragma") == "no-cache");
    assert!(c.body.contains(&format!("http://{HOSTN}/invite/inv_")));
    let token = invite_in(&c);
    assert_eq!(cfg_of(&dir).users.len(), users_before, "no user yet");
    // Stored: kind new-user, no user, only a hash.
    let store = vault::invites::InviteStore::load(&dir).unwrap();
    assert_eq!(store.invites.len(), 1);
    assert_eq!(store.invites[0].kind, vault::invites::InviteKind::NewUser);
    assert_eq!(store.invites[0].user, "");
    assert!(!fs::read_to_string(dir.join("invites.toml")).unwrap().contains(token.split_once('.').unwrap().1));
    // The users list shows it in a card, with a revoke button and no secret.
    let list = get(&app, &sam, "10.120.0.1", "/admin/users").await;
    assert!(list.body.contains("Open invite links") && list.body.contains(">open<") && list.body.contains("value=\"invite-revoke\""), "{}", list.body);
    assert!(!list.body.contains(token.split_once('.').unwrap().1));
    // Two invites can be open at once (one does not replace the other).
    let t2 = make_invite(&app, &sam, "10.120.0.1").await;
    assert_ne!(token, t2);
    assert_eq!(invite_get(&app, "10.120.0.3", &token).await.status, StatusCode::OK);
    assert_eq!(invite_get(&app, "10.120.0.3", &t2).await.status, StatusCode::OK);
}

#[tokio::test]
async fn redeem_with_a_good_name_creates_the_member_and_sets_the_password() {
    let (dir, app) = fixture("q12_redeem");
    let sam = admin(&app, "10.121.0.1").await;
    let token = make_invite(&app, &sam, "10.121.0.1").await;
    let page = invite_get(&app, "10.121.0.2", &token).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("name=\"name\"") && page.body.contains("name=\"password\"") && page.body.contains("name=\"password_confirm\""));
    assert!(page.header("content-security-policy").contains("script-src 'none'") && page.header("cache-control").contains("no-store"));
    assert!(!page.body.contains("<script") && !page.body.contains("alice"), "no list of users");
    // A mismatched password is a form error; the account is not made and the invite stays open.
    let bad = send(&app, "POST", &format!("/invite/{token}"), &form_headers(vec![("x-forwarded-for", "10.121.0.2".into())]),
        &format!("csrf={CSRF}&name=newbie&password={PW2}&password_confirm=different-different")).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert!(bad.body.contains("name=\"name\"") && bad.body.contains("value=\"newbie\""));
    assert!(cfg_of(&dir).user("newbie").is_none());
    let ok = redeem(&app, "10.121.0.2", &token, "newbie", PW2).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.body.contains("Account created") && ok.body.contains("/login"));
    let c = cfg_of(&dir);
    let u = c.user("newbie").expect("user created");
    assert_eq!(u.role, vault::config::Role::User);
    assert!(u.is_active() && u.password_hash.is_some() && u.quota_mb.is_none());
    assert_eq!(u.grants.len(), 1);
    assert_eq!(u.grants[0].folder, "newbie");
    assert_eq!(u.grants[0].access, vault::config::Access::ReadWrite);
    assert_eq!(u.delegate, vec!["newbie".to_string()]);
    assert_eq!(u.created_by.as_deref(), Some("sam"));
    // The chosen password logs in; the old link is dead.
    let s = login(&app, "newbie", PW2, "10.121.0.3").await;
    assert_eq!(get(&app, &s, "10.121.0.3", "/account").await.status, StatusCode::OK);
    assert_eq!(invite_get(&app, "10.121.0.2", &token).await.status, StatusCode::GONE);
    assert_eq!(redeem(&app, "10.121.0.4", &token, "other", PW2).await.status, StatusCode::GONE);
    assert!(cfg_of(&dir).user("other").is_none());
    // Audit: both events with the chosen name, no secret.
    let log = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(log.lines().any(|l| l.contains("\"action\":\"user.create\"") && l.contains("newbie") && l.contains("\"via\":\"invite\"")), "{log}");
    assert!(log.lines().any(|l| l.contains("\"action\":\"invite.redeem\"") && l.contains("newbie")));
    assert!(!log.contains(PW2) && !log.contains(token.split_once('.').unwrap().1));
    // The used invite is no longer listed as open.
    let list = get(&app, &sam, "10.121.0.1", "/admin/users").await;
    assert!(!list.body.contains("Open invite links"));
}

#[tokio::test]
async fn refused_names_all_give_the_same_message_and_leave_the_invite_open() {
    let (dir, app) = fixture("q12_names");
    let sam = admin(&app, "10.122.0.1").await;
    let token = make_invite(&app, &sam, "10.122.0.1").await;
    let mut msgs = Vec::new();
    // At most 4 refusals per invite (5 wrong tries lock it), spread over addresses.
    for (n, name) in ["alice", "ALICE", "vault", "audit"].iter().enumerate() {
        let r = redeem(&app, &format!("10.122.1.{n}"), &token, name, PW2).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{name}: {}", r.body);
        msgs.push(error_text(&r));
        assert!(r.body.contains("name=\"name\""), "form shown again");
    }
    assert!(msgs.iter().all(|m| m == &msgs[0]), "{msgs:?}");
    assert!(msgs[0].contains("not available") && !msgs[0].contains("alice") && !msgs[0].contains("reserved") && !msgs[0].contains("exists"));
    // Invalid characters: the same message (a fresh invite so the try limit is not hit).
    let t2 = make_invite(&app, &sam, "10.122.0.1").await;
    for (n, name) in ["bad%20name", "a%2Fb", "x%40y", "%20", "new", "bulk"].iter().enumerate().take(4) {
        let r = redeem(&app, &format!("10.122.2.{n}"), &t2, name, PW2).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{name}: {}", r.body);
        assert_eq!(error_text(&r), msgs[0], "{name}");
    }
    // Nothing was created, and both invites still work.
    assert_eq!(cfg_of(&dir).users.len(), 4, "alice bob carol sam only");
    let ok = redeem(&app, "10.122.3.1", &token, "fresh1", PW2).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    let ok = redeem(&app, "10.122.3.2", &t2, "fresh2", PW2).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    // "new" and "bulk" are page names: refused too (checked directly, new invite).
    let t3 = make_invite(&app, &sam, "10.122.0.1").await;
    for (n, name) in ["bulk", "new"].iter().enumerate() {
        let r = redeem(&app, &format!("10.122.4.{n}"), &t3, name, PW2).await;
        assert_eq!(error_text(&r), msgs[0]);
    }
}

#[tokio::test]
async fn refused_names_are_rate_limited_per_invite() {
    let (dir, app) = fixture("q12_rate");
    let sam = admin(&app, "10.123.0.1").await;
    let token = make_invite(&app, &sam, "10.123.0.1").await;
    let mut last = StatusCode::OK;
    for n in 0..7 {
        last = redeem(&app, &format!("10.123.1.{n}"), &token, "alice", PW2).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // Even a good name is held back while the invite is locked.
    let r = redeem(&app, "10.123.2.1", &token, "goodname", PW2).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(cfg_of(&dir).user("goodname").is_none());
    // The per-address limit also applies.
    let t2 = make_invite(&app, &sam, "10.123.0.1").await;
    let mut st = StatusCode::OK;
    for _ in 0..12 {
        st = redeem(&app, "10.123.9.9", &t2, "alice", PW2).await.status;
    }
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn one_invite_makes_one_user_and_one_name_makes_one_user() {
    let (dir, app) = fixture("q12_race");
    let sam = admin(&app, "10.124.0.1").await;
    // Same invite, two different names at once.
    let token = make_invite(&app, &sam, "10.124.0.1").await;
    let (a, b) = tokio::join!(redeem(&app, "10.124.1.1", &token, "twin-a", PW2), redeem(&app, "10.124.1.2", &token, "twin-b", PW2));
    let mut codes = vec![a.status.as_u16(), b.status.as_u16()];
    codes.sort();
    assert_eq!(codes, vec![200, 410], "{} / {}", a.body, b.body);
    let c = cfg_of(&dir);
    assert_eq!(c.user("twin-a").is_some() as u8 + c.user("twin-b").is_some() as u8, 1);
    // Two invites, the same name at once.
    let t1 = make_invite(&app, &sam, "10.124.0.1").await;
    let t2 = make_invite(&app, &sam, "10.124.0.1").await;
    let (a, b) = tokio::join!(redeem(&app, "10.124.2.1", &t1, "same", PW2), redeem(&app, "10.124.2.2", &t2, "Same", PW2));
    let mut codes = vec![a.status.as_u16(), b.status.as_u16()];
    codes.sort();
    assert_eq!(codes, vec![200, 409], "{} / {}", a.body, b.body);
    let c = cfg_of(&dir);
    assert_eq!(c.users.iter().filter(|u| u.name.eq_ignore_ascii_case("same")).count(), 1);
}

#[tokio::test]
async fn expired_and_revoked_nameless_invites_fail_like_other_invites() {
    let (dir, app) = fixture("q12_dead");
    let sam = admin(&app, "10.125.0.1").await;
    // Revoked from the list.
    let token = make_invite(&app, &sam, "10.125.0.1").await;
    let id = token.split('.').next().unwrap();
    let r = post(&app, &sam, "10.125.0.1", "/admin/users/new", &format!("mode=invite-revoke&id={id}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header("location"), "/admin/users?done=invite-revoked");
    assert_eq!(invite_get(&app, "10.125.1.1", &token).await.status, StatusCode::GONE);
    let r = redeem(&app, "10.125.1.2", &token, "ghost", PW2).await;
    assert_eq!(r.status, StatusCode::GONE);
    assert!(cfg_of(&dir).user("ghost").is_none());
    // Revoking a user's password invite through the new mode is refused; unknown id too.
    let r = post(&app, &sam, "10.125.0.1", "/admin/users/new", "mode=invite-revoke&id=inv_nope").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Expired.
    let t2 = make_invite(&app, &sam, "10.125.0.1").await;
    let list = get(&app, &sam, "10.125.0.1", "/admin/users").await;
    assert!(list.body.contains(">open<"));
    expire_all(&dir);
    assert_eq!(invite_get(&app, "10.125.1.3", &t2).await.status, StatusCode::GONE);
    assert_eq!(redeem(&app, "10.125.1.4", &t2, "late", PW2).await.status, StatusCode::GONE);
    assert!(cfg_of(&dir).user("late").is_none());
    let list = get(&app, &sam, "10.125.0.1", "/admin/users").await;
    assert!(list.body.contains(">expired<") && !list.body.contains("value=\"invite-revoke\""), "{}", list.body);
    // Garbage token.
    assert_eq!(invite_get(&app, "10.125.1.5", "inv_x.nope").await.status, StatusCode::GONE);
    assert_eq!(redeem(&app, "10.125.1.6", "inv_x.nope", "x", PW2).await.status, StatusCode::GONE);
}

#[tokio::test]
async fn name_typed_by_the_admin_still_works_and_old_invites_are_unaffected() {
    let (dir, app) = fixture("q12_compat");
    let sam = admin(&app, "10.126.0.1").await;
    let r = post(&app, &sam, "10.126.0.1", "/admin/users/new", "mode=single&name=oldway").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let token = invite_in(&r);
    assert!(cfg_of(&dir).user("oldway").is_some());
    let page = invite_get(&app, "10.126.0.2", &token).await;
    assert!(page.body.contains("oldway") && !page.body.contains("name=\"name\""), "{}", page.body);
    // A name field posted to a password invite is ignored.
    let ok = redeem(&app, "10.126.0.2", &token, "somebody-else", PW2).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(cfg_of(&dir).user("somebody-else").is_none());
    assert!(cfg_of(&dir).user("oldway").unwrap().password_hash.is_some());
    // The listing card does not show password invites.
    let list = get(&app, &sam, "10.126.0.1", "/admin/users").await;
    assert!(!list.body.contains("Open invite links"));
}

#[test]
fn a_peer_alias_is_a_taken_name_with_the_same_message() {
    let dir = web_setup("q12_alias");
    let mut cfg = cfg_of(&dir);
    let mut store = vault::invites::InviteStore::default();
    let issued = vault::invites::create_new_user(&mut store, &cfg, Some("sam"), None, 1000).unwrap();
    let reserved = vec!["friend".to_string()];
    let e = vault::invites::redeem_new_user(&mut store, &mut cfg, &issued.token, "Friend", PW2, &reserved, &[], 1001).unwrap_err();
    assert_eq!(e.message, vault::invites::name_unavailable().message);
    assert!(store.invites[0].used_at.is_none() && cfg.user("Friend").is_none());
    let name = vault::invites::redeem_new_user(&mut store, &mut cfg, &issued.token, "friendly", PW2, &reserved, &[], 1002).unwrap();
    assert_eq!(name, "friendly");
    assert!(store.invites[0].used_at.is_some());
    // Second use fails as an invalid invite, not as a name error.
    let e = vault::invites::redeem_new_user(&mut store, &mut cfg, &issued.token, "another", PW2, &reserved, &[], 1003).unwrap_err();
    assert_eq!(e.message, vault::invites::invalid_invite().message);
}
