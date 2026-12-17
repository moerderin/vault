//! B5: the access-request pages `/access`, `/access/{id}`, `/account/access`, `/admin/access`.
mod common;

use std::{fs, path::PathBuf};

use axum::{http::StatusCode, Router};
use common::*;
use vault::{
    access::{
        model::{AccessRequest, GrantRef, Notified, OutRequest, RequestStatus},
        AccessStore,
    },
    config::{sha256_hex, Access, AccessConfig},
    peer::{identity::Identity, ops::PeerGrants, registry::Registry},
};

const HOSTN: &str = "vault.test";
const ID: &str = "ar_01JVIEWAAAAA";
const SCRIPT: &str = "<script>alert(1)</script>\"'&<img src=x onerror=alert(2)>";
const SECRET_FOLDER: &str = "secret-folder-name";

fn now() -> u64 {
    vault::util::now_secs()
}

fn fixture(name: &str, introduced: bool) -> (PathBuf, Router) {
    let dir = web_setup(name);
    let h = vault::auth::hash_password(PW).unwrap();
    let p = dir.join("vault.toml");
    let t = fs::read_to_string(&p).unwrap();
    let extra = format!(
        "\n[[users]]\nname = \"root\"\nrole = \"admin\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\
\n[[users]]\nname = \"sam\"\npassword_hash = \"{h}\"\n\
[[users.grants]]\nfolder = \"projects\"\naccess = \"readwrite\"\ndelegate = true\n\
[[users.grants]]\nfolder = \"private\"\naccess = \"readwrite\"\n\
\n[[users]]\nname = \"dave\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"projects\", access = \"read\" }}]\n\
\n[peer]\nhost = \"{HOSTN}\"\n"
    );
    fs::write(&p, format!("{t}{extra}")).unwrap();
    let mut reg = Registry::default();
    let public = Identity::generate().public_b64();
    let users: Vec<String> = ["root", "sam", "dave", "alice", "bob", "carol"].iter().map(|s| s.to_string()).collect();
    if introduced {
        reg.add_introduced("s1.example", &public, None, &users, "sam", ID, now()).unwrap();
    } else {
        reg.add_pending("s1.example", &public, None, &users, now()).unwrap();
        reg.approve("s1.example", "test", now()).unwrap();
    }
    reg.save(&dir).unwrap();
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

fn add_request(dir: &std::path::Path, id: &str, paths: &[&str], level: Access, reason: &str) {
    let t = now();
    let r = AccessRequest {
        id: id.into(),
        to: "sam".into(),
        from: format!("kid{}@s1.example", id.len()),
        from_server: "s1.example".into(),
        keyid: "s1.example:abcd".into(),
        intro: false,
        level,
        paths: paths.iter().map(|s| s.to_string()).collect(),
        ask_available: paths.is_empty(),
        reason: reason.into(),
        duration_days_requested: Some(30),
        created_at: t,
        expires_at: t + 14 * 86_400,
        status: RequestStatus::Pending,
        snoozed_until: None,
        answered_at: None,
        answered_by: None,
        answer_via: None,
        answer: None,
        confirm_code_sha256: None,
        request_nonce: None,
        sig_created: None,
        notified: Notified::default(),
    };
    AccessStore::open(dir).unwrap().update_incoming(|b| b.insert(r, &AccessConfig::default(), t)).unwrap();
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

fn code_in(r: &Resp) -> String {
    let i = r.body.find("class=\"codebox\">").unwrap_or_else(|| panic!("no code in page: {}", r.body));
    let rest = &r.body[i + "class=\"codebox\">".len()..];
    rest[..rest.find('<').unwrap()].to_string()
}

fn status_of(dir: &std::path::Path, id: &str) -> RequestStatus {
    AccessStore::open(dir).unwrap().load_incoming().unwrap().get(id).unwrap().status
}

#[tokio::test]
async fn anonymous_is_sent_to_login() {
    let (dir, app) = fixture("b5_anon", false);
    add_request(&dir, ID, &["projects/x"], Access::Read, "hi");
    for (m, uri) in [
        ("GET", "/access".to_string()),
        ("GET", format!("/access/{ID}")),
        ("POST", format!("/access/{ID}/answer")),
        ("POST", format!("/access/{ID}/snooze")),
        ("POST", format!("/access/{ID}/revoke")),
        ("GET", "/account/access".to_string()),
        ("POST", "/account/access/request".to_string()),
        ("POST", "/account/access/confirm-key".to_string()),
        ("POST", format!("/account/access/{ID}/withdraw")),
        ("POST", format!("/account/access/{ID}/release")),
        ("GET", "/admin/access".to_string()),
    ] {
        let r = send(&app, m, &uri, &hs("", "10.70.0.1"), &format!("csrf={CSRF}&decision=grant")).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{m} {uri}");
        assert!(r.header("location").starts_with("/login"), "{m} {uri}: {}", r.header("location"));
    }
    assert_eq!(status_of(&dir, ID), RequestStatus::Pending);
}

#[tokio::test]
async fn reason_and_paths_are_escaped_everywhere() {
    let (dir, app) = fixture("b5_escape", false);
    add_request(&dir, ID, &["projects/<b>x</b>"], Access::Read, SCRIPT);
    let sam = login(&app, "sam", PW, "10.70.1.1").await;
    for uri in ["/access".to_string(), format!("/access/{ID}")] {
        let r = get(&app, &sam, "10.70.1.1", &uri).await;
        assert_eq!(r.status, StatusCode::OK, "{uri}");
        assert!(!r.body.contains("<script>alert"), "{uri}: raw script in page");
        assert!(!r.body.contains("<img src=x"), "{uri}: raw tag in page");
        assert!(!r.body.contains("<b>x</b>"), "{uri}: raw path markup");
        assert!(r.header("content-security-policy").contains("script-src 'none'"));
        assert!(r.header("cache-control").contains("no-store"));
        assert!(!r.body.contains("<script"), "{uri}: any script element");
    }
    let d = get(&app, &sam, "10.70.1.1", &format!("/access/{ID}")).await;
    assert!(d.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "{}", d.body);
    assert!(d.body.contains("Untrusted"));
    // The sender's own page (requests it sent): messages from the other server are escaped too.
    let t = now();
    AccessStore::open(&dir)
        .unwrap()
        .update_outgoing(|b| {
            b.requests.push(OutRequest {
                id: "ar_01JVIEWOUT01".into(),
                user: "dave".into(),
                to: "nick".into(),
                to_server: "s1.example".into(),
                level: Access::Read,
                paths: vec!["<i>p</i>".into()],
                ask_available: false,
                reason: "r".into(),
                duration_days: None,
                created_at: t,
                expires_at: t + 100,
                status: RequestStatus::Denied,
                answered_at: Some(t),
                grants: vec![],
                message: SCRIPT.into(),
                next_poll: None,
                polls: 0,
            });
            Ok(())
        })
        .unwrap();
    let dave = login(&app, "dave", PW, "10.70.1.2").await;
    let a = get(&app, &dave, "10.70.1.2", "/account/access").await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.body.contains("ar_01JVIEWOUT01"));
    assert!(!a.body.contains("<script>alert") && !a.body.contains("<img src=x") && !a.body.contains("<i>p</i>"), "{}", a.body);
    assert!(a.body.contains("&lt;script&gt;"));
}

#[tokio::test]
async fn confirm_code_only_in_the_target_users_page() {
    let (dir, app) = fixture("b5_code", false);
    add_request(&dir, ID, &["projects/x"], Access::Read, "please");
    let sam = login(&app, "sam", PW, "10.70.2.1").await;
    let dave = login(&app, "dave", PW, "10.70.2.2").await;
    let root = login(&app, "root", PW, "10.70.2.3").await;
    let page = get(&app, &sam, "10.70.2.1", &format!("/access/{ID}")).await;
    assert_eq!(page.status, StatusCode::OK);
    let code = code_in(&page);
    assert_eq!(code.len(), 6);
    let stored = AccessStore::open(&dir).unwrap().load_incoming().unwrap().get(ID).unwrap().confirm_code_sha256.clone();
    assert_eq!(stored, Some(sha256_hex(code.as_bytes())), "the page shows the code whose hash is stored");
    // Nowhere else.
    for (s, ip, uri) in [
        (&sam, "10.70.2.1", "/access".to_string()),
        (&sam, "10.70.2.1", "/account/access".to_string()),
        (&sam, "10.70.2.1", "/view/".to_string()),
        (&dave, "10.70.2.2", format!("/access/{ID}")),
        (&dave, "10.70.2.2", "/access".to_string()),
        (&root, "10.70.2.3", format!("/access/{ID}")),
        (&root, "10.70.2.3", "/admin/access".to_string()),
    ] {
        let r = get(&app, s, ip, &uri).await;
        assert!(!r.body.contains(&code), "{uri} leaked the code");
        assert!(r.header("cache-control").contains("no-store"));
    }
    // A reload makes a new code (the old one stops working).
    let again = get(&app, &sam, "10.70.2.1", &format!("/access/{ID}")).await;
    assert_ne!(code_in(&again), code);
}

#[tokio::test]
async fn post_without_csrf_is_refused_and_changes_nothing() {
    let (dir, app) = fixture("b5_csrf", false);
    add_request(&dir, ID, &["projects/x"], Access::Read, "please");
    let sam = login(&app, "sam", PW, "10.70.3.1").await;
    // Wrong token.
    let r = send(&app, "POST", &format!("/access/{ID}/answer"), &hs(&sam, "10.70.3.1"), "csrf=wrong&decision=grant&folder=projects%2Fx&level=read").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // No cookie at all.
    let h: Vec<_> = hs(&sam, "10.70.3.1").into_iter().map(|(k, v)| if k == "cookie" { (k, sam.clone()) } else { (k, v) }).collect();
    let r = send(&app, "POST", &format!("/access/{ID}/answer"), &h, &format!("csrf={CSRF}&decision=grant&folder=projects%2Fx&level=read")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Foreign Origin.
    let mut h = hs(&sam, "10.70.3.1");
    h.push(("origin", "https://evil.example".to_string()));
    let r = send(&app, "POST", &format!("/access/{ID}/snooze"), &h, &format!("csrf={CSRF}&days=1")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    for uri in ["/account/access/request", "/account/access/confirm-key"] {
        let r = send(&app, "POST", uri, &hs(&sam, "10.70.3.1"), "csrf=nope&target=a@b.example").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri}");
    }
    assert_eq!(status_of(&dir, ID), RequestStatus::Pending);
    assert!(PeerGrants::load(&dir).unwrap().grants.is_empty());
}

#[tokio::test]
async fn other_users_get_404_and_cannot_act() {
    let (dir, app) = fixture("b5_other", false);
    add_request(&dir, ID, &["projects/x"], Access::Read, "TOPSECRET-REASON");
    let dave = login(&app, "dave", PW, "10.70.4.1").await;
    let root = login(&app, "root", PW, "10.70.4.2").await;
    let missing = "ar_01JVIEWNOPE0";
    let reference = get(&app, &dave, "10.70.4.1", &format!("/access/{missing}")).await;
    for (s, ip) in [(&dave, "10.70.4.1"), (&root, "10.70.4.2")] {
        let r = get(&app, s, ip, &format!("/access/{ID}")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.body, reference.body, "a foreign request looks exactly like a missing one");
        for action in ["answer", "snooze", "revoke"] {
            let r = post(&app, s, ip, &format!("/access/{ID}/{action}"), "decision=grant&folder=projects%2Fx&level=read&days=1").await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{action}");
        }
        let l = get(&app, s, ip, "/access").await;
        assert!(!l.body.contains("TOPSECRET-REASON") && !l.body.contains(ID));
    }
    // Requests sent by another user.
    let t = now();
    AccessStore::open(&dir)
        .unwrap()
        .update_outgoing(|b| {
            b.requests.push(OutRequest {
                id: "ar_01JVIEWOUT02".into(),
                user: "sam".into(),
                to: "nick".into(),
                to_server: "s1.example".into(),
                level: Access::Read,
                paths: vec![],
                ask_available: true,
                reason: "r".into(),
                duration_days: None,
                created_at: t,
                expires_at: t + 100,
                status: RequestStatus::Pending,
                answered_at: None,
                grants: vec![],
                message: String::new(),
                next_poll: None,
                polls: 0,
            });
            Ok(())
        })
        .unwrap();
    let r = post(&app, &dave, "10.70.4.1", "/account/access/ar_01JVIEWOUT02/withdraw", "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = post(&app, &dave, "10.70.4.1", "/account/access/confirm-key", "host=s1.example&fingerprint=x").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(status_of(&dir, ID), RequestStatus::Pending);
    assert_eq!(AccessStore::open(&dir).unwrap().load_outgoing().unwrap().get("ar_01JVIEWOUT02").unwrap().status, RequestStatus::Pending);
}

#[tokio::test]
async fn admin_page_is_metadata_only() {
    let (dir, app) = fixture("b5_admin", false);
    add_request(&dir, ID, &[SECRET_FOLDER], Access::Read, "TOPSECRET-REASON");
    let root = login(&app, "root", PW, "10.70.5.1").await;
    let sam = login(&app, "sam", PW, "10.70.5.2").await;
    let r = get(&app, &root, "10.70.5.1", "/admin/access").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("s1.example"), "{}", r.body);
    assert!(r.body.contains("<td>1</td>"));
    for needle in ["TOPSECRET-REASON", SECRET_FOLDER, ID, "kid"] {
        assert!(!r.body.contains(needle), "admin page shows {needle}");
    }
    // The admin is no target: no request page, no list entry, nothing to answer.
    let page = get(&app, &root, "10.70.5.1", &format!("/access/{ID}")).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    let list = get(&app, &root, "10.70.5.1", "/access").await;
    assert!(!list.body.contains("TOPSECRET-REASON") && !list.body.contains(SECRET_FOLDER));
    // A member cannot open the admin page.
    let r = get(&app, &sam, "10.70.5.2", "/admin/access").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn read_only_is_forced_for_introduced_servers() {
    let (dir, app) = fixture("b5_intro", true);
    add_request(&dir, ID, &["projects/x"], Access::ReadWrite, "please");
    let sam = login(&app, "sam", PW, "10.70.6.1").await;
    let page = get(&app, &sam, "10.70.6.1", &format!("/access/{ID}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("value=\"readwrite\""), "no write option for a new server: {}", page.body);
    assert!(page.body.contains("read only"));
    assert!(page.body.contains("fingerprint"));
    // The form says readwrite anyway: the grant is read.
    let r = post(&app, &sam, "10.70.6.1", &format!("/access/{ID}/answer"), "decision=grant&folder=projects%2Fx&level=readwrite&duration=7").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(status_of(&dir, ID), RequestStatus::Granted);
    let rows = PeerGrants::load(&dir).unwrap().grants;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].access, Access::Read);
    assert!(rows[0].expires_at.is_some(), "the shorter duration applies");
    // The granted page offers revoke; revoking ends the grant.
    let page = get(&app, &sam, "10.70.6.1", &format!("/access/{ID}")).await;
    assert!(page.body.contains("Revoke access"));
    assert!(!page.body.contains("class=\"codebox\""), "no code for a decided request");
    let r = post(&app, &sam, "10.70.6.1", &format!("/access/{ID}/revoke"), "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(status_of(&dir, ID), RequestStatus::Revoked);
    assert!(PeerGrants::load(&dir).unwrap().grants.iter().all(|g| g.revoked_at.is_some()));
}

#[tokio::test]
async fn paired_servers_may_get_readwrite_and_undelegable_folders_are_refused() {
    let (dir, app) = fixture("b5_paired", false);
    add_request(&dir, ID, &["projects/x", "private/y"], Access::ReadWrite, "please");
    let sam = login(&app, "sam", PW, "10.70.7.1").await;
    let page = get(&app, &sam, "10.70.7.1", &format!("/access/{ID}")).await;
    assert!(page.body.contains("value=\"readwrite\""));
    // `private` is not delegable: its box is disabled.
    assert!(page.body.contains("value=\"private/y\" disabled"), "{}", page.body);
    assert!(page.body.contains("value=\"projects/x\" checked"), "{}", page.body);
    // Forcing it anyway is refused and nothing is written.
    let r = post(&app, &sam, "10.70.7.1", &format!("/access/{ID}/answer"), "decision=grant&folder=private%2Fy&level=read").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(r.body.contains("not_delegable"));
    assert_eq!(status_of(&dir, ID), RequestStatus::Pending);
    assert!(PeerGrants::load(&dir).unwrap().grants.is_empty());
    // A narrower answer works: one folder, read.
    let r = post(&app, &sam, "10.70.7.1", &format!("/access/{ID}/answer"), "decision=grant&folder=projects%2Fx&level=read&duration=").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let rows = PeerGrants::load(&dir).unwrap().grants;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].folder, "projects/x");
    assert_eq!(rows[0].access, Access::Read);
}

#[tokio::test]
async fn deny_and_snooze_and_the_nav_banner() {
    let (dir, app) = fixture("b5_deny", false);
    add_request(&dir, ID, &["projects/x"], Access::Read, "please");
    add_request(&dir, "ar_01JVIEWBBBBB", &["projects/y"], Access::Read, "later");
    let sam = login(&app, "sam", PW, "10.70.8.1").await;
    let dave = login(&app, "dave", PW, "10.70.8.2").await;
    let home = get(&app, &sam, "10.70.8.1", "/view/").await;
    assert!(home.body.contains("Access requests (2)"), "{}", home.body);
    let other = get(&app, &dave, "10.70.8.2", "/view/").await;
    assert!(!other.body.contains("Access requests ("));
    let r = post(&app, &sam, "10.70.8.1", "/access/ar_01JVIEWBBBBB/snooze", "days=3").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = post(&app, &sam, "10.70.8.1", &format!("/access/{ID}/answer"), "decision=deny&message=no+thanks").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(status_of(&dir, ID), RequestStatus::Denied);
    assert!(PeerGrants::load(&dir).unwrap().grants.is_empty());
    let home = get(&app, &sam, "10.70.8.1", "/view/").await;
    assert!(!home.body.contains("Access requests ("), "snoozed and denied requests are not counted");
    let list = get(&app, &sam, "10.70.8.1", "/access?done=denied").await;
    assert!(list.body.contains("Request denied."));
    assert!(list.body.contains("(snoozed)"));
}

#[tokio::test]
async fn outgoing_form_validates_and_requests_can_be_withdrawn() {
    let (dir, app) = fixture("b5_out", false);
    let dave = login(&app, "dave", PW, "10.70.9.1").await;
    // Bad target: refused with a message, form values kept (escaped).
    let r = post(&app, &dave, "10.70.9.1", "/account/access/request", "target=%3Cb%3Eno-at&paths=projects%2Fx&level=read&reason=hello").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("&lt;b&gt;no-at"));
    assert!(!r.body.contains("<b>no-at"));
    // This server itself is no target.
    let r = post(&app, &dave, "10.70.9.1", "/account/access/request", &format!("target=nick%40{HOSTN}&reason=hello")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(AccessStore::open(&dir).unwrap().load_outgoing().unwrap().requests.is_empty());
    // Withdraw a pending request of his own.
    let t = now();
    AccessStore::open(&dir)
        .unwrap()
        .update_outgoing(|b| {
            b.requests.push(OutRequest {
                id: "ar_01JVIEWOUT03".into(),
                user: "dave".into(),
                to: "nick".into(),
                to_server: "s1.example".into(),
                level: Access::Read,
                paths: vec!["docs".into()],
                ask_available: false,
                reason: "r".into(),
                duration_days: None,
                created_at: t,
                expires_at: t + 100_000,
                status: RequestStatus::Pending,
                answered_at: None,
                grants: vec![GrantRef { grant_id: "g1".into(), folder: "docs".into(), access: Access::Read, expires_at: None }],
                message: String::new(),
                next_poll: None,
                polls: 0,
            });
            Ok(())
        })
        .unwrap();
    let page = get(&app, &dave, "10.70.9.1", "/account/access").await;
    assert!(page.body.contains("Withdraw"));
    assert!(page.body.contains("Confirm key"), "the fingerprint of an unconfirmed server comes with a confirm form");
    let fp = Registry::load(&dir).unwrap().peer("s1.example").unwrap().fingerprint.clone();
    assert!(page.body.contains(&vault::peer::identity::group4(&fp)));
    // A wrong fingerprint does not confirm.
    let r = post(&app, &dave, "10.70.9.1", "/account/access/confirm-key", "host=s1.example&fingerprint=0000").await;
    assert!(!r.status.is_redirection(), "{}", r.body);
    assert!(!Registry::load(&dir).unwrap().peer("s1.example").unwrap().key_confirmed_by_user);
    let r = post(&app, &dave, "10.70.9.1", "/account/access/confirm-key", &format!("host=s1.example&fingerprint={fp}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(Registry::load(&dir).unwrap().peer("s1.example").unwrap().key_confirmed_by_user);
    let r = post(&app, &dave, "10.70.9.1", "/account/access/ar_01JVIEWOUT03/withdraw", "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(AccessStore::open(&dir).unwrap().load_outgoing().unwrap().get("ar_01JVIEWOUT03").unwrap().status, RequestStatus::Withdrawn);
}
