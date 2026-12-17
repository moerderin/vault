//! A3: the admin web pages `/admin/users*` and `/admin/reauth`.
mod common;

use std::fs;

use axum::{http::StatusCode, Router};
use common::*;

const HOSTN: &str = "vault.test";

fn fixture(name: &str) -> (std::path::PathBuf, Router) {
    let dir = web_setup(name);
    let h = vault::auth::hash_password(PW).unwrap();
    let p = dir.join("vault.toml");
    let t = fs::read_to_string(&p).unwrap();
    // Names and roles are the same in every fixture (the header link is remembered per user name).
    let extra = format!(
        "\n[[users]]\nname = \"sam\"\nrole = \"admin\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\
\n[[users]]\nname = \"dave\"\ndisplay_name = \"<script>alert(1)</script>\"\npassword_hash = \"{h}\"\ngrants = [{{ folder = \"projects\", access = \"read\" }}]\n\
\n[[tokens]]\nlabel = \"<i>evil</i>\"\nuser = \"dave\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"projects\", access = \"read\" }}]\n",
        vault::config::hash_token("dave-secret-token-value"),
    );
    fs::write(&p, format!("{t}{extra}")).unwrap();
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

async fn reauth(app: &Router, session: &str, ip: &str) {
    let r = post(app, session, ip, "/admin/reauth", &format!("password={PW}&next=%2Fadmin%2Fusers")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.header("location"), "/admin/users");
}

fn cfg_of(dir: &std::path::Path) -> vault::config::Config {
    vault::config::Config::load(&dir.join("vault.toml")).unwrap()
}

/// The `<id>.<secret>` part of the first invite link in a page.
fn invite_in(r: &Resp) -> String {
    let i = r.body.find("/invite/inv_").unwrap_or_else(|| panic!("no invite link in {}", r.body));
    let rest = &r.body[i + "/invite/".len()..];
    rest[..rest.find('"').unwrap()].to_string()
}

fn secret_of(token: &str) -> &str {
    token.split_once('.').unwrap().1
}

#[tokio::test]
async fn anonymous_is_sent_to_login_and_members_are_refused() {
    let (_dir, app) = fixture("a3_gate");
    for (m, uri) in [
        ("GET", "/admin/users"),
        ("GET", "/admin/users/new"),
        ("GET", "/admin/users/audit"),
        ("GET", "/admin/users/alice"),
        ("GET", "/admin/reauth"),
        ("POST", "/admin/users/new"),
        ("POST", "/admin/users/alice/role"),
        ("POST", "/admin/reauth"),
    ] {
        let r = send(&app, m, uri, &hs("", "10.60.0.1"), &format!("csrf={CSRF}&mode=single&name=x")).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{m} {uri}");
        assert!(r.header("location").starts_with("/login"), "{m} {uri}");
    }
    let alice = login(&app, "alice", PW, "10.60.0.2").await;
    for (m, uri) in [
        ("GET", "/admin/users"),
        ("GET", "/admin/users/new"),
        ("GET", "/admin/users/audit"),
        ("GET", "/admin/users/dave"),
        ("GET", "/admin/reauth"),
        ("POST", "/admin/users/new"),
        ("POST", "/admin/users/dave/role"),
        ("POST", "/admin/reauth"),
    ] {
        let r = send(&app, m, uri, &hs(&alice, "10.60.0.2"), &format!("csrf={CSRF}&mode=single&name=x&role=admin&password={PW}")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {uri}");
        assert!(!r.body.contains("dave") && !r.body.contains("sam"), "{m} {uri} leaks names");
    }
    // A bearer token is not a session.
    let r = send(&app, "GET", "/admin/users", &[("authorization", format!("Bearer {ALICE}"))], "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn admin_sees_the_list_headers_and_the_nav_link_only_for_admins() {
    let (_dir, app) = fixture("a3_list");
    let sam = login(&app, "sam", PW, "10.61.0.1").await;
    let r = get(&app, &sam, "10.61.0.1", "/admin/users").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.header("content-security-policy").contains("script-src 'none'"));
    assert!(r.header("cache-control").contains("no-store"));
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    assert!(!r.body.contains("<script"), "no script on the page");
    for needle in ["alice", "bob", "carol", "sam", "dave", "admin", "member", "Last seen", "Tokens", "Open invites"] {
        assert!(r.body.contains(needle), "list lacks {needle}: {}", r.body);
    }
    // sam has a live session now: last seen is a date, not "never".
    assert!(r.body.contains("UTC"), "{}", r.body);
    assert!(r.body.contains("href=\"/admin/users\">Users</a>"), "admin nav link");
    let f = get(&app, &sam, "10.61.0.1", "/admin/users?q=ali").await;
    assert!(f.body.contains("alice") && !f.body.contains(">bob<"), "filter");
    // The link shows on other viewer pages for an admin, never for a member.
    let acc = get(&app, &sam, "10.61.0.1", "/account").await;
    assert!(acc.body.contains("href=\"/admin/users\">Users</a>"));
    let alice = login(&app, "alice", PW, "10.61.0.2").await;
    let acc = get(&app, &alice, "10.61.0.2", "/account").await;
    assert_eq!(acc.status, StatusCode::OK);
    assert!(!acc.body.contains("/admin/users"), "member must not see the admin link");
    let v = get(&app, &alice, "10.61.0.2", "/view/").await;
    assert!(!v.body.contains("/admin/users"));
}

#[tokio::test]
async fn names_and_labels_are_escaped() {
    let (_dir, app) = fixture("a3_escape");
    let sam = login(&app, "sam", PW, "10.62.0.1").await;
    for uri in ["/admin/users", "/admin/users/dave"] {
        let r = get(&app, &sam, "10.62.0.1", uri).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(!r.body.contains("<script>alert(1)</script>"), "{uri} shows raw display name");
        assert!(r.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "{uri}");
    }
    let d = get(&app, &sam, "10.62.0.1", "/admin/users/dave").await;
    assert!(!d.body.contains("<i>evil</i>") && d.body.contains("&lt;i&gt;evil&lt;/i&gt;"), "token label escaped: {}", d.body);
    // The edit form value is escaped too.
    assert!(d.body.contains("value=\"&lt;script&gt;"));
    // An unknown name is a plain 404 that does not echo the name raw.
    let n = get(&app, &sam, "10.62.0.1", "/admin/users/%3Cb%3E").await;
    assert_eq!(n.status, StatusCode::NOT_FOUND);
    assert!(!n.body.contains("<b>"));
}

#[tokio::test]
async fn csrf_and_origin_are_enforced_on_every_post() {
    let (dir, app) = fixture("a3_csrf");
    let sam = login(&app, "sam", PW, "10.63.0.1").await;
    reauth(&app, &sam, "10.63.0.1").await;
    let posts = [
        ("/admin/users/new", "mode=single&name=mallory"),
        ("/admin/users/new", "mode=preview&lines=mallory"),
        ("/admin/users/alice/profile", "display_name=Hacked"),
        ("/admin/users/alice/role", "role=admin"),
        ("/admin/users/alice/disable", "confirm=1"),
        ("/admin/users/alice/grant", "folder=secret&access=read"),
        ("/admin/users/alice/ungrant", "folder=projects"),
        ("/admin/users/alice/invite", ""),
        ("/admin/users/alice/token-new", "label=x"),
        ("/admin/users/alice/token-revoke", "label=alice-rw"),
        ("/admin/reauth", "password=whatever"),
    ];
    for (uri, body) in posts {
        // Wrong token.
        let r = send(&app, "POST", uri, &hs(&sam, "10.63.0.1"), &format!("csrf=wrong&{body}")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} wrong csrf");
        // No token field.
        let r = send(&app, "POST", uri, &hs(&sam, "10.63.0.1"), body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} missing csrf");
        // No cookie at all.
        let mut h = hs(&sam, "10.63.0.1");
        h.retain(|(k, _)| *k != "cookie");
        h.push(("cookie", sam.clone()));
        let r = send(&app, "POST", uri, &h, &format!("csrf={CSRF}&{body}")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} missing csrf cookie");
        // Right token, foreign Origin.
        let mut h = hs(&sam, "10.63.0.1");
        h.push(("origin", "https://evil.example".to_string()));
        let r = send(&app, "POST", uri, &h, &format!("csrf={CSRF}&{body}")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} foreign origin");
    }
    let cfg = cfg_of(&dir);
    assert!(cfg.user("mallory").is_none());
    assert_eq!(cfg.user("alice").unwrap().role, vault::config::Role::User);
    assert!(cfg.user("alice").unwrap().is_active());
    // Same origin is fine.
    let mut h = hs(&sam, "10.63.0.1");
    h.push(("origin", format!("https://{HOSTN}")));
    let r = send(&app, "POST", "/admin/users/alice/profile", &h, &format!("csrf={CSRF}&display_name=Alice")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

#[tokio::test]
async fn sensitive_actions_need_the_password_first() {
    let (dir, app) = fixture("a3_reauth");
    let sam = login(&app, "sam", PW, "10.64.0.1").await;
    let r = post(&app, &sam, "10.64.0.1", "/admin/users/alice/role", "role=admin").await;
    // Pressing save asks for the password on the spot and keeps the fields.
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("type=\"password\"") && r.body.contains("name=\"role\" value=\"admin\"") && r.body.contains("action=\"/admin/users/alice/role\""), "{}", r.body);
    assert_eq!(cfg_of(&dir).user("alice").unwrap().role, vault::config::Role::User, "nothing changed");
    for (uri, body) in [
        ("/admin/users/alice/disable", "confirm=1"),
        ("/admin/users/alice/ungrant", "folder=projects"),
        ("/admin/users/alice/invite", ""),
        ("/admin/users/alice/token-new", "label=t1"),
        ("/admin/users/dave/delete", "confirm_name=dave"),
        ("/admin/users/new", "mode=single&name=newbie"),
        ("/admin/users/new", "mode=commit&lines=newbie"),
    ] {
        let r = post(&app, &sam, "10.64.0.1", uri, body).await;
        assert_eq!(r.status, StatusCode::OK, "{uri}");
        assert!(r.body.contains("type=\"password\"") && r.body.contains("Nothing has been saved yet"), "{uri}");
    }
    let c = cfg_of(&dir);
    assert!(c.user("alice").unwrap().is_active() && c.user("newbie").is_none() && c.tokens.iter().all(|t| t.label != "t1"));
    // The reauth page asks for a password; a wrong one is refused and counts nowhere as success.
    let page = get(&app, &sam, "10.64.0.1", "/admin/reauth?next=%2Fadmin%2Fusers%2Falice").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("type=\"password\"") && page.body.contains("value=\"/admin/users/alice\""));
    let bad = post(&app, &sam, "10.64.0.1", "/admin/reauth", "password=wrong-wrong-wrong&next=%2Fadmin%2Fusers").await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    let still = post(&app, &sam, "10.64.0.1", "/admin/users/alice/role", "role=admin&password=wrong-wrong-wrong").await;
    assert_eq!(still.status, StatusCode::FORBIDDEN);
    assert!(still.body.contains("The password is not right.") && !still.body.contains("wrong-wrong-wrong"));
    assert_eq!(cfg_of(&dir).user("alice").unwrap().role, vault::config::Role::User);
    // A hostile next is replaced.
    let ok = post(&app, &sam, "10.64.0.1", "/admin/reauth", &format!("password={PW}&next=https%3A%2F%2Fevil.example%2F")).await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    assert_eq!(ok.header("location"), "/admin/users");
    // Now it works; another session of the same admin is still not confirmed.
    let r = post(&app, &sam, "10.64.0.1", "/admin/users/alice/role", "role=admin").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header("location"), "/admin/users/alice?done=role");
    assert_eq!(cfg_of(&dir).user("alice").unwrap().role, vault::config::Role::Admin);
    let sam2 = login(&app, "sam", PW, "10.64.0.2").await;
    let r = post(&app, &sam2, "10.64.0.2", "/admin/users/alice/role", "role=user").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("type=\"password\""));
    // The right password typed with the save does the change in one step.
    let r = post(&app, &sam2, "10.64.0.2", "/admin/users/alice/role", &format!("role=user&password={PW}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(cfg_of(&dir).user("alice").unwrap().role, vault::config::Role::User);
    let sam3 = login(&app, "sam", PW, "10.64.0.3").await;
    // Wrong passwords are throttled like login failures.
    let mut last = StatusCode::OK;
    for _ in 0..12 {
        last = post(&app, &sam3, "10.64.0.3", "/admin/users/alice/role", "role=admin&password=nope-nope-nope").await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn create_one_user_shows_the_link_once_and_it_works() {
    let (dir, app) = fixture("a3_create");
    let sam = login(&app, "sam", PW, "10.65.0.1").await;
    reauth(&app, &sam, "10.65.0.1").await;
    let r = post(&app, &sam, "10.65.0.1", "/admin/users/new", "mode=single&name=nick&role=user&display_name=Bob%20N&grants=shared%2Fnick%3Aread%3Adelegate&home_folder=1&quota_mb=50&ttl_hours=24").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.header("cache-control").contains("no-store"));
    assert!(r.header("content-security-policy").contains("script-src 'none'"));
    assert_eq!(r.header("referrer-policy"), "no-referrer");
    assert!(r.body.contains("only once"));
    let token = invite_in(&r);
    assert!(r.body.contains(&format!("http://{HOSTN}/invite/{token}")));
    let c = cfg_of(&dir);
    let u = c.user("nick").unwrap();
    assert!(u.password_hash.is_none() && u.display_name.as_deref() == Some("Bob N") && u.quota_mb == Some(50));
    assert!(u.grants.iter().any(|g| g.folder == "nick") && u.delegate.contains(&"nick".to_string()));
    assert!(u.grants.iter().any(|g| g.folder == "shared/nick") && u.delegate.contains(&"shared/nick".to_string()));
    // The link is a real invite.
    let page = send(&app, "GET", &format!("/invite/{token}"), &[("host", HOSTN.to_string())], "").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    // No later page carries the secret; only the id and state.
    let secret = secret_of(&token).to_string();
    let id = token.split('.').next().unwrap().to_string();
    for uri in ["/admin/users", "/admin/users/nick", "/admin/users/audit"] {
        let g = get(&app, &sam, "10.65.0.1", uri).await;
        assert_eq!(g.status, StatusCode::OK);
        assert!(!g.body.contains(&secret), "{uri} shows the invite secret");
        assert!(!g.body.contains("/invite/"), "{uri} shows a link");
    }
    assert!(get(&app, &sam, "10.65.0.1", "/admin/users/nick").await.body.contains(&id));
    let log = fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(!log.contains(&secret) && !log.contains(PW));
    assert!(log.contains("\"action\":\"user.create\"") && log.contains("\"action\":\"invite.new\""));
    // Refusals: duplicate, page-name, bad grant, root grant without confirmation.
    for (body, want) in [
        ("mode=single&name=nick", StatusCode::CONFLICT),
        ("mode=single&name=audit", StatusCode::BAD_REQUEST),
        ("mode=single&name=zed&grants=oops", StatusCode::BAD_REQUEST),
        ("mode=single&name=zed&grants=%3Aread", StatusCode::BAD_REQUEST),
        ("mode=single&name=vault", StatusCode::BAD_REQUEST),
    ] {
        let r = post(&app, &sam, "10.65.0.1", "/admin/users/new", body).await;
        assert_eq!(r.status, want, "{body}: {}", r.body);
        assert!(!r.body.contains("/invite/inv_"));
    }
    assert!(cfg_of(&dir).user("zed").is_none() && cfg_of(&dir).user("audit").is_none());
    let r = post(&app, &sam, "10.65.0.1", "/admin/users/new", "mode=single&name=zed&grants=%3Aread&confirm_root=1").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn bulk_preview_writes_nothing_then_commit_creates_all() {
    let (dir, app) = fixture("a3_bulk");
    let sam = login(&app, "sam", PW, "10.66.0.1").await;
    let text = "# team\nann\nbob2 role=owner display=\"Bob Two\" grant=docs:readwrite:delegate\n";
    let enc = "%23%20team%0Aann%0Abob2%20role%3Downer%20display%3D%22Bob%20Two%22%20grant%3Ddocs%3Areadwrite%3Adelegate%0A";
    // Preview does not need the password and writes nothing.
    let p = post(&app, &sam, "10.66.0.1", "/admin/users/new", &format!("mode=preview&lines={enc}")).await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.body);
    assert!(p.body.contains("Preview") && p.body.contains("ann") && p.body.contains("bob2") && p.body.contains("would be created"));
    assert!(p.body.contains("name=\"mode\" value=\"commit\""));
    assert!(!p.body.contains("/invite/"));
    assert!(cfg_of(&dir).user("ann").is_none());
    assert!(!dir.join("invites.toml").exists() || !fs::read_to_string(dir.join("invites.toml")).unwrap().contains("ann"));
    // A bad line is shown in the preview and offers no commit button.
    let bad = post(&app, &sam, "10.66.0.1", "/admin/users/new", "mode=preview&lines=alice%0Awho%20%3Cx%3E%20bogus").await;
    assert_eq!(bad.status, StatusCode::OK);
    assert!(bad.body.contains("already exists") && !bad.body.contains("name=\"mode\" value=\"commit\""));
    assert!(!bad.body.contains("<x>"), "echoed text is escaped");
    // Commit needs the password.
    let c = post(&app, &sam, "10.66.0.1", "/admin/users/new", &format!("mode=commit&lines={enc}")).await;
    assert_eq!(c.status, StatusCode::OK);
    assert!(c.body.contains("type=\"password\""));
    assert!(cfg_of(&dir).user("ann").is_none());
    reauth(&app, &sam, "10.66.0.1").await;
    let c = post(&app, &sam, "10.66.0.1", "/admin/users/new", &format!("mode=commit&lines={enc}&ttl_hours=12")).await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    assert!(c.header("cache-control").contains("no-store"));
    assert_eq!(c.body.matches("/invite/inv_").count(), 2, "{}", c.body);
    let cfg = cfg_of(&dir);
    assert!(cfg.user("ann").is_some());
    assert_eq!(cfg.user("bob2").unwrap().role, vault::config::Role::Admin);
    // All or nothing: a bad line in a real commit creates none.
    let c = post(&app, &sam, "10.66.0.1", "/admin/users/new", "mode=commit&lines=fresh1%0Aalice").await;
    assert_eq!(c.status, StatusCode::BAD_REQUEST, "{}", c.body);
    assert!(cfg_of(&dir).user("fresh1").is_none());
    assert!(!c.body.contains("/invite/inv_"));
    let _ = text;
}

#[tokio::test]
async fn user_page_actions_grants_tokens_invites_disable_delete() {
    let (dir, app) = fixture("a3_actions");
    let sam = login(&app, "sam", PW, "10.67.0.1").await;
    reauth(&app, &sam, "10.67.0.1").await;
    let ip = "10.67.0.1";
    // Grants editor.
    let g = post(&app, &sam, ip, "/admin/users/carol/grant", "folder=shared&access=readwrite&delegate=1").await;
    assert_eq!(g.status, StatusCode::SEE_OTHER, "{}", g.body);
    let c = cfg_of(&dir);
    let u = c.user("carol").unwrap();
    assert!(u.grants.iter().any(|g| g.folder == "shared" && g.access == vault::config::Access::ReadWrite) && u.delegate.contains(&"shared".to_string()));
    let page = get(&app, &sam, ip, "/admin/users/carol").await;
    assert!(page.body.contains("shared") && page.body.contains("readwrite") && page.body.contains(">yes<"), "{}", page.body);
    let r = post(&app, &sam, ip, "/admin/users/carol/grant", "folder=&access=read").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "root needs confirmation");
    assert!(!cfg_of(&dir).user("carol").unwrap().grants.iter().any(|g| g.folder.is_empty()));
    let r = post(&app, &sam, ip, "/admin/users/carol/ungrant", "folder=shared").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(cfg_of(&dir).user("carol").unwrap().grants.is_empty());
    let r = post(&app, &sam, ip, "/admin/users/carol/ungrant", "folder=shared").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Token: shown once, usable, then only listed by label.
    let t = post(&app, &sam, ip, "/admin/users/alice/token-new", "label=agent-1&days=30&answer_access=1").await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.body);
    assert!(t.header("cache-control").contains("no-store"));
    let tok = {
        let i = t.body.find("vault_at_").unwrap();
        t.body[i..].split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).next().unwrap().to_string()
    };
    let api = send(&app, "POST", "/api/whoami", &[("authorization", format!("Bearer {tok}")), ("content-type", "application/json".into())], "{}").await;
    assert_eq!(api.status, StatusCode::OK, "{}", api.body);
    let later = get(&app, &sam, ip, "/admin/users/alice").await;
    assert!(later.body.contains("agent-1") && !later.body.contains(&tok));
    assert!(!fs::read_to_string(dir.join("vault.toml")).unwrap().contains(&tok), "only the hash is stored");
    assert!(!fs::read_to_string(dir.join("audit.log")).unwrap().contains(&tok));
    let r = post(&app, &sam, ip, "/admin/users/alice/token-new", "label=agent-1").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = post(&app, &sam, ip, "/admin/users/alice/token-new", "label=bad%20label").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Revoke: only a token of this user.
    let r = post(&app, &sam, ip, "/admin/users/bob/token-revoke", "label=agent-1").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = post(&app, &sam, ip, "/admin/users/alice/token-revoke", "label=agent-1").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let api = send(&app, "POST", "/api/whoami", &[("authorization", format!("Bearer {tok}")), ("content-type", "application/json".into())], "{}").await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);
    // Invite on an existing user is a reset; shown once; revoke works and only for that user.
    let i = post(&app, &sam, ip, "/admin/users/bob/invite", "ttl_hours=2&revoke_tokens=1").await;
    assert_eq!(i.status, StatusCode::OK, "{}", i.body);
    let token = invite_in(&i);
    assert!(i.header("cache-control").contains("no-store"));
    let detail = get(&app, &sam, ip, "/admin/users/bob").await;
    assert!(!detail.body.contains(secret_of(&token)) && detail.body.contains("reset password") && detail.body.contains(">open<"));
    let id = token.split('.').next().unwrap();
    let r = post(&app, &sam, ip, "/admin/users/alice/invite-revoke", &format!("id={id}")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "other user's invite");
    let r = post(&app, &sam, ip, "/admin/users/bob/invite-revoke", &format!("id={id}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = send(&app, "GET", &format!("/invite/{token}"), &[("host", HOSTN.to_string())], "").await;
    assert_eq!(page.status, StatusCode::GONE);
    // Disable needs the box; ends sessions; enable; delete needs disabled plus the exact name.
    let dave_s = login(&app, "dave", PW, "10.67.0.9").await;
    assert_eq!(get(&app, &dave_s, "10.67.0.9", "/account").await.status, StatusCode::OK);
    let r = post(&app, &sam, ip, "/admin/users/dave/disable", "").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(cfg_of(&dir).user("dave").unwrap().is_active());
    let r = post(&app, &sam, ip, "/admin/users/dave/disable", "confirm=1").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(!cfg_of(&dir).user("dave").unwrap().is_active());
    assert_eq!(get(&app, &dave_s, "10.67.0.9", "/account").await.status, StatusCode::SEE_OTHER, "session ended");
    let r = post(&app, &sam, ip, "/admin/users/carol/delete", "confirm_name=carol").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "active users are not deleted");
    let r = post(&app, &sam, ip, "/admin/users/dave/delete", "confirm_name=nope").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = post(&app, &sam, ip, "/admin/users/dave/enable", "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(cfg_of(&dir).user("dave").unwrap().is_active());
    post(&app, &sam, ip, "/admin/users/dave/disable", "confirm=1").await;
    let r = post(&app, &sam, ip, "/admin/users/dave/delete", "confirm_name=dave").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header("location"), "/admin/users?done=deleted");
    assert!(cfg_of(&dir).user("dave").is_none());
    assert_eq!(get(&app, &sam, ip, "/admin/users/dave").await.status, StatusCode::NOT_FOUND);
    // Unknown action.
    assert_eq!(post(&app, &sam, ip, "/admin/users/alice/explode", "").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_last_admin_cannot_be_removed_from_the_pages() {
    let (dir, app) = fixture("a3_lastadmin");
    let sam = login(&app, "sam", PW, "10.68.0.1").await;
    reauth(&app, &sam, "10.68.0.1").await;
    let r = post(&app, &sam, "10.68.0.1", "/admin/users/sam/role", "role=user").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains("last"));
    let r = post(&app, &sam, "10.68.0.1", "/admin/users/sam/disable", "confirm=1").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(cfg_of(&dir).user("sam").unwrap().role, vault::config::Role::Admin);
    assert!(cfg_of(&dir).user("sam").unwrap().is_active());
}

#[tokio::test]
async fn audit_page_is_read_only_admin_only_and_free_of_secrets() {
    let (dir, app) = fixture("a3_audit");
    let sam = login(&app, "sam", PW, "10.69.0.1").await;
    reauth(&app, &sam, "10.69.0.1").await;
    let c = post(&app, &sam, "10.69.0.1", "/admin/users/new", "mode=single&name=audited").await;
    let token = invite_in(&c);
    post(&app, &sam, "10.69.0.1", "/admin/users/audited/profile", "display_name=Zed").await;
    let g = get(&app, &sam, "10.69.0.1", "/admin/users/audit").await;
    assert_eq!(g.status, StatusCode::OK, "{}", g.body);
    assert!(g.body.contains("user.create") && g.body.contains("invite.new") && g.body.contains("user.update") && g.body.contains("user.reauth"));
    assert!(g.body.contains("audited") && g.body.contains("sam"));
    assert!(!g.body.contains(secret_of(&token)) && !g.body.contains(PW));
    assert!(!g.body.contains("<form class=\"login\" method=\"post\""), "the audit page has no write forms");
    // Filters.
    let f = get(&app, &sam, "10.69.0.1", "/admin/users/audit?action=user.create").await;
    assert!(f.body.contains("user.create") && !f.body.contains(">invite.new<"));
    let f = get(&app, &sam, "10.69.0.1", "/admin/users/audit?actor=nobody").await;
    assert!(f.body.contains("No matching events"));
    // Another admin-looking actor name is escaped.
    fs::write(dir.join("audit.log"), format!("{}\n{{\"ts\":\"2026-12-14T10:00:00Z\",\"action\":\"user.create\",\"actor\":\"<b>x</b>\",\"via\":\"session\",\"path\":\"<i>t</i>\",\"result\":\"ok\",\"ip\":\"1.2.3.4\"}}\n", fs::read_to_string(dir.join("audit.log")).unwrap())).unwrap();
    let e = get(&app, &sam, "10.69.0.1", "/admin/users/audit").await;
    assert!(!e.body.contains("<b>x</b>") && e.body.contains("&lt;b&gt;x&lt;/b&gt;") && e.body.contains("&lt;i&gt;t&lt;/i&gt;"));
    // Non-user events (note reads and the like) are not shown.
    let alice = login(&app, "alice", PW, "10.69.0.2").await;
    assert_eq!(get(&app, &alice, "10.69.0.2", "/admin/users/audit").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn disabled_admin_and_demoted_admin_lose_the_pages() {
    let (dir, app) = fixture("a3_demote");
    let sam = login(&app, "sam", PW, "10.70.0.1").await;
    reauth(&app, &sam, "10.70.0.1").await;
    post(&app, &sam, "10.70.0.1", "/admin/users/carol/role", "role=admin").await;
    let carol = login(&app, "carol", PW, "10.70.0.2").await;
    assert_eq!(get(&app, &carol, "10.70.0.2", "/admin/users").await.status, StatusCode::OK);
    post(&app, &sam, "10.70.0.1", "/admin/users/carol/role", "role=user").await;
    assert_eq!(cfg_of(&dir).user("carol").unwrap().role, vault::config::Role::User);
    assert_eq!(get(&app, &carol, "10.70.0.2", "/admin/users").await.status, StatusCode::FORBIDDEN);
    let acc = get(&app, &carol, "10.70.0.2", "/account").await;
    assert!(!acc.body.contains("/admin/users"), "the link goes away with the role");
}
