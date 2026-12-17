//! A1: user management functions over `Config` (no server), invites, idempotency store.

use std::fs;

use serde_json::json;
use vault::{
    config::{Access, Config, Grant, Role, UserStatus},
    error::Kind,
    invites::{self, InviteKind, InviteState, InviteStore},
    users_admin::{self as ua, CreateCtx, GrantSpec, NewUser, Replay},
};

const NOW: u64 = 1_800_000_000;

fn tmp(name: &str) -> std::path::PathBuf {
    let base = std::env::temp_dir();
    let d = base.join("vault-tests").join(format!("ua-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn ctx() -> CreateCtx {
    CreateCtx { actor: Some("sam".into()), now: NOW, reserved_names: vec![], confirm_root: false }
}

fn cfg_with_admin() -> Config {
    let mut c = Config::default();
    let mut a = NewUser::new("sam");
    a.role = Role::Admin;
    ua::create_user(&mut c, &a, &ctx()).unwrap();
    c.users[0].password_hash = Some("x".into());
    c
}

fn rw(f: &str) -> Grant {
    Grant { folder: f.into(), access: Access::ReadWrite }
}

#[test]
fn create_user_defaults_and_validation() {
    let mut c = Config::default();
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    let u = c.user("nick").unwrap();
    assert!(u.password_hash.is_none());
    assert_eq!(u.created_by.as_deref(), Some("sam"));
    assert_eq!(u.created_at, Some(NOW));
    // default home folder, readwrite, delegable
    assert_eq!(u.grants, vec![rw("nick")]);
    assert_eq!(u.delegate, vec!["nick".to_string()]);

    let mut plain = NewUser::new("bob");
    plain.home_folder = false;
    ua::create_user(&mut c, &plain, &ctx()).unwrap();
    assert!(c.user("bob").unwrap().grants.is_empty(), "default deny");

    let dup = ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap_err();
    assert_eq!(dup.kind, Kind::Conflict);
    assert_eq!(dup.details.unwrap()["reason"], "user_exists");
    assert!(ua::create_user(&mut c, &NewUser::new("Vault"), &ctx()).is_err(), "reserved");
    assert!(ua::create_user(&mut c, &NewUser::new("a@b"), &ctx()).is_err());
    let mut cx = ctx();
    cx.reserved_names = vec!["Mount".into()];
    assert_eq!(ua::create_user(&mut c, &NewUser::new("mount"), &cx).unwrap_err().kind, Kind::Conflict);
    let mut d = NewUser::new("dd");
    d.display_name = Some("x".repeat(65));
    assert!(ua::create_user(&mut c, &d, &ctx()).is_err());
}

#[test]
fn root_grant_needs_confirmation() {
    let mut c = Config::default();
    let mut n = NewUser::new("r");
    n.home_folder = false;
    n.grants = vec![GrantSpec { folder: "/".into(), access: Access::Read, delegate: false }];
    assert!(ua::create_user(&mut c, &n, &ctx()).is_err());
    let mut cx = ctx();
    cx.confirm_root = true;
    ua::create_user(&mut c, &n, &cx).unwrap();
    assert!(ua::set_grant(&mut c, "r", "", Access::ReadWrite, false, false).is_err());
    ua::set_grant(&mut c, "r", "", Access::ReadWrite, false, true).unwrap();
    assert_eq!(c.user("r").unwrap().grants, vec![rw("")]);
}

#[test]
fn grants_set_add_remove_delegate() {
    let mut c = cfg_with_admin();
    ua::set_grant(&mut c, "sam", "projects/x/", Access::Read, true, false).unwrap();
    let u = c.user("sam").unwrap();
    assert!(u.grants.contains(&Grant { folder: "projects/x".into(), access: Access::Read }));
    assert!(u.delegate.contains(&"projects/x".to_string()));
    // set lowers, delegate flag can be cleared
    ua::set_grant(&mut c, "sam", "projects/x", Access::ReadWrite, false, false).unwrap();
    ua::set_grant(&mut c, "sam", "projects/x", Access::Read, false, false).unwrap();
    let u = c.user("sam").unwrap();
    assert_eq!(u.grants.iter().filter(|g| g.folder == "projects/x").count(), 1);
    assert!(u.grants.iter().any(|g| g.folder == "projects/x" && g.access == Access::Read));
    assert!(!u.delegate.contains(&"projects/x".to_string()));
    // add_grant never lowers
    ua::add_grant(&mut c, "sam", rw("projects/x"), Some(true)).unwrap();
    ua::add_grant(&mut c, "sam", Grant { folder: "projects/x".into(), access: Access::Read }, None).unwrap();
    let u = c.user("sam").unwrap();
    assert!(u.grants.iter().any(|g| g.folder == "projects/x" && g.access == Access::ReadWrite));
    assert!(u.delegate.contains(&"projects/x".to_string()));
    assert_eq!(ua::list_grants(&c, Some("sam")).len(), u.grants.len());
    // bad folder, unknown user
    assert!(ua::set_grant(&mut c, "sam", "../x", Access::Read, false, false).is_err());
    assert_eq!(ua::set_grant(&mut c, "ghost", "a", Access::Read, false, false).unwrap_err().kind, Kind::NotFound);
    // remove drops the delegate flag too
    assert_eq!(ua::remove_grant(&mut c, "sam", "projects/x/").unwrap(), "projects/x");
    assert!(!c.user("sam").unwrap().delegate.contains(&"projects/x".to_string()));
    let e = ua::remove_grant(&mut c, "sam", "projects/x").unwrap_err();
    assert_eq!(e.message, "sam has no grant on 'projects/x'");
}

#[test]
fn role_change_and_last_admin_guards() {
    let mut c = cfg_with_admin();
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    // sole admin: cannot demote, disable or (disabled) delete
    for e in [ua::set_role(&mut c, "sam", Role::User).unwrap_err(), ua::disable_user(&mut c, "sam").unwrap_err()] {
        assert_eq!(e.kind, Kind::Conflict);
        assert_eq!(e.details.unwrap()["reason"], "last_admin");
    }
    ua::set_role(&mut c, "nick", Role::Admin).unwrap();
    assert_eq!(c.user("nick").unwrap().role, Role::Admin);
    // now sam can step down, but then nick is the last
    ua::set_role(&mut c, "sam", Role::User).unwrap();
    assert!(ua::set_role(&mut c, "nick", Role::User).is_err());
    assert!(ua::disable_user(&mut c, "nick").is_err());
    assert_eq!(ua::set_role(&mut c, "ghost", Role::User).unwrap_err().kind, Kind::NotFound);
    // a disabled admin does not count as an active admin
    ua::set_role(&mut c, "sam", Role::Admin).unwrap();
    ua::disable_user(&mut c, "sam").unwrap();
    assert!(ua::set_role(&mut c, "nick", Role::User).is_err());
    let mut store = InviteStore::default();
    assert!(ua::delete_user(&mut c, &mut store, "sam", "sam").is_ok(), "nick stays active admin");
    assert!(c.user("sam").is_none());
}

#[test]
fn disable_enable_cascade_and_delete() {
    let mut c = cfg_with_admin();
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    c.users.iter_mut().find(|u| u.name == "nick").unwrap().password_hash = Some("h".into());
    let tok = ua::issue_token_by(&mut c, Some("nick"), "nick", "nick-agent", vec![rw("nick")], Some(NOW + 100), true, NOW).unwrap();
    assert!(c.authenticate(&tok).is_some());
    let mut store = InviteStore::default();
    invites::create(&mut store, &c, "nick", InviteKind::ResetPassword, Some("sam"), None, NOW).unwrap();

    ua::disable_user(&mut c, "nick").unwrap();
    assert_eq!(c.user("nick").unwrap().status, UserStatus::Disabled);
    assert!(c.authenticate(&tok).is_none(), "token refuses while disabled");
    assert!(c.session_principal("nick").is_none());
    ua::disable_user(&mut c, "nick").unwrap(); // idempotent
    ua::enable_user(&mut c, "nick").unwrap();
    assert!(c.authenticate(&tok).is_some());

    // delete: needs disabled, exact confirmation
    assert_eq!(ua::delete_user(&mut c, &mut store, "nick", "nick").unwrap_err().kind, Kind::Conflict);
    ua::disable_user(&mut c, "nick").unwrap();
    assert_eq!(ua::delete_user(&mut c, &mut store, "nick", "nic").unwrap_err().kind, Kind::BadRequest);
    assert_eq!(ua::delete_user(&mut c, &mut store, "ghost", "ghost").unwrap_err().kind, Kind::NotFound);
    let rep = ua::delete_user(&mut c, &mut store, "nick", "nick").unwrap();
    assert_eq!((rep.tokens_removed, rep.invites_removed), (1, 1));
    assert!(c.user("nick").is_none());
    assert!(c.tokens.is_empty() && c.token_expiry.is_empty() && c.token_created.is_empty() && c.token_answer_access.is_empty());
    assert!(store.invites.is_empty());
}

#[test]
fn purge_sessions_removes_only_that_user() {
    let d = tmp("sessions");
    let mk = |u: &str| vault::http::Session { user: u.into(), expires_at: vault::config::now_secs() + 1000, last_seen: 0, pw_fp: String::new() };
    let mut m = std::collections::HashMap::new();
    m.insert("a1".to_string(), mk("nick"));
    m.insert("a2".to_string(), mk("nick"));
    m.insert("b1".to_string(), mk("sam"));
    vault::auth::save_sessions(&d, &m);
    assert_eq!(ua::purge_sessions(&d, "nick"), 2);
    let left = vault::auth::load_sessions(&d);
    assert_eq!(left.len(), 1);
    assert!(left.contains_key("b1"));
    assert_eq!(ua::purge_sessions(&d, "nick"), 0);
}

#[test]
fn tokens_issue_list_revoke() {
    let mut c = cfg_with_admin();
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    let t = ua::issue_token_by(&mut c, Some("nick"), "nick", "L", vec![rw("nick/sub")], None, false, NOW).unwrap();
    assert!(t.starts_with("vault_at_") && t.len() > 40);
    assert_eq!(c.tokens[0].sha256, vault::config::hash_token(&t));
    assert!(!format!("{:?}", ua::list_tokens(&c, None)).contains(&t), "list never shows the token");
    // duplicate label, unknown user, exceeding the user, disabled user
    assert_eq!(ua::issue_token(&mut c, "nick", "L", vec![], None, false, NOW).unwrap_err().kind, Kind::Conflict);
    assert_eq!(ua::issue_token(&mut c, "ghost", "M", vec![], None, false, NOW).unwrap_err().kind, Kind::NotFound);
    let e = ua::issue_token(&mut c, "nick", "M", vec![rw("other")], None, false, NOW).unwrap_err();
    assert_eq!(e.message, "user 'nick' does not have readwrite on 'other'; a token cannot exceed its user");
    let ro = Grant { folder: "nick".into(), access: Access::Read };
    assert!(ua::issue_token_by(&mut c, Some("nick"), "nick", "M", vec![ro], None, false, NOW).is_ok());
    ua::issue_token(&mut c, "nick", "A", vec![], Some(NOW + 5), true, NOW).unwrap();
    let info = ua::list_tokens(&c, Some("nick"));
    assert_eq!(info.len(), 3);
    let a = info.iter().find(|i| i.label == "A").unwrap();
    assert!(a.answer_access && a.expires_at == Some(NOW + 5) && a.created_at == Some(NOW));
    assert!(ua::list_tokens(&c, Some("sam")).is_empty());
    assert_eq!(ua::revoke_token(&mut c, "A").unwrap(), "nick");
    assert!(!c.token_answer_access.contains("A") && !c.token_expiry.contains_key("A"));
    assert_eq!(ua::revoke_token(&mut c, "A").unwrap_err().message, "no token 'A'");
    assert_eq!(ua::revoke_user_tokens(&mut c, "nick"), 2);
    ua::disable_user(&mut c, "nick").unwrap();
    assert_eq!(ua::issue_token(&mut c, "nick", "Z", vec![], None, false, NOW).unwrap_err().kind, Kind::Conflict);
}

#[test]
fn bulk_parse_lines() {
    let u = ua::parse_bulk_line(r#"nick role=owner display="Bob S" grant=projects/a:read grant=shared:readwrite:delegate quota=50 home=no"#).unwrap();
    assert_eq!(u.name, "nick");
    assert_eq!(u.role, Role::Admin);
    assert_eq!(u.display_name.as_deref(), Some("Bob S"));
    assert_eq!(u.quota_mb, Some(50));
    assert!(!u.home_folder);
    assert_eq!(u.grants[0], GrantSpec { folder: "projects/a".into(), access: Access::Read, delegate: false });
    assert_eq!(u.grants[1], GrantSpec { folder: "shared".into(), access: Access::ReadWrite, delegate: true });
    for bad in ["x role=king", "x grant=a", "x grant=a:write", "x quota=lots", "x what", "x color=red", r#"x display="oops"#, "x home=maybe"] {
        assert!(ua::parse_bulk_line(bad).is_err(), "{bad}");
    }
}

#[test]
fn bulk_dry_run_commit_and_all_or_nothing() {
    let mut c = cfg_with_admin();
    let mut store = InviteStore::default();
    let text = "# new people\n\nnick grant=a:read\nmia role=member display=\"Mia M\" quota=10\n";

    let dry = ua::bulk_create(&mut c, &mut store, text, &ctx(), true, None).unwrap();
    assert!(dry.dry_run && dry.all_ok() && !dry.committed);
    assert_eq!(dry.lines.iter().map(|l| l.line_no).collect::<Vec<_>>(), vec![3, 4]);
    assert!(dry.lines.iter().all(|l| l.invite.is_none()));
    assert_eq!(c.users.len(), 1, "dry run writes nothing");
    assert!(store.invites.is_empty());

    // one bad line: nothing committed, errors per line
    let bad = ua::bulk_create(&mut c, &mut store, "ok1\nsam\nok2 role=king\nok1\n", &ctx(), false, None).unwrap();
    assert!(!bad.committed);
    assert_eq!(bad.lines.len(), 4);
    assert!(bad.lines[0].ok() && !bad.lines[1].ok() && !bad.lines[2].ok());
    assert!(bad.lines.iter().all(|l| l.invite.is_none()));
    assert_eq!(c.users.len(), 1);
    assert!(store.invites.is_empty());
    // duplicate inside the same paste is caught
    let dup = ua::bulk_create(&mut c, &mut store, "z\nz\n", &ctx(), true, None).unwrap();
    assert!(dup.lines[0].ok() && !dup.lines[1].ok());

    let real = ua::bulk_create(&mut c, &mut store, text, &ctx(), false, Some(24)).unwrap();
    assert!(real.committed);
    assert_eq!(c.users.len(), 3);
    assert_eq!(store.invites.len(), 2);
    let inv = real.lines[0].invite.as_ref().unwrap();
    assert_eq!(inv.expires_at, NOW + 24 * 3600);
    assert_eq!(c.user("mia").unwrap().display_name.as_deref(), Some("Mia M"));
    // secrets are not stored
    let on_disk = toml::to_string(&store).unwrap();
    assert!(!on_disk.contains(inv.token.split_once('.').unwrap().1));

    // limits
    let many: String = (0..101).map(|i| format!("u{i}\n")).collect();
    assert_eq!(ua::bulk_create(&mut c, &mut store, &many, &ctx(), true, None).unwrap_err().kind, Kind::BadRequest);
    let hundred: String = (0..100).map(|i| format!("v{i}\n")).collect();
    assert!(ua::bulk_create(&mut c, &mut store, &hundred, &ctx(), true, None).unwrap().all_ok());
}

#[test]
fn invite_create_redeem_single_use_expiry_revoke() {
    let mut c = cfg_with_admin();
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    let mut s = InviteStore::default();

    // kind must fit the account; disabled users and bad ttl refused
    assert!(invites::create(&mut s, &c, "nick", InviteKind::ResetPassword, None, None, NOW).is_err());
    assert!(invites::create(&mut s, &c, "ghost", InviteKind::SetPassword, None, None, NOW).is_err());
    assert!(invites::create(&mut s, &c, "nick", InviteKind::SetPassword, None, Some(0), NOW).is_err());
    assert!(invites::create(&mut s, &c, "nick", InviteKind::SetPassword, None, Some(337), NOW).is_err());
    assert!(s.invites.is_empty());

    let i = invites::create(&mut s, &c, "nick", InviteKind::SetPassword, Some("sam"), None, NOW).unwrap();
    assert_eq!(i.expires_at, NOW + 72 * 3600, "default 72 h from [user_settings]");
    let (id, secret) = i.token.split_once('.').unwrap();
    assert_eq!(id, i.id);
    let stored = &s.invites[0];
    assert_ne!(stored.secret_sha256, secret);
    assert_eq!(stored.secret_sha256, vault::config::sha256_hex(secret.as_bytes()));
    assert_eq!(stored.state(NOW), InviteState::Open);

    // password too short is a form error and does not burn the invite
    assert_eq!(invites::redeem(&mut s, &mut c, &i.token, "short", NOW).unwrap_err().kind, Kind::BadRequest);
    assert_eq!(s.invites[0].used_at, None);
    // uniform failure for every bad token
    let uniform = invites::invalid_invite().message;
    for t in ["", "nodot", &format!("{id}.wrong"), &format!("inv_x.{secret}"), &format!("{id}.{secret}x")] {
        let e = invites::redeem(&mut s, &mut c, t, "long enough pw", NOW).unwrap_err();
        assert_eq!((e.kind, e.message.as_str()), (Kind::NotFound, uniform.as_str()), "{t}");
    }
    assert!(c.user("nick").unwrap().password_hash.is_none());

    let user = invites::redeem(&mut s, &mut c, &i.token, "long enough pw", NOW + 10).unwrap();
    assert_eq!(user, "nick");
    let h = c.user("nick").unwrap().password_hash.clone().unwrap();
    assert!(h.starts_with("$argon2id$") && !h.contains("long enough pw"));
    assert!(vault::auth::verify_password(&h, "long enough pw"));
    assert_eq!(s.invites[0].used_at, Some(NOW + 10));
    // single use
    assert_eq!(invites::redeem(&mut s, &mut c, &i.token, "another long pw", NOW + 11).unwrap_err().message, uniform);
    assert!(vault::auth::verify_password(c.user("nick").unwrap().password_hash.as_ref().unwrap(), "long enough pw"));
    assert_eq!(invites::revoke(&mut s, &i.id, NOW).unwrap_err().kind, Kind::Conflict);

    // reset kind now fits, replaces the hash
    let r = invites::create(&mut s, &c, "nick", InviteKind::ResetPassword, None, Some(1), NOW).unwrap();
    invites::redeem(&mut s, &mut c, &r.token, "brand new pass", NOW + 1).unwrap();
    assert!(vault::auth::verify_password(c.user("nick").unwrap().password_hash.as_ref().unwrap(), "brand new pass"));

    // expiry (also at the exact second)
    let e = invites::create(&mut s, &c, "nick", InviteKind::ResetPassword, None, Some(1), NOW).unwrap();
    assert_eq!(invites::redeem(&mut s, &mut c, &e.token, "yet another pw", NOW + 3600).unwrap_err().message, uniform);
    assert_eq!(s.invites.iter().find(|x| x.id == e.id).unwrap().state(NOW + 3600), InviteState::Expired);

    // revoke (idempotent), then unusable
    let v = invites::create(&mut s, &c, "nick", InviteKind::ResetPassword, None, None, NOW).unwrap();
    invites::revoke(&mut s, &v.id, NOW).unwrap();
    invites::revoke(&mut s, &v.id, NOW + 5).unwrap();
    assert_eq!(s.invites.iter().find(|x| x.id == v.id).unwrap().revoked_at, Some(NOW));
    assert_eq!(invites::redeem(&mut s, &mut c, &v.token, "yet another pw", NOW).unwrap_err().message, uniform);
    assert_eq!(invites::revoke(&mut s, "inv_nope", NOW).unwrap_err().kind, Kind::NotFound);

    // a disabled user cannot redeem
    let d = invites::create(&mut s, &c, "nick", InviteKind::ResetPassword, None, None, NOW).unwrap();
    ua::create_user(&mut c, &NewUser::new("mia"), &ctx()).unwrap();
    let m = invites::create(&mut s, &c, "mia", InviteKind::SetPassword, None, None, NOW).unwrap();
    ua::disable_user(&mut c, "mia").unwrap();
    assert_eq!(invites::redeem(&mut s, &mut c, &m.token, "long enough pw", NOW).unwrap_err().message, uniform);
    // a set-password invite is void once the account has a password (CLI set-password)
    ua::enable_user(&mut c, "mia").unwrap();
    ua::set_password_hash(&mut c, "mia", "somehash".into()).unwrap();
    assert_eq!(invites::redeem(&mut s, &mut c, &m.token, "long enough pw", NOW).unwrap_err().message, uniform);
    assert_eq!(c.user("mia").unwrap().password_hash.as_deref(), Some("somehash"));
    invites::redeem(&mut s, &mut c, &d.token, "valid long pw", NOW).unwrap();
}

#[test]
fn min_password_len_follows_config() {
    let mut c = cfg_with_admin();
    c.user_settings.min_password_len = 12;
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    let mut s = InviteStore::default();
    let i = invites::create(&mut s, &c, "nick", InviteKind::SetPassword, None, None, NOW).unwrap();
    assert!(invites::redeem(&mut s, &mut c, &i.token, "elevenchars", NOW).is_err());
    assert!(invites::redeem(&mut s, &mut c, &i.token, "twelve chars", NOW).is_ok());
}

#[test]
fn invite_store_file_roundtrip_mode_and_prune() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("invites");
    let mut c = cfg_with_admin();
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    let mut s = InviteStore::load(&d).unwrap();
    assert!(s.invites.is_empty());
    let i = invites::create(&mut s, &c, "nick", InviteKind::SetPassword, Some("sam"), None, NOW).unwrap();
    s.save(&d).unwrap();
    let path = InviteStore::path(&d);
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("[[invite]]") && text.contains("secret_sha256") && text.contains("set-password"));
    assert!(!text.contains(i.token.split_once('.').unwrap().1), "secret never on disk");
    assert_eq!(InviteStore::load(&d).unwrap(), s);
    assert_eq!(fs::read_dir(&d).unwrap().count(), 1, "no temp files left");
    // damaged file fails closed
    fs::write(&path, "not [toml").unwrap();
    assert!(InviteStore::load(&d).is_err());
    // prune: open stays, long-ended goes
    assert_eq!(s.prune(NOW + 1), 0);
    assert_eq!(s.prune(NOW + 72 * 3600 + 31 * 86_400), 1);
    assert!(s.invites.is_empty());
}

#[test]
fn list_users_summary() {
    let mut c = cfg_with_admin();
    ua::create_user(&mut c, &NewUser::new("nick"), &ctx()).unwrap();
    let mut s = InviteStore::default();
    invites::create(&mut s, &c, "nick", InviteKind::SetPassword, None, None, NOW).unwrap();
    ua::issue_token(&mut c, "nick", "t", vec![], None, false, NOW).unwrap();
    let l = ua::list_users(&c, &s, NOW);
    let n = l.iter().find(|u| u.name == "nick").unwrap();
    assert_eq!((n.open_invites, n.tokens, n.grants, n.has_password), (1, 1, 1, false));
    assert!(l.iter().find(|u| u.name == "sam").unwrap().has_password);
    assert_eq!(ua::list_users(&c, &s, NOW + 100 * 3600).iter().find(|u| u.name == "nick").unwrap().open_invites, 0);
}

#[test]
fn profile_setters() {
    let mut c = cfg_with_admin();
    ua::set_display_name(&mut c, "sam", Some("Alice S")).unwrap();
    assert_eq!(c.user("sam").unwrap().display_name.as_deref(), Some("Alice S"));
    assert!(ua::set_display_name(&mut c, "sam", Some("bad\u{7}")).is_err());
    ua::set_display_name(&mut c, "sam", None).unwrap();
    ua::set_quota(&mut c, "sam", Some(0)).unwrap();
    assert_eq!(c.user("sam").unwrap().quota_mb, Some(0));
    ua::set_quota(&mut c, "sam", None).unwrap();
    assert_eq!(ua::set_quota(&mut c, "ghost", None).unwrap_err().kind, Kind::NotFound);
    ua::set_password_hash(&mut c, "sam", "new".into()).unwrap();
    assert_eq!(ua::set_password_hash(&mut c, "ghost", "x".into()).unwrap_err().message, "no user 'ghost'");
    // config roundtrip keeps what A1 writes
    let d = tmp("roundtrip");
    ua::set_grant(&mut c, "sam", "a/b", Access::Read, true, false).unwrap();
    c.save(&d.join("vault.toml")).unwrap();
    let back = Config::load(&d.join("vault.toml")).unwrap();
    assert_eq!(back.user("sam").unwrap().delegate, c.user("sam").unwrap().delegate);
}

#[test]
fn idempotency_store() {
    let d = tmp("idem");
    let mut s = ua::IdempotencyStore::load(&d);
    assert!(s.is_empty());
    let req = json!({"name": "nick"});
    assert_eq!(s.check("k1", &req, NOW), Replay::Fresh);
    let result = json!({"ok": true, "invite_id": "inv_1", "link": null, "secret_already_shown": true});
    s.put("k1", &req, result.clone(), NOW);
    assert_eq!(s.check("k1", &req, NOW + 10), Replay::Stored(result.clone()));
    assert_eq!(s.check("k1", &json!({"name": "other"}), NOW + 10), Replay::Mismatch);
    assert_eq!(s.check("k2", &req, NOW + 10), Replay::Fresh);
    // survives a save and load, file is 0600
    s.save(&d).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(d.join("admin-idempotency.json")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let s2 = ua::IdempotencyStore::load(&d);
    assert_eq!(s2.check("k1", &req, NOW + 10), Replay::Stored(result));
    // 24 h expiry
    assert_eq!(s2.check("k1", &req, NOW + ua::IDEM_TTL_SECS), Replay::Fresh);
    // cap
    let mut big = ua::IdempotencyStore::default();
    for n in 0..(ua::IDEM_CAP + 50) {
        big.put(&format!("k{n}"), &req, json!(n), NOW + n as u64);
    }
    assert!(big.len() <= ua::IDEM_CAP);
    assert_eq!(big.check("k0", &req, NOW + 2000), Replay::Fresh, "oldest dropped");
    assert!(matches!(big.check(&format!("k{}", ua::IDEM_CAP + 49), &req, NOW + 2000), Replay::Stored(_)));
    // damaged file means empty store
    fs::write(d.join("admin-idempotency.json"), "{broken").unwrap();
    assert!(ua::IdempotencyStore::load(&d).is_empty());
}
