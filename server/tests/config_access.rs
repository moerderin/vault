//! Step Z0: model fields for user management and access requests, config defaults, and
//! compatibility of old and new `shelf.toml` files.

use shelf::config::{hash_token, AccessConfig, Config, UserStatus, UsersConfig};

const TOK: &str = "tok-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn old_file() -> String {
    format!(
        r#"
trust_proxy = ["10.0.0.1/32"]

[[users]]
name = "sam"
role = "admin"
quota_mb = 100
[[users.grants]]
folder = ""
access = "readwrite"

[[users]]
name = "nick"
[[users.grants]]
folder = "nick"
access = "read"

[[tokens]]
label = "sam-agent"
user = "sam"
sha256 = "{}"
[[tokens.grants]]
folder = "projects"
access = "read"
"#,
        hash_token(TOK)
    )
}

fn new_file() -> String {
    format!(
        r#"
[access]
introductions = false
request_ttl_days = 7
block_hosts = ["Evil.Example", "evil.example"]

[user_settings]
invite_ttl_hours = 24

[[users]]
name = "sam"
role = "admin"
status = "active"
created_at = 1700000000
created_by = "root"
display_name = "Alice"
[[users.grants]]
folder = "sam"
access = "readwrite"
delegate = true
[[users.grants]]
folder = "shared"
access = "read"

[[users]]
name = "nick"
status = "disabled"
quota_mb = 0

[[tokens]]
label = "sam-agent"
user = "sam"
sha256 = "{}"
answer_access = true
future_key = "ignored"

[some_future_table]
x = 1
"#,
        hash_token(TOK)
    )
}

fn temp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("shelf-cfgacc-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join("shelf.toml")
}

#[test]
fn old_file_loads_with_defaults() {
    let c = Config::parse(&old_file()).unwrap();
    assert_eq!(c.access, AccessConfig::default());
    assert_eq!(c.user_settings, UsersConfig::default());
    for u in &c.users {
        assert_eq!(u.status, UserStatus::Active);
        assert!(u.created_at.is_none() && u.created_by.is_none() && u.display_name.is_none());
        assert!(u.delegate.is_empty() && u.delegable_grants().is_empty());
    }
    assert!(c.token_answer_access.is_empty());
    assert!(c.authenticate(TOK).is_some());
}

#[test]
fn defaults_match_design() {
    let a = AccessConfig::default();
    assert!(a.enabled && a.introductions && a.allow_readwrite && a.readwrite_needs_verified_key);
    assert!(!a.allow_root_delegation);
    assert_eq!((a.request_ttl_days, a.max_paths, a.reason_max_bytes), (14, 5, 500));
    assert_eq!((a.max_pending_per_user, a.max_pending_per_host_per_user, a.max_pending_total), (20, 10, 500));
    assert_eq!((a.new_hosts_per_day, a.out_per_user_per_day, a.out_pending_per_user, a.max_grant_days), (20, 30, 10, 0));
    assert!(a.block_hosts.is_empty());
    let u = UsersConfig::default();
    assert_eq!((u.min_password_len, u.invite_ttl_hours, u.admin_reauth_secs), (8, 72, 300));
    assert_eq!(Config::default().access, a);
}

#[test]
fn old_file_roundtrip_adds_no_new_keys() {
    let c = Config::parse(&old_file()).unwrap();
    let p = temp("old");
    c.save(&p).unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    for k in ["[access]", "[user_settings]", "status", "created_at", "display_name", "delegate", "answer_access"] {
        assert!(!text.contains(k), "old config grew key {k}:\n{text}");
    }
    let c2 = Config::load(&p).unwrap();
    assert_eq!(c2.users.len(), 2);
    assert_eq!(c2.users[0].quota_mb, Some(100));
}

#[test]
fn new_file_roundtrip_and_unknown_keys_tolerated() {
    let c = Config::parse(&new_file()).unwrap();
    assert!(!c.access.introductions && c.access.request_ttl_days == 7 && c.access.enabled);
    assert_eq!(c.access.block_hosts, vec!["evil.example".to_string()]);
    assert_eq!(c.user_settings.invite_ttl_hours, 24);
    let sam = c.user("sam").unwrap();
    assert_eq!(sam.created_at, Some(1700000000));
    assert_eq!(sam.created_by.as_deref(), Some("root"));
    assert_eq!(sam.display_name.as_deref(), Some("Alice"));
    assert_eq!(sam.delegate, vec!["sam".to_string()]);
    assert_eq!(sam.delegable_grants().len(), 1);
    assert!(c.token_answer_access.contains("sam-agent"));

    let p = temp("new");
    c.save(&p).unwrap();
    let c2 = Config::load(&p).unwrap();
    assert_eq!(c2.access, c.access);
    assert_eq!(c2.user_settings, c.user_settings);
    let sam2 = c2.user("sam").unwrap();
    assert_eq!(sam2.delegate, sam.delegate);
    assert_eq!(sam2.display_name, sam.display_name);
    assert_eq!(c2.user("nick").unwrap().status, UserStatus::Disabled);
    assert!(c2.token_answer_access.contains("sam-agent"));
}

#[test]
fn disabled_user_cannot_authenticate() {
    let mut c = Config::parse(&new_file()).unwrap();
    assert!(c.authenticate(TOK).is_some());
    assert!(c.session_principal("sam").is_some());
    assert!(c.session_principal("nick").is_none());
    c.users.iter_mut().find(|u| u.name == "sam").unwrap().status = UserStatus::Disabled;
    assert!(c.authenticate(TOK).is_none());
    assert!(c.session_principal("sam").is_none());
    c.users.iter_mut().find(|u| u.name == "sam").unwrap().status = UserStatus::Active;
    assert!(c.authenticate(TOK).is_some());
}

#[test]
fn quota_fields() {
    let c = Config::parse(&new_file()).unwrap();
    assert_eq!(c.user("sam").unwrap().quota_mb, None);
    assert_eq!(c.user("nick").unwrap().quota_mb, Some(0));
    let p = temp("quota");
    c.save(&p).unwrap();
    let c2 = Config::load(&p).unwrap();
    assert_eq!(c2.user("nick").unwrap().quota_mb, Some(0));
    assert_eq!(c2.user("sam").unwrap().quota_mb, None);
}

#[test]
fn reserved_names_refused() {
    for n in ["shelf", "system", "Shelf", "SYSTEM"] {
        assert!(shelf::config::check_user_name(n).is_err(), "{n}");
        let t = format!("[[users]]\nname = \"{n}\"\n");
        assert!(Config::parse(&t).is_err(), "{n}");
    }
    assert!(shelf::config::check_user_name("shelfy").is_ok());
}

#[test]
fn bad_values_refused() {
    assert!(Config::parse("[access]\nrequest_ttl_days = 0\n").is_err());
    assert!(Config::parse("[access]\nrequest_ttl_days = 31\n").is_err());
    assert!(Config::parse("[access]\nblock_hosts = [\"not a host\"]\n").is_err());
    assert!(Config::parse("[user_settings]\ninvite_ttl_hours = 0\n").is_err());
    assert!(Config::parse("[[users]]\nname = \"a\"\nstatus = \"frozen\"\n").is_err());
}
