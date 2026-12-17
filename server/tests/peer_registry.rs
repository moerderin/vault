//! F2: peer registry and invites (PROTOCOL section 2). Temp dirs only.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use vault::{
    error::Kind,
    peer::{
        identity::Identity,
        registry::{registry_path, InviteExpiry, PeerStatus, Registry, INVITE_TTL_SECS},
    },
};

static N: AtomicU32 = AtomicU32::new(0);

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-peer-registry-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

const T0: u64 = 1_765_600_000;

fn users() -> Vec<String> {
    vec!["sam".to_string(), "nick".to_string()]
}

#[test]
fn invite_nonce_is_single_use() {
    let mut r = Registry::default();
    let nonce = r.create_invite(T0);
    assert_eq!(nonce.len(), 22, "128 bits as base64url");
    r.consume_invite(&nonce, T0 + 5).unwrap();
    let again = r.consume_invite(&nonce, T0 + 6).unwrap_err();
    assert_eq!(again.kind, Kind::Forbidden);
    assert!(again.message.contains("already used"));
    assert!(r.invites.is_empty(), "used invites are deleted");
    assert_eq!(r.consume_invite("never-issued", T0).unwrap_err().kind, Kind::Forbidden);
}

#[test]
fn expired_invite_fails_at_24_hours_and_is_deleted() {
    let mut r = Registry::default();
    let nonce = r.create_invite(T0);
    assert_eq!(r.invites[0].expires_at, T0 + INVITE_TTL_SECS);
    let e = r.consume_invite(&nonce, T0 + INVITE_TTL_SECS).unwrap_err();
    assert!(e.message.contains("expired"), "{}", e.message);
    assert!(r.invites.is_empty());
    // One second before expiry still works.
    let n2 = r.create_invite(T0);
    r.consume_invite(&n2, T0 + INVITE_TTL_SECS - 1).unwrap();
}

#[test]
fn expired_invites_are_pruned_when_new_ones_are_made() {
    let mut r = Registry::default();
    r.create_invite(T0);
    r.create_invite(T0 + 10);
    assert_eq!(r.invites.len(), 2);
    r.create_invite(T0 + INVITE_TTL_SECS + 5);
    assert_eq!(r.invites.len(), 2, "first expired and pruned, second still valid");
}

#[test]
fn invite_expiry_is_a_named_choice_and_unknown_values_list_the_options() {
    let mut r = Registry::default();
    r.create_invite_with(T0, InviteExpiry::parse("1h").unwrap());
    assert_eq!(r.invites[0].expires_at, T0 + 3600);
    let e = InviteExpiry::parse("forever").unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    for opt in ["1h", "6h", "24h"] {
        assert!(e.message.contains(opt), "{}", e.message);
    }
    let e = PeerStatus::parse("banned").unwrap_err();
    for opt in ["pending", "active", "revoked"] {
        assert!(e.message.contains(opt), "{}", e.message);
    }
    assert_eq!(PeerStatus::parse("active").unwrap(), PeerStatus::Active);
}

#[test]
fn alias_collision_with_a_local_user_is_refused() {
    let mut r = Registry::default();
    let key = Identity::generate().public_b64();
    let e = r.add_pending("host-b.example", &key, Some("sam"), &users(), T0).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert!(e.message.contains("local user"), "{}", e.message);
    assert!(r.peers.is_empty());
    // A free alias works; a second peer cannot take it.
    r.add_pending("host-b.example", &key, Some("bob"), &users(), T0).unwrap();
    let key2 = Identity::generate().public_b64();
    let e = r.add_pending("other.example", &key2, Some("bob"), &users(), T0).unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    // Bad shapes are rejected.
    assert_eq!(r.add_pending("other.example", &key2, Some("A"), &users(), T0).unwrap_err().kind, Kind::BadRequest);
    assert_eq!(r.set_alias("host-b.example", "nick", &users()).unwrap_err().kind, Kind::Conflict);
    r.set_alias("host-b.example", "brother", &users()).unwrap();
    assert_eq!(r.peer_by_alias("brother").unwrap().name, "host-b.example");
}

#[test]
fn default_alias_comes_from_the_host() {
    let mut r = Registry::default();
    let key = Identity::generate().public_b64();
    let p = r.add_pending("host-b.example", &key, None, &users(), T0).unwrap();
    assert_eq!(p.alias, "host-b-example");
}

#[test]
fn saved_file_has_no_private_key_and_mode_0600() {
    let d = tmp("nopriv");
    let id = Identity::load_or_create(&d).unwrap(); // our own key lives under keys/, not in peers.toml
    let peer = Identity::generate();
    let mut r = Registry::load(&d).unwrap();
    let nonce = r.create_invite(T0);
    r.add_pending("host-b.example", &peer.public_b64(), None, &users(), T0).unwrap();
    r.save(&d).unwrap();
    let text = fs::read_to_string(registry_path(&d)).unwrap();
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    for secret in [&id, &peer] {
        let seed = URL_SAFE_NO_PAD.encode(secret.signing_key().to_bytes());
        assert!(!text.contains(&seed), "private key leaked into peers.toml");
    }
    assert!(!text.contains(&nonce), "plain nonce must not be stored");
    assert!(text.contains(&peer.public_b64()));
    assert_eq!(fs::metadata(registry_path(&d)).unwrap().permissions().mode() & 0o777, 0o600);
    // No temp files left.
    let stray: Vec<_> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".tmp")).collect();
    assert!(stray.is_empty(), "{stray:?}");
}

#[test]
fn registry_round_trips_through_the_file() {
    let d = tmp("round");
    let mut r = Registry::default();
    let nonce = r.create_invite(T0);
    let k = Identity::generate().public_b64();
    r.add_pending("host-b.example", &k, Some("bob"), &users(), T0).unwrap();
    r.approve("host-b.example", "sam", T0 + 60).unwrap();
    r.touch("host-b.example", T0 + 90).unwrap();
    r.save(&d).unwrap();
    let mut back = Registry::load(&d).unwrap();
    assert_eq!(back, r);
    let p = back.peer("host-b.example").unwrap();
    assert_eq!(p.status, PeerStatus::Active);
    assert_eq!(p.approved_by.as_deref(), Some("sam"));
    assert_eq!(p.last_seen, Some(T0 + 90));
    // The stored invite still accepts the original nonce, once.
    back.consume_invite(&nonce, T0 + 100).unwrap();
    assert!(back.consume_invite(&nonce, T0 + 101).is_err());
    // Missing file is an empty registry; a damaged one is an error and is left alone.
    assert_eq!(Registry::load(&tmp("empty")).unwrap(), Registry::default());
    fs::write(registry_path(&d), "peer = [[[").unwrap();
    assert!(Registry::load(&d).is_err());
}

#[test]
fn status_changes_follow_the_lifecycle() {
    let mut r = Registry::default();
    let k = Identity::generate().public_b64();
    r.add_pending("host-b.example", &k, Some("bob"), &users(), T0).unwrap();
    assert_eq!(r.peer("host-b.example").unwrap().status, PeerStatus::Pending);
    assert!(r.peer("host-b.example").unwrap().approved_at.is_none());
    r.approve("host-b.example", "sam", T0 + 1).unwrap();
    assert_eq!(r.approve("host-b.example", "sam", T0 + 2).unwrap_err().kind, Kind::Conflict, "only pending can be approved");
    assert_eq!(r.approve("nobody.example", "sam", T0).unwrap_err().kind, Kind::NotFound);
    r.revoke("host-b.example").unwrap();
    assert_eq!(r.revoke("host-b.example").unwrap_err().kind, Kind::Conflict);
    assert_eq!(r.approve("host-b.example", "sam", T0 + 3).unwrap_err().kind, Kind::Conflict, "revoked is final");
}

#[test]
fn a_changed_key_for_a_known_peer_is_key_mismatch_but_a_revoked_peer_can_pair_again() {
    let mut r = Registry::default();
    let k1 = Identity::generate().public_b64();
    let k2 = Identity::generate().public_b64();
    r.add_pending("host-b.example", &k1, Some("bob"), &users(), T0).unwrap();
    r.approve("host-b.example", "sam", T0 + 1).unwrap();
    let e = r.add_pending("host-b.example", &k2, Some("bob"), &users(), T0 + 2).unwrap_err();
    assert_eq!(e.kind, Kind::KeyMismatch);
    assert_eq!(r.peer("host-b.example").unwrap().public, k1);
    // Same key again: plain conflict.
    assert_eq!(r.add_pending("host-b.example", &k1, Some("bob"), &users(), T0 + 2).unwrap_err().kind, Kind::Conflict);
    // After revocation a new invite and handshake may bring a new key; the old one is remembered.
    r.revoke("host-b.example").unwrap();
    r.add_pending("host-b.example", &k2, Some("bob"), &users(), T0 + 3).unwrap();
    let p = r.peer("host-b.example").unwrap();
    assert_eq!(p.status, PeerStatus::Pending);
    assert_eq!(p.public, k2);
    assert_eq!(p.key_history.len(), 1);
    assert_eq!(p.key_history[0].public, k1);
}

#[test]
fn rotation_keeps_the_old_key_in_history_with_its_window() {
    let mut r = Registry::default();
    let k1 = Identity::generate().public_b64();
    let k2 = Identity::generate();
    r.add_pending("host-b.example", &k1, Some("bob"), &users(), T0).unwrap();
    assert_eq!(r.replace_key("host-b.example", &k2.public_b64(), T0 + 5, 3600).unwrap_err().kind, Kind::Conflict, "pending peers do not rotate");
    r.approve("host-b.example", "sam", T0 + 1).unwrap();
    r.replace_key("host-b.example", &k2.public_b64(), T0 + 100, 3600).unwrap();
    let p = r.peer("host-b.example").unwrap();
    assert_eq!(p.public, k2.public_b64());
    assert_eq!(p.fingerprint, k2.fingerprint());
    assert_eq!(p.key_history.len(), 1);
    assert_eq!(p.key_history[0].public, k1);
    assert_eq!(p.key_history[0].valid_until, T0 + 100 + 3600);
    assert_eq!(r.replace_key("host-b.example", &k2.public_b64(), T0 + 200, 60).unwrap_err().kind, Kind::Conflict);
}

#[test]
fn bad_names_and_keys_are_rejected() {
    let mut r = Registry::default();
    let k = Identity::generate().public_b64();
    assert_eq!(r.add_pending("Bad Host", &k, Some("bob"), &users(), T0).unwrap_err().kind, Kind::BadRequest);
    assert_eq!(r.add_pending("ok.example", "not-a-key", Some("bob"), &users(), T0).unwrap_err().kind, Kind::BadRequest);
    assert!(r.peers.is_empty());
}
