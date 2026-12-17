//! Step B1: access request model, stores, state machine, delegation rule, effective grants.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Barrier,
    },
};

use vault::{
    access::{
        self,
        model::{
            check_delegation, check_level, valid_request_id, validate_paths, AccessRequest, Applied, DelegationInput, Inserted, Notified, OutRequest, Outgoing, RequestStatus, Wish,
            Incoming,
        },
        AccessStore, Answerer,
    },
    config::{Access, AccessConfig, Config},
    error::{Kind, VaultError},
    peer::{
        identity::Identity,
        ops::{effective_grants, PeerGrants},
        registry::{PeerStatus, Registry},
    },
};

static N: AtomicU32 = AtomicU32::new(0);
const T0: u64 = 1_765_600_000;
const DAY: u64 = 86_400;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-access-model-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn cfg_text(extra_sam: &str, status: &str) -> String {
    format!(
        r#"
[[users]]
name = "sam"
role = "admin"
status = "{status}"
[[users.grants]]
folder = "projects"
access = "readwrite"
delegate = true
[[users.grants]]
folder = "shared"
access = "read"
delegate = true
[[users.grants]]
folder = "private"
access = "readwrite"
{extra_sam}
[[users]]
name = "nick"
[[users.grants]]
folder = ""
access = "readwrite"
"#
    )
}

fn cfg() -> Config {
    Config::parse(&cfg_text("", "active")).unwrap()
}

fn reason(e: &VaultError) -> String {
    e.details.as_ref().and_then(|d| d["reason"].as_str()).unwrap_or("").to_string()
}

fn req(id: &str, to: &str, from: &str, host: &str, paths: &[&str], level: Access) -> AccessRequest {
    AccessRequest {
        id: id.into(),
        to: to.into(),
        from: from.into(),
        from_server: host.into(),
        keyid: format!("{host}:abcd"),
        intro: false,
        level,
        paths: paths.iter().map(|s| s.to_string()).collect(),
        ask_available: paths.is_empty(),
        reason: "for the review".into(),
        duration_days_requested: Some(30),
        created_at: T0,
        expires_at: T0 + 14 * DAY,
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
    }
}

fn ans() -> Answerer<'static> {
    Answerer { user: "sam", by: "sam", via: "viewer", max_duration_days: Some(90) }
}

fn w(folder: &str, access: Access) -> Wish {
    Wish { folder: folder.into(), access }
}

/// A data dir with a registry holding one peer at `status`, and one incoming request.
fn world(name: &str, status: PeerStatus, level: Access, paths: &[&str]) -> (PathBuf, String) {
    let d = tmp(name);
    let mut reg = Registry::default();
    let public = Identity::generate().public_b64();
    match status {
        PeerStatus::Introduced => {
            reg.add_introduced("s1.example", &public, None, &["sam".to_string()], "sam", "ar_00000001", T0).unwrap();
        }
        _ => {
            reg.add_pending("s1.example", &public, None, &["sam".to_string()], T0).unwrap();
            reg.approve("s1.example", "test", T0).unwrap();
        }
    }
    reg.save(&d).unwrap();
    let id = "ar_01JAAAAAAAAA".to_string();
    AccessStore::open(&d).unwrap().update_incoming(|b| b.insert(req(&id, "sam", "kid@s1.example", "s1.example", paths, level), &AccessConfig::default(), T0)).unwrap();
    (d, id)
}

fn status_of(d: &Path, id: &str) -> RequestStatus {
    AccessStore::open(d).unwrap().load_incoming().unwrap().get(id).unwrap().status
}

// ---- store -------------------------------------------------------------------------------------

#[test]
fn store_modes_and_atomic_roundtrip() {
    let d = tmp("modes");
    let s = AccessStore::open(&d).unwrap();
    assert_eq!(fs::metadata(s.dir()).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(s.load_incoming().unwrap(), Incoming::default());
    s.update_incoming(|b| b.insert(req("ar_01JAAAAAAAAA", "sam", "k@s1.example", "s1.example", &["a"], Access::Read), &AccessConfig::default(), T0)).unwrap();
    let f = s.dir().join("requests.json");
    assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(s.dir().join("access.lock")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(s.load_incoming().unwrap().requests.len(), 1);
    // no temp files left behind
    assert!(fs::read_dir(s.dir()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
    // an error from the closure writes nothing
    let r: Result<(), _> = s.update_incoming(|b| {
        b.requests.clear();
        Err(VaultError::conflict("no"))
    });
    assert!(r.is_err());
    assert_eq!(s.load_incoming().unwrap().requests.len(), 1);
}

#[test]
fn damaged_book_fails_closed() {
    let d = tmp("damaged");
    let s = AccessStore::open(&d).unwrap();
    fs::write(s.dir().join("requests.json"), "{ not json").unwrap();
    assert_eq!(s.load_incoming().unwrap_err().kind, Kind::Internal);
    assert!(access::answer_grant(&d, &cfg(), &ans(), "ar_01JAAAAAAAAA", &[w("shared", Access::Read)], Some(7), "", T0).is_err());
    assert!(PeerGrants::load(&d).unwrap().grants.is_empty());
}

// ---- state machine ----------------------------------------------------------------------------

#[test]
fn pending_to_granted_and_revoked() {
    let (d, id) = world("grant", PeerStatus::Active, Access::Read, &["shared"]);
    let (a, refs) = access::answer_grant(&d, &cfg(), &ans(), &id, &[w("shared", Access::Read)], Some(30), "welcome", T0 + 5).unwrap();
    assert_eq!(a, Applied::Applied);
    assert_eq!(refs.len(), 1);
    assert_eq!(status_of(&d, &id), RequestStatus::Granted);
    let t = PeerGrants::load(&d).unwrap();
    let g = &t.grants[0];
    assert_eq!((g.grantee.as_str(), g.folder.as_str(), g.access), ("kid@s1.example", "shared", Access::Read));
    assert_eq!((g.granted_by.as_deref(), g.request_id.as_deref(), g.delegated), (Some("sam"), Some(id.as_str()), true));
    assert_eq!(g.expires_at, Some(T0 + 5 + 30 * DAY));
    // same answer again: idempotent, no second row
    let (a2, refs2) = access::answer_grant(&d, &cfg(), &ans(), &id, &[w("shared", Access::Read)], Some(30), "welcome", T0 + 6).unwrap();
    assert_eq!(a2, Applied::Repeated);
    assert_eq!(refs2, refs);
    assert_eq!(PeerGrants::load(&d).unwrap().grants.len(), 1);
    // a deny after a grant is refused
    let e = access::answer_deny(&d, &ans(), &id, "", T0 + 7).unwrap_err();
    assert_eq!((e.kind, reason(&e).as_str()), (Kind::Conflict, "already_answered"));
    // withdraw does not undo a grant
    assert_eq!(reason(&access::withdraw(&d, &id, "kid@s1.example", "s1.example", T0 + 8).unwrap_err()), "already_answered");
    // revoke
    assert_eq!(access::revoke_request(&d, &id, T0 + 9).unwrap(), Applied::Applied);
    assert_eq!(access::revoke_request(&d, &id, T0 + 10).unwrap(), Applied::Repeated);
    assert_eq!(status_of(&d, &id), RequestStatus::Revoked);
    let t = PeerGrants::load(&d).unwrap();
    assert_eq!(t.grants[0].revoked_at, Some(T0 + 9));
    assert!(t.active_for("kid@s1.example", T0 + 20).is_empty());
}

#[test]
fn deny_withdraw_snooze_and_wrong_user() {
    let (d, id) = world("deny", PeerStatus::Active, Access::Read, &["shared"]);
    // someone else cannot see or answer it
    let other = Answerer { user: "nick", by: "nick", via: "viewer", max_duration_days: None };
    assert_eq!(access::answer_deny(&d, &other, &id, "", T0).unwrap_err().kind, Kind::NotFound);
    assert_eq!(access::withdraw(&d, &id, "other@s1.example", "s1.example", T0).unwrap_err().kind, Kind::NotFound);
    assert_eq!(access::withdraw(&d, &id, "kid@s1.example", "evil.example", T0).unwrap_err().kind, Kind::NotFound);
    let s = AccessStore::open(&d).unwrap();
    s.update_incoming(|b| b.snooze(&id, "sam", T0 + 100 * DAY, T0)).unwrap();
    assert_eq!(s.load_incoming().unwrap().get(&id).unwrap().snoozed_until, Some(T0 + 14 * DAY), "snooze is capped at expiry");
    assert_eq!(status_of(&d, &id), RequestStatus::Pending);
    assert_eq!(access::answer_deny(&d, &ans(), &id, "no thanks", T0 + 1).unwrap(), Applied::Applied);
    assert_eq!(access::answer_deny(&d, &ans(), &id, "no thanks", T0 + 2).unwrap(), Applied::Repeated);
    let e = access::answer_grant(&d, &cfg(), &ans(), &id, &[w("shared", Access::Read)], Some(7), "", T0 + 3).unwrap_err();
    assert_eq!(reason(&e), "already_answered");
    assert!(PeerGrants::load(&d).unwrap().grants.is_empty(), "a refused grant writes nothing");
    let r = s.load_incoming().unwrap();
    assert_eq!(r.get(&id).unwrap().answer.as_ref().unwrap().message, "no thanks");
}

#[test]
fn withdraw_then_grant_loses() {
    let (d, id) = world("withdraw", PeerStatus::Active, Access::Read, &["shared"]);
    assert_eq!(access::withdraw(&d, &id, "kid@s1.example", "s1.example", T0 + 1).unwrap(), Applied::Applied);
    assert_eq!(access::withdraw(&d, &id, "kid@s1.example", "s1.example", T0 + 2).unwrap(), Applied::Repeated);
    let e = access::answer_grant(&d, &cfg(), &ans(), &id, &[w("shared", Access::Read)], Some(7), "", T0 + 3).unwrap_err();
    assert_eq!(reason(&e), "already_answered");
    assert!(PeerGrants::load(&d).unwrap().grants.is_empty());
}

#[test]
fn expired_request_cannot_be_answered_and_sweeper_marks_it() {
    let (d, id) = world("expiry", PeerStatus::Active, Access::Read, &["shared"]);
    let late = T0 + 14 * DAY + 1;
    let e = access::answer_grant(&d, &cfg(), &ans(), &id, &[w("shared", Access::Read)], Some(7), "", late).unwrap_err();
    assert_eq!(e.kind, Kind::Expired);
    // not yet marked: the answer path writes nothing
    assert_eq!(status_of(&d, &id), RequestStatus::Pending);
    let rep = access::sweep(&d, &cfg(), late).unwrap();
    assert_eq!(rep.expired_incoming, vec![id.clone()]);
    assert_eq!(status_of(&d, &id), RequestStatus::Expired);
    assert!(access::sweep(&d, &cfg(), late + 1).unwrap().expired_incoming.is_empty());
}

#[test]
fn sweeper_expires_requests_of_disabled_users_and_purges_old_decided() {
    let (d, id) = world("sweep-disabled", PeerStatus::Active, Access::Read, &["shared"]);
    let disabled = Config::parse(&cfg_text("", "disabled")).unwrap();
    let rep = access::sweep(&d, &disabled, T0 + 10).unwrap();
    assert_eq!(rep.expired_incoming, vec![id.clone()]);
    // 90 days after the decision the record goes (outgoing too)
    let s = AccessStore::open(&d).unwrap();
    s.update_outgoing(|o| {
        o.insert(
            OutRequest {
                id: "ar_01JOUTOUT".into(),
                user: "sam".into(),
                to: "u2".into(),
                to_server: "s2.example".into(),
                level: Access::Read,
                paths: vec![],
                ask_available: true,
                reason: String::new(),
                duration_days: None,
                created_at: T0,
                expires_at: T0 + 14 * DAY,
                status: RequestStatus::Pending,
                answered_at: None,
                grants: vec![],
                message: String::new(),
                next_poll: None,
                polls: 0,
            },
            &AccessConfig::default(),
            true,
            T0,
        )
    })
    .unwrap();
    let rep = access::sweep(&d, &cfg(), T0 + 14 * DAY + 5).unwrap();
    assert_eq!(rep.expired_outgoing, vec!["ar_01JOUTOUT".to_string()]);
    let rep = access::sweep(&d, &cfg(), T0 + 14 * DAY + 5 + 91 * DAY).unwrap();
    assert!(rep.purged >= 2, "{rep:?}");
    assert!(s.load_incoming().unwrap().requests.is_empty());
    assert!(s.load_outgoing().unwrap().requests.is_empty());
}

#[test]
fn insert_caps_idempotency_and_validation() {
    let ac = AccessConfig { max_pending_per_user: 3, max_pending_per_host_per_user: 2, max_pending_total: 100, ..AccessConfig::default() };
    let mut b = Incoming::default();
    let r1 = req("ar_01JAAAAAAA01", "sam", "a@s1.example", "s1.example", &["x"], Access::Read);
    assert_eq!(b.insert(r1.clone(), &ac, T0).unwrap(), Inserted::New);
    // same id from the same host: stored reply, nothing new
    assert_eq!(b.insert(r1.clone(), &ac, T0).unwrap(), Inserted::Existing(r1.id.clone()));
    // identical pending request under a new id: the existing one
    let dup = req("ar_01JAAAAAAA02", "sam", "a@s1.example", "s1.example", &["x"], Access::Read);
    assert_eq!(b.insert(dup, &ac, T0).unwrap(), Inserted::Existing(r1.id.clone()));
    // same id from another host is a conflict
    assert_eq!(b.insert(req("ar_01JAAAAAAA01", "sam", "a@s9.example", "s9.example", &["y"], Access::Read), &ac, T0).unwrap_err().kind, Kind::Conflict);
    assert_eq!(b.insert(req("ar_01JAAAAAAA03", "sam", "a@s1.example", "s1.example", &["y"], Access::Read), &ac, T0).unwrap(), Inserted::New);
    // host cap (2 per host per target)
    assert_eq!(reason(&b.insert(req("ar_01JAAAAAAA04", "sam", "b@s1.example", "s1.example", &["z"], Access::Read), &ac, T0).unwrap_err()), "too_many_pending");
    assert_eq!(b.insert(req("ar_01JAAAAAAA05", "sam", "b@s2.example", "s2.example", &["z"], Access::Read), &ac, T0).unwrap(), Inserted::New);
    // user cap (3)
    assert_eq!(reason(&b.insert(req("ar_01JAAAAAAA06", "sam", "c@s3.example", "s3.example", &["z"], Access::Read), &ac, T0).unwrap_err()), "too_many_pending");
    // bad ids
    assert!(!valid_request_id("../etc") && !valid_request_id("ar_x") && valid_request_id("ar_01J8ZKQ3W4X5Y6Z7A8B9C0D1E2"));
    assert!(b.insert(req("nope", "sam", "c@s3.example", "s3.example", &[], Access::Read), &ac, T0).is_err());
    // paths
    let pc = AccessConfig::default();
    assert_eq!(validate_paths(&pc, &["projects/demo/".into(), "projects/demo".into()]).unwrap(), vec!["projects/demo"]);
    for bad in ["../x", "/abs", "@mount/x", "", "a\\b", &"x".repeat(201)] {
        assert!(validate_paths(&pc, &[bad.to_string()]).is_err(), "{bad:?}");
    }
    assert!(validate_paths(&pc, &(0..6).map(|i| format!("p{i}")).collect::<Vec<_>>()).is_err());
}

#[test]
fn outgoing_caps_and_level_rule() {
    let ac = AccessConfig { out_pending_per_user: 2, out_per_user_per_day: 3, ..AccessConfig::default() };
    let mk = |id: &str, level| OutRequest {
        id: id.into(),
        user: "sam".into(),
        to: "u2".into(),
        to_server: "s2.example".into(),
        level,
        paths: vec![],
        ask_available: true,
        reason: String::new(),
        duration_days: None,
        created_at: T0,
        expires_at: T0 + 14 * DAY,
        status: RequestStatus::Pending,
        answered_at: None,
        grants: vec![],
        message: String::new(),
        next_poll: None,
        polls: 0,
    };
    let mut o = Outgoing::default();
    // readwrite to an unpaired server is refused locally
    assert_eq!(reason(&o.insert(mk("ar_01JOUT0001", Access::ReadWrite), &ac, false, T0).unwrap_err()), "readwrite_needs_pairing");
    o.insert(mk("ar_01JOUT0001", Access::ReadWrite), &ac, true, T0).unwrap();
    o.insert(mk("ar_01JOUT0002", Access::Read), &ac, false, T0).unwrap();
    assert_eq!(o.insert(mk("ar_01JOUT0003", Access::Read), &ac, false, T0).unwrap_err().kind, Kind::RateLimited);
    // answers: CAS
    assert_eq!(o.record_answer("ar_01JOUT0001", RequestStatus::Granted, vec![], "ok", T0 + 1).unwrap(), Applied::Applied);
    assert_eq!(o.record_answer("ar_01JOUT0001", RequestStatus::Granted, vec![], "ok", T0 + 2).unwrap(), Applied::Repeated);
    assert_eq!(reason(&o.record_answer("ar_01JOUT0001", RequestStatus::Denied, vec![], "", T0 + 3).unwrap_err()), "already_answered");
    assert_eq!(o.record_answer("ar_01JOUT0001", RequestStatus::Revoked, vec![], "", T0 + 4).unwrap(), Applied::Applied);
    assert_eq!(o.withdraw("ar_01JOUT0002", "sam", T0 + 5).unwrap(), Applied::Applied);
    assert_eq!(o.withdraw("ar_01JOUT0002", "nick", T0 + 5).unwrap_err().kind, Kind::NotFound);
    // daily cap: three created in the last day
    o.insert(mk("ar_01JOUT0003", Access::Read), &ac, false, T0 + 10).unwrap();
    assert_eq!(o.insert(mk("ar_01JOUT0004", Access::Read), &ac, false, T0 + 11).unwrap_err().kind, Kind::RateLimited);
    check_level(&AccessConfig { allow_readwrite: false, ..AccessConfig::default() }, Access::ReadWrite, true).unwrap_err();
}

// ---- delegation matrix -----------------------------------------------------------------------

fn di<'a>(c: &'a Config, peer_active: bool, cap: Option<u64>) -> DelegationInput<'a> {
    DelegationInput { cfg: c, granter: "sam", peer_active, max_duration_days: cap, now: T0 }
}

#[test]
fn delegation_matrix() {
    let c = cfg();
    let ok = |wishes: &[Wish], days| check_delegation(&di(&c, true, Some(90)), wishes, days);
    // delegable folder at its level, and narrower folders inside it
    assert_eq!(ok(&[w("projects", Access::ReadWrite)], Some(30)).unwrap()[0].expires_at, Some(T0 + 30 * DAY));
    assert!(ok(&[w("projects/demo/", Access::Read)], Some(7)).is_ok());
    assert!(ok(&[w("shared/docs", Access::Read)], Some(1)).is_ok());
    // a read grant with delegate gives only read
    assert_eq!(reason(&ok(&[w("shared", Access::ReadWrite)], Some(7)).unwrap_err()), "not_delegable");
    // not delegable at all (own folder without the flag, someone else's, unknown)
    // another user's private home is refused with its own reason (private homes)
    assert_eq!(reason(&ok(&[w("nick", Access::Read)], Some(7)).unwrap_err()), "private_home");
    for f in ["private", "private/x", "elsewhere"] {
        assert_eq!(reason(&ok(&[w(f, Access::Read)], Some(7)).unwrap_err()), "not_delegable", "{f}");
    }
    // wider than the delegable grant (parent of it)
    let c2 = Config::parse(&cfg_text("", "active").replace("folder = \"projects\"", "folder = \"projects/demo\"")).unwrap();
    assert_eq!(reason(&check_delegation(&di(&c2, true, None), &[w("projects", Access::Read)], Some(7)).unwrap_err()), "not_delegable");
    // root refusal, even for a user whose grant covers it
    let root_cfg = Config::parse(&cfg_text("", "active").replace("folder = \"projects\"\naccess = \"readwrite\"\ndelegate = true", "folder = \"\"\naccess = \"readwrite\"\ndelegate = true")).unwrap();
    assert_eq!(reason(&check_delegation(&di(&root_cfg, true, None), &[w("", Access::Read)], Some(7)).unwrap_err()), "root_not_allowed");
    assert_eq!(reason(&check_delegation(&di(&root_cfg, true, None), &[w("/", Access::Read)], Some(7)).unwrap_err()), "root_not_allowed");
    let mut root_open = root_cfg.clone();
    root_open.access.allow_root_delegation = true;
    assert!(check_delegation(&di(&root_open, true, None), &[w("", Access::Read)], Some(7)).is_ok());
    // reserved folders and mounts, even under a root delegation
    for f in ["access-requests", "access-requests/sam", "inbox", "inbox/to-nick", "inbox/to-nick/x"] {
        assert_eq!(reason(&check_delegation(&di(&root_open, true, None), &[w(f, Access::Read)], Some(7)).unwrap_err()), "reserved_folder", "{f}");
    }
    assert!(check_delegation(&di(&root_open, true, None), &[w("inbox/to-sam", Access::Read)], Some(7)).is_ok());
    assert_eq!(reason(&check_delegation(&di(&root_open, true, None), &[w("@peer/x", Access::Read)], Some(7)).unwrap_err()), "mount_not_allowed");
    // duration: shorter than the cap passes; longer, unlimited under a cap, or zero is refused
    assert!(ok(&[w("projects", Access::Read)], Some(90)).is_ok());
    assert_eq!(reason(&ok(&[w("projects", Access::Read)], Some(91)).unwrap_err()), "duration_too_long");
    assert_eq!(reason(&ok(&[w("projects", Access::Read)], None).unwrap_err()), "duration_too_long");
    assert_eq!(ok(&[w("projects", Access::Read)], Some(0)).unwrap_err().kind, Kind::BadRequest);
    assert!(check_delegation(&di(&c, true, None), &[w("projects", Access::Read)], None).unwrap()[0].expires_at.is_none());
    let mut capped = cfg();
    capped.access.max_grant_days = 10;
    assert_eq!(reason(&check_delegation(&di(&capped, true, Some(90)), &[w("projects", Access::Read)], Some(11)).unwrap_err()), "duration_too_long");
    assert!(check_delegation(&di(&capped, true, Some(90)), &[w("projects", Access::Read)], Some(10)).is_ok());
    // all or nothing: one bad folder fails the lot
    assert!(ok(&[w("projects", Access::Read), w("private", Access::Read)], Some(7)).is_err());
    // disabled or unknown granter
    let off = Config::parse(&cfg_text("", "disabled")).unwrap();
    assert_eq!(reason(&check_delegation(&di(&off, true, None), &[w("projects", Access::Read)], Some(7)).unwrap_err()), "granter_unavailable");
    let ghost = DelegationInput { granter: "ghost", ..di(&c, true, None) };
    assert_eq!(reason(&check_delegation(&ghost, &[w("projects", Access::Read)], Some(7)).unwrap_err()), "granter_unavailable");
}

#[test]
fn readwrite_refused_for_introduced_peers_but_read_works() {
    let c = cfg();
    let e = check_delegation(&di(&c, false, None), &[w("projects", Access::ReadWrite)], Some(7)).unwrap_err();
    assert_eq!(reason(&e), "readwrite_needs_pairing");
    assert_eq!(check_delegation(&di(&c, false, None), &[w("projects", Access::Read)], Some(7)).unwrap().len(), 1);
    // end to end: an introduced sender that asked for readwrite cannot get it, and nothing is written
    let (d, id) = world("introduced-rw", PeerStatus::Introduced, Access::ReadWrite, &["projects"]);
    let e = access::answer_grant(&d, &c, &ans(), &id, &[w("projects", Access::ReadWrite)], Some(7), "", T0 + 1).unwrap_err();
    assert_eq!(reason(&e), "readwrite_needs_pairing");
    assert_eq!(status_of(&d, &id), RequestStatus::Pending);
    assert!(PeerGrants::load(&d).unwrap().grants.is_empty());
    // narrowing it to read is fine, and the answer cannot exceed the request on the way down either
    let (a, _) = access::answer_grant(&d, &c, &ans(), &id, &[w("projects", Access::Read)], Some(7), "", T0 + 2).unwrap();
    assert_eq!(a, Applied::Applied);
    // the same request from a paired peer may grant readwrite
    let (d2, id2) = world("paired-rw", PeerStatus::Active, Access::ReadWrite, &["projects"]);
    assert!(access::answer_grant(&d2, &c, &ans(), &id2, &[w("projects", Access::ReadWrite)], Some(7), "", T0 + 1).is_ok());
}

#[test]
fn answer_cannot_widen_the_request() {
    let c = cfg();
    let (d, id) = world("widen", PeerStatus::Active, Access::Read, &["projects/demo"]);
    // more folders than asked
    assert_eq!(reason(&access::answer_grant(&d, &c, &ans(), &id, &[w("shared", Access::Read)], Some(7), "", T0).unwrap_err()), "exceeds_request");
    // a parent of the asked folder
    assert_eq!(reason(&access::answer_grant(&d, &c, &ans(), &id, &[w("projects", Access::Read)], Some(7), "", T0).unwrap_err()), "exceeds_request");
    // higher level than asked
    assert_eq!(reason(&access::answer_grant(&d, &c, &ans(), &id, &[w("projects/demo", Access::ReadWrite)], Some(7), "", T0).unwrap_err()), "exceeds_request");
    // narrower is fine
    assert!(access::answer_grant(&d, &c, &ans(), &id, &[w("projects/demo/specs", Access::Read)], Some(7), "", T0).is_ok());
    // ask_available: U2 chooses freely within the level
    let (d2, id2) = world("avail", PeerStatus::Active, Access::Read, &[]);
    assert!(access::answer_grant(&d2, &c, &ans(), &id2, &[w("shared", Access::Read), w("projects/a", Access::Read)], Some(7), "", T0).is_ok());
}

// ---- effective grants -------------------------------------------------------------------------

fn delegated_row(folder: &str, access: Access, by: Option<&str>) -> vault::peer::ops::PeerGrant {
    let mut t = PeerGrants::default();
    match by {
        Some(u) => t.add_delegated("kid@s1.example", folder, access, u, Some("ar_01JAAAAAAAAA"), T0, None).unwrap().clone(),
        None => t.add("kid@s1.example", folder, access, "admin", T0, None).unwrap().clone(),
    }
}

fn eff(c: &Config, rows: Vec<vault::peer::ops::PeerGrant>, introduced: bool) -> Vec<(String, Access)> {
    effective_grants(c, rows, introduced).into_iter().map(|g| (g.folder, g.access)).collect()
}

#[test]
fn effective_grant_shrinks_when_the_granter_loses_a_grant() {
    let row = delegated_row("projects/demo", Access::ReadWrite, Some("sam"));
    assert_eq!(eff(&cfg(), vec![row.clone()], false), vec![("projects/demo".to_string(), Access::ReadWrite)]);
    // granter's grant drops from readwrite to read: the peer shrinks with it
    let lowered = Config::parse(&cfg_text("", "active").replace("folder = \"projects\"\naccess = \"readwrite\"", "folder = \"projects\"\naccess = \"read\"")).unwrap();
    assert_eq!(eff(&lowered, vec![row.clone()], false), vec![("projects/demo".to_string(), Access::Read)]);
    // the delegate flag is cleared: nothing left
    let cleared = Config::parse(&cfg_text("", "active").replace("access = \"readwrite\"\ndelegate = true", "access = \"readwrite\"")).unwrap();
    assert!(eff(&cleared, vec![row.clone()], false).is_empty());
    // the grant is removed altogether
    let removed = Config::parse(&cfg_text("", "active").replace("[[users.grants]]\nfolder = \"projects\"\naccess = \"readwrite\"\ndelegate = true", "")).unwrap();
    assert!(eff(&removed, vec![row.clone()], false).is_empty());
    // the granter's delegable folder shrinks to a subfolder: the row is cut to it
    let wide = delegated_row("projects", Access::ReadWrite, Some("sam"));
    let sub = Config::parse(&cfg_text("", "active").replace("folder = \"projects\"", "folder = \"projects/demo\"")).unwrap();
    assert_eq!(eff(&sub, vec![wide], false), vec![("projects/demo".to_string(), Access::ReadWrite)]);
    // ids survive
    let out = effective_grants(&lowered, vec![row.clone()], false);
    assert_eq!(out[0].id, row.id);
}

#[test]
fn effective_grant_stops_when_the_granter_is_disabled_or_gone() {
    let row = delegated_row("projects", Access::Read, Some("sam"));
    assert_eq!(eff(&cfg(), vec![row.clone()], false).len(), 1);
    let off = Config::parse(&cfg_text("", "disabled")).unwrap();
    assert!(eff(&off, vec![row.clone()], false).is_empty());
    let gone = delegated_row("projects", Access::Read, Some("ghost"));
    assert!(eff(&cfg(), vec![gone], false).is_empty());
}

#[test]
fn legacy_admin_grants_are_untouched_and_introduced_peers_are_capped() {
    let legacy = delegated_row("private", Access::ReadWrite, None);
    assert_eq!(eff(&Config::default(), vec![legacy.clone()], false), vec![("private".to_string(), Access::ReadWrite)]);
    assert_eq!(eff(&Config::default(), vec![legacy], true), vec![("private".to_string(), Access::Read)]);
    let row = delegated_row("projects", Access::ReadWrite, Some("sam"));
    assert_eq!(eff(&cfg(), vec![row], true), vec![("projects".to_string(), Access::Read)]);
}

// ---- registry ---------------------------------------------------------------------------------

#[test]
fn introduced_peer_record_roundtrips_and_pins_the_key() {
    let d = tmp("registry");
    let public = Identity::generate().public_b64();
    let mut reg = Registry::default();
    let users = vec!["sam".to_string()];
    let p = reg.add_introduced("s1.example", &public, None, &users, "sam", "ar_01JAAAAAAAAA", T0).unwrap().clone();
    assert_eq!((p.status, p.introduced_for.as_deref(), p.alias_scope.as_deref(), p.key_confirmed_by_user), (PeerStatus::Introduced, Some("sam"), Some("user"), false));
    // same key again: unchanged; another key: key_mismatch
    assert_eq!(reg.add_introduced("s1.example", &public, None, &users, "nick", "ar_x", T0 + 1).unwrap().introduced_for.as_deref(), Some("sam"));
    let other = Identity::generate().public_b64();
    assert_eq!(reg.add_introduced("s1.example", &other, None, &users, "sam", "ar_x", T0).unwrap_err().kind, Kind::KeyMismatch);
    reg.set_key_confirmed("s1.example").unwrap();
    reg.save(&d).unwrap();
    let back = Registry::load(&d).unwrap();
    assert_eq!(back, reg);
    assert_eq!(back.peer("s1.example").unwrap().status.as_str(), "introduced");
    assert_eq!(PeerStatus::parse("introduced").unwrap(), PeerStatus::Introduced);
    // old files (no introduced fields) still load
    let old = tmp("registry-old");
    let mut r2 = Registry::default();
    r2.add_pending("s2.example", &public, None, &users, T0).unwrap();
    r2.save(&old).unwrap();
    assert!(!fs::read_to_string(old.join("peers.toml")).unwrap().contains("introduced_"));
    // upgrade to active by approval; a revoked peer cannot be introduced again
    reg.approve("s1.example", "admin", T0 + 5).unwrap();
    assert_eq!(reg.peer("s1.example").unwrap().status, PeerStatus::Active);
    assert!(reg.peer("s1.example").unwrap().alias_scope.is_none());
    reg.revoke("s1.example").unwrap();
    assert_eq!(reg.add_introduced("s1.example", &public, None, &users, "sam", "ar_y", T0).unwrap_err().kind, Kind::Forbidden);
}

// ---- concurrency ------------------------------------------------------------------------------

#[test]
fn racing_answers_have_exactly_one_winner() {
    let (d, id) = world("race", PeerStatus::Active, Access::Read, &["shared"]);
    let c = Arc::new(cfg());
    let d = Arc::new(d);
    let n = 12;
    let barrier = Arc::new(Barrier::new(n));
    let mut hs = Vec::new();
    for i in 0..n {
        let (c, d, id, b) = (c.clone(), d.clone(), id.clone(), barrier.clone());
        hs.push(std::thread::spawn(move || {
            b.wait();
            match i % 3 {
                0 => access::answer_grant(&d, &c, &ans(), &id, &[w("shared", Access::Read)], Some(7), "", T0 + 1).map(|(a, _)| a),
                1 => access::answer_deny(&d, &ans(), &id, "", T0 + 1),
                _ => access::withdraw(&d, &id, "kid@s1.example", "s1.example", T0 + 1),
            }
            .map(|a| (i % 3, a))
        }));
    }
    let results: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).filter(|(_, a)| *a == Applied::Applied).collect();
    assert_eq!(winners.len(), 1, "{results:?}");
    let kind = winners[0].0;
    for r in &results {
        if let Err(e) = r {
            assert_eq!(reason(e), "already_answered", "{e:?}");
        }
    }
    let status = status_of(&d, &id);
    let grants = PeerGrants::load(&d).unwrap().grants;
    match kind {
        0 => assert_eq!((status, grants.len()), (RequestStatus::Granted, 1)),
        1 => assert_eq!((status, grants.len()), (RequestStatus::Denied, 0)),
        _ => assert_eq!((status, grants.len()), (RequestStatus::Withdrawn, 0)),
    }
    // no half-written state, the book still parses, and no stray temp files
    assert!(fs::read_dir(d.join("access")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
}

#[test]
fn racing_grant_and_revoke_leave_no_active_grant_after_revoke() {
    let (d, id) = world("race-revoke", PeerStatus::Active, Access::Read, &["shared"]);
    let c = Arc::new(cfg());
    access::answer_grant(&d, &c, &ans(), &id, &[w("shared", Access::Read)], Some(7), "", T0 + 1).unwrap();
    let d = Arc::new(d);
    let barrier = Arc::new(Barrier::new(8));
    let hs: Vec<_> = (0..8)
        .map(|i| {
            let (c, d, id, b) = (c.clone(), d.clone(), id.clone(), barrier.clone());
            std::thread::spawn(move || {
                b.wait();
                if i % 2 == 0 {
                    access::revoke_request(&d, &id, T0 + 2).map(|a| a == Applied::Applied)
                } else {
                    access::answer_grant(&d, &c, &ans(), &id, &[w("shared", Access::Read)], Some(7), "", T0 + 2).map(|(a, _)| a == Applied::Applied)
                }
            })
        })
        .collect();
    let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    // exactly one revoke applied; a grant after the revoke loses with already_answered
    assert_eq!(rs.iter().filter(|r| matches!(r, Ok(true))).count(), 1, "{rs:?}");
    assert_eq!(status_of(&d, &id), RequestStatus::Revoked);
    let t = PeerGrants::load(&d).unwrap();
    assert_eq!(t.grants.len(), 1);
    assert!(t.active_for("kid@s1.example", T0 + 3).is_empty());
}
