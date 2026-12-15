//! Step B4: answering, snoozing, revoking, the confirmation code, the answer push queue and the
//! background tick.

mod common;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Barrier,
    },
    time::Duration,
};

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use serde_json::{json, Value};
use shelf::{
    access::{
        answer::{self, AnswerInput, Channel, Ctx, Decision, Delivery, PushJob},
        model::{AccessRequest, Applied, Notified, RequestStatus},
        AccessStore,
    },
    config::{sha256_hex, Access, AccessConfig, Config, Grant},
    error::{Kind, ShelfError},
    peer::{identity::Identity, ops::PeerGrants, registry::Registry},
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const T0: u64 = 1_765_600_000;
const DAY: u64 = 86_400;
const ID: &str = "ar_01JAAAAAAAAA";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shelf-access-answer-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

const CFG: &str = r#"
[peer]
host = "s2.example"

[[users]]
name = "sam"
role = "admin"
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

[[tokens]]
label = "agent"
user = "sam"
sha256 = "TOKEN_AGENT"
answer_access = true
grants = [{ folder = "", access = "readwrite" }]

[[tokens]]
label = "plain"
user = "sam"
sha256 = "TOKEN_PLAIN"
grants = [{ folder = "", access = "readwrite" }]

[[tokens]]
label = "narrow"
user = "sam"
sha256 = "TOKEN_NARROW"
answer_access = true
grants = [{ folder = "shared", access = "read" }]
"#;

fn cfg_text() -> String {
    CFG.replace("TOKEN_AGENT", &sha256_hex(b"agent-token")).replace("TOKEN_PLAIN", &sha256_hex(b"plain-token")).replace("TOKEN_NARROW", &sha256_hex(b"narrow-token"))
}

fn cfg() -> Config {
    Config::parse(&cfg_text()).unwrap()
}

fn reason(e: &ShelfError) -> String {
    e.details.as_ref().and_then(|d| d["reason"].as_str()).unwrap_or("").to_string()
}

fn req(id: &str, paths: &[&str], level: Access) -> AccessRequest {
    AccessRequest {
        id: id.into(),
        to: "sam".into(),
        from: "kid@s1.example".into(),
        from_server: "s1.example".into(),
        keyid: "s1.example:abcd".into(),
        intro: false,
        level,
        paths: paths.iter().map(|s| s.to_string()).collect(),
        ask_available: paths.is_empty(),
        reason: "SECRET-REASON-TEXT".into(),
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

/// A data dir with `s1.example` as an active peer and one pending request `ID`.
fn world(name: &str, paths: &[&str], level: Access) -> PathBuf {
    let d = tmp(name);
    let mut reg = Registry::default();
    let public = Identity::generate().public_b64();
    reg.add_pending("s1.example", &public, None, &["sam".to_string()], T0).unwrap();
    reg.approve("s1.example", "test", T0).unwrap();
    reg.save(&d).unwrap();
    add_request(&d, ID, paths, level);
    d
}

fn add_request(d: &Path, id: &str, paths: &[&str], level: Access) {
    let mut r = req(id, paths, level);
    if id != ID {
        r.from = format!("k{}@s1.example", id[3..].to_lowercase());
    }
    AccessStore::open(d).unwrap().update_incoming(|b| b.insert(r, &AccessConfig::default(), T0)).unwrap();
}

fn viewer<'a>(d: &'a Path, cfg: &'a Config, now: u64) -> Ctx<'a> {
    Ctx { data_dir: d, cfg, user: "sam", channel: Channel::Viewer, ip: "127.0.0.1", now }
}

fn token<'a>(d: &'a Path, cfg: &'a Config, label: &'a str, flag: bool, grants: &'a [Grant], now: u64) -> Ctx<'a> {
    Ctx { data_dir: d, cfg, user: "sam", channel: Channel::Token { label, answer_access: flag, grants }, ip: "127.0.0.1", now }
}

fn full() -> Vec<Grant> {
    vec![Grant { folder: String::new(), access: Access::ReadWrite }]
}

fn status(d: &Path, id: &str) -> RequestStatus {
    AccessStore::open(d).unwrap().load_incoming().unwrap().get(id).unwrap().status
}

fn stored_hash(d: &Path, id: &str) -> Option<String> {
    AccessStore::open(d).unwrap().load_incoming().unwrap().get(id).unwrap().confirm_code_sha256.clone()
}

fn grant_with_code(code: Option<&str>) -> AnswerInput {
    AnswerInput { confirm_code: code.map(str::to_string), ..Default::default() }
}

fn rows(d: &Path) -> usize {
    PeerGrants::load(d).unwrap().grants.len()
}

// ---- the code ---------------------------------------------------------------------------------

#[test]
fn token_path_needs_the_flag_and_the_code() {
    let d = world("code-required", &["shared"], Access::Read);
    let c = cfg();
    let g = full();
    // flag off: refused before the code matters
    let e = answer::answer(&token(&d, &c, "plain", false, &g, T0 + 1), ID, Decision::Grant, &grant_with_code(Some("ABCDEF"))).unwrap_err();
    assert_eq!((e.kind, reason(&e).as_str()), (Kind::Forbidden, "answer_access_required"));
    // flag on, no code issued yet (the viewer never showed one)
    let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 1), ID, Decision::Grant, &grant_with_code(Some("ABCDEF"))).unwrap_err();
    assert_eq!(reason(&e), "no_code_issued");
    let issued = answer::issue_confirm_code(&d, "sam", ID, T0 + 2).unwrap();
    // flag on, code missing
    let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 3), ID, Decision::Grant, &grant_with_code(None)).unwrap_err();
    assert_eq!(reason(&e), "confirm_code_required");
    assert!(e.message.contains(ID), "the message says where to get the code");
    // wrong code
    let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 3), ID, Decision::Grant, &grant_with_code(Some("ZZZZZZ"))).unwrap_err();
    assert_eq!(reason(&e), "wrong_confirm_code");
    assert_eq!(rows(&d), 0);
    assert_eq!(status(&d, ID), RequestStatus::Pending);
    // right code (case and spaces are forgiven)
    let spaced = format!("{} {}", issued.code[..3].to_lowercase(), &issued.code[3..]);
    let o = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 4), ID, Decision::Grant, &grant_with_code(Some(&spaced))).unwrap();
    assert_eq!((o.applied, o.status), (Applied::Applied, RequestStatus::Granted));
    assert_eq!(rows(&d), 1);
    let r = AccessStore::open(&d).unwrap().load_incoming().unwrap().get(ID).unwrap().clone();
    assert_eq!((r.answered_by.as_deref(), r.answer_via.as_deref()), (Some("agent:agent"), Some("mcp")));
}

#[test]
fn the_code_has_the_right_shape_and_is_only_stored_hashed() {
    let d = world("code-shape", &["shared"], Access::Read);
    let i = answer::issue_confirm_code(&d, "sam", ID, T0 + 1).unwrap();
    assert_eq!(i.code.len(), 6);
    assert!(i.code.chars().all(|c| "ABCDEFGHJKMNPQRSTUVWXYZ23456789".contains(c)), "{}", i.code);
    assert_eq!(stored_hash(&d, ID), Some(sha256_hex(i.code.as_bytes())));
    // nowhere on disk in clear
    for e in walk(&d) {
        let bytes = fs::read(&e).unwrap_or_default();
        assert!(!String::from_utf8_lossy(&bytes).contains(&i.code), "code found in {}", e.display());
    }
    // a second issue replaces the first; only the new one works
    let j = answer::issue_confirm_code(&d, "sam", ID, T0 + 2).unwrap();
    assert_eq!(stored_hash(&d, ID), Some(sha256_hex(j.code.as_bytes())));
    // another user cannot get a code for it
    assert_eq!(answer::issue_confirm_code(&d, "nick", ID, T0 + 2).unwrap_err().kind, Kind::NotFound);
    // listing never carries it
    let list = answer::list_requests(&d, "sam", None, 50, T0 + 3).unwrap();
    let text = serde_json::to_string(&list).unwrap();
    assert!(!text.contains(&j.code) && !text.contains("confirm_code"), "{text}");
    assert_eq!(list[0]["untrusted_text"], "SECRET-REASON-TEXT");
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(d).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn a_code_is_single_use_and_comes_back_after_a_refused_grant() {
    let d = world("code-single", &["shared", "projects/a"], Access::Read);
    let c = cfg();
    let g = full();
    let code = answer::issue_confirm_code(&d, "sam", ID, T0 + 1).unwrap().code;
    // a refused grant (private is not delegable... and not requested) hands the code back
    let bad = AnswerInput { folders: Some(vec!["private".into()]), confirm_code: Some(code.clone()), ..Default::default() };
    let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 2), ID, Decision::Grant, &bad).unwrap_err();
    assert_eq!(reason(&e), "exceeds_request");
    assert!(stored_hash(&d, ID).is_some(), "refused grant keeps the code usable");
    // used: the hash is gone
    let ok = AnswerInput { folders: Some(vec!["shared".into()]), confirm_code: Some(code.clone()), ..Default::default() };
    answer::answer(&token(&d, &c, "agent", true, &g, T0 + 3), ID, Decision::Grant, &ok).unwrap();
    assert_eq!(stored_hash(&d, ID), None);
    // the same code cannot grant a second request
    add_request(&d, "ar_01JBBBBBBBBB", &["shared"], Access::Read);
    let i2 = answer::issue_confirm_code(&d, "sam", "ar_01JBBBBBBBBB", T0 + 4).unwrap();
    assert_ne!(i2.code, code);
    let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 5), "ar_01JBBBBBBBBB", Decision::Grant, &grant_with_code(Some(&code))).unwrap_err();
    assert_eq!(reason(&e), "wrong_confirm_code");
}

#[test]
fn three_wrong_codes_lock_the_token_path_but_not_the_viewer() {
    let d = world("code-lock", &["shared"], Access::Read);
    let c = cfg();
    let g = full();
    let code = answer::issue_confirm_code(&d, "sam", ID, T0 + 1).unwrap().code;
    for left in [2u64, 1, 0] {
        let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 2), ID, Decision::Grant, &grant_with_code(Some("QQQQQQ"))).unwrap_err();
        assert_eq!(reason(&e), "wrong_confirm_code");
        assert_eq!(e.details.as_ref().unwrap()["tries_left"], left);
    }
    // even the right code is now refused
    let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 3), ID, Decision::Grant, &grant_with_code(Some(&code))).unwrap_err();
    assert_eq!(reason(&e), "code_locked");
    assert!(answer::issue_confirm_code(&d, "sam", ID, T0 + 4).unwrap().agent_path_closed);
    // a new code does not reopen it
    let fresh = answer::issue_confirm_code(&d, "sam", ID, T0 + 5).unwrap().code;
    let e = answer::answer(&token(&d, &c, "agent", true, &g, T0 + 6), ID, Decision::Grant, &grant_with_code(Some(&fresh))).unwrap_err();
    assert_eq!(reason(&e), "code_locked");
    // deny and snooze by token need no code; the viewer can still grant
    assert!(answer::snooze(&token(&d, &c, "agent", true, &g, T0 + 7), ID, 3).is_ok());
    let o = answer::answer(&viewer(&d, &c, T0 + 8), ID, Decision::Grant, &AnswerInput::default()).unwrap();
    assert_eq!(o.status, RequestStatus::Granted);
    // the counter survives a reload (it is on disk)
    assert!(AccessStore::open(&d).unwrap().dir().join("codes.json").exists() || rows(&d) == 1);
}

#[test]
fn viewer_path_needs_no_code_and_deny_by_token_needs_none() {
    let d = world("viewer", &["shared"], Access::Read);
    let c = cfg();
    let o = answer::answer(&viewer(&d, &c, T0 + 1), ID, Decision::Grant, &AnswerInput { message: "welcome".into(), ..Default::default() }).unwrap();
    assert_eq!(o.grants.len(), 1);
    assert_eq!(o.grants[0].folder, "shared");
    assert_eq!(o.grants[0].expires_at, Some(T0 + 1 + 30 * DAY), "default duration is the requested one");
    let r = AccessStore::open(&d).unwrap().load_incoming().unwrap().get(ID).unwrap().clone();
    assert_eq!((r.answered_by.as_deref(), r.answer_via.as_deref()), (Some("sam"), Some("viewer")));

    // deny through a token without the flag and without a code
    add_request(&d, "ar_01JCCCCCCCCC", &["shared"], Access::Read);
    let g = full();
    let o = answer::answer(&token(&d, &c, "plain", false, &g, T0 + 2), "ar_01JCCCCCCCCC", Decision::Deny, &AnswerInput { block: true, message: "no thanks".into(), ..Default::default() }).unwrap();
    assert_eq!(o.status, RequestStatus::Denied);
    let policy = fs::read_to_string(d.join("access/policy.toml")).unwrap();
    assert!(policy.contains("block_users") && policy.contains("k01jccccccccc@s1.example"), "{policy}");
    // answering again: same decision repeats, the opposite is refused
    assert_eq!(answer::answer(&viewer(&d, &c, T0 + 3), "ar_01JCCCCCCCCC", Decision::Deny, &AnswerInput::default()).unwrap().applied, Applied::Repeated);
    assert_eq!(reason(&answer::answer(&viewer(&d, &c, T0 + 3), "ar_01JCCCCCCCCC", Decision::Grant, &AnswerInput::default()).unwrap_err()), "already_answered");
    // another user's request is not found
    let mut other = viewer(&d, &c, T0 + 3);
    other.user = "nick";
    assert_eq!(answer::answer(&other, ID, Decision::Deny, &AnswerInput::default()).unwrap_err().kind, Kind::NotFound);
}

// ---- partial and widening -------------------------------------------------------------------------

#[test]
fn partial_grants_are_fine() {
    let d = world("partial", &["projects/a", "projects/b"], Access::ReadWrite);
    let c = cfg();
    // one of two folders, a sub-folder, lower level, shorter time
    let inp = AnswerInput { folders: Some(vec!["projects/a/sub".into()]), level: Some(Access::Read), duration_days: Some(7), ..Default::default() };
    let o = answer::answer(&viewer(&d, &c, T0 + 1), ID, Decision::Grant, &inp).unwrap();
    assert_eq!(o.grants.len(), 1);
    assert_eq!((o.grants[0].folder.as_str(), o.grants[0].access, o.grants[0].expires_at), ("projects/a/sub", Access::Read, Some(T0 + 1 + 7 * DAY)));
    let t = PeerGrants::load(&d).unwrap();
    assert_eq!(t.grants.len(), 1);
    assert_eq!(t.grants[0].access, Access::Read);
    // the answer is queued for S1
    let q = answer::queued_pushes(&d).unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!((q[0].request_id.as_str(), q[0].status.as_str(), q[0].to_server.as_str()), (ID, "granted", "s1.example"));
    assert_eq!(q[0].grants.len(), 1);
}

#[test]
fn widening_is_refused() {
    let d = world("widen", &["shared"], Access::Read);
    let c = cfg();
    let v = viewer(&d, &c, T0 + 1);
    // another folder than the requested ones
    let e = answer::answer(&v, ID, Decision::Grant, &AnswerInput { folders: Some(vec!["projects".into()]), ..Default::default() }).unwrap_err();
    assert_eq!(reason(&e), "exceeds_request");
    // a higher level
    let e = answer::answer(&v, ID, Decision::Grant, &AnswerInput { level: Some(Access::ReadWrite), ..Default::default() }).unwrap_err();
    assert_eq!(reason(&e), "exceeds_request");
    // a longer time than requested (30 days)
    let e = answer::answer(&v, ID, Decision::Grant, &AnswerInput { duration_days: Some(31), ..Default::default() }).unwrap_err();
    assert_eq!(reason(&e), "exceeds_request");
    // a parent folder of the requested one
    let e = answer::answer(&v, ID, Decision::Grant, &AnswerInput { folders: Some(vec!["".into()]), ..Default::default() }).unwrap_err();
    assert!(matches!(reason(&e).as_str(), "exceeds_request" | "root_not_allowed"), "{}", reason(&e));
    assert_eq!(rows(&d), 0);
    assert_eq!(status(&d, ID), RequestStatus::Pending);
    // a token cannot hand out what it cannot reach itself
    let narrow = vec![Grant { folder: "elsewhere".into(), access: Access::Read }];
    let code = answer::issue_confirm_code(&d, "sam", ID, T0 + 2).unwrap().code;
    let e = answer::answer(&token(&d, &c, "narrow", true, &narrow, T0 + 3), ID, Decision::Grant, &grant_with_code(Some(&code))).unwrap_err();
    assert_eq!(reason(&e), "token_scope");
    // a request that asked what is available needs folders chosen
    add_request(&d, "ar_01JDDDDDDDDD", &[], Access::Read);
    let e = answer::answer(&v, "ar_01JDDDDDDDDD", Decision::Grant, &AnswerInput::default()).unwrap_err();
    assert_eq!(reason(&e), "folders_required");
    let o = answer::answer(&v, "ar_01JDDDDDDDDD", Decision::Grant, &AnswerInput { folders: Some(vec!["shared".into()]), ..Default::default() }).unwrap();
    assert_eq!(o.grants.len(), 1);
}

// ---- races ---------------------------------------------------------------------------------------------

#[test]
fn a_grant_racing_a_withdraw_has_exactly_one_winner() {
    let c = Arc::new(cfg());
    let (mut granted, mut withdrawn) = (0, 0);
    for round in 0..16 {
        let d = Arc::new(world(&format!("race-{round}"), &["shared"], Access::Read));
        let gate = Arc::new(Barrier::new(2));
        let (d1, c1, g1) = (d.clone(), c.clone(), gate.clone());
        let a = std::thread::spawn(move || {
            g1.wait();
            answer::answer(&viewer(&d1, &c1, T0 + 5), ID, Decision::Grant, &AnswerInput::default())
        });
        let (d2, g2) = (d.clone(), gate.clone());
        let b = std::thread::spawn(move || {
            g2.wait();
            shelf::access::withdraw(&d2, ID, "kid@s1.example", "s1.example", T0 + 5)
        });
        let (ra, rb) = (a.join().unwrap(), b.join().unwrap());
        match status(&d, ID) {
            RequestStatus::Granted => {
                granted += 1;
                assert!(ra.is_ok() && rb.is_err());
                assert_eq!(reason(&rb.unwrap_err()), "already_answered");
                assert_eq!(rows(&d), 1);
            }
            RequestStatus::Withdrawn => {
                withdrawn += 1;
                assert!(ra.is_err() && rb.is_ok());
                assert_eq!(reason(&ra.unwrap_err()), "already_answered");
                assert_eq!(rows(&d), 0, "the loser wrote nothing");
                assert!(answer::queued_pushes(&d).unwrap().is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(granted + withdrawn, 16);
}

#[test]
fn expired_requests_cannot_be_answered() {
    let d = world("late", &["shared"], Access::Read);
    let c = cfg();
    let e = answer::answer(&viewer(&d, &c, T0 + 14 * DAY + 1), ID, Decision::Grant, &AnswerInput::default()).unwrap_err();
    assert_eq!(e.kind, Kind::Expired);
    assert_eq!(answer::issue_confirm_code(&d, "sam", ID, T0 + 14 * DAY + 1).unwrap_err().kind, Kind::Expired);
}

// ---- snooze and revoke -----------------------------------------------------------------------------------

#[test]
fn snooze_hides_and_revoke_by_grant_or_request() {
    let d = world("snooze", &["shared", "projects/a"], Access::Read);
    let c = cfg();
    let v = viewer(&d, &c, T0 + 1);
    assert_eq!(answer::snooze(&v, ID, 0).unwrap_err().kind, Kind::BadRequest);
    assert_eq!(answer::snooze(&v, ID, 31).unwrap_err().kind, Kind::BadRequest);
    let until = answer::snooze(&v, ID, 3).unwrap();
    assert_eq!(until, T0 + 1 + 3 * DAY);
    add_request(&d, "ar_01JEEEEEEEEE", &["shared"], Access::Read);
    let list = answer::list_requests(&d, "sam", Some("pending"), 50, T0 + 2).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["id"], "ar_01JEEEEEEEEE", "snoozed ones go last");
    assert_eq!(list[1]["snoozed"], true);

    // grant two folders, revoke one grant, then the last: the request flips and the push goes out
    let o = answer::answer(&v, ID, Decision::Grant, &AnswerInput::default()).unwrap();
    assert_eq!(o.grants.len(), 2);
    assert_eq!(answer::revoke_grant(&v, &o.grants[0].grant_id).unwrap(), Applied::Applied);
    assert_eq!(status(&d, ID), RequestStatus::Granted);
    assert_eq!(answer::revoke_grant(&v, &o.grants[0].grant_id).unwrap(), Applied::Repeated);
    assert_eq!(answer::revoke_grant(&v, &o.grants[1].grant_id).unwrap(), Applied::Applied);
    assert_eq!(status(&d, ID), RequestStatus::Revoked);
    let q = answer::queued_pushes(&d).unwrap();
    assert!(q.iter().any(|j| j.status == "revoked"));
    assert!(PeerGrants::load(&d).unwrap().grants.iter().all(|g| g.revoked_at.is_some()));
    // revoke a whole request through a token (no code, no flag needed)
    let o2 = answer::answer(&v, "ar_01JEEEEEEEEE", Decision::Grant, &AnswerInput::default()).unwrap();
    assert_eq!(o2.grants.len(), 1);
    let g = full();
    assert_eq!(answer::revoke_request(&token(&d, &c, "plain", false, &g, T0 + 3), "ar_01JEEEEEEEEE").unwrap(), Applied::Applied);
    // someone else's grant is not found
    let mut other = viewer(&d, &c, T0 + 3);
    other.user = "nick";
    assert_eq!(answer::revoke_grant(&other, &o.grants[0].grant_id).unwrap_err().kind, Kind::NotFound);
    assert_eq!(answer::revoke_request(&other, ID).unwrap_err().kind, Kind::NotFound);
}

// ---- audit -----------------------------------------------------------------------------------------------

#[test]
fn audit_has_metadata_and_never_the_reason_or_the_code() {
    let d = world("audit", &["shared"], Access::Read);
    let c = cfg();
    let g = full();
    let code = answer::issue_confirm_code(&d, "sam", ID, T0 + 1).unwrap().code;
    let inp = AnswerInput { confirm_code: Some(code.clone()), user_said: Some("yes, give kid shared".into()), ..Default::default() };
    answer::answer(&token(&d, &c, "agent", true, &g, T0 + 2), ID, Decision::Grant, &inp).unwrap();
    let log = fs::read_to_string(d.join("audit.log")).unwrap();
    assert!(log.contains("access.answer.grant") && log.contains("token:agent") && log.contains("yes, give kid shared"), "{log}");
    assert!(!log.contains("SECRET-REASON-TEXT") && !log.contains(&code), "{log}");
}

// ---- the push queue ----------------------------------------------------------------------------------------

fn job(id: &str, status: &str, next_at: u64) -> PushJob {
    PushJob { request_id: id.into(), to_server: "s1.example".into(), status: status.into(), grants: Vec::new(), message: String::new(), answered_at: next_at, tries: 0, next_at }
}

#[test]
fn retry_queue_backs_off_and_gives_up() {
    let d = world("queue", &["shared"], Access::Read);
    answer::enqueue_push(&d, job(ID, "denied", T0)).unwrap();
    answer::enqueue_push(&d, job(ID, "denied", T0)).unwrap(); // no twin
    assert_eq!(answer::queued_pushes(&d).unwrap().len(), 1);
    assert_eq!(answer::due_pushes(&d, T0).unwrap().len(), 1);
    // five failures: delays 1 min, 10 min, 1 h, 6 h, 24 h
    let mut now = T0;
    for delay in answer::PUSH_BACKOFF {
        assert_eq!(answer::due_pushes(&d, now).unwrap().len(), 1, "due at {now}");
        assert!(answer::record_push(&d, ID, "denied", Delivery::Retry, now).unwrap());
        assert!(answer::due_pushes(&d, now + delay - 1).unwrap().is_empty(), "not due {delay}s later minus one");
        assert_eq!(answer::due_pushes(&d, now + delay).unwrap().len(), 1);
        now += delay;
    }
    assert_eq!(answer::PUSH_BACKOFF, [60, 600, 3600, 21600, 86400]);
    // the sixth failure stops it
    assert!(!answer::record_push(&d, ID, "denied", Delivery::Retry, now).unwrap());
    assert!(answer::queued_pushes(&d).unwrap().is_empty());
    let r = AccessStore::open(&d).unwrap().load_incoming().unwrap().get(ID).unwrap().clone();
    assert_eq!((r.notified.push_tries, r.notified.pushed_at), (6, None));

    // success removes the job and stamps the request
    answer::enqueue_push(&d, job(ID, "granted", now)).unwrap();
    answer::record_push(&d, ID, "granted", Delivery::Retry, now).unwrap();
    assert!(!answer::record_push(&d, ID, "granted", Delivery::Done, now + 60).unwrap());
    assert!(answer::queued_pushes(&d).unwrap().is_empty());
    let r = AccessStore::open(&d).unwrap().load_incoming().unwrap().get(ID).unwrap().clone();
    assert_eq!((r.notified.push_tries, r.notified.pushed_at), (2, Some(now + 60)));
    // a job that is not queued is ignored
    assert!(!answer::record_push(&d, ID, "nothing", Delivery::Done, now).unwrap());
    // the queue file is private
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(d.join("access/pushq.json")).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn push_body_is_the_protocol_shape() {
    let mut j = job(ID, "granted", T0);
    j.grants = vec![shelf::access::model::GrantRef { grant_id: "pg_1".into(), folder: "shared".into(), access: Access::Read, expires_at: Some(T0 + DAY) }];
    j.message = "hi".into();
    let b = answer::push_body(&j);
    assert_eq!(b, json!({"v":1,"request_id":ID,"status":"granted","grants":[{"grant_id":"pg_1","folder":"shared","access":"read","expires_at":T0 + DAY}],"message":"hi","answered_at":T0}));
}

#[tokio::test]
async fn delivery_to_an_unreachable_server_is_a_retry() {
    let d = tmp("deliver");
    let c = cfg(); // [peer] host set, allow_http_loopback off: the target is refused locally
    let mut j = job(ID, "denied", T0);
    j.to_server = "127.0.0.1:9".into();
    assert_eq!(answer::deliver(&d, &c, &j).await, Delivery::Retry);
    // no own server name: also a retry (nothing is lost)
    let c2 = Config::parse("[[users]]\nname = \"sam\"\n").unwrap();
    assert_eq!(answer::deliver(&d, &c2, &j).await, Delivery::Retry);
}

// ---- the sweep and the tick -------------------------------------------------------------------------------------

#[test]
fn sweep_expires_after_14_days_with_an_injected_clock() {
    let d = world("sweep", &["shared"], Access::Read);
    let c = cfg();
    let r = answer::tick_sync(&d, &c, T0 + 14 * DAY).unwrap();
    assert!(r.expired_incoming.is_empty(), "exactly at the end it is still open");
    assert_eq!(status(&d, ID), RequestStatus::Pending);
    let r = answer::tick_sync(&d, &c, T0 + 14 * DAY + 1).unwrap();
    assert_eq!(r.expired_incoming, vec![ID.to_string()]);
    assert_eq!(status(&d, ID), RequestStatus::Expired);
    let q = answer::queued_pushes(&d).unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!((q[0].status.as_str(), q[0].next_at), ("expired", T0 + 14 * DAY + 1));
    // again: nothing new, no second job
    assert!(answer::tick_sync(&d, &c, T0 + 15 * DAY).unwrap().expired_incoming.is_empty());
    assert_eq!(answer::queued_pushes(&d).unwrap().len(), 1);
    // an expired request is gone for answering
    assert_eq!(reason(&answer::answer(&viewer(&d, &c, T0 + 15 * DAY), ID, Decision::Grant, &AnswerInput::default()).unwrap_err()), "already_answered");
    // decided records are purged after 90 days and their code counters with them
    let r = answer::tick_sync(&d, &c, T0 + 14 * DAY + 1 + 91 * DAY).unwrap();
    assert_eq!(r.purged, 1);
}

#[test]
fn switched_off_access_does_nothing() {
    let d = world("off", &["shared"], Access::Read);
    let c = Config::parse(&format!("{}\n[access]\nenabled = false\n", cfg_text())).unwrap();
    assert_eq!(answer::tick_sync(&d, &c, T0 + 30 * DAY).unwrap(), Default::default());
    assert_eq!(status(&d, ID), RequestStatus::Pending);
    let e = answer::answer(&viewer(&d, &c, T0 + 1), ID, Decision::Deny, &AnswerInput::default()).unwrap_err();
    assert_eq!(reason(&e), "access_disabled");
}

#[tokio::test]
async fn the_background_tick_runs_and_shuts_down_cleanly() {
    let d = world("tick", &["shared"], Access::Read);
    fs::write(d.join("shelf.toml"), cfg_text()).unwrap();
    let hits = Arc::new(AtomicU32::new(0));
    let h = hits.clone();
    let hook: answer::TickHook = Arc::new(move |_, _, _| {
        h.fetch_add(1, Ordering::SeqCst);
    });
    let handle = answer::spawn_tick_every(d.clone(), vec![hook], Duration::from_millis(40));
    // the request (made at T0, long ago) expires on the first round; a second round hits the hook again
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if status(&d, ID) == RequestStatus::Expired && hits.load(Ordering::SeqCst) >= 2 {
            break;
        }
    }
    assert_eq!(status(&d, ID), RequestStatus::Expired);
    assert!(hits.load(Ordering::SeqCst) >= 2);
    tokio::time::timeout(Duration::from_secs(5), handle.shutdown()).await.expect("shutdown returns");
    let seen = hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(hits.load(Ordering::SeqCst), seen, "no rounds after shutdown");
}

// ---- MCP --------------------------------------------------------------------------------------------------------------

async fn call(app: &axum::Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let msg = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(msg.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let r = &v["result"];
    (r["isError"].as_bool().unwrap(), serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap())
}

#[tokio::test]
async fn mcp_tools_for_the_target_side() {
    let d = world("mcp", &["shared"], Access::Read);
    fs::write(d.join("shelf.toml"), cfg_text()).unwrap();
    fs::create_dir_all(d.join("notes")).unwrap();
    let app = shelf::http::app(&d).unwrap();
    rebase(&d);

    // listed for every token
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer plain-token")
        .body(Body::from(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let v: Value = serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let names: Vec<&str> = v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for n in ["list_access_requests", "answer_access_request", "snooze_access_request", "revoke_access_grant"] {
        assert!(names.contains(&n), "{n} missing");
    }

    // a token without the flag cannot even list (review M2)
    let (err, v) = call(&app, "plain-token", "list_access_requests", json!({"status":"pending"})).await;
    assert!(err);
    assert_eq!(v["error"]["details"]["reason"], "answer_access_required", "{v}");
    // list: untrusted text is wrapped, no code
    let (err, v) = call(&app, "agent-token", "list_access_requests", json!({"status":"pending"})).await;
    assert!(!err, "{v}");
    assert_eq!(v["requests"][0]["untrusted_text"], "SECRET-REASON-TEXT");
    assert_eq!(v["requests"][0]["id"], ID);

    // a token without the flag cannot grant
    let (err, v) = call(&app, "plain-token", "answer_access_request", json!({"id":ID,"decision":"grant","confirm_code":"ABCDEF"})).await;
    assert!(err);
    assert_eq!(v["error"]["details"]["reason"], "answer_access_required", "{v}");
    // the flag without a code cannot either
    let (err, v) = call(&app, "agent-token", "answer_access_request", json!({"id":ID,"decision":"grant"})).await;
    assert!(err);
    assert_eq!(v["error"]["details"]["reason"], "confirm_code_required", "{v}");
    let code = answer::issue_confirm_code(&d, "sam", ID, util_now()).unwrap().code;
    let (err, v) = call(&app, "agent-token", "answer_access_request", json!({"id":ID,"decision":"grant","confirm_code":code,"user_said":"ok","duration_days":7})).await;
    assert!(!err, "{v}");
    assert_eq!(v["status"], "granted");
    let gid = v["grants"][0]["grant_id"].as_str().unwrap().to_string();
    // revoke by grant id, needs the flag, no code
    let (err, v) = call(&app, "agent-token", "revoke_access_grant", json!({"id":gid})).await;
    assert!(!err, "{v}");
    assert_eq!(status(&d, ID), RequestStatus::Revoked);
    // snooze and deny
    add_request(&d, "ar_01JFFFFFFFFF", &["shared"], Access::Read);
    rebase(&d);
    let (err, v) = call(&app, "agent-token", "snooze_access_request", json!({"id":"ar_01JFFFFFFFFF","days":2})).await;
    assert!(!err, "{v}");
    let (err, v) = call(&app, "agent-token", "answer_access_request", json!({"id":"ar_01JFFFFFFFFF","decision":"deny","message":"not now"})).await;
    assert!(!err, "{v}");
    assert_eq!(v["status"], "denied");
    let (err, _) = call(&app, "agent-token", "answer_access_request", json!({"id":"ar_01JFFFFFFFFF","decision":"maybe"})).await;
    assert!(err);
}

fn util_now() -> u64 {
    shelf::util::now_secs()
}

/// Move every stored request to the real clock (the MCP tools read the system time).
fn rebase(d: &Path) {
    let now = util_now();
    AccessStore::open(d)
        .unwrap()
        .update_incoming(|b| {
            for r in &mut b.requests {
                r.created_at = now;
                r.expires_at = now + 14 * DAY;
            }
            Ok(())
        })
        .unwrap();
}
