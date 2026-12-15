//! B3: the S1 side of access requests: sending, polling, the signed `answer` and `revoked` pushes,
//! per-user mounts of introduced peers.
//!
//! S1 and S2 are real routers on 127.0.0.1:0 (loopback http, `allow_http_loopback`). S2's answers
//! are made with the S2 functions of `shelf::access`; pushes are signed by hand. Temp dirs only,
//! no outward network. Time is a fake clock: every outbound function takes `now`.

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use shelf::{
    access::{
        answer_deny, answer_grant,
        model::{RequestStatus, Wish},
        outbound::{self, OutCtx, SendArgs},
        store::AccessStore,
        Answerer,
    },
    config::{hash_token, Access, Config},
    error::Kind,
    peer::{
        identity::Identity,
        mounts::{self, UserAliases},
        registry::{PeerStatus, Registry},
        sig,
    },
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const T_AMY: &str = "amy-token-0123456789-abcdef";
const T_BOB: &str = "bob-token-0123456789-abcdef";

struct Srv {
    dir: PathBuf,
    host: String,
    app: Router,
}

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shelf-access-out-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

/// Bind first (the server's name is its address), write the config, then serve.
async fn spawn(label: &str, cfg: impl FnOnce(&str) -> String) -> Srv {
    let dir = tmp(label);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    fs::write(dir.join("shelf.toml"), cfg(&host)).unwrap();
    let app = shelf::http::app(&dir).unwrap();
    let serve = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, serve.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Srv { dir, host, app }
}

fn s1_cfg(host: &str, extra: &str) -> String {
    format!(
        r#"[peer]
allow_http_loopback = true
host = "{host}"

[access]
{extra}

[[users]]
name = "amy"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "bob"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "amy"
user = "amy"
sha256 = "{a}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "bob"
user = "bob"
sha256 = "{b}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        a = hash_token(T_AMY),
        b = hash_token(T_BOB),
    )
}

fn s2_cfg(host: &str) -> String {
    format!(
        r#"[peer]
allow_http_loopback = true
host = "{host}"

[[users]]
name = "zed"
[[users.grants]]
folder = "projects"
access = "readwrite"
delegate = true
"#
    )
}

/// S1 (users amy and bob) and S2 (user zed, notes under projects/demo).
async fn pair(label: &str, s1_extra: &str) -> (Srv, Srv) {
    let extra = s1_extra.to_string();
    let s2 = spawn(&format!("{label}-s2"), s2_cfg).await;
    fs::create_dir_all(s2.dir.join("notes/projects/demo")).unwrap();
    fs::write(s2.dir.join("notes/projects/demo/a.md"), "# A\nthe needle is here\n").unwrap();
    let s1 = spawn(&format!("{label}-s1"), move |h| s1_cfg(h, &extra)).await;
    (s1, s2)
}

fn args(user: &str, target: &str) -> SendArgs {
    SendArgs {
        user: user.into(),
        target: target.into(),
        paths: vec!["projects/demo".into()],
        ask_available: false,
        level: Access::Read,
        reason: "for the design review".into(),
        duration_days: Some(30),
        confirm_fingerprint: None,
    }
}

fn ctx(s: &Srv) -> OutCtx {
    OutCtx::load(&s.dir).unwrap()
}

fn cfg_of(s: &Srv) -> Config {
    Config::load(&s.dir.join("shelf.toml")).unwrap()
}

fn books(s: &Srv) -> shelf::access::model::Outgoing {
    AccessStore::open(&s.dir).unwrap().load_outgoing().unwrap()
}

fn t0() -> u64 {
    util::now_secs()
}

fn answerer<'a>() -> Answerer<'a> {
    Answerer { user: "zed", by: "zed", via: "viewer", max_duration_days: None }
}

fn grant_infinity(s2: &Srv, id: &str, now: u64) {
    answer_grant(&s2.dir, &cfg_of(s2), &answerer(), id, &[Wish { folder: "projects/demo".into(), access: Access::Read }], Some(30), "welcome", now).unwrap();
}

// ---- hand-signed pushes (S2 to S1) -----------------------------------------------------------------

struct Resp {
    status: u16,
    body: Value,
}

/// A signed push as a request: replaying it means sending these parts again.
struct Signed {
    path: String,
    headers: Vec<(String, String)>,
    raw: Vec<u8>,
}

fn sign(s1: &Srv, kind: &str, keyid_host: &str, signer: &Identity, nonce: &str, body: &Value) -> Signed {
    let path = format!("/v1/peer/access/{kind}");
    let raw = body.to_string().into_bytes();
    let h = sig::sign_shelf_request(signer.signing_key(), keyid_host, "POST", &s1.host, &path, None, &raw, None, util::now_secs(), nonce).unwrap();
    Signed {
        path,
        headers: vec![
            ("host".into(), s1.host.clone()),
            ("content-type".into(), "application/json".into()),
            ("content-digest".into(), h.content_digest),
            ("signature-input".into(), h.signed.signature_input),
            ("signature".into(), h.signed.signature),
        ],
        raw,
    }
}

async fn send(s1: &Srv, p: &Signed) -> Resp {
    let mut b = Request::builder().method("POST").uri(&p.path);
    for (k, v) in &p.headers {
        b = b.header(k, v);
    }
    let resp = s1.app.clone().oneshot(b.body(Body::from(p.raw.clone())).unwrap()).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    Resp { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null) }
}

fn code(v: &Value) -> String {
    match &v["error"] {
        Value::String(s) => s.clone(),
        e => e["code"].as_str().unwrap_or("").to_string(),
    }
}

fn granted_body(id: &str) -> Value {
    json!({ "v": 1, "request_id": id, "status": "granted", "message": "welcome",
            "grants": [{ "grant_id": "pg_1", "folder": "projects/demo/", "access": "read", "expires_at": null }] })
}

async fn api(app: &Router, token: &str, op: &str, body: Value) -> (u16, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/{op}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

// ---- sending -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_request_introduces_the_server_pins_its_key_and_shows_the_fingerprint() {
    let (s1, s2) = pair("send", "").await;
    let c = ctx(&s1);
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t0()).await.unwrap();
    assert_eq!(sent.status, RequestStatus::Pending);
    assert!(sent.introduced_now);
    assert_eq!(sent.peer_status, PeerStatus::Introduced);
    let s2_key = Identity::load_or_create(&s2.dir).unwrap();
    assert_eq!(sent.fingerprint, s2_key.fingerprint());
    assert_eq!(sent.fingerprint_groups.split(' ').count(), 16);
    assert!(!sent.key_confirmed);
    // S1 pinned S2's key from its discovery document.
    let reg = Registry::load(&s1.dir).unwrap();
    let p = reg.peer(&s2.host).unwrap();
    assert_eq!((p.status, p.public.as_str(), p.introduced_for.as_deref(), p.alias_scope.as_deref()), (PeerStatus::Introduced, s2_key.public_b64().as_str(), Some("amy"), Some("user")));
    // The request is stored for amy and arrived at S2, which records S1 as introduced.
    let book = books(&s1);
    assert_eq!(book.requests.len(), 1);
    assert_eq!((book.requests[0].user.as_str(), book.requests[0].status), ("amy", RequestStatus::Pending));
    let s2_in = AccessStore::open(&s2.dir).unwrap().load_incoming().unwrap();
    assert_eq!(s2_in.requests.len(), 1);
    assert_eq!(s2_in.requests[0].from, format!("amy@{}", s1.host));
    assert_eq!(Registry::load(&s2.dir).unwrap().peer(&s1.host).unwrap().status, PeerStatus::Introduced);
    // The fingerprint can be confirmed out of band; a wrong one is refused.
    assert!(outbound::confirm_key(&s1.dir, &s2.host, "0000 1111").is_err());
    outbound::confirm_key(&s1.dir, &s2.host, &sent.fingerprint_groups).unwrap();
    assert!(Registry::load(&s1.dir).unwrap().peer(&s2.host).unwrap().key_confirmed_by_user);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_confirmed_fingerprint_stops_the_request_before_anything_is_sent() {
    let (s1, s2) = pair("fpwrong", "").await;
    let mut a = args("amy", &format!("zed@{}", s2.host));
    a.confirm_fingerprint = Some("dead beef".into());
    let e = outbound::send_request(&ctx(&s1), a, t0()).await.unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert!(books(&s1).requests.is_empty());
    assert!(Registry::load(&s1.dir).unwrap().peers.is_empty());
    assert!(AccessStore::open(&s2.dir).unwrap().load_incoming().unwrap().requests.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn readwrite_is_refused_across_an_introduced_or_unknown_server_before_any_call() {
    let (s1, s2) = pair("rw", "").await;
    let mut a = args("amy", &format!("zed@{}", s2.host));
    a.level = Access::ReadWrite;
    // Unknown server: refused, nothing stored, no peer record, nothing at S2.
    let e = outbound::send_request(&ctx(&s1), a.clone(), t0()).await.unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert_eq!(e.details.as_ref().unwrap()["reason"], "readwrite_needs_pairing");
    assert!(books(&s1).requests.is_empty());
    assert!(Registry::load(&s1.dir).unwrap().peers.is_empty());
    // After an introduction (read) the server is `introduced`: still refused.
    outbound::send_request(&ctx(&s1), args("amy", &format!("zed@{}", s2.host)), t0()).await.unwrap();
    let e = outbound::send_request(&ctx(&s1), a, t0()).await.unwrap_err();
    assert_eq!(e.details.as_ref().unwrap()["reason"], "readwrite_needs_pairing");
    assert_eq!(books(&s1).requests.len(), 1);
    assert_eq!(AccessStore::open(&s2.dir).unwrap().load_incoming().unwrap().requests.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn ssrf_targets_are_refused_before_any_connection() {
    let dir = tmp("ssrf");
    fs::write(dir.join("shelf.toml"), s1_cfg("me.example", "")).unwrap();
    let c = OutCtx::load(&dir).unwrap();
    for target in ["zed@10.0.0.5", "zed@169.254.169.254", "zed@192.0.2.10:8080", "zed@localhost", "zed@127.0.0.1:9", "zed@[::1]:80", "zed@me.example", "bad user@x.example", "zed"] {
        let e = outbound::send_request(&c, args("amy", target), t0()).await.unwrap_err();
        assert!(matches!(e.kind, Kind::BadRequest | Kind::Forbidden), "{target}: {e}");
    }
    assert!(books_of(&dir).requests.is_empty());
    assert!(Registry::load(&dir).unwrap().peers.is_empty());
    // Loopback is allowed only with the test flag: with it a closed port is a connection error,
    // never an internal address reached; a private address is still refused.
    let cfg = fs::read_to_string(dir.join("shelf.toml")).unwrap().replace("allow_http_loopback = true", "allow_http_loopback = false");
    fs::write(dir.join("shelf.toml"), cfg).unwrap();
    let c = OutCtx::load(&dir).unwrap();
    assert!(outbound::send_request(&c, args("amy", "zed@127.0.0.1:9"), t0()).await.is_err());
}

fn books_of(dir: &Path) -> shelf::access::model::Outgoing {
    AccessStore::open(dir).unwrap().load_outgoing().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn outgoing_quotas_are_per_user() {
    let (s1, s2) = pair("quota", "out_pending_per_user = 1\nout_per_user_per_day = 5").await;
    let c = ctx(&s1);
    let target = format!("zed@{}", s2.host);
    outbound::send_request(&c, args("amy", &target), t0()).await.unwrap();
    let mut second = args("amy", &target);
    second.paths = vec!["projects/other".into()];
    let e = outbound::send_request(&c, second.clone(), t0()).await.unwrap_err();
    assert_eq!(e.kind, Kind::RateLimited);
    // Another user has its own quota.
    let mut bobs = second;
    bobs.user = "bob".into();
    outbound::send_request(&c, bobs, t0()).await.unwrap();
    assert_eq!(books(&s1).requests.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identical_pending_request_is_a_conflict_and_leaves_one_record() {
    let (s1, s2) = pair("dup", "").await;
    let c = ctx(&s1);
    let target = format!("zed@{}", s2.host);
    let first = outbound::send_request(&c, args("amy", &target), t0()).await.unwrap();
    let e = outbound::send_request(&c, args("amy", &target), t0()).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(e.details.as_ref().unwrap()["existing_id"], first.id.as_str());
    assert_eq!(books(&s1).requests.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn users_see_only_their_own_requests() {
    let (s1, s2) = pair("own", "").await;
    let c = ctx(&s1);
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t0()).await.unwrap();
    assert_eq!(outbound::list(&s1.dir, "amy", None).unwrap().len(), 1);
    assert!(outbound::list(&s1.dir, "bob", None).unwrap().is_empty());
    assert!(outbound::get(&s1.dir, "amy", &sent.id).is_ok());
    assert_eq!(outbound::get(&s1.dir, "bob", &sent.id).unwrap_err().kind, Kind::NotFound);
    assert_eq!(outbound::withdraw(&c, "bob", &sent.id, t0()).await.unwrap_err().kind, Kind::NotFound);
    assert_eq!(books(&s1).requests[0].status, RequestStatus::Pending);
}

// ---- polling with a fake clock -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn polling_backs_off_1_5_30_minutes_then_every_6_hours_and_stops_at_expiry() {
    let (s1, s2) = pair("poll", "").await;
    let c = ctx(&s1);
    let t = t0();
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t).await.unwrap();
    let state = || {
        let b = books(&s1);
        let r = b.get(&sent.id).unwrap();
        (r.polls, r.next_poll, r.status)
    };
    assert_eq!(state(), (0, Some(t + 60), RequestStatus::Pending));
    assert!(outbound::poll_due(&c, t + 59).await.is_empty(), "not due before a minute");
    let r = outbound::poll_due(&c, t + 60).await;
    assert_eq!(r.len(), 1);
    assert_eq!(*r[0].outcome.as_ref().unwrap(), RequestStatus::Pending);
    assert_eq!(state(), (1, Some(t + 60 + 300), RequestStatus::Pending));
    assert!(outbound::poll_due(&c, t + 60 + 299).await.is_empty());
    assert_eq!(outbound::poll_due(&c, t + 360).await.len(), 1);
    assert_eq!(state(), (2, Some(t + 360 + 1800), RequestStatus::Pending));
    assert!(outbound::poll_due(&c, t + 360 + 1799).await.is_empty());
    assert_eq!(outbound::poll_due(&c, t + 2160).await.len(), 1);
    assert_eq!(state(), (3, Some(t + 2160 + 21_600), RequestStatus::Pending));
    assert_eq!(outbound::poll_due(&c, t + 2160 + 21_600).await.len(), 1);
    assert_eq!(state(), (4, Some(t + 2160 + 2 * 21_600), RequestStatus::Pending));
    // The delay function itself.
    assert_eq!([0, 1, 2, 3, 9].map(outbound::delay_after), [60, 300, 1800, 21_600, 21_600]);
    // Past the end of the request: no call, it expires here (and a note is written).
    let r = outbound::poll_due(&c, t + 15 * 86_400).await;
    assert!(r.is_empty());
    assert_eq!(state().2, RequestStatus::Expired);
    assert!(s1.dir.join("notes/access-answers/amy").join(format!("{}.md", sent.id)).is_file());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dead_server_is_polled_at_the_backoff_rhythm_not_faster() {
    let (s1, s2) = pair("dead", "").await;
    let c = ctx(&s1);
    let t = t0();
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t).await.unwrap();
    // S2's data vanishes from the registry's point of view: point the peer at a closed port.
    let mut reg = Registry::load(&s1.dir).unwrap();
    reg.peers[0].name = "127.0.0.1:9".into();
    reg.save(&s1.dir).unwrap();
    AccessStore::open(&s1.dir).unwrap().update_outgoing(|b| {
        b.requests[0].to_server = "127.0.0.1:9".into();
        Ok(())
    })
    .unwrap();
    let r = outbound::poll_due(&c, t + 60).await;
    assert_eq!(r.len(), 1);
    assert!(r[0].outcome.is_err());
    let b = books(&s1);
    assert_eq!((b.requests[0].polls, b.requests[0].next_poll), (1, Some(t + 360)));
    assert!(outbound::poll_due(&c, t + 61).await.is_empty());
    let _ = sent;
}

#[tokio::test(flavor = "multi_thread")]
async fn polling_finds_a_grant_a_denial_and_applies_each_once() {
    let (s1, s2) = pair("pollans", "").await;
    let c = ctx(&s1);
    let t = t0();
    let target = format!("zed@{}", s2.host);
    let a = outbound::send_request(&c, args("amy", &target), t).await.unwrap();
    let mut other = args("bob", &target);
    other.paths = vec!["projects/other".into()];
    let b = outbound::send_request(&c, other, t).await.unwrap();
    grant_infinity(&s2, &a.id, t + 5);
    answer_deny(&s2.dir, &answerer(), &b.id, "not now", t + 5).unwrap();
    let r = outbound::poll_due(&c, t + 60).await;
    assert_eq!(r.len(), 2);
    let got = |id: &str| *r.iter().find(|x| x.id == id).unwrap().outcome.as_ref().unwrap();
    assert_eq!((got(&a.id), got(&b.id)), (RequestStatus::Granted, RequestStatus::Denied));
    let book = books(&s1);
    let ra = book.get(&a.id).unwrap();
    assert_eq!(ra.grants.len(), 1);
    assert_eq!(ra.grants[0].folder, "projects/demo");
    assert_eq!(ra.message, "welcome");
    assert_eq!(book.get(&b.id).unwrap().message, "not now");
    // Only the granted request got a mount alias; the denial did not.
    let al = UserAliases::load(&s1.dir).unwrap();
    assert_eq!(al.alias_of("amy", &s2.host), Some("zed"));
    assert_eq!(al.alias_of("bob", &s2.host), None);
    // The answer notes: amy's quotes the message as untrusted.
    let note = fs::read_to_string(s1.dir.join("notes/access-answers/amy").join(format!("{}.md", a.id))).unwrap();
    assert!(note.contains("type: access-answer") && note.contains("@zed/projects/demo") && note.contains("UNTRUSTED") && note.contains("> welcome"), "{note}");
    // Decided requests are not polled again.
    assert!(outbound::poll_due(&c, t + 100_000).await.is_empty());
}

// ---- pushes from S2 ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_push_is_accepted_only_from_the_right_host_and_key() {
    let (s1, s2) = pair("push", "").await;
    let c = ctx(&s1);
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t0()).await.unwrap();
    let id = sent.id.clone();
    let s2_key = Identity::load_or_create(&s2.dir).unwrap();
    let body = granted_body(&id);

    // Right host name, wrong key: refused, nothing changes.
    let evil = Identity::from_seed([99; 32]);
    let r = send(&s1, &sign(&s1, "answer", &s2.host, &evil, "n-evil", &body)).await;
    assert_eq!(r.status, 401, "{}", r.body);
    // A host S1 has never heard of: refused.
    let r = send(&s1, &sign(&s1, "answer", "stranger.example", &evil, "n-str", &body)).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(books(&s1).get(&id).unwrap().status, RequestStatus::Pending);

    // A known, active peer that is not the request's host: the request does not exist for it.
    let other = Identity::from_seed([55; 32]);
    let mut reg = Registry::load(&s1.dir).unwrap();
    reg.add_pending("other.example", &other.public_b64(), None, &[], util::now_secs() - 10).unwrap();
    reg.approve("other.example", "test", util::now_secs() - 5).unwrap();
    reg.save(&s1.dir).unwrap();
    let r = send(&s1, &sign(&s1, "answer", "other.example", &other, "n-other", &body)).await;
    assert_eq!(r.status, 404, "{}", r.body);
    assert_eq!(books(&s1).get(&id).unwrap().status, RequestStatus::Pending);

    // The right host with the right key: accepted, and the mount and note appear.
    let r = send(&s1, &sign(&s1, "answer", &s2.host, &s2_key, "n-good", &body)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["ok"], true);
    let book = books(&s1);
    let req = book.get(&id).unwrap();
    assert_eq!((req.status, req.grants.len()), (RequestStatus::Granted, 1));
    assert_eq!(UserAliases::load(&s1.dir).unwrap().alias_of("amy", &s2.host), Some("zed"));
    assert!(s1.dir.join("notes/access-answers/amy").join(format!("{id}.md")).is_file());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_for_an_unknown_id_or_with_a_bad_body_is_refused() {
    let (s1, s2) = pair("badpush", "").await;
    let c = ctx(&s1);
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t0()).await.unwrap();
    let k = Identity::load_or_create(&s2.dir).unwrap();
    let r = send(&s1, &sign(&s1, "answer", &s2.host, &k, "n1", &granted_body("ar_01HZZZZZZZZZZZZZZZZZZZ0001"))).await;
    assert_eq!(r.status, 404);
    for (n, body) in [
        ("n2", json!({ "v": 2, "request_id": sent.id, "status": "granted" })),
        ("n3", json!({ "v": 1, "request_id": sent.id, "status": "withdrawn" })),
        ("n4", json!({ "v": 1, "request_id": sent.id, "status": "denied", "extra": 1 })),
        ("n5", json!({ "v": 1, "request_id": "nope", "status": "denied" })),
        ("n6", json!({ "v": 1, "request_id": sent.id, "status": "granted", "grants": [{ "grant_id": "g", "folder": "../x", "access": "read" }] })),
        ("n7", json!({ "v": 1, "request_id": sent.id, "status": "granted", "grants": [{ "grant_id": "g", "folder": "@m/x", "access": "read" }] })),
        ("n8", json!({ "v": 1, "request_id": sent.id, "status": "denied", "message": "a\u{0}b" })),
    ] {
        let r = send(&s1, &sign(&s1, "answer", &s2.host, &k, n, &body)).await;
        assert_eq!(r.status, 400, "{body}: {}", r.body);
    }
    assert_eq!(books(&s1).get(&sent.id).unwrap().status, RequestStatus::Pending);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_push_is_refused_and_a_repeated_answer_is_idempotent() {
    let (s1, s2) = pair("replay", "").await;
    let c = ctx(&s1);
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t0()).await.unwrap();
    let k = Identity::load_or_create(&s2.dir).unwrap();
    let signed = sign(&s1, "answer", &s2.host, &k, "n-once", &granted_body(&sent.id));
    assert_eq!(send(&s1, &signed).await.status, 200);
    // The very same signed message again: the nonce was spent.
    let again = send(&s1, &signed).await;
    assert_eq!(again.status, 401, "{}", again.body);
    assert_eq!(code(&again.body), "replayed");
    // A fresh signature for the same answer: idempotent 200, nothing changes.
    let before = books(&s1);
    assert_eq!(send(&s1, &sign(&s1, "answer", &s2.host, &k, "n-two", &granted_body(&sent.id))).await.status, 200);
    assert_eq!(books(&s1), before);
    // A different final answer is a conflict.
    let r = send(&s1, &sign(&s1, "answer", &s2.host, &k, "n-three", &json!({ "v": 1, "request_id": sent.id, "status": "denied" }))).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(books(&s1).get(&sent.id).unwrap().status, RequestStatus::Granted);
    // A push is not a request: a signature for another path does not verify here.
    let r = send(&s1, &Signed { path: "/v1/peer/access/revoked".into(), ..sign(&s1, "answer", &s2.host, &k, "n-four", &granted_body(&sent.id)) }).await;
    assert_eq!(r.status, 401, "{}", r.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_push_ends_a_granted_request_once() {
    let (s1, s2) = pair("revoked", "").await;
    let c = ctx(&s1);
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t0()).await.unwrap();
    let k = Identity::load_or_create(&s2.dir).unwrap();
    assert_eq!(send(&s1, &sign(&s1, "answer", &s2.host, &k, "a1", &granted_body(&sent.id))).await.status, 200);
    let rev = json!({ "v": 1, "request_id": sent.id, "grant_id": "pg_1", "folder": "projects/demo/", "reason": "revoked", "at": 1 });
    let evil = Identity::from_seed([98; 32]);
    assert_eq!(send(&s1, &sign(&s1, "revoked", &s2.host, &evil, "r0", &rev)).await.status, 401);
    assert_eq!(books(&s1).get(&sent.id).unwrap().status, RequestStatus::Granted);
    assert_eq!(send(&s1, &sign(&s1, "revoked", &s2.host, &k, "r1", &rev)).await.status, 200);
    assert_eq!(books(&s1).get(&sent.id).unwrap().status, RequestStatus::Revoked);
    assert_eq!(send(&s1, &sign(&s1, "revoked", &s2.host, &k, "r2", &rev)).await.status, 200, "idempotent");
    let bad = json!({ "v": 1, "request_id": sent.id, "reason": "because" });
    assert_eq!(send(&s1, &sign(&s1, "revoked", &s2.host, &k, "r3", &bad)).await.status, 400);
}

// ---- withdraw and release ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn withdraw_ends_a_pending_request_on_both_servers_and_release_ends_a_grant() {
    let (s1, s2) = pair("wd", "").await;
    let c = ctx(&s1);
    let t = t0();
    let target = format!("zed@{}", s2.host);
    let a = outbound::send_request(&c, args("amy", &target), t).await.unwrap();
    let r = outbound::withdraw(&c, "amy", &a.id, t + 1).await.unwrap();
    assert_eq!((r["status"].as_str(), r["remote"].as_str()), (Some("withdrawn"), Some("notified")));
    assert_eq!(books(&s1).get(&a.id).unwrap().status, RequestStatus::Withdrawn);
    assert_eq!(AccessStore::open(&s2.dir).unwrap().load_incoming().unwrap().get(&a.id).unwrap().status, RequestStatus::Withdrawn);
    // Twice is fine.
    assert!(outbound::withdraw(&c, "amy", &a.id, t + 2).await.is_ok());
    // A granted request cannot be withdrawn, it is released: S2's grants are revoked.
    let mut again = args("amy", &target);
    again.reason = "again".into();
    let b = outbound::send_request(&c, again, t).await.unwrap();
    grant_infinity(&s2, &b.id, t + 5);
    outbound::poll_due(&c, t + 60).await;
    assert_eq!(books(&s1).get(&b.id).unwrap().status, RequestStatus::Granted);
    assert_eq!(outbound::withdraw(&c, "amy", &b.id, t + 70).await.unwrap_err().kind, Kind::Conflict);
    let r = outbound::release(&c, "amy", &b.id, t + 80).await.unwrap();
    assert_eq!(r["status"], "withdrawn");
    assert_eq!(books(&s1).get(&b.id).unwrap().status, RequestStatus::Withdrawn);
    let table = shelf::peer::ops::PeerGrants::load(&s2.dir).unwrap();
    assert!(table.grants.iter().filter(|g| g.request_id.as_deref() == Some(b.id.as_str())).all(|g| g.revoked_at.is_some()));
}

// ---- mounts: per-user alias, privacy (D9) ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn alias_collisions_get_a_numbered_alias_and_never_a_local_user_or_peer_name() {
    let dir = tmp("alias");
    let users = vec!["amy".to_string(), "bob".to_string(), "zed".to_string()];
    // `zed` is a local user here: the first free name is zed-2.
    assert_eq!(mounts::assign_alias(&dir, &users, "amy", "s2.example", "zed").unwrap(), "zed-2");
    // The same user and peer again: the alias in force.
    assert_eq!(mounts::assign_alias(&dir, &users, "amy", "s2.example", "zed").unwrap(), "zed-2");
    // Another peer for the same user and name: the next number.
    assert_eq!(mounts::assign_alias(&dir, &users, "amy", "s3.example", "zed").unwrap(), "zed-3");
    // Another user may use the same alias for their own mount (it resolves for them only).
    assert_eq!(mounts::assign_alias(&dir, &users, "bob", "s2.example", "zed").unwrap(), "zed-2");
    // A peer-wide alias (paired server) is taken for everybody.
    let mut reg = Registry::default();
    reg.add_pending("paired.example", &Identity::from_seed([3; 32]).public_b64(), Some("kai"), &[], 10).unwrap();
    reg.approve("paired.example", "t", 11).unwrap();
    reg.save(&dir).unwrap();
    assert_eq!(mounts::assign_alias(&dir, &users, "amy", "s4.example", "kai").unwrap(), "kai-2");
    // Odd names are cleaned to the alias shape.
    assert_eq!(mounts::assign_alias(&dir, &users, "amy", "s5.example", "X").unwrap(), "mount");
    // The user's own rename: a taken alias is refused, a free one works.
    let mut al = UserAliases::load(&dir).unwrap();
    assert!(al.rename(&reg, &users, "amy", "s2.example", "zed-3").is_err());
    assert!(al.rename(&reg, &users, "amy", "s2.example", "kai").is_err());
    assert!(al.rename(&reg, &users, "amy", "s2.example", "bob").is_err());
    al.rename(&reg, &users, "amy", "s2.example", "zeds").unwrap();
    assert_eq!(al.peer_of("amy", "zeds"), Some("s2.example"));
    assert_eq!(al.peer_of("bob", "zeds"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn another_user_cannot_see_resolve_or_search_the_mount() {
    let (s1, s2) = pair("privacy", "").await;
    let c = ctx(&s1);
    let t = t0();
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t).await.unwrap();
    grant_infinity(&s2, &sent.id, t + 1);
    assert_eq!(outbound::poll_due(&c, t + 60).await.len(), 1);
    assert_eq!(books(&s1).get(&sent.id).unwrap().status, RequestStatus::Granted);

    // Amy sees the mount in the root listing and reads through it (an introduced peer, read only).
    let (s, v) = api(&s1.app, T_AMY, "list", json!({})).await;
    assert_eq!(s, 200, "{v}");
    let mounts_v = v["mounts"].as_array().expect("mounts for amy");
    assert_eq!(mounts_v.len(), 1, "{v}");
    assert_eq!((mounts_v[0]["alias"].as_str(), mounts_v[0]["status"].as_str()), (Some("zed"), Some("active")));
    assert_eq!(mounts_v[0]["granted"][0]["path"], "@zed/projects/demo/");
    let (s, v) = api(&s1.app, T_AMY, "read", json!({ "path": "@zed/projects/demo/a.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["content"].as_str().unwrap().contains("the needle is here"), "{v}");
    assert_eq!(v["path"], "@zed/projects/demo/a.md");
    // The introduced peer gives read only, whatever the token says.
    let (s, v) = api(&s1.app, T_AMY, "write", json!({ "path": "@zed/projects/demo/n.md", "content": "x" })).await;
    assert_eq!(s, 403, "{v}");
    assert!(!s2.dir.join("notes/projects/demo/n.md").exists());

    // Bob has a root token and the same S1 rights, but the mount does not exist for him.
    let calls_before = mounts::forwarded_calls(&s1.dir);
    let (s, v) = api(&s1.app, T_BOB, "list", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v.get("mounts").is_none(), "bob must not learn the mount: {v}");
    assert!(!v.to_string().contains("zed"), "no trace of the alias: {v}");
    for (op, body) in [
        ("read", json!({ "path": "@zed/projects/demo/a.md" })),
        ("list", json!({ "folder": "@zed/projects" })),
        ("search", json!({ "q": "needle", "folder": "@zed" })),
        ("write", json!({ "path": "@zed/projects/demo/b.md", "content": "x" })),
    ] {
        let (s, v) = api(&s1.app, T_BOB, op, body).await;
        assert_eq!(s, 404, "{op}: {v}");
    }
    // An unscoped search does not call the peer on bob's behalf; and the internal alias of the
    // introduced record is nobody's mount either.
    let (s, v) = api(&s1.app, T_BOB, "search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v.to_string().find(&s2.host).is_none(), "{v}");
    let internal = Registry::load(&s1.dir).unwrap().peer(&s2.host).unwrap().alias.clone();
    for t in [T_AMY, T_BOB] {
        let (s, _) = api(&s1.app, t, "read", json!({ "path": format!("@{internal}/projects/demo/a.md") })).await;
        assert_eq!(s, 404, "the internal alias of a user-scoped peer is no mount");
    }
    assert_eq!(mounts::forwarded_calls(&s1.dir), calls_before, "nothing was forwarded for bob");

    // Amy's search does reach the peer.
    let (s, v) = api(&s1.app, T_AMY, "search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v.to_string().contains("@zed/projects/demo/a.md"), "{v}");
    assert!(mounts::forwarded_calls(&s1.dir) > calls_before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_push_makes_the_mount_stop_listing_grants() {
    let (s1, s2) = pair("revlist", "").await;
    let c = ctx(&s1);
    let t = t0();
    let sent = outbound::send_request(&c, args("amy", &format!("zed@{}", s2.host)), t).await.unwrap();
    grant_infinity(&s2, &sent.id, t + 1);
    outbound::poll_due(&c, t + 60).await;
    let (_, v) = api(&s1.app, T_AMY, "list", json!({})).await;
    assert_eq!(v["mounts"][0]["status"], "active");
    // S2 revokes (its own function), then tells S1.
    shelf::access::revoke_request(&s2.dir, &sent.id, t).unwrap();
    let k = Identity::load_or_create(&s2.dir).unwrap();
    let rev = json!({ "v": 1, "request_id": sent.id, "grant_id": "x", "folder": "projects/demo/", "reason": "revoked" });
    assert_eq!(send(&s1, &sign(&s1, "revoked", &s2.host, &k, "rv1", &rev)).await.status, 200);
    // The 60 s grants cache was dropped by the push: the next listing asks S2, which has none.
    let (_, v) = api(&s1.app, T_AMY, "list", json!({})).await;
    let shown = v["mounts"].as_array().cloned().unwrap_or_default();
    assert!(shown.iter().all(|m| m["status"] != "active" || m["granted"].as_array().is_some_and(|g| g.is_empty())), "{v}");
    let (s, _) = api(&s1.app, T_AMY, "read", json!({ "path": "@zed/projects/demo/a.md" })).await;
    assert!(s == 403 || s == 404, "S2 refuses now: {s}");
}
