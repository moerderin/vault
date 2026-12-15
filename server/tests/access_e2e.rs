//! B7: the whole access-request flow between TWO real server instances on 127.0.0.1:0.
//!
//! S1 (users alice, carol, admin root) asks S2 (users bob, erin, admin root) over real HTTP with
//! RFC 9421 signatures (loopback http through `allow_http_loopback`, the same exception the
//! federation tests use for the SSRF filter). The viewer paths (session and CSRF) are driven on
//! the routers. Time is injected: every access function takes `now`, the answer tick is run by
//! hand (`answer::tick_once`). Temp dirs only, no outward network.

mod common;

use std::fs;

use common::{e2e::*, *};
use serde_json::{json, Value};
use shelf::{
    access::{
        answer::{self, AnswerInput, Channel, Ctx, Decision},
        model::{Applied, RequestStatus},
        outbound::{self, OutCtx, Sent, SendArgs},
        store::AccessStore,
    },
    config::{Access, Config},
    error::Kind,
    peer::{
        identity::Identity,
        mounts::UserAliases,
        ops::PeerGrants,
        registry::{PeerStatus, Registry},
    },
    util,
};

const DAY: u64 = 86_400;
const REASON: &str = "needle-reason-text";

fn now() -> u64 {
    util::now_secs()
}

fn send_args(user: &str, target: &str, paths: &[&str], level: Access, reason: &str) -> SendArgs {
    SendArgs {
        user: user.into(),
        target: target.into(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        ask_available: false,
        level,
        reason: reason.into(),
        duration_days: Some(30),
        confirm_fingerprint: None,
    }
}

fn ctx(w: &World) -> OutCtx {
    OutCtx::load(&w.s1.dir).unwrap()
}

/// alice asks bob@S2 for read access to `paths` (the unpaired introduction path on first use).
async fn ask(w: &World, user: &str, paths: &[&str], reason: &str) -> Sent {
    outbound::send_request(&ctx(w), send_args(user, &format!("bob@{}", w.s2.host), paths, Access::Read, reason), now()).await.unwrap()
}

fn out_status(w: &World, id: &str) -> RequestStatus {
    AccessStore::open(&w.s1.dir).unwrap().load_outgoing().unwrap().get(id).unwrap().status
}

fn in_status(w: &World, id: &str) -> RequestStatus {
    AccessStore::open(&w.s2.dir).unwrap().load_incoming().unwrap().get(id).unwrap().status
}

fn in_count(w: &World) -> usize {
    AccessStore::open(&w.s2.dir).unwrap().load_incoming().unwrap().requests.len()
}

fn peer_grants(w: &World) -> Vec<shelf::peer::ops::PeerGrant> {
    PeerGrants::load(&w.s2.dir).unwrap().grants
}

fn live_grants(w: &World) -> usize {
    peer_grants(w).iter().filter(|g| g.revoked_at.is_none()).count()
}

/// Deliver S2's queued answer pushes to S1 (signed, over HTTP).
async fn push(w: &World) {
    answer::tick_once(&w.s2.dir, &[], now()).await;
}

async fn read(w: &World, token: &str, path: &str) -> (u16, Value) {
    api(&w.s1.app, token, "read", json!({ "path": path })).await
}

fn assert_denied(r: &(u16, Value), what: &str) {
    assert_ne!(r.0, 200, "{what}: {}", r.1);
    assert!(!r.1.to_string().contains("needle"), "{what} leaked: {}", r.1);
}

async fn bob_web(w: &World) -> Web<'_> {
    Web::login(&w.s2, "bob", "10.90.0.2").await
}

const GRANT_PUB: &str = "decision=grant&folder=projects%2Fpub&level=read&duration=7&message=welcome";

fn cfg_of(s: &Srv) -> Config {
    Config::load(&s.dir.join("shelf.toml")).unwrap()
}

fn viewer_ctx<'a>(w: &'a World, cfg: &'a Config, now: u64) -> Ctx<'a> {
    Ctx { data_dir: &w.s2.dir, cfg, user: "bob", channel: Channel::Viewer, ip: "10.90.0.9", now }
}

// ---- (1) + (2): unpaired request, grant, mount for alice only, read, revoke --------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn unpaired_request_grant_mount_for_alice_only_then_revoke() {
    let w = World::new("e1", "", S2Cfg::default()).await;
    let s2_cfg_bytes = fs::read(w.s2.dir.join("shelf.toml")).unwrap();

    // (1) alice asks bob@S2 over the introduction path: S2 fetched S1's well-known and pinned it.
    let sent = ask(&w, "alice", &["projects"], REASON).await;
    assert!(sent.introduced_now);
    assert_eq!(sent.peer_status, PeerStatus::Introduced);
    let id = sent.id.clone();
    let reg2 = Registry::load(&w.s2.dir).unwrap();
    let p = reg2.peer(&w.s1.host).expect("S1 is known at S2");
    assert_eq!(p.status, PeerStatus::Introduced);
    assert_eq!(p.public, Identity::load_or_create(&w.s1.dir).unwrap().public_b64(), "S1's key pinned from its well-known");
    assert!(reg2.peers.iter().all(|p| p.status != PeerStatus::Pending), "no admin approval is waiting");

    // The request lands for bob only; S2's admin was never touched.
    let book = AccessStore::open(&w.s2.dir).unwrap().load_incoming().unwrap();
    assert_eq!(book.requests.len(), 1);
    assert_eq!((book.requests[0].to.as_str(), book.requests[0].from.clone()), ("bob", w.acting("alice")));
    assert_eq!(fs::read(w.s2.dir.join("shelf.toml")).unwrap(), s2_cfg_bytes, "S2's config untouched");
    assert!(w.s2.dir.join("notes/access-requests/bob").join(format!("{id}.md")).is_file());
    assert!(!w.s2.dir.join("notes/access-requests/root").exists() && !w.s2.dir.join("notes/access-requests/erin").exists());
    let root = Web::login(&w.s2, "root", "10.90.0.1").await;
    for page in ["/access", "/admin/access"] {
        let r = root.get(page).await;
        assert!(!r.body.contains(REASON), "{page}: the admin sees no request text");
    }
    assert_eq!(root.get(&format!("/access/{id}")).await.status.as_u16(), 404, "not the admin's request");
    assert_eq!(root.post(&format!("/access/{id}/answer"), GRANT_PUB).await.status.as_u16(), 404, "the admin cannot answer for bob");

    // bob sees it (and the stranger's text is escaped data), then grants a NARROWER folder.
    let bob = bob_web(&w).await;
    let page = bob.get(&format!("/access/{id}")).await;
    assert_eq!(page.status.as_u16(), 200);
    assert!(page.body.contains(&w.acting("alice")) && page.body.contains(REASON), "{}", page.body);
    assert_eq!(live_grants(&w), 0);
    let r = bob.post(&format!("/access/{id}/answer"), GRANT_PUB).await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    assert_eq!(in_status(&w, &id), RequestStatus::Granted);
    let g = peer_grants(&w);
    assert_eq!(g.len(), 1);
    assert_eq!((g[0].folder.as_str(), g[0].grantee.clone(), g[0].granted_by.as_deref(), g[0].delegated), ("projects/pub", w.acting("alice"), Some("bob"), true));

    // Not yet pushed: S1 still sees pending and alice reads nothing.
    assert_eq!(out_status(&w, &id), RequestStatus::Pending);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "before the answer arrived");

    // The signed answer push reaches S1: the mount appears for alice only.
    push(&w).await;
    assert_eq!(out_status(&w, &id), RequestStatus::Granted);
    let al = UserAliases::load(&w.s1.dir).unwrap();
    assert_eq!((al.alias_of("alice", &w.s2.host), al.alias_of("carol", &w.s2.host)), (Some("bob"), None));
    let (s, v) = api(&w.s1.app, T_ALICE, "list", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["mounts"][0]["alias"], "bob", "{v}");
    let (s, v) = read(&w, T_ALICE, "@bob/projects/pub/a.md").await;
    assert_eq!(s, 200, "{v}");
    assert!(v["content"].as_str().unwrap().contains("public needle"));
    // Everything else at S2 stays closed: the wider request, the sibling, other users' folders,
    // another user's inbox, and a traversal out of the granted folder.
    for p in [
        "@bob/projects/other/x.md",
        "@bob/private/p.md",
        "@bob/erin-docs/e.md",
        "@bob/inbox/to-erin/mail.md",
        "@bob/projects/pub/../other/x.md",
        "@bob/projects/pub/../../private/p.md",
    ] {
        assert_denied(&read(&w, T_ALICE, p).await, p);
    }
    // An introduced peer never writes, whatever S1's token says.
    let (s, v) = api(&w.s1.app, T_ALICE, "write", json!({ "path": "@bob/projects/pub/new.md", "content": "x" })).await;
    assert_eq!(s, 403, "{v}");
    assert!(!w.s2.dir.join("notes/projects/pub/new.md").exists());
    // And a readwrite request across an introduced server is refused before any call.
    let rw = send_args("alice", &format!("bob@{}", w.s2.host), &["projects/other"], Access::ReadWrite, "write please");
    let e = outbound::send_request(&ctx(&w), rw, now()).await.unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert_eq!(e.details.as_ref().unwrap()["reason"], "readwrite_needs_pairing");
    assert_eq!(in_count(&w), 1);

    // carol, with the same S1 rights, does not see, resolve or search the mount.
    let (s, v) = api(&w.s1.app, T_CAROL, "list", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v.get("mounts").is_none() && !v.to_string().contains("bob"), "{v}");
    assert_eq!(read(&w, T_CAROL, "@bob/projects/pub/a.md").await.0, 404);
    let (s, v) = api(&w.s1.app, T_CAROL, "search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200);
    assert!(!v.to_string().contains("projects/pub"), "{v}");
    let (_, v) = api(&w.s1.app, T_ROOT1, "list", json!({})).await;
    assert!(v.get("mounts").is_none(), "not even the S1 admin sees alice's mount: {v}");

    // (2) bob revokes: alice's reads stop at once, before any push; the push then ends the request at S1.
    let r = bob.post(&format!("/access/{id}/revoke"), "").await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "after revoke");
    assert_eq!(live_grants(&w), 0);
    push(&w).await;
    assert_eq!(out_status(&w, &id), RequestStatus::Revoked);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "after the revoked push");
}

// ---- (3) deny, (4) withdraw ------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn deny_gives_alice_nothing() {
    let w = World::new("e3", "", S2Cfg::default()).await;
    let id = ask(&w, "alice", &["projects/pub"], REASON).await.id;
    let bob = bob_web(&w).await;
    let r = bob.post(&format!("/access/{id}/answer"), "decision=deny&message=not+now").await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    assert_eq!((in_status(&w, &id), live_grants(&w)), (RequestStatus::Denied, 0));
    push(&w).await;
    let book = AccessStore::open(&w.s1.dir).unwrap().load_outgoing().unwrap();
    let q = book.get(&id).unwrap();
    assert_eq!((q.status, q.message.as_str(), q.grants.len()), (RequestStatus::Denied, "not now", 0));
    assert_eq!(UserAliases::load(&w.s1.dir).unwrap().alias_of("alice", &w.s2.host), None);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "after a deny");
    // A decided request is not answered again.
    let again = bob.post(&format!("/access/{id}/answer"), GRANT_PUB).await;
    assert_eq!(again.status.as_u16(), 409, "{}", again.body);
    assert_eq!(live_grants(&w), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn alice_withdraws_and_bob_can_no_longer_grant() {
    let w = World::new("e4", "", S2Cfg::default()).await;
    let id = ask(&w, "alice", &["projects/pub"], REASON).await.id;
    // carol cannot withdraw alice's request.
    assert_eq!(outbound::withdraw(&ctx(&w), "carol", &id, now()).await.unwrap_err().kind, Kind::NotFound);
    let r = outbound::withdraw(&ctx(&w), "alice", &id, now()).await.unwrap();
    assert_eq!(r["status"], "withdrawn");
    assert_eq!((out_status(&w, &id), in_status(&w, &id)), (RequestStatus::Withdrawn, RequestStatus::Withdrawn));
    let bob = bob_web(&w).await;
    let r = bob.post(&format!("/access/{id}/answer"), GRANT_PUB).await;
    assert_eq!(r.status.as_u16(), 409, "{}", r.body);
    assert_eq!(live_grants(&w), 0);
    push(&w).await;
    assert_eq!(out_status(&w, &id), RequestStatus::Withdrawn);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "after a withdraw");
}

// ---- (5) expiry with an injected clock -------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn requests_expire_on_the_injected_clock_on_both_sides() {
    let w = World::new("e5", "", S2Cfg::default()).await;
    let t = now();
    let a = ask(&w, "alice", &["projects/pub"], "first").await.id;
    let b = ask(&w, "alice", &["projects/other"], "second").await.id;
    let c = ask(&w, "alice", &["projects"], "third").await.id;
    let future = t + 15 * DAY;

    // b: no sweep has run, but the answer itself refuses an expired request.
    let cfg = cfg_of(&w.s2);
    let inp = AnswerInput { folders: Some(vec!["projects/other".into()]), ..Default::default() };
    let e = answer::answer(&viewer_ctx(&w, &cfg, future), &b, Decision::Grant, &inp).unwrap_err();
    assert_eq!(e.kind, Kind::Expired, "{e}");
    assert_eq!(live_grants(&w), 0);

    // The sweep expires a, b and c at S2, pushes the expiry, and S1 learns it.
    let rep = answer::tick_sync(&w.s2.dir, &cfg, future).unwrap();
    for id in [&a, &b, &c] {
        assert!(rep.expired_incoming.contains(id), "{id} in {rep:?}");
        assert_eq!(in_status(&w, id), RequestStatus::Expired);
    }
    answer::tick_once(&w.s2.dir, &[], future).await;
    assert_eq!(out_status(&w, &a), RequestStatus::Expired);
    // An expired request cannot be granted in the viewer either.
    let bob = bob_web(&w).await;
    let r = bob.post(&format!("/access/{a}/answer"), GRANT_PUB).await;
    assert!(r.status.as_u16() == 409 || r.status.as_u16() == 410, "{}", r.status);
    assert_eq!(live_grants(&w), 0);

    // S1 alone also ends what S2 never confirmed.
    let d = ask(&w, "alice", &["projects/pub", "projects/other"], "fourth").await.id;
    assert!(outbound::poll_due(&ctx(&w), future + 20 * DAY).await.is_empty());
    assert_eq!(out_status(&w, &d), RequestStatus::Expired);
}

// ---- (6) replay, (7) uniform replies, (11) forged signatures -------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn replay_uniform_reply_and_forged_signatures() {
    let w = World::new("e6", "", S2Cfg::default()).await;
    let first = ask(&w, "alice", &["projects/pub"], "intro").await;
    let k1 = Identity::load_or_create(&w.s1.dir).unwrap();
    let h1 = w.s1.host.clone();
    let alice = w.acting("alice");

    // (6) the same signed request twice: the nonce is spent.
    let body = req_body(&rid(1), "bob", &alice, "read", &["projects/other"]).to_string().into_bytes();
    let ok = signed(&w.s2, "request", &h1, &k1, &alice, "nonce-1", body.clone()).await;
    assert_eq!(ok.status, 202, "{}", ok.text());
    let replay = signed(&w.s2, "request", &h1, &k1, &alice, "nonce-1", body.clone()).await;
    assert_eq!((replay.status, replay.code().as_str()), (401, "replayed"), "{}", replay.text());
    // A stale signature is refused as well.
    let old = signed_at(&w.s2, "request", &h1, &k1, &alice, "nonce-old", body.clone(), None, now() - 3600).await;
    assert_eq!(old.status, 401, "{}", old.text());
    assert_eq!(in_count(&w), 2);

    // (7) an unknown target user gets a byte-equal reply to a known user's, and nothing is stored.
    let known = signed(&w.s2, "request", &h1, &k1, &alice, "u-1", req_body(&rid(10), "bob", &alice, "read", &["projects/pub", "x"]).to_string().into_bytes()).await;
    let ghost = signed(&w.s2, "request", &h1, &k1, &alice, "u-2", req_body(&rid(11), "nobody", &alice, "read", &["projects/pub", "x"]).to_string().into_bytes()).await;
    assert_eq!((known.status, ghost.status), (202, 202));
    assert_eq!(known.text().replace(&rid(10), "<ID>"), ghost.text().replace(&rid(11), "<ID>"), "byte-equal");
    assert!(AccessStore::open(&w.s2.dir).unwrap().load_incoming().unwrap().requests.iter().all(|r| r.id != rid(11)));
    let sk = signed(&w.s2, "status", &h1, &k1, &alice, "u-3", json!({ "v": 1, "request_id": rid(10) }).to_string().into_bytes()).await;
    let sg = signed(&w.s2, "status", &h1, &k1, &alice, "u-4", json!({ "v": 1, "request_id": rid(11) }).to_string().into_bytes()).await;
    assert_eq!((sk.status, sg.status), (200, 200));
    assert_eq!(sk.text().replace(&rid(10), "<ID>"), sg.text().replace(&rid(11), "<ID>"));
    assert_eq!(sg.json()["status"], "pending");
    // Through the real client too: a request to a user who does not exist looks the same to alice.
    let ghost_sent = outbound::send_request(&ctx(&w), send_args("alice", &format!("nobody@{}", w.s2.host), &["projects/pub"], Access::Read, "hello"), now()).await.unwrap();
    assert_eq!((ghost_sent.status, first.status), (RequestStatus::Pending, RequestStatus::Pending));

    // (11) forged signatures: a wrong key under S1's name, a tampered body, a host mismatch, an
    // unknown host carrying someone else's key.
    let before = in_count(&w);
    let evil = Identity::from_seed([7; 32]);
    let b = |n: u32| req_body(&rid(n), "bob", &alice, "read", &["projects/other"]).to_string().into_bytes();
    let r = signed(&w.s2, "request", &h1, &evil, &alice, "f-1", b(20)).await;
    assert_eq!(r.status, 401, "{}", r.text());
    let r = signed_at(&w.s2, "request", &h1, &k1, &alice, "f-2", b(21), Some(b(22)), now()).await;
    assert_eq!(r.status, 401, "tampered body: {}", r.text());
    let r = signed(&w.s2, "request", &h1, &k1, "alice@evil.example", "f-3", req_body(&rid(23), "bob", "alice@evil.example", "read", &["projects/other"]).to_string().into_bytes()).await;
    assert!((400..500).contains(&r.status), "acting-user host mismatch: {}", r.text());
    let mut intro = req_body(&rid(24), "bob", "alice@evil.example", "read", &["projects/other"]);
    intro["intro"] = json!({ "public": evil.public_b64() });
    let r = signed(&w.s2, "request", "evil.example", &evil, "alice@evil.example", "f-4", intro.to_string().into_bytes()).await;
    assert!((400..500).contains(&r.status), "unknown host that serves no well-known: {}", r.text());
    let mut steal = req_body(&rid(25), "bob", &alice, "read", &["projects/other"]);
    steal["intro"] = json!({ "public": evil.public_b64() });
    let r = signed(&w.s2, "request", &h1, &evil, &alice, "f-5", steal.to_string().into_bytes()).await;
    assert_eq!(r.status, 401, "a known host cannot be re-keyed by a request: {}", r.text());
    assert_eq!(in_count(&w), before);
    let reg = Registry::load(&w.s2.dir).unwrap();
    assert!(reg.peer("evil.example").is_none());
    assert_eq!(reg.peer(&h1).unwrap().public, k1.public_b64());
}

// ---- (8) agent path ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_needs_the_flag_and_the_one_time_code_from_the_viewer() {
    let w = World::new("e8", "", S2Cfg::default()).await;
    let r1 = ask(&w, "alice", &["projects/pub"], "one").await.id;
    let r2 = ask(&w, "alice", &["projects/other"], "two").await.id;
    let grant = |id: &str, extra: Value| {
        let mut a = json!({ "id": id, "decision": "grant", "folders": [if id == r1 { "projects/pub" } else { "projects/other" }] });
        for (k, v) in extra.as_object().unwrap() {
            a[k] = v.clone();
        }
        a
    };

    // The listing never carries the code, and the stranger's text sits in untrusted_text.
    let (err, _v, text) = mcp(&w.s2.app, T_BOB_PLAIN, "list_access_requests", json!({})).await;
    assert!(err && text.contains("answer_access"), "a token without answer_access does not even read requests: {text}");
    let (err, _v, text) = mcp(&w.s2.app, T_BOB_AGENT, "list_access_requests", json!({})).await;
    assert!(!err, "{text}");
    assert!(text.contains("untrusted_text") && !text.to_ascii_lowercase().contains("confirm_code"), "{text}");

    // A token without answer_access cannot grant, with or without a code.
    let bob = bob_web(&w).await;
    let code1 = bob.code_of(&r1).await;
    let (err, _, text) = mcp(&w.s2.app, T_BOB_PLAIN, "answer_access_request", grant(&r1, json!({ "confirm_code": code1 }))).await;
    assert!(err && text.contains("answer_access"), "{text}");
    // With the flag but no code: refused.
    let (err, _, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", grant(&r1, json!({}))).await;
    assert!(err && text.to_ascii_lowercase().contains("confirmation code"), "{text}");
    // A wrong code: refused and counted.
    let (err, _, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", grant(&r1, json!({ "confirm_code": "AAAAAA" }))).await;
    assert!(err && text.to_ascii_lowercase().contains("wrong"), "{text}");
    assert_eq!((live_grants(&w), in_status(&w, &r1)), (0, RequestStatus::Pending));
    // The right code: once.
    let (err, v, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", grant(&r1, json!({ "confirm_code": code1, "user_said": "yes, share it" }))).await;
    assert!(!err, "{text}");
    assert_eq!(v["status"], "granted");
    assert_eq!(live_grants(&w), 1);
    // Used up: the same code on another request is refused (no code issued for it, and this one is not its code).
    let (err, _, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", grant(&r2, json!({ "confirm_code": code1 }))).await;
    assert!(err, "{text}");
    let code2 = bob.code_of(&r2).await;
    assert_ne!(code1, code2);
    let (err, _, _) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", grant(&r2, json!({ "confirm_code": code1 }))).await;
    assert!(err, "a code is bound to its request");
    // Replaying the first answer adds nothing.
    let (_, v, _) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", grant(&r1, json!({ "confirm_code": code1 }))).await;
    assert_eq!(v["repeated"], true);
    assert_eq!(live_grants(&w), 1);
    // The code is not in any note, nor in the audit log.
    let note = fs::read_to_string(w.s2.dir.join("notes/access-requests/bob").join(format!("{r1}.md"))).unwrap();
    let audit = fs::read_to_string(w.s2.dir.join("audit.log")).unwrap_or_default();
    for c in [&code1, &code2] {
        assert!(!note.contains(c.as_str()) && !audit.contains(c.as_str()), "code leaked");
    }
    assert!(audit.contains("agent:bob-agent") || audit.contains("token:bob-agent"), "{audit}");
    // A token without the flag cannot answer at all (Q1 hardening); the flagged one denies with no code.
    let (err, _, _) = mcp(&w.s2.app, T_BOB_PLAIN, "answer_access_request", json!({ "id": r2, "decision": "deny", "message": "no" })).await;
    assert!(err);
    assert_eq!(in_status(&w, &r2), RequestStatus::Pending);
    let (err, v, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", json!({ "id": r2, "decision": "deny", "message": "no" })).await;
    assert!(!err, "{text}");
    assert_eq!(v["status"], "denied");
    // A token of another user does not see bob's requests.
    let (err, _, _) = mcp(&w.s2.app, T_ROOT2, "list_access_requests", json!({})).await;
    assert!(err);
    let (err, _, _) = mcp(&w.s2.app, T_ROOT2, "answer_access_request", json!({ "id": r1, "decision": "deny" })).await;
    assert!(err);
}

#[tokio::test(flavor = "multi_thread")]
async fn three_wrong_codes_close_the_agent_path_but_not_the_viewer() {
    let w = World::new("e8b", "", S2Cfg::default()).await;
    let id = ask(&w, "alice", &["projects/pub"], "one").await.id;
    let bob = bob_web(&w).await;
    let code = bob.code_of(&id).await;
    for _ in 0..3 {
        let (err, _, _) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", json!({ "id": id, "decision": "grant", "confirm_code": "ZZZZZZ" })).await;
        assert!(err);
    }
    let (err, _, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", json!({ "id": id, "decision": "grant", "confirm_code": code })).await;
    assert!(err, "the right code no longer works: {text}");
    assert_eq!(live_grants(&w), 0);
    let r = bob.post(&format!("/access/{id}/answer"), GRANT_PUB).await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    assert_eq!(live_grants(&w), 1);
}

// ---- (9) the granter loses the delegation --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_effective_grant_shrinks_at_once_when_bob_loses_the_delegation_or_is_disabled() {
    let mut s2 = S2Cfg::default();
    s2.delegate = vec!["projects/pub".into(), "projects/other".into()];
    let w = World::new("e9", "", s2.clone()).await;
    let id = ask(&w, "alice", &["projects/pub", "projects/other"], REASON).await.id;
    let bob = bob_web(&w).await;
    let r = bob.post(&format!("/access/{id}/answer"), "decision=grant&folder=projects%2Fpub&folder=projects%2Fother&level=read&duration=7").await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    push(&w).await;
    assert_eq!(read(&w, T_ALICE, "@bob/projects/pub/a.md").await.0, 200);
    assert_eq!(read(&w, T_ALICE, "@bob/projects/other/x.md").await.0, 200);

    // The admin narrows bob's delegation to one folder: the other stops on the next call.
    let mut narrower = s2.clone();
    narrower.delegate = vec!["projects/pub".into()];
    narrower.write(&w.s2);
    assert_eq!(read(&w, T_ALICE, "@bob/projects/pub/a.md").await.0, 200);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/other/x.md").await, "delegation of projects/other removed");
    // Clearing the flag altogether (the grant stays, the delegation goes).
    let mut none = s2.clone();
    none.delegate = vec![];
    none.write(&w.s2);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "delegate flag cleared");
    // Restoring brings it back: nothing was deleted, the intersection is recomputed per call.
    s2.write(&w.s2);
    assert_eq!(read(&w, T_ALICE, "@bob/projects/pub/a.md").await.0, 200);
    // Disabling bob stops all of it.
    let mut off = s2.clone();
    off.bob_disabled = true;
    off.write(&w.s2);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "bob disabled");
    assert_denied(&read(&w, T_ALICE, "@bob/projects/other/x.md").await, "bob disabled");
    s2.write(&w.s2);
    assert_eq!(read(&w, T_ALICE, "@bob/projects/pub/a.md").await.0, 200);
}

// ---- (10) paired active peers -----------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn paired_active_peers_may_get_readwrite_and_it_works() {
    let w = World::new("e10", "", S2Cfg::default()).await;
    let (k1, k2) = (Identity::load_or_create(&w.s1.dir).unwrap(), Identity::load_or_create(&w.s2.dir).unwrap());
    let t = now();
    let mut r1 = Registry::default();
    r1.add_pending(&w.s2.host, &k2.public_b64(), Some("bobsrv"), &["alice".to_string(), "carol".to_string(), "root".to_string()], t - 100).unwrap();
    r1.approve(&w.s2.host, "test", t - 90).unwrap();
    r1.save(&w.s1.dir).unwrap();
    let mut r2 = Registry::default();
    r2.add_pending(&w.s1.host, &k1.public_b64(), None, &["bob".to_string(), "erin".to_string(), "root".to_string()], t - 100).unwrap();
    r2.approve(&w.s1.host, "test", t - 90).unwrap();
    r2.save(&w.s2.dir).unwrap();

    let a = send_args("alice", &format!("bob@{}", w.s2.host), &["projects/pub"], Access::ReadWrite, "co-edit");
    let sent = outbound::send_request(&ctx(&w), a, now()).await.unwrap();
    assert!(!sent.introduced_now);
    assert_eq!(sent.peer_status, PeerStatus::Active);
    let bob = bob_web(&w).await;
    let r = bob.post(&format!("/access/{}/answer", sent.id), "decision=grant&folder=projects%2Fpub&level=readwrite&duration=7").await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    assert_eq!(peer_grants(&w)[0].access, Access::ReadWrite);
    push(&w).await;
    assert_eq!(out_status(&w, &sent.id), RequestStatus::Granted);
    let (s, v) = api(&w.s1.app, T_ALICE, "write", json!({ "path": "@bobsrv/projects/pub/new.md", "content": "# New\nfrom alice\n" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(fs::read_to_string(w.s2.dir.join("notes/projects/pub/new.md")).unwrap().contains("from alice"));
    // Still bounded by the grant: nothing outside the folder, and carol (no grant of her own at S2) gets nothing.
    let (s, v) = api(&w.s1.app, T_ALICE, "write", json!({ "path": "@bobsrv/projects/other/new.md", "content": "x" })).await;
    assert!(s == 403 || s == 404, "{s} {v}");
    assert!(!w.s2.dir.join("notes/projects/other/new.md").exists());
    let (s, _) = api(&w.s1.app, T_CAROL, "write", json!({ "path": "@bobsrv/projects/pub/carol.md", "content": "x" })).await;
    assert!(s == 403 || s == 404, "{s}");
    assert!(!w.s2.dir.join("notes/projects/pub/carol.md").exists());
}

// ---- (12) the poll path ----------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn without_the_push_s1_polls_the_status_on_its_backoff_clock() {
    let w = World::new("e12", "", S2Cfg::default()).await;
    let t = now();
    let id = ask(&w, "alice", &["projects/pub"], REASON).await.id;
    let bob = bob_web(&w).await;
    assert_eq!(bob.post(&format!("/access/{id}/answer"), GRANT_PUB).await.status.as_u16(), 303);
    // The push is blocked: the job stays queued at S2 and S1 has not heard.
    assert_eq!(answer::queued_pushes(&w.s2.dir).unwrap().len(), 1);
    assert_eq!(out_status(&w, &id), RequestStatus::Pending);
    assert_denied(&read(&w, T_ALICE, "@bob/projects/pub/a.md").await, "answer not seen yet");
    // Too early for the first poll, then the poll finds the grant.
    assert!(outbound::poll_due(&ctx(&w), t + 30).await.is_empty());
    let r = outbound::poll_due(&ctx(&w), t + 61).await;
    assert_eq!(r.len(), 1);
    assert_eq!(*r[0].outcome.as_ref().unwrap(), RequestStatus::Granted);
    assert_eq!(out_status(&w, &id), RequestStatus::Granted);
    assert_eq!(read(&w, T_ALICE, "@bob/projects/pub/a.md").await.0, 200);
    // The late push is harmless: idempotent.
    push(&w).await;
    assert_eq!(out_status(&w, &id), RequestStatus::Granted);
    assert_eq!(UserAliases::load(&w.s1.dir).unwrap().alias_of("alice", &w.s2.host), Some("bob"));
}

// ---- (13) part A smoke, joined to part B ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn admin_creates_a_user_who_redeems_the_invite_logs_in_and_answers_a_request() {
    let w = World::new("e13", "", S2Cfg::default()).await;
    let hdr = |token: &str| {
        vec![
            ("content-type", "application/json".to_string()),
            ("authorization", format!("Bearer {token}")),
            ("x-forwarded-for", "10.91.0.1".to_string()),
            ("host", w.s2.host.clone()),
        ]
    };
    let r = send(&w.s2.app, "POST", "/v1/admin/users", &hdr(T_ROOT2), &json!({ "name": "nick", "display_name": "Bob" }).to_string()).await;
    assert_eq!(r.status.as_u16(), 201, "{}", r.body);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    let token = v["link"].as_str().unwrap().split("/invite/").nth(1).unwrap().to_string();
    // A normal user's token cannot do this.
    let denied = send(&w.s2.app, "POST", "/v1/admin/users", &hdr(T_BOB_PLAIN), &json!({ "name": "mallory" }).to_string()).await;
    assert!(denied.status.as_u16() == 401 || denied.status.as_u16() == 403, "{}", denied.status);
    // Bob cannot log in before the invite is used; afterwards he can.
    let body = format!("csrf={CSRF}&password=nicks-own-password&password_confirm=nicks-own-password");
    let ok = send(&w.s2.app, "POST", &format!("/invite/{token}"), &form_headers(vec![("x-forwarded-for", "10.91.0.2".into()), ("host", w.s2.host.clone())]), &body).await;
    assert_eq!(ok.status.as_u16(), 200, "{}", ok.body);
    let session = login(&w.s2.app, "nick", "nicks-own-password", "10.91.0.3").await;
    assert!(session.starts_with("shelf_session="));
    let again = send(&w.s2.app, "POST", &format!("/invite/{token}"), &form_headers(vec![("x-forwarded-for", "10.91.0.4".into()), ("host", w.s2.host.clone())]), &body).await;
    assert_eq!(again.status.as_u16(), 410, "single use");

    // The new user's default home folder is delegable: alice asks nick@S2 for it and nick grants.
    fs::create_dir_all(w.s2.dir.join("notes/nick")).unwrap();
    fs::write(w.s2.dir.join("notes/nick/hello.md"), "# Hello\nnick needle\n").unwrap();
    let sent = outbound::send_request(&ctx(&w), send_args("alice", &format!("nick@{}", w.s2.host), &["nick"], Access::Read, "hi nick"), now()).await.unwrap();
    let nick = Web { srv: &w.s2, session, ip: "10.91.0.5".into() };
    let r = nick.post(&format!("/access/{}/answer", sent.id), "decision=grant&folder=nick&level=read&duration=3").await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    push(&w).await;
    let (s, v) = read(&w, T_ALICE, "@nick/nick/hello.md").await;
    assert_eq!(s, 200, "{v}");
}

// ======================================================================================================================
// Attacks, phase6_attacks style: each test is one hostile sender or hostile user, scaled to run in seconds.
// ======================================================================================================================

async fn introduced(label: &str, s1_extra: &str, s2: S2Cfg) -> (World, Identity, String) {
    let w = World::new(label, s1_extra, s2).await;
    ask(&w, "alice", &["projects/pub"], "intro").await;
    let k1 = Identity::load_or_create(&w.s1.dir).unwrap();
    let alice = w.acting("alice");
    (w, k1, alice)
}

#[tokio::test(flavor = "multi_thread")]
async fn attack_oversize_bodies_are_refused_before_anything_is_parsed() {
    let (w, k1, alice) = introduced("a1", "", S2Cfg::default()).await;
    let h1 = w.s1.host.clone();
    let before = in_count(&w);
    let mut big = req_body(&rid(1), "bob", &alice, "read", &["projects/pub"]).to_string().into_bytes();
    big.resize(8 * 1024 + 1, b' ');
    assert_eq!(signed(&w.s2, "request", &h1, &k1, &alice, "o-1", big).await.status, 413);
    let huge = vec![b'x'; 2 * 1024 * 1024];
    assert_eq!(signed(&w.s2, "request", &h1, &k1, &alice, "o-2", huge).await.status, 413);
    // Unsigned 4 MiB bodies at the peer routes and the viewer: refused fast, never a 5xx.
    for (m, p) in [("POST", "/v1/peer/access/request"), ("POST", "/v1/peer/access/status"), ("POST", "/v1/peer/access/answer"), ("POST", "/access/x/answer"), ("POST", "/mcp")] {
        let r = send(&w.s2.app, m, p, &[("content-type", "application/json".into()), ("x-forwarded-for", "10.92.0.1".into())], &"x".repeat(4 * 1024 * 1024)).await;
        assert!((400..500).contains(&r.status.as_u16()) || r.status.as_u16() == 303, "{p}: {}", r.status);
    }
    assert_eq!(in_count(&w), before);
    // S1 refuses an oversized push too.
    let k2 = Identity::load_or_create(&w.s2.dir).unwrap();
    let mut push_body = json!({ "v": 1, "request_id": rid(2), "status": "denied" }).to_string().into_bytes();
    push_body.resize(70 * 1024, b' ');
    let r = signed(&w.s1, "answer", &w.s2.host, &k2, "", "o-3", push_body).await;
    assert!(r.status == 413 || r.status == 400, "{}", r.status);
}

#[tokio::test(flavor = "multi_thread")]
async fn attack_malformed_ids_never_reach_storage_or_a_500() {
    let (w, k1, alice) = introduced("a2", "", S2Cfg::default()).await;
    let h1 = w.s1.host.clone();
    let before = in_count(&w);
    let long = format!("ar_{}", "A".repeat(5000));
    for (i, bad) in ["", "../../etc/passwd", "ar_", "ar_\u{0}x", "ar_01HZZ\r\nZ", long.as_str(), "AR_01HZZZZZZZZZZZZZZZZZZZ0001"].iter().enumerate() {
        let r = signed(&w.s2, "request", &h1, &k1, &alice, &format!("m-{i}"), req_body(bad, "bob", &alice, "read", &["projects/pub"]).to_string().into_bytes()).await;
        assert!(r.status == 400 || r.status == 429, "{bad:?}: {} {}", r.status, r.text());
    }
    assert_eq!(in_count(&w), before);
    // Ids in status calls are lookups only: 400 or 404, nothing else.
    for (i, bad) in ["../../shelf.toml", "ar_%00"].iter().enumerate() {
        let r = signed(&w.s2, "status", &h1, &k1, &alice, &format!("s-{i}"), json!({ "v": 1, "request_id": bad }).to_string().into_bytes()).await;
        assert!([400, 404, 429].contains(&r.status), "{bad}: {}", r.status);
    }
    // In the viewer the id is a path segment: traversal and huge ids are plain 404s.
    let bob = bob_web(&w).await;
    for uri in ["/access/..%2f..%2fshelf.toml".to_string(), "/access/%2e%2e".to_string(), format!("/access/{}", "A".repeat(3000)), "/access/ar_%00".to_string()] {
        let r = bob.get(&uri).await;
        assert!([400, 404, 414].contains(&r.status.as_u16()), "{}: {}", &uri[..uri.len().min(40)], r.status);
        assert!(!r.body.contains("password_hash"));
        let r = bob.post(&format!("{}/answer", uri), "decision=grant").await;
        assert!([400, 404, 414].contains(&r.status.as_u16()), "{}: {}", &uri[..uri.len().min(40)], r.status);
    }
    assert_eq!(live_grants(&w), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn attack_path_traversal_in_requested_and_answered_folders() {
    let (w, k1, alice) = introduced("a3", "", S2Cfg::default()).await;
    let h1 = w.s1.host.clone();
    let before = in_count(&w);
    let bad_paths: [&[&str]; 7] = [&["../etc"], &["projects/../../x"], &["/etc/passwd"], &["@bob/projects"], &["a\\..\\b"], &["projects/\u{0}x"], &["projects/pub", "projects/pub/../../../x"]];
    for (i, p) in bad_paths.iter().enumerate() {
        let r = signed(&w.s2, "request", &h1, &k1, &alice, &format!("p-{i}"), req_body(&rid(100 + i as u32), "bob", &alice, "read", p).to_string().into_bytes()).await;
        assert!(r.status == 400 || r.status == 429, "{p:?}: {} {}", r.status, r.text());
    }
    assert_eq!(in_count(&w), before);
    // The real client refuses them before sending anything.
    for p in ["../etc", "/etc", "@x/y", "a/../../b"] {
        let e = outbound::send_request(&ctx(&w), send_args("alice", &format!("bob@{}", w.s2.host), &[p], Access::Read, "x"), now()).await.unwrap_err();
        assert!(matches!(e.kind, Kind::BadRequest | Kind::Forbidden), "{p}: {e}");
    }
    assert_eq!(in_count(&w), before);

    // bob, answering a request that lets him choose, cannot be tricked into traversal folders.
    let mut ask_any = send_args("alice", &format!("bob@{}", w.s2.host), &[], Access::Read, "pick something");
    ask_any.ask_available = true;
    let id = outbound::send_request(&ctx(&w), ask_any, now()).await.unwrap().id;
    let bob = bob_web(&w).await;
    for f in ["..%2Fprivate", "projects%2F..%2F..%2Fprivate", "%2Fetc", "%40bob%2Fx", "projects%2Fpub%2F..%2F..%2Fprivate", "projects%5C..%5Cprivate", ""] {
        let r = bob.post(&format!("/access/{id}/answer"), &format!("decision=grant&level=read&folder={f}")).await;
        assert_ne!(r.status.as_u16(), 303, "folder {f:?} must be refused: {}", r.body);
        assert!(r.status.as_u16() < 500, "{f}: {}", r.status);
    }
    assert_eq!((live_grants(&w), in_status(&w, &id)), (0, RequestStatus::Pending));
}

#[tokio::test(flavor = "multi_thread")]
async fn attack_crlf_and_huge_reasons_and_messages() {
    let (w, k1, alice) = introduced("a4", "", S2Cfg::default()).await;
    let h1 = w.s1.host.clone();
    let before = in_count(&w);
    for (i, reason) in ["a\r\nX-Evil: 1", "bell\u{7}", "nul\u{0}byte", "esc\u{1b}[31m"].iter().enumerate() {
        let mut b = req_body(&rid(200 + i as u32), "bob", &alice, "read", &["projects/pub"]);
        b["reason"] = json!(reason);
        let r = signed(&w.s2, "request", &h1, &k1, &alice, &format!("c-{i}"), b.to_string().into_bytes()).await;
        assert_eq!(r.status, 400, "{reason:?}: {}", r.text());
        let e = outbound::send_request(&ctx(&w), send_args("alice", &format!("bob@{}", w.s2.host), &["projects/other"], Access::Read, reason), now()).await.unwrap_err();
        assert!(matches!(e.kind, Kind::BadRequest | Kind::Forbidden), "{reason:?}: {e}");
    }
    let mut b = req_body(&rid(210), "bob", &alice, "read", &["projects/pub"]);
    b["reason"] = json!("y".repeat(501));
    assert_eq!(signed(&w.s2, "request", &h1, &k1, &alice, "c-9", b.to_string().into_bytes()).await.status, 400);
    let e = outbound::send_request(&ctx(&w), send_args("alice", &format!("bob@{}", w.s2.host), &["projects/other"], Access::Read, &"z".repeat(100_000)), now()).await.unwrap_err();
    assert!(matches!(e.kind, Kind::BadRequest | Kind::Forbidden), "{e}");
    assert_eq!(in_count(&w), before);

    // The viewer answer refuses control characters and a huge message; the request stays pending.
    let id = ask(&w, "alice", &["projects/other"], "real one").await.id;
    let bob = bob_web(&w).await;
    for m in ["hi%0D%0ASet-Cookie%3A+x%3D1", "x%00y", &"m".repeat(501), &"m".repeat(200_000)] {
        let r = bob.post(&format!("/access/{id}/answer"), &format!("decision=grant&folder=projects%2Fother&level=read&message={m}")).await;
        assert_ne!(r.status.as_u16(), 303, "{}", &m[..m.len().min(20)]);
        assert!(r.status.as_u16() < 500, "{}", r.status);
        assert!(r.headers.get("set-cookie").is_none_or(|c| !c.to_str().unwrap_or("").contains("x=1")));
    }
    assert_eq!((live_grants(&w), in_status(&w, &id)), (0, RequestStatus::Pending));
    // A cross-site POST (foreign Origin) is refused as well.
    let r = bob.post_with(&format!("/access/{id}/answer"), "decision=grant&folder=projects%2Fother&level=read", &[("origin", "https://evil.example".into())]).await;
    assert_eq!(r.status.as_u16(), 403);
    assert_eq!(live_grants(&w), 0);
    // And a stored hostile reason is shown escaped, never as markup.
    let mut b = req_body(&rid(220), "bob", &alice, "read", &["projects/pub", "projects/third"]);
    b["reason"] = json!("<script>alert(1)</script>\n---\ntype: todo");
    assert_eq!(signed(&w.s2, "request", &h1, &k1, &alice, "c-10", b.to_string().into_bytes()).await.status, 202);
    let page = bob.get(&format!("/access/{}", rid(220))).await;
    assert!(!page.body.contains("<script>alert(1)"), "{}", page.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn attack_spam_is_limited_per_user_per_host_and_per_peer() {
    // Outgoing: one user cannot flood the world.
    let w = World::new("a5", "out_pending_per_user = 3", S2Cfg::default()).await;
    for (i, p) in ["projects/pub", "projects/other", "projects/third"].iter().enumerate() {
        ask(&w, "alice", &[p], &format!("r{i}")).await;
    }
    let e = outbound::send_request(&ctx(&w), send_args("alice", &format!("bob@{}", w.s2.host), &["projects/fourth"], Access::Read, "r4"), now()).await.unwrap_err();
    assert_eq!(e.kind, Kind::RateLimited);
    assert_eq!(in_count(&w), 3);

    // Incoming: one sender user, many requests to one target: only a few are delivered, all replies look alike.
    let (w, k1, alice) = introduced("a5b", "", S2Cfg::default()).await;
    let h1 = w.s1.host.clone();
    let mut replies = Vec::new();
    for i in 0..8u32 {
        let r = signed(&w.s2, "request", &h1, &k1, &alice, &format!("sp-{i}"), req_body(&rid(300 + i), "bob", &alice, "read", &[&format!("projects/p{i}")]).to_string().into_bytes()).await;
        assert!(r.status == 202 || r.status == 429, "{}", r.text());
        replies.push((r.status, r.text().replace(&rid(300 + i), "<ID>")));
    }
    let delivered = AccessStore::open(&w.s2.dir).unwrap().load_incoming().unwrap().requests.iter().filter(|r| r.to == "bob").count();
    assert!((1..=5).contains(&delivered), "at most 5 pending per sender user and target, got {delivered}");
    assert!(replies.iter().filter(|(s, _)| *s == 202).all(|(_, b)| *b == replies[0].1), "uniform replies: {replies:?}");

    // Many users of one host at one target: the per-host cap holds.
    let w = World::new("a5c", "", S2Cfg { extra: "max_pending_per_host_per_user = 3".into(), ..S2Cfg::default() }).await;
    ask(&w, "alice", &["projects/pub"], "intro").await;
    let k1 = Identity::load_or_create(&w.s1.dir).unwrap();
    let h1 = w.s1.host.clone();
    for i in 0..8u32 {
        let who = format!("u{i}@{h1}");
        let r = signed(&w.s2, "request", &h1, &k1, &who, &format!("h-{i}"), req_body(&rid(400 + i), "bob", &who, "read", &["projects/other"]).to_string().into_bytes()).await;
        assert!(r.status == 202 || r.status == 429, "{}", r.text());
    }
    assert!(in_count(&w) <= 3, "per host and target: {}", in_count(&w));

    // A flood of calls from one peer meets the rate limit, never a 5xx.
    let mut seen429 = false;
    for i in 0..45u32 {
        let r = signed(&w.s2, "status", &h1, &k1, &format!("flood@{h1}"), &format!("fl-{i}"), json!({ "v": 1, "request_id": rid(500) }).to_string().into_bytes()).await;
        assert!(r.status < 500, "{}", r.status);
        seen429 |= r.status == 429;
    }
    assert!(seen429, "no rate limit for a flooding peer");
}

#[tokio::test(flavor = "multi_thread")]
async fn attack_confused_deputy_bob_cannot_hand_out_what_he_does_not_delegate() {
    let (w, k1, alice) = introduced("a6", "", S2Cfg::default()).await;
    let h1 = w.s1.host.clone();
    let bob = bob_web(&w).await;
    let (b_private, b_erin, b_inbox) = (rid(601), rid(602), rid(603));
    // Requests (they are only syntax-checked on arrival) for folders bob owns without delegation,
    // for another user's folder, and for another user's inbox.
    for (n, id, to, p) in [("d1", &b_private, "bob", "private"), ("d2", &b_erin, "bob", "erin-docs"), ("d3", &b_inbox, "bob", "inbox/to-erin")] {
        let r = signed(&w.s2, "request", &h1, &k1, &alice, n, req_body(id, to, &alice, "read", &[p]).to_string().into_bytes()).await;
        assert_eq!(r.status, 202, "{}", r.text());
    }
    for (id, folder) in [(&b_private, "private"), (&b_erin, "erin-docs"), (&b_inbox, "inbox%2Fto-erin")] {
        let r = bob.post(&format!("/access/{id}/answer"), &format!("decision=grant&level=read&folder={folder}")).await;
        assert_eq!(r.status.as_u16(), 403, "{folder}: {}", r.body);
        assert_eq!(in_status(&w, id), RequestStatus::Pending);
        // The agent path with the code is no way around it.
        let code = bob.code_of(id).await;
        let (err, _, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_access_request", json!({ "id": id, "decision": "grant", "folders": [folder.replace("%2F", "/")], "confirm_code": code })).await;
        assert!(err, "{folder}: {text}");
        assert_eq!(in_status(&w, id), RequestStatus::Pending);
    }
    // A request that lets bob choose: he still cannot choose erin's folders or the whole root.
    let mut any = send_args("alice", &format!("bob@{}", w.s2.host), &[], Access::Read, "pick");
    any.ask_available = true;
    let id = outbound::send_request(&ctx(&w), any, now()).await.unwrap().id;
    for f in ["erin-docs", "inbox%2Fto-erin", "private", "projects%2Fpub%2F..%2F..%2Ferin-docs"] {
        let r = bob.post(&format!("/access/{id}/answer"), &format!("decision=grant&level=read&folder={f}")).await;
        assert_ne!(r.status.as_u16(), 303, "{f}");
    }
    // Deny the four open ones (the per-sender cap of pending requests would otherwise drop the next).
    for id in [&b_private, &b_erin, &b_inbox, &id] {
        assert_eq!(bob.post(&format!("/access/{id}/answer"), "decision=deny").await.status.as_u16(), 303);
    }
    // He cannot widen what was requested either: more folders, or readwrite across an introduction.
    let narrow = ask(&w, "alice", &["projects/pub/deep"], "narrow").await.id;
    for body in ["decision=grant&level=read&folder=projects%2Fpub", "decision=grant&level=read&folder=projects%2Fpub%2Fdeep&folder=projects%2Fother", "decision=grant&level=readwrite&folder=projects%2Fpub%2Fdeep"] {
        let r = bob.post(&format!("/access/{narrow}/answer"), body).await;
        if r.status.as_u16() == 303 {
            // Readwrite is silently clamped to read across an introduction; anything else is a bug.
            assert!(body.contains("level=readwrite"), "{body}");
            assert!(peer_grants(&w).iter().all(|g| g.access == Access::Read && g.folder == "projects/pub/deep"), "{:?}", peer_grants(&w));
        }
    }
    assert!(peer_grants(&w).iter().all(|g| g.folder == "projects/pub/deep" && g.access == Access::Read));
    assert_eq!(in_status(&w, &narrow), RequestStatus::Granted);

    // Another user's request is invisible and unanswerable to bob; the admin cannot answer it either.
    let erin_req = rid(610);
    let r = signed(&w.s2, "request", &h1, &k1, &alice, "d4", req_body(&erin_req, "erin", &alice, "read", &["erin-docs"]).to_string().into_bytes()).await;
    assert_eq!(r.status, 202);
    assert_eq!(bob.get(&format!("/access/{erin_req}")).await.status.as_u16(), 404);
    assert_eq!(bob.post(&format!("/access/{erin_req}/answer"), "decision=grant&level=read&folder=erin-docs").await.status.as_u16(), 404);
    let cfg = cfg_of(&w.s2);
    let e = answer::answer(&viewer_ctx(&w, &cfg, now()), &erin_req, Decision::Grant, &AnswerInput { folders: Some(vec!["erin-docs".into()]), ..Default::default() }).unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    let (err, _, _) = mcp(&w.s2.app, T_BOB_PLAIN, "answer_access_request", json!({ "id": erin_req, "decision": "deny" })).await;
    assert!(err);
    // And erin herself cannot give away her inbox: reserved, and not delegable.
    let inbox_req = rid(611);
    let r = signed(&w.s2, "request", &h1, &k1, &alice, "d5", req_body(&inbox_req, "erin", &alice, "read", &["inbox/to-erin"]).to_string().into_bytes()).await;
    assert_eq!(r.status, 202);
    let mut erin_cfg = cfg.clone();
    erin_cfg.access.allow_root_delegation = false;
    let e = answer::answer(&Ctx { user: "erin", ..viewer_ctx(&w, &erin_cfg, now()) }, &inbox_req, Decision::Grant, &AnswerInput { folders: Some(vec!["inbox/to-erin".into()]), ..Default::default() }).unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden, "{e}");

    // After a legitimate grant, alice still cannot reach inboxes or other users through the mount.
    let id = ask(&w, "alice", &["projects/pub", "projects/other"], "legit").await.id;
    assert_eq!(bob.post(&format!("/access/{id}/answer"), GRANT_PUB).await.status.as_u16(), 303);
    push(&w).await;
    for p in ["@bob/inbox/to-erin/mail.md", "@bob/inbox/to-bob/x.md", "@bob/projects/pub/../../inbox/to-erin/mail.md", "@bob/erin-docs/e.md", "@bob/projects/other/x.md"] {
        let r = read(&w, T_ALICE, p).await;
        assert_denied(&r, p);
        assert!(!r.1.to_string().contains("erin's mail"));
    }
    for (op, body) in [("list", json!({ "folder": "@bob/inbox" })), ("search", json!({ "q": "mail", "folder": "@bob/inbox" })), ("list", json!({ "folder": "@bob" }))] {
        let (_, v) = api(&w.s1.app, T_ALICE, op, body).await;
        assert!(!v.to_string().contains("erin"), "{op}: {v}");
    }
    let _ = Applied::Applied;
}
