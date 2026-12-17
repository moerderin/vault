//! Regression tests for the findings of the security review (M1 to M7 and the cheap Lows) and the
//! target-side "I verified this key" step. Each test failed before its fix.

mod common;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use axum::{body::Body, http::Request, Router};
use common::*;
use serde_json::{json, Value};
use vault::{
    access::{
        self,
        answer::{self, PushJob},
        inbound::AccessCtx,
        model::{AccessRequest, GrantRef, Notified, OutRequest, RequestStatus},
        AccessStore,
    },
    config::{hash_token, Access, AccessConfig, Config},
    invites::{self, InviteKind, InviteState, InviteStore},
    peer::{
        identity::Identity,
        mounts::UserAliases,
        ops::{effective_grants, PeerGrants},
        registry::{PeerStatus, Registry},
    },
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const DAY: u64 = 86_400;
const ADMIN: &str = "sam-admin-token-full-scope";
const PLAIN: &str = "zed-plain-token-0123456789";
const NARROW: &str = "zed-narrow-token-0123456789";
const AGENT: &str = "zed-agent-token-0123456789";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-review-fixes-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

fn incoming(id: &str, to: &str, from: &str, host: &str, paths: &[&str], status: RequestStatus, now: u64) -> AccessRequest {
    AccessRequest {
        id: id.into(),
        to: to.into(),
        from: from.into(),
        from_server: host.into(),
        keyid: format!("{host}:abcd"),
        intro: false,
        level: Access::Read,
        paths: paths.iter().map(|s| s.to_string()).collect(),
        ask_available: paths.is_empty(),
        reason: "because".into(),
        duration_days_requested: Some(30),
        created_at: now,
        expires_at: now + 14 * DAY,
        status,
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

fn outgoing(id: &str, user: &str, host: &str, status: RequestStatus, now: u64) -> OutRequest {
    OutRequest {
        id: id.into(),
        user: user.into(),
        to: "nick".into(),
        to_server: host.into(),
        level: Access::Read,
        paths: vec!["x".into()],
        ask_available: false,
        reason: "r".into(),
        duration_days: None,
        created_at: now,
        expires_at: now + 14 * DAY,
        status,
        answered_at: None,
        grants: Vec::new(),
        message: String::new(),
        next_poll: None,
        polls: 0,
    }
}

fn write_aliases(d: &Path, rows: &[(&str, &str, &str)]) {
    let entries: Vec<Value> = rows.iter().map(|(u, p, a)| json!({ "user": u, "peer": p, "alias": a })).collect();
    AccessStore::open(d).unwrap();
    fs::write(d.join("access/mounts-user.json"), json!({ "entries": entries }).to_string()).unwrap();
}

fn peer_registry(d: &Path, hosts: &[&str], introduced: bool, now: u64) {
    let mut reg = Registry::load(d).unwrap();
    let users: Vec<String> = vec!["alice".into(), "sam".into(), "zed".into()];
    for h in hosts {
        let public = Identity::generate().public_b64();
        if introduced {
            reg.add_introduced(h, &public, None, &users, "alice", "ar_01JAAAAAAAAA", now).unwrap();
        } else {
            reg.add_pending(h, &public, None, &users, now).unwrap();
            reg.approve(h, "test", now).unwrap();
        }
    }
    reg.save(d).unwrap();
}

// ---- M1: delete_user cascades ----------------------------------------------------------------------

fn admin_cfg() -> String {
    format!(
        r#"trust_proxy = ["127.0.0.1"]
[peer]
host = "s2.example"

[[users]]
name = "sam"
role = "admin"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "alice"
[[users.grants]]
folder = "alice"
access = "readwrite"
delegate = true

[[tokens]]
label = "sam-admin"
user = "sam"
sha256 = "{a}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        a = hash_token(ADMIN)
    )
}

async fn adm(app: &Router, method: &str, uri: &str, body: Value) -> (u16, Value) {
    let b = if body.is_null() { String::new() } else { body.to_string() };
    let h = vec![("content-type", "application/json".to_string()), ("authorization", format!("Bearer {ADMIN}")), ("host", "s2.example".to_string())];
    let r = send(app, method, uri, &h, &b).await;
    (r.status.as_u16(), serde_json::from_str(&r.body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn m1_deleting_a_user_revokes_what_they_delegated_and_a_new_same_name_user_inherits_nothing() {
    let d = tmp("m1");
    fs::write(d.join("vault.toml"), admin_cfg()).unwrap();
    let now = util::now_secs();
    peer_registry(&d, &["s1.example"], false, now);
    // alice delegated alice/ to a remote user through a granted request; she also has a pending
    // request addressed to her, an outgoing request, a mount alias and a block list.
    let mut table = PeerGrants::default();
    let gid = table.add_delegated("kid@s1.example", "alice", Access::Read, "alice", Some("ar_01JGRANTED01"), now, None).unwrap().id.clone();
    let admin_gid = table.add("kid@s1.example", "shared", Access::Read, "sam", now, None).unwrap().id.clone();
    table.save(&d).unwrap();
    let store = AccessStore::open(&d).unwrap();
    store
        .update_incoming(|b| {
            let mut g = incoming("ar_01JGRANTED01", "alice", "kid@s1.example", "s1.example", &["alice"], RequestStatus::Granted, now);
            g.answer = Some(access::model::Answer { decision: "grant".into(), grants: vec![GrantRef { grant_id: gid.clone(), folder: "alice".into(), access: Access::Read, expires_at: None }], message: String::new() });
            b.requests.push(g);
            b.requests.push(incoming("ar_01JPENDING01", "alice", "kid2@s1.example", "s1.example", &["alice/x"], RequestStatus::Pending, now));
            b.requests.push(incoming("ar_01JOTHERUSER1", "sam", "kid3@s1.example", "s1.example", &["x"], RequestStatus::Pending, now));
            Ok(())
        })
        .unwrap();
    store
        .update_outgoing(|b| {
            b.requests.push(outgoing("ar_01JOUT000001", "alice", "s1.example", RequestStatus::Pending, now));
            b.requests.push(outgoing("ar_01JOUT000002", "sam", "s1.example", RequestStatus::Pending, now));
            Ok(())
        })
        .unwrap();
    write_aliases(&d, &[("alice", "s1.example", "mount-a"), ("sam", "s1.example", "mount-s")]);
    fs::write(d.join("access/policy.toml"), "[alice]\nblock_users = [\"kid@s1.example\"]\n[sam]\nblock_users = [\"x@y.example\"]\n").unwrap();

    let app = vault::http::app(&d).unwrap();
    assert_eq!(adm(&app, "PATCH", "/v1/admin/users/alice", json!({ "status": "disabled" })).await.0, 200);
    let (st, v) = adm(&app, "DELETE", "/v1/admin/users/alice?confirm_name=alice", Value::Null).await;
    assert_eq!(st, 200, "{v}");

    let t = PeerGrants::load(&d).unwrap();
    assert!(t.grants.iter().find(|g| g.id == gid).unwrap().revoked_at.is_some(), "delegated grant revoked");
    assert!(t.grants.iter().find(|g| g.id == admin_gid).unwrap().revoked_at.is_none(), "an admin grant stays");
    let inc = store.load_incoming().unwrap();
    assert!(inc.requests.iter().all(|r| r.to != "alice"), "requests to alice are gone");
    assert_eq!(inc.requests.len(), 1, "sam's request stays");
    let out = store.load_outgoing().unwrap();
    assert_eq!(out.requests.iter().map(|r| r.user.as_str()).collect::<Vec<_>>(), vec!["sam"]);
    let al = UserAliases::load(&d).unwrap();
    assert_eq!(al.entries.iter().map(|e| e.user.as_str()).collect::<Vec<_>>(), vec!["sam"]);
    let policy = fs::read_to_string(d.join("access/policy.toml")).unwrap();
    assert!(!policy.contains("alice") && policy.contains("sam"), "{policy}");
    // The remote server is told: a revoked and an expired push are queued.
    let jobs = answer::queued_pushes(&d).unwrap();
    let mut st: Vec<(String, String)> = jobs.iter().map(|j| (j.request_id.clone(), j.status.clone())).collect();
    st.sort();
    assert_eq!(st, vec![("ar_01JGRANTED01".to_string(), "revoked".to_string()), ("ar_01JPENDING01".to_string(), "expired".to_string())]);

    // A new alice, created afterwards, holds nothing of the old one.
    let (st, v) = adm(&app, "POST", "/v1/admin/users", json!({ "name": "alice" })).await;
    assert_eq!(st, 201, "{v}");
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    let rows = PeerGrants::load(&d).unwrap().active_for("kid@s1.example", now + 1);
    let eff = effective_grants(&cfg, rows, false);
    assert!(eff.iter().all(|g| g.granted_by.as_deref() != Some("alice")), "the new alice's home is not reachable: {eff:?}");
    assert!(UserAliases::load(&d).unwrap().entries.iter().all(|e| e.user != "alice"));
}

// ---- M2: MCP target tools obey the flag and the token scope -------------------------------------------

fn zed_cfg() -> String {
    format!(
        r#"[peer]
host = "s2.example"

[[users]]
name = "zed"
[[users.grants]]
folder = "projects"
access = "readwrite"
delegate = true
[[users.grants]]
folder = "shared"
access = "read"

[[tokens]]
label = "zed-plain"
user = "zed"
sha256 = "{p}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "zed-narrow"
user = "zed"
sha256 = "{n}"
answer_access = true
grants = [{{ folder = "shared", access = "read" }}]

[[tokens]]
label = "zed-agent"
user = "zed"
sha256 = "{g}"
answer_access = true
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        p = hash_token(PLAIN),
        n = hash_token(NARROW),
        g = hash_token(AGENT)
    )
}

async fn mcp(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let msg = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(msg.to_string()))
        .unwrap();
    let mut req = req;
    req.extensions_mut().insert(axum::extract::ConnectInfo("127.0.0.1:40001".parse::<std::net::SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let r = &v["result"];
    (r["isError"].as_bool().unwrap_or(true), serde_json::from_str(r["content"][0]["text"].as_str().unwrap_or("null")).unwrap_or(Value::Null))
}

fn reason(v: &Value) -> &str {
    v["error"]["details"]["reason"].as_str().unwrap_or("")
}

#[tokio::test]
async fn m2_access_tools_need_the_flag_and_respect_token_scope() {
    let d = tmp("m2");
    fs::write(d.join("vault.toml"), zed_cfg()).unwrap();
    let now = util::now_secs();
    peer_registry(&d, &["s1.example"], false, now);
    let store = AccessStore::open(&d).unwrap();
    let mut granted = incoming("ar_01JGRANTED01", "zed", "kid@s1.example", "s1.example", &["projects/a"], RequestStatus::Granted, now);
    let mut table = PeerGrants::default();
    let gid = table.add_delegated("kid@s1.example", "projects/a", Access::Read, "zed", Some("ar_01JGRANTED01"), now, None).unwrap().id.clone();
    table.save(&d).unwrap();
    granted.answer = Some(access::model::Answer { decision: "grant".into(), grants: vec![GrantRef { grant_id: gid.clone(), folder: "projects/a".into(), access: Access::Read, expires_at: None }], message: String::new() });
    store
        .update_incoming(|b| {
            b.requests.push(incoming("ar_01JPENDING01", "zed", "kid2@s1.example", "s1.example", &["projects/b"], RequestStatus::Pending, now));
            b.requests.push(incoming("ar_01JPENDING02", "zed", "kid3@s1.example", "s1.example", &["shared"], RequestStatus::Pending, now));
            b.requests.push(granted);
            Ok(())
        })
        .unwrap();
    let app = vault::http::app(&d).unwrap();

    // No flag: every one of the four tools is refused, even with a root readwrite token.
    for (tool, args) in [
        ("list_access_requests", json!({})),
        ("answer_access_request", json!({"id": "ar_01JPENDING01", "decision": "deny"})),
        ("answer_access_request", json!({"id": "ar_01JPENDING01", "decision": "snooze"})),
        ("snooze_access_request", json!({"id": "ar_01JPENDING01"})),
        ("revoke_access_grant", json!({"id": gid})),
        ("revoke_access_grant", json!({"id": "ar_01JGRANTED01"})),
    ] {
        let (err, v) = mcp(&app, PLAIN, tool, args.clone()).await;
        assert!(err, "{tool} {args}: {v}");
        assert_eq!(reason(&v), "answer_access_required", "{tool}: {v}");
    }
    let inc = store.load_incoming().unwrap();
    assert_eq!(inc.get("ar_01JPENDING01").unwrap().status, RequestStatus::Pending);
    assert_eq!(inc.get("ar_01JGRANTED01").unwrap().status, RequestStatus::Granted);

    // Flag but a token scoped to `shared` (read): it sees only the request inside its scope and
    // cannot deny, snooze or revoke what lies outside it.
    let (err, v) = mcp(&app, NARROW, "list_access_requests", json!({})).await;
    assert!(!err, "{v}");
    let ids: Vec<&str> = v["requests"].as_array().unwrap().iter().filter_map(|r| r["id"].as_str()).collect();
    assert_eq!(ids, vec!["ar_01JPENDING02"], "{v}");
    for (tool, args) in [
        ("answer_access_request", json!({"id": "ar_01JPENDING01", "decision": "deny"})),
        ("snooze_access_request", json!({"id": "ar_01JPENDING01"})),
        ("revoke_access_grant", json!({"id": gid})),
        ("revoke_access_grant", json!({"id": "ar_01JGRANTED01"})),
    ] {
        let (err, v) = mcp(&app, NARROW, tool, args.clone()).await;
        assert!(err, "{tool}: {v}");
        assert_eq!(reason(&v), "token_scope", "{tool}: {v}");
    }
    let (err, v) = mcp(&app, NARROW, "answer_access_request", json!({"id": "ar_01JPENDING02", "decision": "deny"})).await;
    assert!(!err, "inside its scope the narrow token may deny: {v}");

    // Flag and full scope: everything works.
    let (err, v) = mcp(&app, AGENT, "list_access_requests", json!({})).await;
    assert!(!err && v["requests"].as_array().unwrap().len() == 3, "{v}");
    let (err, v) = mcp(&app, AGENT, "revoke_access_grant", json!({"id": gid})).await;
    assert!(!err, "{v}");
}

// ---- M3: the introduction budget is spent after a proven fetch ---------------------------------------------

#[test]
fn m3_failed_introductions_do_not_use_up_the_daily_budget() {
    let ctx = AccessCtx::new();
    let now = 1_800_000_000;
    for _ in 0..50 {
        ctx.begin_intro(2, now).unwrap();
        ctx.end_intro(false, now);
    }
    // Fetches in flight count (a burst cannot overshoot).
    ctx.begin_intro(2, now).unwrap();
    ctx.begin_intro(2, now).unwrap();
    assert_eq!(ctx.begin_intro(2, now).unwrap_err().kind, vault::error::Kind::RateLimited);
    ctx.end_intro(true, now);
    ctx.end_intro(true, now);
    // Two proven ones spent the day; it frees up after 24 hours.
    assert!(ctx.begin_intro(2, now + 10).is_err());
    ctx.begin_intro(2, now + DAY + 1).unwrap();
}

// ---- M4: introduced slots are freed -----------------------------------------------------------------------------

#[test]
fn m4_stale_introduced_peers_are_pruned_but_not_the_ones_in_use() {
    let d = tmp("m4");
    let t0 = 1_800_000_000;
    peer_registry(&d, &["old-free.example", "old-pending.example", "old-grant.example", "fresh.example", "old-seen.example"], true, t0);
    let mut reg = Registry::load(&d).unwrap();
    reg.peers.iter_mut().find(|p| p.name == "old-seen.example").unwrap().last_seen = Some(t0 + 20 * DAY);
    let store = AccessStore::open(&d).unwrap();
    store.update_outgoing(|b| Ok(b.requests.push(outgoing("ar_01JOUT000001", "alice", "old-pending.example", RequestStatus::Pending, t0)))).unwrap();
    let mut grants = PeerGrants::default();
    grants.add("kid@old-grant.example", "x", Access::Read, "sam", t0, None).unwrap();
    grants.save(&d).unwrap();
    write_aliases(&d, &[("alice", "old-free.example", "m-old"), ("alice", "fresh.example", "m-fresh")]);
    let now = t0 + 40 * DAY;
    // "fresh" was introduced late.
    reg.peers.iter_mut().find(|p| p.name == "fresh.example").unwrap().introduced_at = Some(now - DAY);
    let freed = {
        let _g = store.lock().unwrap();
        access::prune_introduced(&store, &d, &mut reg, now).unwrap()
    };
    assert_eq!(freed, 1);
    let names: Vec<&str> = reg.peers.iter().map(|p| p.name.as_str()).collect();
    assert!(!names.contains(&"old-free.example"), "{names:?}");
    for keep in ["old-pending.example", "old-grant.example", "fresh.example", "old-seen.example"] {
        assert!(names.contains(&keep), "{keep} must stay: {names:?}");
    }
    assert!(reg.peers.iter().all(|p| p.status == PeerStatus::Introduced));
    let al = UserAliases::load(&d).unwrap();
    assert_eq!(al.entries.iter().map(|e| e.peer.as_str()).collect::<Vec<_>>(), vec!["fresh.example"]);
}

// ---- M5: parked requests expire ------------------------------------------------------------------------------------

#[test]
fn m5_parked_requests_expire_and_stop_counting() {
    let d = tmp("m5");
    let t0 = 1_800_000_000;
    let store = AccessStore::open(&d).unwrap();
    store
        .update_silent(|b| {
            for i in 0..3 {
                b.requests.push(incoming(&format!("ar_01JPARKED{i:03}"), "ghost", &format!("kid{i}@s1.example"), "s1.example", &["x"], RequestStatus::Pending, t0));
            }
            Ok(())
        })
        .unwrap();
    let cfg = Config::parse("").unwrap();
    let rep = access::sweep(&d, &cfg, t0 + 15 * DAY).unwrap();
    assert!(rep.expired_incoming.is_empty(), "parked ones are not reported as delivered");
    let s = store.load_silent().unwrap();
    assert_eq!(s.pending_count(), 0, "no pending parked rows after expiry");
    assert!(s.requests.iter().all(|r| r.status == RequestStatus::Expired));
    // and they are dropped with the other decided records after 90 days
    access::sweep(&d, &cfg, t0 + 15 * DAY + 91 * DAY).unwrap();
    assert!(store.load_silent().unwrap().requests.is_empty());
}

// ---- M6: pushes run in parallel with a per-job and a per-host limit -----------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn m6_stalled_hosts_do_not_hold_up_the_round() {
    let d = tmp("m6");
    fs::write(d.join("vault.toml"), "[peer]\nhost = \"s2.example\"\nallow_http_loopback = true\n").unwrap();
    // Two hosts that accept connections and never answer.
    let mut hosts = Vec::new();
    for _ in 0..2 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        hosts.push(l.local_addr().unwrap().to_string());
        tokio::spawn(async move {
            let mut keep = Vec::new();
            loop {
                if let Ok((s, _)) = l.accept().await {
                    keep.push(s);
                }
            }
        });
    }
    let now = util::now_secs();
    for (hi, h) in hosts.iter().enumerate() {
        for i in 0..6 {
            answer::enqueue_push(
                &d,
                PushJob { request_id: format!("ar_01JSTALL{hi}{i:03}"), to_server: h.clone(), status: "denied".into(), grants: vec![], message: String::new(), answered_at: now, tries: 0, next_at: now },
            )
            .unwrap();
        }
    }
    let started = Instant::now();
    answer::tick_once(&d, &[], now).await;
    let took = started.elapsed();
    // Serial delivery of 12 jobs at 5 s each would take a minute; the round is bounded by one
    // job timeout (plus slack).
    assert!(took < Duration::from_secs(14), "round took {took:?}");
    let jobs = answer::queued_pushes(&d).unwrap();
    assert_eq!(jobs.len(), 12, "failed jobs stay queued for a retry");
    for h in &hosts {
        let tried = jobs.iter().filter(|j| &j.to_server == h && j.tries == 1).count();
        let untouched = jobs.iter().filter(|j| &j.to_server == h && j.tries == 0).count();
        assert_eq!((tried, untouched), (answer::PUSH_PER_HOST_PER_ROUND, 6 - answer::PUSH_PER_HOST_PER_ROUND), "per-host cap for {h}");
    }
}

// ---- M7: a new invite revokes the older open ones ---------------------------------------------------------------------

#[test]
fn m7_a_new_invite_revokes_the_older_open_ones() {
    let mut cfg = Config::default();
    let mut nu = vault::users_admin::NewUser::new("nick");
    nu.home_folder = false;
    vault::users_admin::create_user(&mut cfg, &nu, &vault::users_admin::CreateCtx { actor: None, now: 1_800_000_000, reserved_names: vec![], confirm_root: false }).unwrap();
    let mut store = InviteStore::default();
    let now = 1_800_000_000;
    let first = invites::create(&mut store, &cfg, "nick", InviteKind::SetPassword, Some("sam"), None, now).unwrap();
    let second = invites::create(&mut store, &cfg, "nick", InviteKind::SetPassword, Some("sam"), None, now + 5).unwrap();
    let state = |id: &str| store.invites.iter().find(|i| i.id == id).unwrap().state(now + 6);
    assert_eq!(state(&first.id), InviteState::Revoked);
    assert_eq!(state(&second.id), InviteState::Open);
    // the old link no longer redeems
    assert!(invites::redeem(&mut store, &mut cfg, &first.token, "a-long-enough-password", now + 6).is_err());
    assert!(invites::redeem(&mut store, &mut cfg, &second.token, "a-long-enough-password", now + 7).is_ok());
}

// ---- L1, L5, L7 ----------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn l1_a_newline_in_a_bulk_display_name_or_role_is_refused() {
    let d = tmp("l1");
    fs::write(d.join("vault.toml"), admin_cfg()).unwrap();
    let app = vault::http::app(&d).unwrap();
    let (st, v) = adm(&app, "POST", "/v1/admin/users/bulk", json!({ "users": [{ "name": "newbie", "display_name": "Bob\nevil role=admin" }] })).await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = adm(&app, "POST", "/v1/admin/users/bulk", json!({ "users": [{ "name": "newbie", "role": "user\nevil" }] })).await;
    assert_eq!(st, 400, "{v}");
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    assert!(cfg.user("evil").is_none() && cfg.user("newbie").is_none());
}

#[test]
fn l7_6to4_ipv4_compatible_and_teredo_addresses_are_judged_by_the_address_inside() {
    use vault::peer::client::ip_allowed;
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    // 2002:7f00:0001:: is 6to4 for 127.0.0.1; 2002:0a00:0001:: for 10.0.0.1
    for bad in ["2002:7f00:1::1", "2002:a00:1::1", "2002:c0a8:101::1", "::10.0.0.1", "::192.0.2.1", "2001:0:4136:e378:8000:63bf:3fff:fdd2"] {
        assert!(!ip_allowed(ip(bad), false), "{bad}");
    }
    assert!(ip_allowed(ip("2002:0808:0808::1"), false), "6to4 of a public address stays allowed");
    assert!(ip_allowed(ip("2606:4700:4700::1111"), false));
}

// ---- the target-side "I verified this key" step ------------------------------------------------------------------

fn view_fixture(name: &str) -> (PathBuf, Router) {
    let dir = web_setup(name);
    let h = vault::auth::hash_password(PW).unwrap();
    let p = dir.join("vault.toml");
    let t = fs::read_to_string(&p).unwrap();
    fs::write(
        &p,
        format!(
            "{t}\n[[users]]\nname = \"sam\"\npassword_hash = \"{h}\"\n[[users.grants]]\nfolder = \"projects\"\naccess = \"readwrite\"\ndelegate = true\n\n[peer]\nhost = \"vault.test\"\n"
        ),
    )
    .unwrap();
    let now = util::now_secs();
    peer_registry(&dir, &["s1.example"], true, now);
    let mut r = incoming("ar_01JVERIFY001", "sam", "kid@s1.example", "s1.example", &["projects/x"], RequestStatus::Pending, now);
    r.intro = true;
    AccessStore::open(&dir).unwrap().update_incoming(|b| b.insert(r, &AccessConfig::default(), now)).unwrap();
    let app = vault::http::app(&dir).unwrap();
    (dir, app)
}

fn hs(session: &str, ip: &str) -> Vec<(&'static str, String)> {
    vec![
        ("content-type", "application/x-www-form-urlencoded".to_string()),
        ("cookie", format!("vault_csrf={CSRF}; {session}")),
        ("x-forwarded-for", ip.to_string()),
        ("host", "vault.test".to_string()),
    ]
}

#[tokio::test]
async fn target_can_verify_the_key_of_an_introduced_requester() {
    let (dir, app) = view_fixture("confirm_in");
    let sam = login(&app, "sam", PW, "10.80.0.1").await;
    let page = send(&app, "GET", "/access/ar_01JVERIFY001", &hs(&sam, "10.80.0.1"), "").await;
    assert!(page.body.contains("/access/ar_01JVERIFY001/confirm-key"), "unverified: the page offers the step");
    assert!(page.body.contains("not confirmed by you"));
    let list = send(&app, "GET", "/access", &hs(&sam, "10.80.0.1"), "").await;
    assert!(list.body.contains("key not verified"), "{}", list.body);
    let fp = Registry::load(&dir).unwrap().peer("s1.example").unwrap().fingerprint.clone();

    // wrong fingerprint: refused, nothing changes
    let r = send(&app, "POST", "/access/ar_01JVERIFY001/confirm-key", &hs(&sam, "10.80.0.1"), &format!("csrf={CSRF}&fingerprint=0000")).await;
    assert!(r.status.as_u16() == 403, "{} {}", r.status, r.body);
    assert!(!Registry::load(&dir).unwrap().peer("s1.example").unwrap().key_confirmed_by_user);
    // no CSRF token: refused
    let r = send(&app, "POST", "/access/ar_01JVERIFY001/confirm-key", &hs(&sam, "10.80.0.1"), &format!("fingerprint={fp}")).await;
    assert_eq!(r.status.as_u16(), 403);
    assert!(!Registry::load(&dir).unwrap().peer("s1.example").unwrap().key_confirmed_by_user);
    // another user cannot confirm it (404, same as no such request)
    let bob = login(&app, "bob", PW, "10.80.0.2").await;
    let r = send(&app, "POST", "/access/ar_01JVERIFY001/confirm-key", &hs(&bob, "10.80.0.2"), &format!("csrf={CSRF}&fingerprint={fp}")).await;
    assert_eq!(r.status.as_u16(), 404);
    assert!(!Registry::load(&dir).unwrap().peer("s1.example").unwrap().key_confirmed_by_user);

    // right fingerprint (grouped, upper case): verified
    let grouped = vault::peer::identity::group4(&fp).to_uppercase().replace(' ', "+");
    let r = send(&app, "POST", "/access/ar_01JVERIFY001/confirm-key", &hs(&sam, "10.80.0.1"), &format!("csrf={CSRF}&fingerprint={grouped}")).await;
    assert_eq!(r.status.as_u16(), 303, "{}", r.body);
    assert!(Registry::load(&dir).unwrap().peer("s1.example").unwrap().key_confirmed_by_user);
    let page = send(&app, "GET", "/access/ar_01JVERIFY001", &hs(&sam, "10.80.0.1"), "").await;
    assert!(!page.body.contains("/confirm-key"), "the step is gone once verified");
    assert!(page.body.contains("you confirmed its key"), "{}", page.body);
    let list = send(&app, "GET", "/access", &hs(&sam, "10.80.0.1"), "").await;
    assert!(list.body.contains("key verified"), "{}", list.body);
    // the peer is still only `introduced`: verifying a key grants nothing
    assert_eq!(Registry::load(&dir).unwrap().peer("s1.example").unwrap().status, PeerStatus::Introduced);
}
