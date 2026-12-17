//! F14: two-instance federation test. Two real routers served on 127.0.0.1:0 (A = the grantee
//! with the human and agent, B = the owner of the notes), paired through the admin endpoints,
//! then driven end to end: grants by CLI, remote read/write, search fan-out, kill and restart of
//! B, replay, rotation (injected clock), revoke, cross-server wikilinks and share links.
//! Temp dirs only, no outward network, no real-clock sleeps longer than 1 s.

use std::{
    fs,
    io::Cursor,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use axum::{
    body::Body,
    http::{header, Request},
    Router,
};
use serde_json::{json, Value};
use vault::{
    config::hash_token,
    error::Kind,
    peer::{
        cli::{run_with, Env},
        client::PeerClient,
        identity::Identity,
        mounts,
        ops::PeerGrants,
        registry::{PeerStatus, Registry},
        rotate::OVERLAP_SECS,
        sig::Msg,
        verify::Verifier,
    },
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const ADMIN: &str = "admin-token-for-federation-tests-0123456789";
const T_SAM: &str = "sam-token-for-federation-tests-0123456789";

/// One in-process server: data dir, router, and the handle that stops it.
struct Inst {
    dir: PathBuf,
    host: String,
    app: Router,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-federation-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

fn seed(dir: &PathBuf, rel: &str, text: &str) {
    let f = dir.join("notes").join(rel);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, text).unwrap();
}

impl Inst {
    /// Reserve a port, write the config (host = the reserved address) and start serving.
    async fn start(label: &str, with_sam: bool) -> Inst {
        let dir = tmp(label);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = l.local_addr().unwrap().to_string();
        let mut cfg = format!(
            "[peer]\nallow_http_loopback = true\nhost = \"{host}\"\n\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n",
            hash_token(ADMIN)
        );
        if with_sam {
            cfg.push_str(&format!(
                "\n[[users]]\nname = \"sam\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"sam\"\nuser = \"sam\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n",
                hash_token(T_SAM)
            ));
        }
        fs::write(dir.join("vault.toml"), cfg).unwrap();
        let mut i = Inst { dir, host, app: Router::new(), stop: None, task: None };
        i.serve(l);
        i
    }

    fn serve(&mut self, l: tokio::net::TcpListener) {
        // A fresh router each time: a restarted server has no memory of the old process.
        self.app = vault::http::app(&self.dir).unwrap();
        let app = self.app.clone();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        self.stop = Some(tx);
        self.task = Some(tokio::spawn(async move {
            let _ = axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
        }));
    }

    /// Stop listening and wait until the port is closed.
    async fn kill(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await.expect("server did not stop");
        }
    }

    /// Start again on the same address with the data dir as it is on disk.
    async fn restart(&mut self) {
        let mut last = None;
        for _ in 0..20 {
            match tokio::net::TcpListener::bind(&self.host).await {
                Ok(l) => {
                    self.serve(l);
                    return;
                }
                Err(e) => {
                    last = Some(e);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        panic!("could not rebind {}: {last:?}", self.host);
    }

    async fn admin(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", &self.host)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// Agent/API call as sam.
    async fn api(&self, op: &str, body: Value) -> (u16, Value) {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/{op}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {T_SAM}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn cli(&self, args: &[&str]) -> (i32, String, String) {
        let mut a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        a.extend(["--url".to_string(), format!("http://{}", self.host)]);
        tokio::task::spawn_blocking(move || {
            let env = Env { url: None, token: Some(ADMIN.to_string()) };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&a, &env, &mut Cursor::new(Vec::new()), &mut out, &mut err);
            (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        })
        .await
        .unwrap()
    }

    fn key(&self) -> Identity {
        Identity::load_or_create(&self.dir).unwrap()
    }

    fn registry(&self) -> Registry {
        Registry::load(&self.dir).unwrap()
    }
}

fn code(v: &Value) -> String {
    match &v["error"] {
        Value::String(s) => s.clone(),
        o => o["code"].as_str().unwrap_or("").to_string(),
    }
}

fn reason(v: &Value) -> String {
    v["error"]["details"]["reason"].as_str().unwrap_or("").to_string()
}

fn paths(v: &Value) -> Vec<String> {
    v["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap().to_string()).collect()
}

fn source_row<'a>(v: &'a Value, prefix: &str) -> &'a Value {
    v["sources"].as_array().unwrap().iter().find(|s| s["source"].as_str().unwrap().starts_with(prefix)).unwrap_or_else(|| panic!("no source {prefix} in {v}"))
}

fn link<'a>(v: &'a Value, target: &str) -> &'a Value {
    v["peer_links"].as_array().unwrap_or_else(|| panic!("no peer_links in {v}")).iter().find(|l| l["target"] == target).unwrap_or_else(|| panic!("no {target} in {v}"))
}

fn mount_status(v: &Value, alias: &str) -> String {
    let rows = v["mounts"].as_array().unwrap_or_else(|| panic!("no mounts in {v}"));
    rows.iter().find(|r| r["alias"] == alias).unwrap_or_else(|| panic!("no {alias} in {v}"))["status"].as_str().unwrap_or("").to_string()
}

/// A = grantee (sam's server), B = owner. Paired through the admin endpoints, granted by CLI.
async fn paired() -> (Inst, Inst) {
    let a = Inst::start("a", true).await;
    let b = Inst::start("b", false).await;
    seed(&a.dir, "local/mine.md", "# Mine\nthe needle at home\n[[bob:projects/demo/plan]] [[bob:projects/demo/missing]] [[bob:projects/other/x]]\n");
    seed(&b.dir, "projects/demo/plan.md", "# Plan\nthe needle at bob\n");
    seed(&b.dir, "projects/demo/b.md", "# B\nsecond needle\n");
    seed(&b.dir, "projects/other/x.md", "# X\nneedle outside the grant\n");

    // Pairing: A invites, B accepts after checking A's fingerprint, A approves after checking B's.
    let (s, v) = a.admin("POST", "/v1/admin/peers/invites", json!({})).await;
    assert_eq!(s, 200, "{v}");
    let (invite, fp_a) = (v["invite"].as_str().unwrap().to_string(), v["fingerprint"].as_str().unwrap().to_string());
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({ "invite": invite, "fingerprint": fp_a })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "pending");
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Pending);
    assert_eq!(b.registry().peer(&a.host).unwrap().status, PeerStatus::Pending);
    let (s, v) = a.admin("POST", &format!("/v1/admin/peers/{}/approve", b.host), json!({ "fingerprint": b.key().fingerprint_groups(), "alias": "bob" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "active");
    // Both sides are active and pin each other's real key.
    assert_eq!(a.registry().peer(&b.host).unwrap().status, PeerStatus::Active);
    assert_eq!(b.registry().peer(&a.host).unwrap().status, PeerStatus::Active);
    assert_eq!(a.registry().peer(&b.host).unwrap().alias, "bob");
    assert_eq!(b.registry().peer(&a.host).unwrap().public, a.key().public_b64());
    assert_eq!(a.registry().peer(&b.host).unwrap().public, b.key().public_b64());

    // Grant: B's admin gives sam@A readwrite on projects/demo through the CLI.
    let (code, out, err) = b.cli(&["grant", "add", "--peer", &a.host, "--user", "sam", "--folder", "projects/demo", "--access", "readwrite"]).await;
    assert_eq!(code, 0, "{out} / {err}");
    assert!(out.contains(&format!("sam@{}", a.host)), "{out}");
    (a, b)
}

#[tokio::test(flavor = "multi_thread")]
async fn federation_two_instances_pair_share_survive_a_restart_rotate_and_revoke() {
    let (a, mut b) = paired().await;

    // ---- remote read -------------------------------------------------------------------------
    let (s, v) = a.api("read", json!({ "path": "@bob/projects/demo/plan.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["content"].as_str().unwrap().contains("the needle at bob"));
    let sum = v["checksum"].as_str().unwrap().to_string();
    assert!(sum.starts_with("sha256:"));
    // Outside the grant the owner answers not_found, and nothing leaks.
    let (s, v) = a.api("read", json!({ "path": "@bob/projects/other/x.md" })).await;
    assert_eq!(s, 404, "{v}");
    assert!(!v.to_string().contains("outside the grant"));

    // ---- remote write with if_checksum ---------------------------------------------------------
    let (s, v) = a.api("write", json!({ "path": "@bob/projects/demo/plan.md", "content": "# Plan\nrevised needle\n", "checksum": sum })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(fs::read_to_string(b.dir.join("notes/projects/demo/plan.md")).unwrap(), "# Plan\nrevised needle\n");
    // The same (now stale) checksum conflicts and names the current one; the file is unchanged.
    let (s, v) = a.api("write", json!({ "path": "@bob/projects/demo/plan.md", "content": "# Plan\nlost update\n", "checksum": sum })).await;
    assert_eq!(s, 409, "{v}");
    assert_eq!(code(&v), "conflict");
    let cur = v["error"]["details"]["current_checksum"].as_str().unwrap();
    assert!(cur.starts_with("sha256:") && cur != sum, "{v}");
    assert_eq!(fs::read_to_string(b.dir.join("notes/projects/demo/plan.md")).unwrap(), "# Plan\nrevised needle\n");
    // A new note with `absent`, stamped with the acting user.
    let (s, v) = a.api("write", json!({ "path": "@bob/projects/demo/new.md", "content": "hello\n", "checksum": "absent" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["author"], format!("sam@{}", a.host));
    assert_eq!(fs::read_to_string(b.dir.join("notes/projects/demo/new.md")).unwrap(), "hello\n");

    // ---- search fan-out with provenance ------------------------------------------------------------
    let (s, v) = a.api("search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    let p = paths(&v);
    assert!(p.contains(&"local/mine.md".to_string()) && p.contains(&"@bob/projects/demo/plan.md".to_string()) && p.contains(&"@bob/projects/demo/b.md".to_string()), "{p:?}");
    assert!(!p.iter().any(|x| x.contains("other")), "outside the grant: {p:?}");
    assert_eq!(v["partial"], false, "{v}");
    let r = v["results"].as_array().unwrap().iter().find(|r| r["path"] == "@bob/projects/demo/b.md").unwrap();
    assert_eq!(r["source"], format!("bob@{}", b.host));
    assert_eq!((r["server"].as_str(), r["untrusted"].as_bool(), r["remote_path"].as_str()), (Some(b.host.as_str()), Some(true), Some("projects/demo/b.md")));
    let l = v["results"].as_array().unwrap().iter().find(|r| r["path"] == "local/mine.md").unwrap();
    assert_eq!((l["source"].as_str(), l["untrusted"].as_bool()), (Some("local"), Some(false)));

    // ---- share link on a mount returns the owner's URL ---------------------------------------------------
    let (s, v) = a.api("share_create", json!({ "path": "@bob/projects/demo/b.md" })).await;
    assert_eq!(s, 200, "{v}");
    let url = v["url"].as_str().unwrap();
    assert!(url.starts_with(&format!("http://{}/view/projects/demo/b.md?share=shl_", b.host)), "{url}");
    assert!(!url.contains(&a.host));
    assert!(!a.dir.join("shares.toml").exists(), "the grantee keeps no record of the link");

    // ---- kill B: honest unreachable, partial results, wikilinks degrade ----------------------------------
    b.kill().await;
    let (s, v) = a.api("search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["partial"], true, "{v}");
    assert!(paths(&v).contains(&"local/mine.md".to_string()), "local results still come back: {v}");
    let dead = source_row(&v, "bob@");
    assert_eq!((dead["status"].as_str(), dead["cause"].as_str()), (Some("peer_unreachable"), Some("refused")), "{v}");
    let (s, v) = a.api("read", json!({ "path": "local/mine.md" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(link(&v, "bob:projects/demo/plan")["state"], "peer_unreachable");
    let (s, v) = a.api("read", json!({ "path": "@bob/projects/demo/plan.md" })).await;
    assert_eq!(s, 502, "{v}");
    assert_eq!(code(&v), "peer_unreachable");
    let (_, v) = a.api("list", json!({ "folder": "" })).await;
    assert_eq!(mount_status(&v, "bob"), "unreachable");

    // ---- restart B: everything recovers, wikilink states are the four of PROTOCOL 14 -----------------------
    b.restart().await;
    let (s, v) = a.api("search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["partial"], false, "{v}");
    assert!(paths(&v).contains(&"@bob/projects/demo/plan.md".to_string()), "{v}");
    let (_, v) = a.api("read", json!({ "path": "local/mine.md" })).await;
    let ok = link(&v, "bob:projects/demo/plan");
    assert_eq!((ok["state"].as_str(), ok["href"].as_str()), (Some("resolved"), Some("/view/@bob/projects/demo/plan.md")), "{v}");
    let missing = link(&v, "bob:projects/demo/missing");
    let outside = link(&v, "bob:projects/other/x");
    assert_eq!((missing["state"].as_str(), outside["state"].as_str()), (Some("not_found"), Some("not_found")), "{v}");
    assert_eq!(missing["text"], outside["text"], "an ungranted note looks like a missing one");

    // ---- replay of a captured signed request ----------------------------------------------------------------
    let client = PeerClient::new(a.key(), &a.host, true);
    let acting = format!("sam@{}", a.host);
    let base = format!("http://{}", b.host);
    let req = client.build_request(&base, "whoami", &acting, &json!({})).unwrap();
    let headers: Vec<(String, String)> = req.headers.iter().filter(|(k, _)| k != "content-type").cloned().collect();
    let (s1, body1) = client.post_signed(&base, "/v1/peer/op/whoami", &headers, req.body.clone()).await.unwrap();
    assert_eq!(s1, 200, "{}", String::from_utf8_lossy(&body1));
    let (s2, body2) = client.post_signed(&base, "/v1/peer/op/whoami", &headers, req.body.clone()).await.unwrap();
    let v2: Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!((s2, code(&v2).as_str()), (401, "replayed"), "{v2}");

    // ---- key rotation: real rotation by CLI, overlap checked with an injected clock ----------------------------
    let old = a.key();
    let (c, out, err) = a.cli(&["rotate-key"]).await;
    assert_eq!(c, 0, "{out} / {err}");
    let new = a.key();
    assert_ne!(new.public_b64(), old.public_b64());
    // The mount keeps working with the new key (B pinned it).
    let (s, v) = a.api("read", json!({ "path": "@bob/projects/demo/b.md" })).await;
    assert_eq!(s, 200, "{v}");
    let reg_b = b.registry();
    let rec = reg_b.peer(&a.host).unwrap();
    assert_eq!(rec.public, new.public_b64());
    let until = rec.key_history[0].valid_until;
    let t0 = until - OVERLAP_SECS;
    let body = b"{}";
    let signed_at = |k: &Identity, t: u64, n: &str| {
        let h = vault::peer::sig::sign_vault_request(k.signing_key(), &a.host, "POST", &b.host, "/v1/peer/op/whoami", None, body, Some(&acting), t, n).unwrap();
        Msg::new("POST", &b.host, "/v1/peer/op/whoami", None)
            .with_header("content-digest", &h.content_digest)
            .with_header("signature-input", &h.signed.signature_input)
            .with_header("signature", &h.signed.signature)
            .with_header(vault::peer::sig::ACTING_USER, &acting)
    };
    let verifier = Verifier::new(t0 - 1000);
    verifier.verify(&reg_b, &signed_at(&old, until, "o1"), body, until, true).expect("old key still valid in the last second of the overlap");
    verifier.verify(&reg_b, &signed_at(&new, until + 1, "n1"), body, until + 1, true).expect("new key always valid");
    let e = verifier.verify(&reg_b, &signed_at(&old, until + 1, "o2"), body, until + 1, true).unwrap_err();
    assert_eq!(e.kind, Kind::KeyMismatch, "old key refused after the overlap: {e:?}");

    // ---- revoke: B revokes A ----------------------------------------------------------------------------------------
    let forwarded = mounts::forwarded_calls(&a.dir);
    let (c, out, err) = b.cli(&["revoke", &a.host, "--yes"]).await;
    assert_eq!(c, 0, "{out} / {err}");
    assert!(out.contains("The peer was told"), "{out}");
    assert!(PeerGrants::load(&b.dir).unwrap().grants.iter().all(|g| g.revoked_at.is_some()));
    // A was told: it refuses without forwarding; the mount and the wikilink show it.
    let (s, v) = a.api("read", json!({ "path": "@bob/projects/demo/plan.md" })).await;
    assert_eq!((s, reason(&v).as_str()), (403, "peer_revoked"), "{v}");
    assert_eq!(mounts::forwarded_calls(&a.dir), forwarded, "nothing is forwarded to a revoked peer");
    let (_, v) = a.api("list", json!({ "folder": "" })).await;
    assert_eq!(mount_status(&v, "bob"), "revoked");
    let (_, v) = a.api("read", json!({ "path": "local/mine.md" })).await;
    assert_eq!(link(&v, "bob:projects/demo/plan")["state"], "forbidden");
    // Every direct call from A's key is forbidden/peer_revoked on B, including the replay target.
    let c2 = PeerClient::new(a.key(), &a.host, true);
    for op in ["whoami", "grants", "read", "search"] {
        let e = c2.call(&b.host, op, &acting, &json!({ "path": "projects/demo/b.md", "q": "needle" })).await.unwrap_err();
        assert_eq!(e.kind, Kind::Forbidden, "{op}: {e:?}");
        assert_eq!(e.details.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str), Some("peer_revoked"), "{op}");
    }
    // Search shows the revoked peer honestly and still answers locally.
    let (s, v) = a.api("search", json!({ "q": "needle" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["partial"], true);
    let row = source_row(&v, "bob@");
    assert_eq!((row["status"].as_str(), row["cause"].as_str()), (Some("forbidden"), Some("peer_revoked")), "{v}");
    let _ = util::now_secs();
}
