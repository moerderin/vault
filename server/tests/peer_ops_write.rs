//! F7b: owner-side write operations `write, edit, append, move, delete`.
//!
//! The owner is a real router served on 127.0.0.1:0 (loopback http, `allow_http_loopback`). The
//! grantee is a `PeerClient` with its own key, as the grantee's server would use it. Temp dirs
//! only, no outward network.

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use vault::{
    config::Access,
    error::{Kind, VaultError},
    peer::{client::PeerClient, identity::Identity, ops::PeerGrants, registry::Registry, sig},
    util,
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const PEER: &str = "bob.example";
const BRO: &str = "bob@bob.example";
const AMY: &str = "amy@bob.example";

struct Owner {
    dir: PathBuf,
    /// `127.0.0.1:<port>`
    host: String,
    url: String,
    app: Router,
    client: PeerClient,
}

fn grantee_identity() -> Identity {
    Identity::from_seed([42; 32])
}

fn sha(bytes: &[u8]) -> String {
    format!("sha256:{}", Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>())
}

async fn owner(label: &str) -> Owner {
    let dir = std::env::temp_dir().join(format!("vault-ops-write-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    let notes = dir.join("notes");
    for (p, text) in [
        ("projects/demo/a.md", "# A\nthe needle is here\nsecond line\n"),
        ("projects/demo/sub/b.md", "# B\nanother needle\n"),
        ("projects/other/c.md", "# C\nneedle in a folder nobody granted\n"),
        ("private/secret.md", "# Secret\nneedle in private\n"),
    ] {
        fs::create_dir_all(notes.join(p).parent().unwrap()).unwrap();
        fs::write(notes.join(p), text).unwrap();
    }
    fs::write(dir.join("vault.toml"), "[peer]\nallow_http_loopback = true\n").unwrap();
    // The grantee's server is a known, active peer.
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(PEER, &grantee_identity().public_b64(), None, &[], now - 100).unwrap();
    reg.approve(PEER, "test", now - 90).unwrap();
    reg.save(&dir).unwrap();
    let app = vault::http::app(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let serve = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, serve.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let client = PeerClient::new(grantee_identity(), PEER, true).with_timeouts(Duration::from_secs(5), Duration::from_secs(8));
    Owner { dir, url: format!("http://{host}"), host, app, client }
}

impl Owner {
    fn grant(&self, who: &str, folder: &str, access: Access) -> String {
        let mut t = PeerGrants::load(&self.dir).unwrap();
        let id = t.add(who, folder, access, "root", util::now_secs(), None).unwrap().id.clone();
        t.save(&self.dir).unwrap();
        id
    }

    async fn call(&self, who: &str, op: &str, body: Value) -> Result<Value, VaultError> {
        self.client.call_url(&self.url, op, who, &body).await
    }

    /// A hand-signed request (acting user, nonce and key chosen by the test), for the cases the
    /// client refuses to build. Returns (status, body).
    async fn raw(&self, op: &str, acting: &str, nonce: &str, body: &Value) -> (u16, Value) {
        let path = format!("/v1/peer/op/{op}");
        let raw = body.to_string();
        let h = sig::sign_vault_request(grantee_identity().signing_key(), PEER, "POST", &self.host, &path, None, raw.as_bytes(), Some(acting), util::now_secs(), nonce).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(&path)
            .header("host", &self.host)
            .header("content-type", "application/json")
            .header("content-digest", h.content_digest)
            .header(sig::ACTING_USER, acting)
            .header("signature-input", h.signed.signature_input)
            .header("signature", h.signed.signature)
            .body(Body::from(raw))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}


fn read_disk(o: &Owner, rel: &str) -> String {
    fs::read_to_string(o.dir.join("notes").join(rel)).unwrap()
}

fn exists(o: &Owner, rel: &str) -> bool {
    o.dir.join("notes").join(rel).exists()
}

fn detail<'a>(e: &'a VaultError, k: &str) -> Option<&'a Value> {
    e.details.as_ref().and_then(|d| d.get(k))
}

#[tokio::test(flavor = "multi_thread")]
async fn write_absent_creates_and_stamps_the_acting_user_as_author() {
    let o = owner("create").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    // A forged author in the body is ignored.
    let v = o
        .call(BRO, "write", json!({"path": "projects/demo/new.md", "content": "hello\n", "if_checksum": "absent", "author": "evil@elsewhere.example"}))
        .await
        .unwrap();
    assert_eq!(v["author"], BRO);
    assert_eq!(v["path"], "projects/demo/new.md");
    assert_eq!(v["checksum"], sha(b"hello\n"));
    assert_eq!(v["created"], true);
    assert!(v["mtime"].as_str().unwrap().ends_with('Z'));
    assert_eq!(read_disk(&o, "projects/demo/new.md"), "hello\n");
    // Reading it back through the read op gives the same checksum.
    let r = o.call(BRO, "read", json!({"path": "projects/demo/new.md"})).await.unwrap();
    assert_eq!(r["checksum"], v["checksum"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn write_conditions_absent_checksum_and_unconditional() {
    let o = owner("cond").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let p = "projects/demo/a.md";
    let original = read_disk(&o, p);
    // `absent` on an existing note conflicts and reports the current checksum.
    let e = o.call(BRO, "write", json!({"path": p, "content": "x", "if_checksum": "absent"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(detail(&e, "current_checksum").unwrap(), &json!(sha(original.as_bytes())));
    assert_eq!(read_disk(&o, p), original);
    // A stale checksum conflicts, with the real one in `current_checksum`.
    let stale = sha(b"something else");
    let e = o.call(BRO, "write", json!({"path": p, "content": "x", "if_checksum": stale})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(detail(&e, "current_checksum").unwrap(), &json!(sha(original.as_bytes())));
    assert_eq!(read_disk(&o, p), original);
    // The right checksum overwrites.
    let v = o.call(BRO, "write", json!({"path": p, "content": "v2\n", "if_checksum": sha(original.as_bytes())})).await.unwrap();
    assert_eq!(v["created"], false);
    assert_eq!(v["checksum"], sha(b"v2\n"));
    assert_eq!(read_disk(&o, p), "v2\n");
    // A checksum for a note that does not exist is a conflict with a null current checksum.
    let e = o.call(BRO, "write", json!({"path": "projects/demo/none.md", "content": "x", "if_checksum": stale})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert!(detail(&e, "current_checksum").unwrap().is_null());
    // Malformed conditions are refused with the valid forms.
    let e = o.call(BRO, "write", json!({"path": p, "content": "x", "if_checksum": "abc123"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert!(detail(&e, "valid").is_some());
    // No condition: refused by default ...
    let e = o.call(BRO, "write", json!({"path": p, "content": "forced"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert_eq!(detail(&e, "reason").unwrap(), "if_checksum_required");
    assert_eq!(read_disk(&o, p), "v2\n");
    // ... and allowed once the owner's admin allows it.
    let mut t = PeerGrants::load(&o.dir).unwrap();
    t.unconditional_write = vault::peer::ops::UnconditionalWrite::parse("allow").unwrap();
    t.save(&o.dir).unwrap();
    o.call(BRO, "write", json!({"path": p, "content": "forced"})).await.unwrap();
    assert_eq!(read_disk(&o, p), "forced");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_idempotency_key_writes_once() {
    let o = owner("idem").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let p = "projects/demo/log.md";
    let key = "key-1111-2222-3333-4444-555555555555";
    let body = json!({"path": p, "content": "line\n", "create": true, "idempotency_key": key});
    let first = o.call(BRO, "append", body.clone()).await.unwrap();
    let second = o.call(BRO, "append", body.clone()).await.unwrap();
    assert_eq!(first, second, "the stored result is returned");
    assert_eq!(read_disk(&o, p), "line\n", "appended once, not twice");
    // Not even when the note was changed in between: the stored answer comes back, nothing runs.
    fs::write(o.dir.join("notes").join(p), "changed\n").unwrap();
    let third = o.call(BRO, "append", body.clone()).await.unwrap();
    assert_eq!(third, first);
    assert_eq!(read_disk(&o, p), "changed\n");
    // A different key is a different request.
    let mut other = body.clone();
    other["idempotency_key"] = json!("another-key-0001");
    o.call(BRO, "append", other).await.unwrap();
    assert_eq!(read_disk(&o, p), "changed\nline\n");
    // The same key for a different request is refused, not silently answered.
    let mut diff = body.clone();
    diff["content"] = json!("different\n");
    let e = o.call(BRO, "append", diff).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(detail(&e, "reason").unwrap(), "idempotency_key_reuse");
    // Another acting user with the same key is independent.
    o.grant(AMY, "projects/demo", Access::ReadWrite);
    o.call(AMY, "append", body.clone()).await.unwrap();
    assert_eq!(read_disk(&o, p), "changed\nline\nline\n");
    // A failed request stores nothing: the retry runs again.
    let bad = json!({"path": "projects/demo/ghost.md", "content": "x", "idempotency_key": "ghost-key-0001"});
    assert_eq!(o.call(BRO, "append", bad.clone()).await.unwrap_err().kind, Kind::NotFound);
    let mut ok = bad.clone();
    ok["create"] = json!(true);
    // (a different body is a different request, so this creates the note)
    o.call(BRO, "append", ok).await.unwrap();
    assert_eq!(read_disk(&o, "projects/demo/ghost.md"), "x");
    // Malformed keys are refused.
    let e = o.call(BRO, "append", json!({"path": p, "content": "x", "idempotency_key": "short"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
}

#[tokio::test(flavor = "multi_thread")]
async fn idempotency_keys_are_kept_24_hours_and_the_file_holds_no_note_text() {
    let o = owner("idem-ttl").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let p = "projects/demo/ttl.md";
    let body = json!({"path": p, "content": "SECRET-BODY-TEXT\n", "create": true, "idempotency_key": "ttl-key-0001"});
    o.call(BRO, "append", body.clone()).await.unwrap();
    let file = o.dir.join("peer-idempotency.json");
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains("SECRET-BODY-TEXT"), "{text}");
    let mut t: Value = serde_json::from_str(&text).unwrap();
    let entry = t["entries"].as_object_mut().unwrap().values_mut().next().unwrap();
    let expires = entry["expires"].as_u64().unwrap();
    let now = util::now_secs();
    assert!(expires >= now + 24 * 3600 - 5 && expires <= now + 24 * 3600 + 5, "{expires} vs {now}");
    // Once past the 24 hours the key is forgotten and the append runs again.
    entry["expires"] = json!(now - 1);
    fs::write(&file, t.to_string()).unwrap();
    o.call(BRO, "append", body).await.unwrap();
    assert_eq!(read_disk(&o, p), "SECRET-BODY-TEXT\nSECRET-BODY-TEXT\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_grant_gives_forbidden_requiring_readwrite_for_every_write_op() {
    let o = owner("readonly").await;
    o.grant(BRO, "projects/demo", Access::Read);
    let p = "projects/demo/a.md";
    let before = read_disk(&o, p);
    let sum = sha(before.as_bytes());
    let calls = [
        ("write", json!({"path": p, "content": "x", "if_checksum": sum})),
        ("write", json!({"path": "projects/demo/new.md", "content": "x", "if_checksum": "absent"})),
        ("edit", json!({"path": p, "checksum": sum, "old_text": "second", "new_text": "2nd"})),
        ("append", json!({"path": p, "content": "x"})),
        ("move", json!({"from": p, "to": "projects/demo/b2.md"})),
        ("delete", json!({"path": p})),
    ];
    for (op, body) in calls {
        let e = o.call(BRO, op, body).await.unwrap_err();
        assert_eq!(e.kind, Kind::Forbidden, "{op}: {e:?}");
        assert_eq!(detail(&e, "required").unwrap(), "readwrite", "{op}");
    }
    assert_eq!(read_disk(&o, p), before);
    assert!(!exists(&o, "projects/demo/new.md"));
    assert!(!exists(&o, "projects/demo/b2.md"));
    // Reads still work.
    assert!(o.call(BRO, "read", json!({"path": p})).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_outside_every_grant_are_not_found_and_change_nothing() {
    let o = owner("outside").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let secret = read_disk(&o, "private/secret.md");
    let calls = [
        ("write", json!({"path": "private/secret.md", "content": "x", "if_checksum": sha(secret.as_bytes())})),
        ("write", json!({"path": "private/new.md", "content": "x", "if_checksum": "absent"})),
        ("edit", json!({"path": "private/secret.md", "checksum": sha(secret.as_bytes()), "old_text": "needle", "new_text": "x"})),
        ("append", json!({"path": "private/secret.md", "content": "x"})),
        ("delete", json!({"path": "private/secret.md"})),
        ("move", json!({"from": "private/secret.md", "to": "projects/demo/s.md"})),
    ];
    for (op, body) in calls {
        let e = o.call(BRO, op, body).await.unwrap_err();
        assert_eq!(e.kind, Kind::NotFound, "{op}: {e:?}");
    }
    assert_eq!(read_disk(&o, "private/secret.md"), secret);
    assert!(!exists(&o, "private/new.md"));
    assert!(!exists(&o, "projects/demo/s.md"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_most_specific_grant_decides_write_access() {
    let o = owner("specific").await;
    o.grant(BRO, "projects", Access::ReadWrite);
    o.grant(BRO, "projects/demo", Access::Read);
    // Inside the narrower read grant: forbidden, although the broader grant would allow it.
    let e = o.call(BRO, "append", json!({"path": "projects/demo/a.md", "content": "x"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    // Beside it the broad grant applies.
    o.call(BRO, "append", json!({"path": "projects/other/c.md", "content": "more\n"})).await.unwrap();
    assert!(read_disk(&o, "projects/other/c.md").ends_with("more\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_grant_stops_writes_on_the_next_call() {
    let o = owner("revoke").await;
    let id = o.grant(BRO, "projects/demo", Access::ReadWrite);
    o.call(BRO, "append", json!({"path": "projects/demo/a.md", "content": "one\n"})).await.unwrap();
    let mut t = PeerGrants::load(&o.dir).unwrap();
    t.revoke(&id, util::now_secs()).unwrap();
    t.save(&o.dir).unwrap();
    let e = o.call(BRO, "append", json!({"path": "projects/demo/a.md", "content": "two\n"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    assert!(!read_disk(&o, "projects/demo/a.md").contains("two"));
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_replaces_once_all_or_reports_why_not() {
    let o = owner("edit").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let p = "projects/demo/e.md";
    fs::write(o.dir.join("notes").join(p), "alpha beta\nbeta gamma\n").unwrap();
    let sum = sha(b"alpha beta\nbeta gamma\n");
    // Ambiguous without replace_all.
    let e = o.call(BRO, "edit", json!({"path": p, "checksum": sum, "old_text": "beta", "new_text": "B"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
    assert_eq!(detail(&e, "reason").unwrap(), "old_text_ambiguous");
    // Missing text.
    let e = o.call(BRO, "edit", json!({"path": p, "checksum": sum, "old_text": "zzz", "new_text": "B"})).await.unwrap_err();
    assert_eq!(detail(&e, "reason").unwrap(), "old_text_not_found");
    // A stale checksum conflicts and names the real one.
    let e = o.call(BRO, "edit", json!({"path": p, "checksum": sha(b"old"), "old_text": "alpha", "new_text": "A"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(detail(&e, "current_checksum").unwrap(), &json!(sum));
    assert_eq!(read_disk(&o, p), "alpha beta\nbeta gamma\n");
    // A unique match edits and returns the new checksum.
    let v = o.call(BRO, "edit", json!({"path": p, "checksum": sum, "old_text": "alpha", "new_text": "A"})).await.unwrap();
    assert_eq!(read_disk(&o, p), "A beta\nbeta gamma\n");
    assert_eq!(v["checksum"], sha(b"A beta\nbeta gamma\n"));
    assert_eq!(v["author"], BRO);
    // replace_all.
    let v2 = o.call(BRO, "edit", json!({"path": p, "checksum": v["checksum"], "old_text": "beta", "new_text": "B", "replace_all": true})).await.unwrap();
    assert_eq!(read_disk(&o, p), "A B\nB gamma\n");
    assert_eq!(v2["checksum"], sha(b"A B\nB gamma\n"));
    // Missing note is not_found.
    let e = o.call(BRO, "edit", json!({"path": "projects/demo/no.md", "checksum": sum, "old_text": "a", "new_text": "b"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
async fn append_needs_create_for_a_missing_note() {
    let o = owner("append").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let e = o.call(BRO, "append", json!({"path": "projects/demo/n.md", "content": "x"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    assert!(!exists(&o, "projects/demo/n.md"));
    let v = o.call(BRO, "append", json!({"path": "projects/demo/n.md", "content": "x\n", "create": true})).await.unwrap();
    assert_eq!(v["created"], true);
    let v = o.call(BRO, "append", json!({"path": "projects/demo/n.md", "content": "y\n"})).await.unwrap();
    assert_eq!(v["created"], false);
    assert_eq!(v["checksum"], sha(b"x\ny\n"));
    assert_eq!(read_disk(&o, "projects/demo/n.md"), "x\ny\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn move_stays_inside_the_grants() {
    let o = owner("move").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    o.grant(BRO, "projects/other", Access::Read);
    let a = read_disk(&o, "projects/demo/a.md");
    // Across the boundary into an ungranted folder: refused, source untouched.
    let e = o.call(BRO, "move", json!({"from": "projects/demo/a.md", "to": "private/a.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound);
    assert!(!exists(&o, "private/a.md"));
    assert_eq!(read_disk(&o, "projects/demo/a.md"), a);
    // Into a read-only grant: forbidden, readwrite required.
    let e = o.call(BRO, "move", json!({"from": "projects/demo/a.md", "to": "projects/other/a.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    assert_eq!(detail(&e, "required").unwrap(), "readwrite");
    assert!(!exists(&o, "projects/other/a.md"));
    // Out of a read-only grant: forbidden.
    let e = o.call(BRO, "move", json!({"from": "projects/other/c.md", "to": "projects/demo/c.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Forbidden);
    // A stale if_checksum conflicts.
    let e = o.call(BRO, "move", json!({"from": "projects/demo/a.md", "to": "projects/demo/moved.md", "if_checksum": sha(b"stale")})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert_eq!(detail(&e, "current_checksum").unwrap(), &json!(sha(a.as_bytes())));
    // An existing destination is a conflict and nothing is lost.
    let e = o.call(BRO, "move", json!({"from": "projects/demo/a.md", "to": "projects/demo/sub/b.md"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert!(exists(&o, "projects/demo/sub/b.md"));
    // Inside the grant it works and returns the checksum.
    let v = o.call(BRO, "move", json!({"from": "projects/demo/a.md", "to": "projects/demo/deep/moved", "if_checksum": sha(a.as_bytes())})).await.unwrap();
    assert_eq!(v["from"], "projects/demo/a.md");
    assert_eq!(v["to"], "projects/demo/deep/moved.md");
    assert_eq!(v["checksum"], sha(a.as_bytes()));
    assert!(!exists(&o, "projects/demo/a.md"));
    assert_eq!(read_disk(&o, "projects/demo/deep/moved.md"), a);
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_moves_the_note_to_the_trash() {
    let o = owner("delete").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let p = "projects/demo/a.md";
    let before = read_disk(&o, p);
    // A stale checksum does not delete.
    let e = o.call(BRO, "delete", json!({"path": p, "if_checksum": sha(b"stale")})).await.unwrap_err();
    assert_eq!(e.kind, Kind::Conflict);
    assert!(exists(&o, p));
    let v = o.call(BRO, "delete", json!({"path": p, "if_checksum": sha(before.as_bytes())})).await.unwrap();
    assert_eq!(v["deleted"], true);
    assert_eq!(v["path"], p);
    assert!(!exists(&o, p));
    let trashed = v["trashed_to"].as_str().unwrap();
    assert!(trashed.starts_with(".trash/") && trashed.ends_with("-a.md"), "{trashed}");
    // The trash file exists, outside the notes tree, with the original bytes.
    assert_eq!(fs::read_to_string(o.dir.join(trashed)).unwrap(), before);
    // The note is gone for readers; deleting again is not_found.
    assert_eq!(o.call(BRO, "read", json!({"path": p})).await.unwrap_err().kind, Kind::NotFound);
    assert_eq!(o.call(BRO, "delete", json!({"path": p})).await.unwrap_err().kind, Kind::NotFound);
    // Deleting a second note of the same name reports its own trash file.
    fs::write(o.dir.join("notes/projects/demo/sub/a.md"), "other a").unwrap();
    let v2 = o.call(BRO, "delete", json!({"path": "projects/demo/sub/a.md"})).await.unwrap();
    assert_eq!(fs::read_to_string(o.dir.join(v2["trashed_to"].as_str().unwrap())).unwrap(), "other a");
}

#[tokio::test(flavor = "multi_thread")]
async fn oversize_and_bad_input_are_refused() {
    let o = owner("limits").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let big = "x".repeat(2 * 1024 * 1024 + 1);
    let e = o.call(BRO, "write", json!({"path": "projects/demo/big.md", "content": big, "if_checksum": "absent"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::TooLarge);
    assert!(!exists(&o, "projects/demo/big.md"));
    // Missing and mistyped fields.
    assert_eq!(o.call(BRO, "write", json!({"path": "projects/demo/z.md", "if_checksum": "absent"})).await.unwrap_err().kind, Kind::BadRequest);
    assert_eq!(o.call(BRO, "append", json!({"path": "projects/demo/a.md", "content": 5})).await.unwrap_err().kind, Kind::BadRequest);
    assert_eq!(o.call(BRO, "append", json!({"path": "projects/demo/a.md", "content": "x", "create": "yes"})).await.unwrap_err().kind, Kind::BadRequest);
    // Hidden names and dot-dot are refused by the shared normalizer.
    assert_eq!(o.call(BRO, "write", json!({"path": "projects/demo/.hidden.md", "content": "x", "if_checksum": "absent"})).await.unwrap_err().kind, Kind::BadRequest);
    assert_eq!(o.call(BRO, "delete", json!({"path": "projects/demo/../../private/secret"})).await.unwrap_err().kind, Kind::BadRequest);
    assert!(exists(&o, "private/secret.md"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_symlink_cannot_be_written_through_out_of_the_grant() {
    let o = owner("symlink").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let secret = read_disk(&o, "private/secret.md");
    std::os::unix::fs::symlink(o.dir.join("notes/private/secret.md"), o.dir.join("notes/projects/demo/link.md")).unwrap();
    let e = o.call(BRO, "append", json!({"path": "projects/demo/link.md", "content": "pwned"})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound, "{e:?}");
    let e = o.call(BRO, "write", json!({"path": "projects/demo/link.md", "content": "pwned", "if_checksum": sha(secret.as_bytes())})).await.unwrap_err();
    assert_eq!(e.kind, Kind::NotFound, "{e:?}");
    assert_eq!(read_disk(&o, "private/secret.md"), secret);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_acting_user_cannot_write() {
    let o = owner("foreign").await;
    o.grant(BRO, "projects/demo", Access::ReadWrite);
    let (s, v) = o.raw("append", "bob@elsewhere.example", "w-foreign", &json!({"path": "projects/demo/a.md", "content": "x"})).await;
    assert_eq!(s, 403, "{v}");
    assert!(!read_disk(&o, "projects/demo/a.md").ends_with('x'));
}
