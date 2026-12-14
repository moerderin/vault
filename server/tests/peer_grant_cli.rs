//! D2: `shelf peer grant add|list|rm` writes `peer-grants.toml` through the admin endpoints, and
//! the owner's peer operations (F7a/F7b) see every change on the very next call.
//! Real owner on 127.0.0.1:0; the grantee is a `PeerClient`. Temp dirs only.

use std::{
    fs,
    io::Cursor,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use serde_json::{json, Value};
use shelf::{
    config::hash_token,
    peer::{
        cli::{run_with, Env},
        client::PeerClient,
        identity::Identity,
        ops::PeerGrants,
        registry::Registry,
    },
    util,
};

static N: AtomicU32 = AtomicU32::new(0);
const PEER: &str = "bob.example";
const BRO: &str = "bob@bob.example";
const ADMIN: &str = "admin-token-for-grant-cli-tests-0123";

struct Owner {
    dir: PathBuf,
    url: String,
    client: PeerClient,
}

async fn owner() -> Owner {
    let dir = std::env::temp_dir().join(format!("shelf-grantcli-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes/projects/demo")).unwrap();
    fs::create_dir_all(dir.join("notes/private")).unwrap();
    fs::write(dir.join("notes/projects/demo/a.md"), "# A\nhello\n").unwrap();
    fs::write(dir.join("notes/private/s.md"), "# S\nsecret\n").unwrap();
    fs::write(
        dir.join("shelf.toml"),
        format!("[peer]\nallow_http_loopback = true\n\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n", hash_token(ADMIN)),
    )
    .unwrap();
    let ident = Identity::from_seed([42; 32]);
    let now = util::now_secs();
    let mut reg = Registry::default();
    reg.add_pending(PEER, &ident.public_b64(), None, &[], now - 100).unwrap();
    reg.approve(PEER, "test", now - 90).unwrap();
    reg.save(&dir).unwrap();
    let app = shelf::http::app(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let client = PeerClient::new(ident, PEER, true).with_timeouts(Duration::from_secs(5), Duration::from_secs(8));
    Owner { dir, url: format!("http://{host}"), client }
}

impl Owner {
    async fn cli(&self, args: &[&str]) -> (i32, String, String) {
        let mut a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        a.extend(["--url".to_string(), self.url.clone()]);
        tokio::task::spawn_blocking(move || {
            let env = Env { url: None, token: Some(ADMIN.to_string()) };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&a, &env, &mut Cursor::new(Vec::new()), &mut out, &mut err);
            (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        })
        .await
        .unwrap()
    }

    async fn call(&self, op: &str, body: Value) -> Result<Value, shelf::error::ShelfError> {
        self.client.call_url(&self.url, op, BRO, &body).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cli_grant_lets_the_peer_read_and_rm_revokes_it_on_the_next_call() {
    let o = owner().await;
    // Nothing granted yet: not found, not forbidden.
    let e = o.call("read", json!({"path": "projects/demo/a.md"})).await.unwrap_err();
    assert_eq!(e.code(), "not_found");

    let (code, out, err) = o.cli(&["grant", "add", "--peer", PEER, "--user", "bob", "--folder", "projects/demo/", "--access", "read"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(BRO) && out.contains("projects/demo"), "{out}");
    // The file exists, is private, and holds the normalized folder.
    let path = PeerGrants::path(&o.dir);
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let table = PeerGrants::load(&o.dir).unwrap();
    assert_eq!((table.grants.len(), table.grants[0].folder.as_str(), table.grants[0].created_by.as_str()), (1, "projects/demo", "root"));
    assert!(fs::read_dir(&o.dir).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")), "no temp file left");

    // The grant works at once; outside it stays not_found; a read grant refuses writes.
    let v = o.call("read", json!({"path": "projects/demo/a.md"})).await.unwrap();
    assert!(v["content"].as_str().unwrap().contains("hello"));
    assert_eq!(o.call("read", json!({"path": "private/s.md"})).await.unwrap_err().code(), "not_found");
    let e = o.call("write", json!({"path": "projects/demo/n.md", "content": "x", "if_checksum": "absent"})).await.unwrap_err();
    assert_eq!(e.code(), "forbidden");

    // list shows it; --format json too.
    let (code, out, _) = o.cli(&["grant", "list", "--peer", PEER]).await;
    assert_eq!(code, 0);
    assert!(out.contains(&table.grants[0].id) && out.contains("read"), "{out}");
    let (_, out, _) = o.cli(&["grant", "list", "--format", "json", "--user", "nobody"]).await;
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["grants"].as_array().unwrap().len(), 0);

    // Upgrading: a second grant on the same folder with readwrite; writes work.
    let (code, _, err) = o.cli(&["grant", "add", "--peer", PEER, "--user", "bob", "--folder", "projects/demo", "--access", "readwrite", "--expires-days", "30"]).await;
    assert_eq!(code, 0, "{err}");
    o.call("write", json!({"path": "projects/demo/n.md", "content": "x", "if_checksum": "absent"})).await.unwrap();

    // rm by selector revokes both; the very next call fails, and the rows stay for the record.
    let (code, out, err) = o.cli(&["grant", "rm", "--peer", PEER, "--user", "bob", "--folder", "projects/demo"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("revoked 2"), "{out}");
    let e = o.call("read", json!({"path": "projects/demo/a.md"})).await.unwrap_err();
    assert_eq!(e.code(), "not_found");
    let (_, out, _) = o.cli(&["grant", "list"]).await;
    assert!(out.contains("no grants"), "{out}");
    let (_, out, _) = o.cli(&["grant", "list", "--all"]).await;
    assert!(out.contains("REVOKED"), "{out}");
    // Nothing left to revoke.
    let (code, _, err) = o.cli(&["grant", "rm", "--peer", PEER, "--user", "bob", "--folder", "projects/demo"]).await;
    assert_eq!(code, 1);
    assert!(err.contains("not_found"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rm_by_id_and_input_checks() {
    let o = owner().await;
    let (_, out, _) = o.cli(&["grant", "add", "--peer", PEER, "--user", "bob", "--folder", "projects", "--access", "read"]).await;
    let id = out.split("(id ").nth(1).unwrap().trim().trim_end_matches(')').to_string();
    assert!(o.call("list", json!({"path": "projects/"})).await.is_ok());
    let (code, _, err) = o.cli(&["grant", "rm", "--id", &id]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(o.call("list", json!({"path": "projects/"})).await.unwrap_err().code(), "not_found");

    // Named access options; unknown peer; bad folder; incomplete rm.
    let (code, _, err) = o.cli(&["grant", "add", "--peer", PEER, "--user", "bob", "--folder", "a", "--access", "write"]).await;
    assert_eq!(code, 2);
    assert!(err.contains("valid options: read, readwrite"), "{err}");
    let (code, _, err) = o.cli(&["grant", "add", "--peer", "nobody.example", "--user", "bob", "--folder", "a", "--access", "read"]).await;
    assert_eq!(code, 1);
    assert!(err.contains("not_found") && err.contains("no peer named"), "{err}");
    let (code, _, err) = o.cli(&["grant", "add", "--peer", PEER, "--user", "bob", "--folder", "../etc", "--access", "read"]).await;
    assert_eq!(code, 1, "{err}");
    let (code, _, _) = o.cli(&["grant", "rm", "--peer", PEER]).await;
    assert_eq!(code, 2);
    let (code, _, err) = o.cli(&["grant", "frob"]).await;
    assert_eq!(code, 2);
    assert!(err.contains("add, list, rm"), "{err}");
    assert_eq!(PeerGrants::load(&o.dir).unwrap().grants.len(), 1, "failed adds wrote nothing");
}
