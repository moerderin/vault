//! Provisioning CLI end to end: the real binary edits shelf.toml, a running server enforces it.

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_shelf")
}

fn data_dir(name: &str) -> PathBuf {
    let base = std::env::temp_dir();
    let d = base.join("shelf-tests").join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

/// Run the CLI with optional stdin; returns (success, stdout, stderr).
fn cli(dir: &Path, args: &[&str], stdin: Option<&str>) -> (bool, String, String) {
    let mut c = Command::new(bin());
    c.args(args).arg("--data").arg(dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    {
        let mut si = child.stdin.take().unwrap();
        if let Some(t) = stdin {
            if let Err(e) = si.write_all(t.as_bytes()) {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
            }
        }
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn ok(dir: &Path, args: &[&str], stdin: Option<&str>) -> String {
    let (s, o, e) = cli(dir, args, stdin);
    assert!(s, "{args:?} failed: {e}");
    o
}

struct Server {
    child: Child,
    port: u16,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(dir: &Path) -> Server {
    let mut child = Command::new(bin())
        .args(["serve", "--bind", "127.0.0.1:0", "--data"])
        .arg(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        let mut l = String::new();
        let _ = r.read_line(&mut l);
        let _ = tx.send(l);
        let mut sink = Vec::new();
        let _ = r.read_to_end(&mut sink);
    });
    let line = rx.recv_timeout(Duration::from_secs(60)).unwrap();
    let addr = line.split("listening on ").nth(1).unwrap().split(',').next().unwrap().to_string();
    Server { child, port: addr.rsplit(':').next().unwrap().trim().parse().unwrap() }
}

fn post(port: u16, path: &str, token: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    (head.split_whitespace().nth(1).unwrap().parse().unwrap(), body.to_string())
}

fn token_from(out: &str) -> String {
    out.lines().next().unwrap().rsplit(": ").next().unwrap().trim().to_string()
}

#[test]
fn nick_gets_a_scoped_token_and_revocation_bites() {
    let dir = data_dir("cli_admin_nick");
    ok(&dir, &["add-user", "nick", "--role", "member"], Some("correct horse battery\n"));
    ok(&dir, &["grant", "add", "--user", "nick", "--folder", "inbox/to-nick/", "--access", "readwrite"], None);
    let listing = ok(&dir, &["grant", "list", "--user", "nick"], None);
    assert!(listing.contains("inbox/to-nick") && listing.contains("readwrite"), "{listing}");

    // A token cannot be wider than the user.
    let (s, _, e) = cli(&dir, &["new-token", "--user", "nick", "--root", "notes", "--access", "read", "--label", "bad"], None);
    assert!(!s && e.contains("cannot exceed"), "{e}");

    let out = ok(
        &dir,
        &["new-token", "--user", "nick", "--root", "inbox/to-nick/", "--access", "readwrite", "--label", "nick-agent", "--expires-days", "30"],
        None,
    );
    let token = token_from(&out);
    assert!(token.starts_with("shelf_at_"), "{out}");

    // Stored hashes never printed; the token itself is not stored.
    let toml = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    assert!(!toml.contains(&token));
    let lt = ok(&dir, &["list-tokens"], None);
    assert!(lt.contains("nick-agent") && lt.contains("expires_unix"), "{lt}");
    assert!(!lt.contains("argon2") && !lt.contains(&token));
    let hash = toml.lines().find(|l| l.starts_with("sha256")).unwrap().split('"').nth(1).unwrap().to_string();
    assert!(!lt.contains(&hash) && !ok(&dir, &["grant", "list"], None).contains(&hash));

    let srv = start(&dir);
    let (st, body) = post(srv.port, "/api/write", &token, r#"{"path":"inbox/to-nick/hi.md","content":"hello\n"}"#);
    assert_eq!(st, 200, "{body}");
    // Inside `inbox/` the default note schema (I3) stamps `from` and fills the defaults.
    let stored = fs::read_to_string(dir.join("notes/inbox/to-nick/hi.md")).unwrap();
    assert!(stored.starts_with("---\nfrom: nick\n") && stored.ends_with("---\nhello\n"), "{stored}");

    let (st, body) = post(srv.port, "/api/write", &token, r#"{"path":"notes/x.md","content":"nope\n"}"#);
    assert_eq!(st, 403, "{body}");
    assert!(body.contains("forbidden") && !body.contains("Created"), "{body}");
    assert!(!dir.join("notes/notes/x.md").exists());

    ok(&dir, &["revoke-token", "nick-agent"], None);
    let (st, body) = post(srv.port, "/api/write", &token, r#"{"path":"inbox/to-nick/again.md","content":"x\n"}"#);
    assert_eq!(st, 401, "{body}");
    assert!(!body.contains("Created"));
    assert!(!dir.join("notes/inbox/to-nick/again.md").exists());

    // grant rm
    ok(&dir, &["grant", "rm", "--user", "nick", "--folder", "inbox/to-nick"], None);
    assert!(ok(&dir, &["grant", "list", "--user", "nick"], None).contains("no grants"));
}

#[test]
fn admin_rule_and_set_password_and_expiry() {
    let dir = data_dir("cli_admin_rules");
    ok(&dir, &["add-user", "sam", "--role", "owner"], Some("owner password 1\n"));
    // Once an admin exists, changes need --as.
    let (s, _, e) = cli(&dir, &["add-user", "nick"], Some("another password\n"));
    assert!(!s && e.contains("--as"), "{e}");
    ok(&dir, &["add-user", "nick", "--as", "sam"], Some("another password\n"));
    let before = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    ok(&dir, &["set-password", "nick", "--as", "sam"], Some("a third password\n"));
    let after = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    assert_ne!(before, after);
    assert!(after.contains("$argon2id$"));
    assert!(fs::metadata(dir.join("shelf.toml")).unwrap().len() > 0);
    assert!(!dir.join("shelf.toml.tmp").exists());

    ok(&dir, &["grant", "add", "--user", "nick", "--folder", "a", "--access", "read", "--as", "sam"], None);
    let out = ok(&dir, &["new-token", "--user", "nick", "--root", "a", "--access", "read", "--label", "t1", "--expires-days", "1", "--as", "sam"], None);
    let token = token_from(&out);
    // Force the stored expiry into the past: the token must stop working.
    let toml = fs::read_to_string(dir.join("shelf.toml")).unwrap();
    let toml: String = toml
        .lines()
        .map(|l| if l.starts_with("expires_at") { "expires_at = 1".to_string() } else { l.to_string() })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(dir.join("shelf.toml"), toml).unwrap();
    let srv = start(&dir);
    let (st, _) = post(srv.port, "/api/read", &token, r#"{"path":"a/x.md"}"#);
    assert_eq!(st, 401);
}

#[test]
fn user_invite_list_disable_enable_delete_cli() {
    let d = data_dir("user-cmds");
    ok(&d, &["add-user", "sam", "--role", "owner"], Some("correct horse\n"));
    ok(&d, &["add-user", "nick", "--as", "sam"], Some("correct horse\n"));
    // invite for an account that has a password is a reset invite; link printed once, only hash kept
    let out = ok(&d, &["user", "invite", "nick", "--as", "sam", "--host", "shelf.example"], None);
    assert!(out.contains("reset-password") && out.contains("https://shelf.example/invite/inv_"), "{out}");
    let token = out.split("/invite/").nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    let secret = token.split_once('.').unwrap().1.to_string();
    let invites = fs::read_to_string(d.join("invites.toml")).unwrap();
    assert!(invites.contains("reset-password") && !invites.contains(&secret));
    // list shows the open invite
    let l = ok(&d, &["user", "list", "--as", "sam"], None);
    assert!(l.contains("nick\tmember\tactive\tpassword\tgrants=0\ttokens=0\tinvites=1"), "{l}");
    // last admin guard through the CLI
    let (s, _, e) = cli(&d, &["user", "disable", "sam", "--as", "sam"], None);
    assert!(!s && e.contains("last active admin"), "{e}");
    // delete needs disabled and --confirm
    let (s, _, e) = cli(&d, &["user", "delete", "nick", "--confirm", "nick", "--as", "sam"], None);
    assert!(!s && e.contains("must be disabled"), "{e}");
    ok(&d, &["user", "disable", "nick", "--as", "sam"], None);
    assert!(ok(&d, &["user", "list", "--as", "sam"], None).contains("nick\tmember\tdisabled"));
    ok(&d, &["user", "enable", "nick", "--as", "sam"], None);
    ok(&d, &["add-token", "nick", "t1", "--as", "sam"], None);
    ok(&d, &["user", "disable", "nick", "--as", "sam"], None);
    let (s, _, e) = cli(&d, &["user", "delete", "nick", "--as", "sam"], None);
    assert!(!s && e.contains("--confirm"), "{e}");
    let out = ok(&d, &["user", "delete", "nick", "--confirm", "nick", "--as", "sam"], None);
    assert!(out.contains("1 token(s), 1 invite(s) removed"), "{out}");
    assert!(!ok(&d, &["user", "list", "--as", "sam"], None).contains("nick"));
    assert!(!ok(&d, &["list-tokens", "--as", "sam"], None).contains("t1"));
}
