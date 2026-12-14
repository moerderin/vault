//! Smoke test over a real TCP socket: starts the actual `shelf serve` binary on an
//! ephemeral port (127.0.0.1:0) and talks to /api and /mcp with a raw HTTP/1.1 client.

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use common::{setup, ALICE, BOB};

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
    let mut child = Command::new(env!("CARGO_BIN_EXE_shelf"))
        .arg("serve")
        .arg("--data")
        .arg(dir)
        .args(["--bind", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shelf");
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let _ = tx.send(line);
        // Keep draining so the child never blocks on stdout.
        let mut sink = Vec::new();
        let _ = reader.read_to_end(&mut sink);
    });
    let line = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("server did not announce its address");
    let addr = line
        .split("listening on ")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .expect("address line");
    let port: u16 = addr.rsplit(':').next().unwrap().trim().parse().unwrap();
    Server { child, port }
}

/// Minimal HTTP/1.1 client: one request per connection, reads until close.
fn request(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, body.to_string())
}

#[test]
fn real_socket_serves_health_api_and_mcp() {
    let dir = setup("socket_smoke");
    let srv = start(&dir);
    let p = srv.port;

    let (s, body) = request(p, "GET", "/healthz", None, "");
    assert_eq!(s, 200);
    assert!(body.contains("\"ok\":true"), "{body}");

    let (s, body) = request(
        p,
        "POST",
        "/api/write",
        Some(ALICE),
        r#"{"path":"projects/sock.md","content":"over the wire\n"}"#,
    );
    assert_eq!(s, 200, "{body}");
    assert_eq!(
        fs::read_to_string(dir.join("notes/projects/sock.md")).unwrap(),
        "over the wire\n"
    );

    let (s, body) = request(p, "POST", "/api/read", Some(BOB), r#"{"path":"projects/sock.md"}"#);
    assert_eq!(s, 403);
    assert!(body.contains("\"forbidden\""), "{body}");

    let (s, body) = request(p, "POST", "/api/read", None, r#"{"path":"projects/sock.md"}"#);
    assert_eq!(s, 401);
    assert!(body.contains("unauthorized"));

    let (s, body) = request(
        p,
        "POST",
        "/mcp",
        Some(ALICE),
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
    );
    assert_eq!(s, 200);
    assert!(body.contains("\"protocolVersion\":\"2025-03-26\""), "{body}");

    let (s, body) = request(
        p,
        "POST",
        "/mcp",
        Some(ALICE),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read","arguments":{"path":"projects/sock"}}}"#,
    );
    assert_eq!(s, 200);
    assert!(body.contains("over the wire"), "{body}");
    assert!(body.contains("\"isError\":false"), "{body}");

    let (s, body) = request(
        p,
        "POST",
        "/mcp",
        Some(BOB),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete","arguments":{"path":"projects/sock.md"}}}"#,
    );
    assert_eq!(s, 200);
    assert!(body.contains("\"isError\":true"), "{body}");
    assert!(dir.join("notes/projects/sock.md").exists());

    let (s, body) = request(
        p,
        "POST",
        "/mcp",
        Some(ALICE),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    );
    assert_eq!(s, 202);
    assert_eq!(body, "");
}
