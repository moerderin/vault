use std::{
    io::{BufRead, BufReader, Read},
    net::TcpListener,
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_shelf")
}

fn data_dir(name: &str) -> std::path::PathBuf {
    let base = std::env::temp_dir();
    let d = base.join("shelf-tests").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("notes")).unwrap();
    d
}

#[test]
fn version_flag_prints_the_crate_version() {
    let out = Command::new(bin()).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), format!("shelf {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn healthcheck_ok_on_running_instance_and_fails_on_closed_port() {
    let dir = data_dir("healthcheck");
    let mut child = Command::new(bin())
        .args(["serve", "--bind", "127.0.0.1:0", "--data"])
        .arg(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let _ = tx.send(line);
        let mut sink = Vec::new();
        let _ = r.read_to_end(&mut sink);
    });
    let line = rx.recv_timeout(Duration::from_secs(60)).expect("no address line");
    let addr = line.split("listening on ").nth(1).unwrap().split(',').next().unwrap().trim().to_string();

    // /healthz body
    let ok = Command::new(bin()).args(["healthcheck", "--bind", &addr]).status().unwrap();
    assert_eq!(ok.code(), Some(0));
    let mut s = std::net::TcpStream::connect(&addr).unwrap();
    use std::io::Write;
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut body = String::new();
    s.read_to_string(&mut body).unwrap();
    assert!(body.contains("\"ok\":true") && body.contains(env!("CARGO_PKG_VERSION")), "{body}");
    let _ = child.kill();
    let _ = child.wait();

    // a closed port: bind then drop to get a free one
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let bad = Command::new(bin()).args(["healthcheck", "--bind", &format!("127.0.0.1:{port}")]).status().unwrap();
    assert_eq!(bad.code(), Some(1));
}
