mod common;

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use common::setup;
use shelf::config::sha256_hex;
use tower::ServiceExt;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_shelf")
}

fn run(args: &[&str]) -> String {
    let out = Command::new(bin()).args(args).output().unwrap();
    assert!(out.status.success(), "{args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn field(out: &str, key: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(key))
        .unwrap_or_else(|| panic!("no '{key}' line in {out:?}"))
        .trim()
        .to_string()
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for ent in fs::read_dir(dir).unwrap() {
        let p = ent.unwrap().path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn new_token_prints_a_token_and_its_sha256() {
    let out = run(&["new-token"]);
    let token = field(&out, "token:");
    let hash = field(&out, "sha256:");
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(sha256_hex(token.as_bytes()), hash);
    assert_ne!(run(&["new-token"]), out, "tokens must be random");
}

#[test]
fn hash_token_reads_stdin_and_prints_sha256() {
    let mut child = Command::new(bin())
        .arg("hash-token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(e) = child.stdin.take().unwrap().write_all(b"abc123-abc123-abc123-abc123-abc123\n") {
        // child may exit before reading stdin: tolerate BrokenPipe, assert on exit status/output below
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), sha256_hex(b"abc123-abc123-abc123-abc123-abc123"));
}

#[tokio::test]
async fn created_token_works_and_only_its_hash_is_stored() {
    let dir = setup("cli_token_store");
    let out = run(&["new-token"]);
    let token = field(&out, "token:");
    let hash = field(&out, "sha256:");

    // Store only the hash, the way an operator would paste it into shelf.toml.
    let cfg = format!(
        r#"[[users]]
name = "dana"
grants = [{{ folder = "projects", access = "readwrite" }}]

[[tokens]]
label = "dana-agent"
user = "dana"
sha256 = "{hash}"
grants = [{{ folder = "projects", access = "readwrite" }}]
"#
    );
    fs::write(dir.join("shelf.toml"), cfg).unwrap();

    let app = shelf::http::app(&dir).unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/write")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"path":"projects/cli.md","content":"hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The plaintext token must not appear in any file under the data dir.
    for f in files_under(&dir) {
        let text = fs::read_to_string(&f).unwrap_or_default();
        assert!(!text.contains(&token), "plaintext token found in {}", f.display());
    }
    assert!(fs::read_to_string(dir.join("shelf.toml")).unwrap().contains(&hash));
}
