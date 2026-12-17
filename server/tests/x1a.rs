//! X1a: Phase 1 review fixes (security review findings 1-11) and public-exposure hardening.
mod common;

use std::{
    collections::HashSet,
    fs,
    io::Write,
    os::unix::{ffi::OsStrExt, fs::symlink},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use common::{cookie_header, form_headers, login, open, seed, send, setup, test_root, token, web_setup, ALICE, CSRF, PW};
use vault::error::{Kind, VaultError};

fn bearer(t: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {t}"))
}

// ---- A1: revocation fails closed ---------------------------------------------------------

#[tokio::test]
async fn invalid_or_missing_config_denies_tokens_logins_and_sessions_but_keeps_public_pages() {
    let dir = web_setup("x1a_failclosed");
    let app = vault::http::app(&dir).unwrap();
    let good = fs::read_to_string(dir.join("vault.toml")).unwrap();
    let sess = login(&app, "alice", PW, "10.9.0.1").await;
    let whoami = |app: &axum::Router| {
        let app = app.clone();
        async move { send(&app, "POST", "/api/whoami", &[bearer(ALICE)], "{}").await.status }
    };
    assert_eq!(whoami(&app).await, StatusCode::OK);
    assert_eq!(send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await.status, StatusCode::OK);

    for broken in [Some("not = = toml [["), None] {
        match broken {
            Some(t) => fs::write(dir.join("vault.toml"), t).unwrap(),
            None => fs::remove_file(dir.join("vault.toml")).unwrap(),
        }
        assert_eq!(whoami(&app).await, StatusCode::UNAUTHORIZED);
        let mcp = send(&app, "POST", "/mcp", &[bearer(ALICE)], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(mcp.status, StatusCode::UNAUTHORIZED);
        // The old session no longer sees notes.
        let v = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await;
        assert_eq!(v.status, StatusCode::SEE_OTHER, "{}", v.body);
        // Login is refused.
        let body = format!("username=alice&password={PW}&csrf={CSRF}");
        let l = send(&app, "POST", "/login", &form_headers(vec![("x-forwarded-for", "10.9.0.2".into())]), &body).await;
        assert_eq!(l.status, StatusCode::UNAUTHORIZED);
        // Public pages keep working.
        for uri in ["/healthz", "/llms.txt", "/skill.md", "/agents.md", "/login"] {
            assert_eq!(send(&app, "GET", uri, &[], "").await.status, StatusCode::OK, "{uri}");
        }
    }
    fs::write(dir.join("vault.toml"), good).unwrap();
    assert_eq!(whoami(&app).await, StatusCode::OK, "recovers when the file is valid again");
}

// ---- A2: multi-byte wikilinks --------------------------------------------------------------

#[tokio::test]
async fn multibyte_wikilinks_never_panic_anywhere() {
    let dir = web_setup("x1a_multibyte");
    let text = "---\ntitle: Ünï€\n---\n[[€é]] [[😀]] [[e\u{301}]] [[é.MD]] [[€]] [[a\u{301}.m]] [[日本語.md]] [[x|€é]] [[é#€]]\n";
    seed(&dir, "projects/m.md", text);
    seed(&dir, "projects/€é.md", "[[m]]");
    seed(&dir, "projects/😀.md", "emoji note");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let r = store.read(alice, "projects/m.md").unwrap();
    assert!(r.links.iter().any(|l| l.target == "€é" && l.status == "resolved"));
    assert!(r.links.iter().any(|l| l.target == "😀" && l.status == "resolved"));
    store.backlinks(alice, "projects/a.md").unwrap();
    let bl = store.backlinks(alice, "projects/m.md").unwrap();
    assert!(bl.backlinks.iter().any(|b| b.path == "projects/€é.md"));
    let app = vault::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.9.0.3").await;
    for p in ["m", "€é", "😀"] {
        let uri = format!("/view/projects/{}.md", p);
        let v = send(&app, "GET", &uri, &[cookie_header(&sess)], "").await;
        assert!(v.status == StatusCode::OK || v.status == StatusCode::NOT_FOUND, "{uri}: {}", v.status);
    }
    let v = send(&app, "GET", "/view/projects/m.md", &[cookie_header(&sess)], "").await;
    assert_eq!(v.status, StatusCode::OK);
}

// ---- A3: symlink existence oracle ----------------------------------------------------------

#[test]
fn symlinks_give_identical_errors_whether_or_not_the_target_exists() {
    let dir = setup("x1a_oracle");
    seed(&dir, "secret/x.md", "hidden");
    seed(&dir, "projects/a.md", "alpha");
    let proj = dir.join("notes/projects");
    symlink("../secret/x.md", proj.join("ln_exists.md")).unwrap();
    symlink("../secret/nope.md", proj.join("ln_missing.md")).unwrap();
    symlink("/etc/passwd", proj.join("ln_out_exists.md")).unwrap();
    symlink("/nonexistent/zzz", proj.join("ln_out_missing.md")).unwrap();
    symlink("../secret", proj.join("dir_exists")).unwrap();
    symlink("../nosuchdir", proj.join("dir_missing")).unwrap();
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let names = ["ln_exists", "ln_missing", "ln_out_exists", "ln_out_missing"];
    let mut seen: HashSet<(Kind, String)> = HashSet::new();
    for n in names {
        let p = format!("projects/{n}.md");
        for e in [
            store.read(alice, &p).unwrap_err(),
            store.write(alice, &p, "x", false, None).unwrap_err(),
            store.delete(alice, &p).unwrap_err(),
            store.backlinks(alice, &p).unwrap_err(),
        ] {
            seen.insert((e.kind, e.message));
        }
    }
    for d in ["dir_exists", "dir_missing"] {
        let e = store.list(alice, &format!("projects/{d}")).unwrap_err();
        seen.insert((e.kind, e.message));
        let e = store.read(alice, &format!("projects/{d}/x.md")).unwrap_err();
        seen.insert((e.kind, e.message));
    }
    assert_eq!(seen.len(), 1, "all symlink failures must look the same: {seen:?}");
    let (kind, msg) = seen.into_iter().next().unwrap();
    assert_eq!(kind, Kind::Forbidden);
    assert!(!msg.contains("secret") && !msg.contains("passwd"), "{msg}");
}

// ---- A4: backlinks on a symlinked note ----------------------------------------------------

#[test]
fn backlinks_on_a_symlinked_note_report_the_real_note() {
    let dir = setup("x1a_symlink_backlinks");
    seed(&dir, "projects/a.md", "alpha");
    seed(&dir, "projects/b.md", "see [[a]]");
    symlink("a.md", dir.join("notes/projects/ln.md")).unwrap();
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let r = store.backlinks(alice, "projects/ln.md").unwrap();
    assert_eq!(r.path, "projects/ln.md");
    assert!(r.backlinks.iter().any(|b| b.path == "projects/b.md"), "{:?}", r.backlinks);
}

// ---- A5: link resolution scales ------------------------------------------------------------

#[test]
fn reading_a_note_with_fifty_links_in_a_500_note_vault_is_fast_and_cache_tracks_changes() {
    let dir = setup("x1a_perf");
    for i in 0..500 {
        seed(&dir, &format!("projects/sub{}/n{i:03}.md", i % 10), &format!("note {i} [[n{:03}]] [[n{:03}]]\n", (i + 1) % 500, (i + 7) % 500));
    }
    let hub: String = (0..50).map(|i| format!("[[n{:03}]] ", i * 9)).collect();
    seed(&dir, "projects/hub.md", &hub);
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let t = Instant::now();
    let r = store.read(alice, "projects/hub.md").unwrap();
    let first = t.elapsed();
    assert_eq!(r.links.len(), 50);
    assert!(r.links.iter().all(|l| l.status == "resolved"));
    let t = Instant::now();
    store.read(alice, "projects/hub.md").unwrap();
    store.backlinks(alice, "projects/sub0/n000.md").unwrap();
    let second = t.elapsed();
    assert!(first < Duration::from_secs(2), "first read took {first:?}");
    assert!(second < Duration::from_secs(2), "cached reads took {second:?}");

    // A changed file is noticed (different size), a new file appears, a removed one vanishes.
    seed(&dir, "projects/hub.md", "[[brand-new-note]] and more text");
    seed(&dir, "projects/brand-new-note.md", "x");
    let r = store.read(alice, "projects/hub.md").unwrap();
    assert_eq!(r.links[0].status, "resolved");
    fs::remove_file(dir.join("notes/projects/brand-new-note.md")).unwrap();
    let r = store.read(alice, "projects/hub.md").unwrap();
    assert_eq!(r.links[0].status, "unresolved");
}

// ---- B6: size caps -------------------------------------------------------------------------

#[tokio::test]
async fn notes_over_2_mib_are_refused_with_a_typed_error() {
    let dir = web_setup("x1a_size");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let max = vault::store::MAX_NOTE_BYTES;
    assert_eq!(max, 2 * 1024 * 1024);
    store.write(alice, "projects/big.md", &"a".repeat(max), false, None).unwrap();
    let e = store.write(alice, "projects/big2.md", &"a".repeat(max + 1), false, None).unwrap_err();
    assert_eq!(e.kind, Kind::TooLarge);
    assert_eq!(e.code(), "too_large");
    let e = store.write(alice, "projects/big.md", "b", true, None).unwrap_err();
    assert_eq!(e.kind, Kind::TooLarge, "append past the cap");
    let e = store.edit(alice, "projects/big.md", "a", &"bb".to_string(), None).unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest, "old matches many places comes first");
    // A file made outside Vault is reported, not loaded, and skipped by search.
    fs::write(dir.join("notes/projects/huge.md"), "needle ".repeat(500_000)).unwrap();
    assert_eq!(store.read(alice, "projects/huge.md").unwrap_err().kind, Kind::TooLarge);
    let hits = store.search(alice, "needle", None).unwrap();
    assert!(hits.hits.iter().all(|h| h.path != "projects/huge.md"));
    // Over HTTP: 413 with code too_large (body is inside the 4 MiB transport limit).
    let app = vault::http::app(&dir).unwrap();
    let body = format!(r#"{{"path":"projects/w.md","content":"{}"}}"#, "a".repeat(max + 10));
    let r = send(&app, "POST", "/api/write", &[bearer(ALICE)], &body).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.body);
    assert!(r.body.contains("too_large"), "{}", r.body);
}

#[tokio::test]
async fn request_bodies_are_limited() {
    let dir = web_setup("x1a_limits");
    let app = vault::http::app(&dir).unwrap();
    let big = "x".repeat(70 * 1024);
    let r = send(&app, "POST", "/login", &form_headers(vec![]), &format!("username={big}&password=x&csrf={CSRF}")).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let r = send(&app, "POST", "/api/read", &[bearer(ALICE)], &format!(r#"{{"path":"{big}"}}"#)).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.body);
    let r = send(&app, "POST", "/api/write", &[bearer(ALICE)], &format!(r#"{{"path":"projects/z.md","content":"{}"}}"#, "y".repeat(5 * 1024 * 1024))).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    // A normal-sized note still goes through.
    let r = send(&app, "POST", "/api/write", &[bearer(ALICE)], &format!(r#"{{"path":"projects/z.md","content":"{}"}}"#, "y".repeat(1024 * 1024))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

// ---- B7: basename cap ----------------------------------------------------------------------

#[test]
fn long_basenames_are_a_bad_request_not_a_500() {
    let dir = setup("x1a_basename");
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let ok = format!("projects/{}.md", "n".repeat(197)); // 200 bytes with .md
    store.write(alice, &ok, "fine", false, None).unwrap();
    let long = format!("projects/{}.md", "n".repeat(198));
    for e in [
        store.write(alice, &long, "x", false, None).unwrap_err(),
        store.read(alice, &long).unwrap_err(),
    ] {
        assert_eq!(e.kind, Kind::BadRequest, "{e}");
    }
    let e = store.write(alice, &format!("projects/{}", "m".repeat(240)), "x", false, None).unwrap_err();
    assert_eq!(e.kind, Kind::BadRequest);
}

// ---- B8: non-UTF-8 names -------------------------------------------------------------------

#[test]
fn non_utf8_names_are_skipped_consistently() {
    let dir = setup("x1a_names");
    seed(&dir, "projects/ok.md", "needle ok");
    let bad = std::ffi::OsStr::from_bytes(b"caf\xe9.md");
    fs::write(dir.join("notes/projects").join(bad), "needle bad").unwrap();
    fs::create_dir_all(dir.join("notes/projects").join(std::ffi::OsStr::from_bytes(b"d\xffir"))).unwrap();
    let (store, cfg) = open(&dir);
    let alice = token(&cfg, "alice-rw");
    let l = store.list(alice, "projects").unwrap();
    let names: Vec<&str> = l.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["ok.md"], "{names:?}");
    let s = store.search(alice, "needle", None).unwrap();
    assert_eq!(s.hits.len(), 1);
    assert_eq!(s.hits[0].path, "projects/ok.md");
}

// ---- B9: io errors do not leak paths -------------------------------------------------------

#[tokio::test]
async fn io_errors_do_not_expose_absolute_paths() {
    let e: VaultError = std::io::Error::new(std::io::ErrorKind::Other, "boom at $TMPDIR").into();
    assert_eq!(e.kind, Kind::Internal);
    assert!(!e.message.contains('/'), "{}", e.message);
    let dir = web_setup("x1a_ioerr");
    seed(&dir, "projects/f.md", "a file");
    let app = vault::http::app(&dir).unwrap();
    // A folder cannot be made inside a file: an io error deep in the store.
    let r = send(&app, "POST", "/api/write", &[bearer(ALICE)], r#"{"path":"projects/f.md/inner.md","content":"x"}"#).await;
    assert!(r.status.is_server_error() || r.status.is_client_error());
    let root = dir.to_string_lossy().to_string();
    assert!(!r.body.contains(&root) && !r.body.contains("/build"), "{}", r.body);
}

// ---- B10: MCP notifications with an id -----------------------------------------------------

#[tokio::test]
async fn mcp_notification_with_an_id_gets_an_error_reply() {
    let dir = web_setup("x1a_mcp");
    let app = vault::http::app(&dir).unwrap();
    let r = send(&app, "POST", "/mcp", &[bearer(ALICE)], r#"{"jsonrpc":"2.0","id":7,"method":"notifications/x"}"#).await;
    assert_eq!(r.status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["id"], 7);
    assert!(v["error"]["code"].is_i64(), "{v}");
    let r = send(&app, "POST", "/mcp", &[bearer(ALICE)], r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
}

// ---- B11: token strength, CLI admin --------------------------------------------------------

fn vault_cli(args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vault"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(e) = child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
        // child may exit before reading stdin: tolerate BrokenPipe, assert on exit status/output below
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    let out = child.wait_with_output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn hash_token_refuses_short_tokens_and_new_tokens_are_256_bit() {
    let (ok, _, err) = vault_cli(&["hash-token"], "short-human-token\n");
    assert!(!ok && err.contains("32"), "{err}");
    let (ok, out, _) = vault_cli(&["hash-token"], &format!("{}\n", "k".repeat(32)));
    assert!(ok && out.trim().len() == 64);
    let (_, out, _) = vault_cli(&["new-token"], "");
    let tok = out.lines().find_map(|l| l.strip_prefix("token:")).unwrap().trim();
    assert_eq!(tok.len(), 64, "256 bits as hex");
    assert!(vault::config::check_token_strength(tok).is_ok());
    assert!(vault::config::check_token_strength("abc").is_err());
}

#[test]
fn once_an_admin_exists_cli_management_needs_as_admin() {
    let dir = test_root().join("x1a_admin");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();
    let pw = "long-enough-password\n";
    assert!(vault_cli(&["add-user", "root", "--admin", "--data", d], pw).0);
    let (ok, _, err) = vault_cli(&["add-user", "bob", "--data", d], pw);
    assert!(!ok && err.contains("--as"), "{err}");
    assert!(vault_cli(&["add-user", "bob", "--as", "root", "--data", d], pw).0);
    let (ok, _, _) = vault_cli(&["grant", "bob", "x", "read", "--as", "bob", "--data", d], "");
    assert!(!ok, "a non-admin cannot act");
    let (ok, _, _) = vault_cli(&["grant", "bob", "x", "read", "--as", "ghost", "--data", d], "");
    assert!(!ok);
    assert!(vault_cli(&["grant", "bob", "x", "read", "--as", "root", "--data", d], "").0);
}

// ---- C: raw access, agent docs, headers ----------------------------------------------------

#[tokio::test]
async fn raw_markdown_works_for_sessions_and_share_links_and_pages_advertise_it() {
    let dir = web_setup("x1a_raw");
    let app = vault::http::app(&dir).unwrap();
    let sess = login(&app, "alice", PW, "10.9.0.4").await;
    let raw = send(&app, "GET", "/view/projects/a.md?raw=1", &[cookie_header(&sess)], "").await;
    assert_eq!(raw.status, StatusCode::OK);
    assert_eq!(raw.header("content-type"), "text/plain; charset=utf-8");
    assert_eq!(raw.header("x-content-type-options"), "nosniff");
    assert!(raw.body.contains("alpha body"));
    let page = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess)], "").await;
    assert!(page.body.contains(r#"<link rel="alternate" type="text/markdown" href="/view/projects/a.md?raw=1">"#), "{}", page.body);
    assert!(page.body.contains("Agents: raw markdown at /view/projects/a.md?raw=1"), "{}", page.body);
    let hosted = send(&app, "GET", "/view/projects/a.md", &[cookie_header(&sess), ("host", "notes.example.org".into()), ("x-forwarded-proto", "https".into())], "").await;
    assert!(hosted.body.contains("Agents: raw markdown at https://notes.example.org/view/projects/a.md?raw=1"), "{}", hosted.body);

    let r = send(&app, "POST", "/api/share_create", &[bearer(ALICE)], r#"{"path":"projects/a.md"}"#).await;
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    let url = v["url"].as_str().unwrap().to_string();
    let secret = url.split("?share=").nth(1).unwrap();
    let raw = send(&app, "GET", &format!("{url}&raw=1"), &[], "").await;
    assert_eq!(raw.status, StatusCode::OK);
    assert_eq!(raw.header("content-type"), "text/plain; charset=utf-8");
    assert_eq!(raw.header("x-content-type-options"), "nosniff");
    assert!(raw.body.contains("alpha body"));
    let page = send(&app, "GET", &url, &[], "").await;
    assert!(page.body.contains(&format!(r#"rel="alternate" type="text/markdown" href="/view/projects/a.md?raw=1&amp;share={secret}""#)), "{}", page.body);
    assert!(page.body.contains("Agents: raw markdown at"), "{}", page.body);
    // Raw does not bypass login or other notes.
    assert_eq!(send(&app, "GET", "/view/projects/a.md?raw=1", &[], "").await.status, StatusCode::SEE_OTHER);
    assert_eq!(send(&app, "GET", &format!("/view/shared/b.md?raw=1&share={secret}"), &[], "").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn agents_md_is_public_and_built_from_the_tool_definitions() {
    let dir = web_setup("x1a_agents");
    let app = vault::http::app(&dir).unwrap();
    let r = send(&app, "GET", "/agents.md", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.header("content-type").starts_with("text/plain"));
    assert!(r.body.contains("?raw=1") && r.body.contains("Authorization: Bearer") && r.body.contains("/mcp"));
    for t in vault::mcp::tool_defs().as_array().unwrap() {
        assert!(r.body.contains(&format!("`{}`", t["name"].as_str().unwrap())));
    }
    let llms = send(&app, "GET", "/llms.txt", &[], "").await.body;
    for line in llms.lines().filter(|l| l.starts_with("### ")) {
        assert!(r.body.contains(line), "{line}");
    }
    assert!(llms.contains("never: true") && r.body.contains("never: true"));
}

#[tokio::test]
async fn hsts_only_behind_a_trusted_https_proxy() {
    let trusting = web_setup("x1a_hsts_on"); // trust_proxy = true
    let app = vault::http::app(&trusting).unwrap();
    let r = send(&app, "GET", "/healthz", &[("x-forwarded-proto", "https".into())], "").await;
    assert!(r.header("strict-transport-security").starts_with("max-age="));
    let r = send(&app, "GET", "/healthz", &[], "").await;
    assert_eq!(r.header("strict-transport-security"), "");
    let plain = setup("x1a_hsts_off"); // trust_proxy unset
    let app = vault::http::app(&plain).unwrap();
    let r = send(&app, "GET", "/healthz", &[("x-forwarded-proto", "https".into())], "").await;
    assert_eq!(r.header("strict-transport-security"), "");
}

#[tokio::test]
async fn only_the_listed_routes_answer_without_credentials() {
    use vault::http::{PROTECTED_ROUTES, PUBLIC_ROUTES};
    let dir = web_setup("x1a_routes");
    let app = vault::http::app(&dir).unwrap();

    // The tables match the router source (every `.route(` is accounted for).
    let src = include_str!("../src/http.rs");
    let in_src: HashSet<String> = src
        .lines()
        .filter_map(|l| l.trim().strip_prefix(".route(\""))
        .filter_map(|l| l.split('"').next())
        .map(str::to_string)
        .collect();
    let in_tables: HashSet<String> = PUBLIC_ROUTES.iter().chain(PROTECTED_ROUTES).map(|(_, p)| p.to_string()).collect();
    assert_eq!(in_src, in_tables, "route tables and router differ");

    let fill = |p: &str| p.replace("{op}", "whoami").replace("{*path}", "projects/a.md");
    for (method, pat) in PROTECTED_ROUTES {
        let r = send(&app, method, &fill(pat), &[], "{}").await;
        assert!(
            matches!(r.status, StatusCode::UNAUTHORIZED | StatusCode::SEE_OTHER),
            "{method} {pat} answered {} without credentials",
            r.status
        );
        assert!(!r.body.contains("alpha body"));
    }
    // Public routes answer, but carry no note data.
    for (method, pat) in PUBLIC_ROUTES {
        let r = send(&app, method, pat, &[], "").await;
        assert!(!r.body.contains("alpha body") && !r.body.contains("needle"), "{pat}");
        if *method == "GET" {
            // F1: /.well-known/vault answers 200 with the discovery document; SR5 #5: with no
            // `[peer] host` set (this fixture) it refuses with 403 instead of trusting Host.
            let want_redirect = *pat == "/";
            assert!(
                if want_redirect { r.status == StatusCode::SEE_OTHER } else { matches!(r.status, StatusCode::OK | StatusCode::FORBIDDEN | StatusCode::GONE) },
                "{pat}: {}",
                r.status
            );
        }
    }
    // Everything else is a plain 404/405.
    for uri in ["/admin", "/api", "/.env", "/mcp/", "/static/x", "/v1/admin/audit", "/shares.toml", "/vault.toml", "/sessions.json", "/notes/projects/a.md"] {
        for method in ["GET", "POST"] {
            let r = send(&app, method, uri, &[], "").await;
            assert!(matches!(r.status, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED), "{method} {uri}: {}", r.status);
        }
    }
}

// ---- C vii: sessions survive a restart -------------------------------------------------------

#[tokio::test]
async fn sessions_persist_hashed_and_logout_removes_them() {
    use std::os::unix::fs::PermissionsExt;
    let dir = web_setup("x1a_sessions");
    let app = vault::http::app(&dir).unwrap();
    let pair = login(&app, "alice", PW, "10.9.0.5").await;
    let id = pair.split('=').nth(1).unwrap();
    let file = dir.join("sessions.json");
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains(id), "raw session id must not be stored");
    assert!(text.contains(&vault::config::sha256_hex(id.as_bytes())));
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);

    let app2 = vault::http::app(&dir).unwrap(); // "restart"
    let v = send(&app2, "GET", "/view/projects/a.md", &[cookie_header(&pair)], "").await;
    assert_eq!(v.status, StatusCode::OK);

    let out = send(&app2, "POST", "/logout", &form_headers(vec![cookie_header(&pair)]).into_iter().map(|(k, v)| if k == "cookie" { (k, format!("vault_csrf={CSRF}; {pair}")) } else { (k, v) }).collect::<Vec<_>>(), &format!("csrf={CSRF}")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    let app3 = vault::http::app(&dir).unwrap();
    let v = send(&app3, "GET", "/view/projects/a.md", &[cookie_header(&pair)], "").await;
    assert_eq!(v.status, StatusCode::SEE_OTHER, "logged out for good");
}
