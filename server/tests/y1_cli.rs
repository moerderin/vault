//! Y1 items 1, 3, 4: `vault init`, bind precedence, root grants. Temp dirs only, 127.0.0.1:0.

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_vault")
}

fn data_dir(name: &str) -> PathBuf {
    let base = std::env::temp_dir();
    let d = base.join("vault-tests").join(name);
    let _ = fs::remove_dir_all(&d);
    d
}

fn cli(args: &[&str], stdin: Option<&str>) -> (bool, String, String) {
    let mut child = Command::new(bin())
        .args(args)
        .env_remove("VAULT_BIND")
        .env_remove("VAULT_DATA")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut si = child.stdin.take().unwrap();
        if let Some(t) = stdin {
            if let Err(e) = si.write_all(t.as_bytes()) {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
            }
        }
    }
    let out = child.wait_with_output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn d(p: &Path) -> &str {
    p.to_str().unwrap()
}

// ---- item 1: init -------------------------------------------------------------------------

#[test]
fn init_creates_everything_and_never_overwrites() {
    let dir = data_dir("y1-init");
    let (ok, out, err) = cli(&["init", "--data", d(&dir), "--bind", "0.0.0.0:8787", "--host", "Notes.Example.com"], None);
    assert!(ok, "{err}");
    assert!(dir.join("notes").is_dir());
    assert!(dir.join("keys/server.ed25519").is_file());
    let toml = fs::read_to_string(dir.join("vault.toml")).unwrap();
    let cfg = vault::config::Config::parse(&toml).unwrap();
    assert!(cfg.trust_proxy.is_empty() && cfg.users.is_empty() && cfg.tokens.is_empty());
    assert_eq!(cfg.peer_host.as_deref(), Some("notes.example.com"));
    assert_eq!(cfg.bind.as_deref(), Some("0.0.0.0:8787"));
    assert!(!toml.contains("password_hash") && !toml.contains("sha256"), "no secrets: {toml}");
    assert!(out.contains("next steps:") && out.contains("add-user") && out.contains("serve --data"), "{out}");
    let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(dir.join("vault.toml")).unwrap().permissions());
    assert_eq!(mode & 0o077, 0, "config is private");

    // Run again with different options: nothing is overwritten.
    let key = fs::read(dir.join("keys/server.ed25519")).unwrap();
    fs::write(dir.join("vault.toml"), format!("{toml}\n# my edit\n")).unwrap();
    let (ok, out2, err) = cli(&["init", "--data", d(&dir), "--host", "other.example.org"], None);
    assert!(ok, "{err}");
    assert!(out2.contains("kept existing"), "{out2}");
    assert!(fs::read_to_string(dir.join("vault.toml")).unwrap().contains("# my edit"));
    assert!(fs::read_to_string(dir.join("vault.toml")).unwrap().contains("notes.example.com"));
    assert_eq!(fs::read(dir.join("keys/server.ed25519")).unwrap(), key);
}

#[test]
fn init_without_options_gives_a_valid_default_and_the_server_starts_from_it() {
    let dir = data_dir("y1-init-default");
    let (ok, _, err) = cli(&["init", "--data", d(&dir)], None);
    assert!(ok, "{err}");
    let cfg = vault::config::Config::load(&dir.join("vault.toml")).unwrap();
    assert!(cfg.peer_host.is_none() && cfg.bind.is_none());
    // The next-step commands work on it.
    let (ok, _, err) = cli(&["add-user", "sam", "--admin", "--data", d(&dir)], Some("a-long-password\n"));
    assert!(ok, "{err}");
    let (ok, out, err) = cli(&["grant", "add", "--user", "sam", "--folder", "/", "--access", "readwrite", "--as", "sam", "--data", d(&dir)], None);
    assert!(ok, "{err}");
    assert!(out.contains("whole tree"), "{out}");
}

#[test]
fn init_rejects_bad_options_with_a_clear_message() {
    let dir = data_dir("y1-init-bad");
    let (ok, _, err) = cli(&["init", "--data", d(&dir), "--bind", "nonsense"], None);
    assert!(!ok && err.contains("127.0.0.1:8787"), "{err}");
    let (ok, _, err) = cli(&["init", "--data", d(&dir), "--host", "has spaces"], None);
    assert!(!ok && err.contains("DNS name"), "{err}");
    assert!(!dir.join("vault.toml").exists(), "nothing written after a refused option");
    let (ok, _, _) = cli(&["init"], None);
    assert!(!ok, "--data is required");
}

#[test]
fn init_keeps_an_invalid_existing_config_untouched() {
    let dir = data_dir("y1-init-broken");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("vault.toml"), "trust_proxy = true\n").unwrap();
    let (ok, _, err) = cli(&["init", "--data", d(&dir)], None);
    assert!(!ok && err.contains("left untouched"), "{err}");
    assert_eq!(fs::read_to_string(dir.join("vault.toml")).unwrap(), "trust_proxy = true\n");
}

// ---- item 3: bind precedence ---------------------------------------------------------------

fn serve_line(dir: &Path, args: &[&str], env: Option<(&str, &str)>) -> (Child, String) {
    let mut c = Command::new(bin());
    c.arg("serve").arg("--data").arg(dir).args(args).env_remove("VAULT_BIND").env_remove("VAULT_DATA");
    if let Some((k, v)) = env {
        c.env(k, v);
    }
    let mut child = c.stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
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
    let line = rx.recv_timeout(Duration::from_secs(60)).unwrap_or_default();
    (child, line)
}

#[test]
fn resolve_bind_precedence() {
    use vault::config::resolve_bind as r;
    assert_eq!(r(Some("1.1.1.1:1"), Some("2.2.2.2:2"), Some("3.3.3.3:3")), "1.1.1.1:1");
    assert_eq!(r(None, Some("2.2.2.2:2"), Some("3.3.3.3:3")), "2.2.2.2:2");
    assert_eq!(r(None, Some(""), Some("3.3.3.3:3")), "3.3.3.3:3");
    assert_eq!(r(None, None, Some("3.3.3.3:3")), "3.3.3.3:3");
    assert_eq!(r(None, None, None), "127.0.0.1:8787");
}

#[test]
fn serve_honors_vault_bind_and_the_flag_beats_it() {
    let dir = data_dir("y1-bind");
    fs::create_dir_all(dir.join("notes")).unwrap();
    // VAULT_BIND alone is used.
    let (mut c, line) = serve_line(&dir, &[], Some(("VAULT_BIND", "127.0.0.1:0")));
    let _ = c.kill();
    let _ = c.wait();
    assert!(line.contains("listening on 127.0.0.1:"), "{line}");
    assert!(!line.contains(":8787"), "{line}");
    // --bind beats VAULT_BIND (VAULT_BIND would be refused as garbage).
    let (mut c, line) = serve_line(&dir, &["--bind", "127.0.0.1:0"], Some(("VAULT_BIND", "garbage")));
    let _ = c.kill();
    let _ = c.wait();
    assert!(line.contains("listening on 127.0.0.1:"), "{line}");
    // The config's bind is used when nothing else is given.
    fs::write(dir.join("vault.toml"), "bind = \"127.0.0.1:0\"\n").unwrap();
    let (mut c, line) = serve_line(&dir, &[], None);
    let _ = c.kill();
    let _ = c.wait();
    assert!(line.contains("listening on 127.0.0.1:") && !line.contains(":8787"), "{line}");
    // VAULT_BIND beats the config.
    fs::write(dir.join("vault.toml"), "bind = \"203.0.113.9:1\"\n").unwrap();
    let (mut c, line) = serve_line(&dir, &[], Some(("VAULT_BIND", "127.0.0.1:0")));
    let _ = c.kill();
    let _ = c.wait();
    assert!(line.contains("listening on 127.0.0.1:"), "{line}");
}

#[test]
fn a_bad_bind_in_the_config_is_refused_with_a_message() {
    assert!(vault::config::Config::parse("bind = \"no-port\"\n").unwrap_err().message.contains("127.0.0.1:8787"));
}

// ---- item 4: root grants -------------------------------------------------------------------

#[test]
fn the_whole_tree_can_be_granted_as_empty_dot_or_slash() {
    let dir = data_dir("y1-root");
    fs::create_dir_all(&dir).unwrap();
    let p = d(&dir).to_string();
    for who in ["a", "b", "c"] {
        let (ok, _, e) = cli(&["add-user", who, "--data", &p], Some("a-long-password\n"));
        assert!(ok, "{e}");
    }
    for (who, folder) in [("a", ""), ("b", "."), ("c", "/")] {
        let (ok, out, e) = cli(&["grant", "add", "--user", who, "--folder", folder, "--access", "read", "--data", &p], None);
        assert!(ok, "{folder:?}: {e}");
        assert!(out.contains("whole tree"), "{out}");
    }
    let cfg = vault::config::Config::load(&dir.join("vault.toml")).unwrap();
    for who in ["a", "b", "c"] {
        let g = &cfg.user(who).unwrap().grants;
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].folder, "");
    }
    // positional form, add-token --grant and new-token --root accept it too
    let (ok, out, e) = cli(&["grant", "a", "/", "readwrite", "--data", &p], None);
    assert!(ok && out.contains("whole tree"), "{e}");
    let (ok, _, e) = cli(&["add-token", "a", "t1", "--grant", "/:read", "--data", &p], None);
    assert!(ok, "{e}");
    let (ok, _, e) = cli(&["new-token", "--user", "a", "--root", "/", "--access", "read", "--label", "t2", "--data", &p], None);
    assert!(ok, "{e}");
    let (ok, _, e) = cli(&["new-token", "--user", "a", "--root", "", "--access", "read", "--label", "t3", "--data", &p], None);
    assert!(ok, "{e}");
    // a stray comma never widens a token to the root
    let (ok, _, e) = cli(&["new-token", "--user", "a", "--root", "x,,y", "--access", "read", "--label", "t4", "--data", &p], None);
    assert!(!ok && e.contains("empty item"), "{e}");
    // removal by the same spelling
    let (ok, out, e) = cli(&["grant", "rm", "--user", "b", "--folder", "/", "--data", &p], None);
    assert!(ok && out.contains("whole tree"), "{e}");
    // a normal path still refuses leading slashes and dots segments
    let (ok, _, e) = cli(&["grant", "add", "--user", "a", "--folder", "/etc", "--access", "read", "--data", &p], None);
    assert!(!ok && e.contains("absolute"), "{e}");
    let (ok, _, e) = cli(&["grant", "add", "--user", "a", "--folder", "x", "--access", "write", "--data", &p], None);
    assert!(!ok && e.contains("'read' or 'readwrite'"), "{e}");
}

// ---- K: `init --public` and the public-mode startup warnings ------------------------------

#[test]
fn init_public_writes_https_config_and_a_commented_trust_proxy() {
    let dir = data_dir("k-init-public");
    // --public without --host is refused and writes nothing.
    let (ok, _, err) = cli(&["init", "--data", d(&dir), "--public"], None);
    assert!(!ok && err.contains("--public needs --host"), "{err}");
    assert!(!dir.join("vault.toml").exists());

    let (ok, out, err) = cli(&["init", "--data", d(&dir), "--public", "--host", "Vault.Example.com"], None);
    assert!(ok, "{err}");
    let toml = fs::read_to_string(dir.join("vault.toml")).unwrap();
    let cfg = vault::config::Config::parse(&toml).unwrap();
    assert!(cfg.public_https, "{toml}");
    assert_eq!(cfg.peer_host.as_deref(), Some("vault.example.com"));
    assert!(cfg.trust_proxy.is_empty());
    assert!(toml.contains("# trust_proxy = []"), "trust_proxy line is commented: {toml}");
    assert!(toml.contains("MUST be set to the reverse proxy"), "{toml}");
    assert!(!toml.lines().any(|l| l.trim_start().starts_with("trust_proxy")), "no active trust_proxy line: {toml}");
    assert!(out.contains("set trust_proxy"), "next steps remind about trust_proxy: {out}");

    // A plain init is unchanged: not public, trust_proxy active and empty.
    let plain = data_dir("k-init-plain");
    let (ok, _, err) = cli(&["init", "--data", d(&plain), "--host", "a.example.com"], None);
    assert!(ok, "{err}");
    let t = fs::read_to_string(plain.join("vault.toml")).unwrap();
    assert!(!vault::config::Config::parse(&t).unwrap().public_https);
}

#[test]
fn public_mode_warns_when_trust_proxy_is_empty_or_peer_host_unset() {
    use vault::config::{public_warnings, Config};
    // The config `init --public` writes: both warnings, even on a loopback bind.
    let fresh = Config::parse("public_https = true\n[peer]\nhost = \"vault.example.com\"\n").unwrap();
    let w = public_warnings("127.0.0.1:8787", &fresh);
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("WARNING") && w[0].contains("trust_proxy is empty") && w[0].contains("ONE address"), "{w:?}");
    let w = public_warnings("0.0.0.0:8787", &Config::parse("public_https = true\n").unwrap());
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(w.iter().any(|x| x.contains("trust_proxy is empty")) && w.iter().any(|x| x.contains("[peer] host")), "{w:?}");
    // Fully set: silent.
    let ok = Config::parse("public_https = true\ntrust_proxy = [\"172.17.0.1/32\"]\n[peer]\nhost = \"vault.example.com\"\n").unwrap();
    assert!(public_warnings("0.0.0.0:8787", &ok).is_empty());
    // Not public mode and loopback: no peer-host warning, as before.
    assert!(public_warnings("127.0.0.1:8787", &Config::parse("").unwrap()).is_empty());
}
