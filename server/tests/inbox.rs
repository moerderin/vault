//! I2: `vault inbox setup`. Temp dirs only.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use vault::{config::Config, error::Kind, store::Store};

static N: AtomicU32 = AtomicU32::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_vault")
}

fn data(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-inbox-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes/notes")).unwrap();
    fs::write(d.join("notes/notes/secret.md"), "# secret\n").unwrap();
    fs::write(
        d.join("vault.toml"),
        "[[users]]\nname = \"sam\"\ngrants = [{ folder = \"notes\", access = \"readwrite\" }]\n\n[[users]]\nname = \"nick\"\n",
    )
    .unwrap();
    d
}

fn cli(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin())
        .args(args)
        .arg("--data")
        .arg(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn token_of(out: &str) -> String {
    out.split(": ").nth(1).unwrap().lines().next().unwrap().trim().to_string()
}

#[test]
fn setup_makes_folders_and_grants_and_the_tokens_work() {
    let d = data("setup");
    let (ok, out, err) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick"]);
    assert!(ok, "{err}");
    assert!(out.contains("vault add-token sam sam-inbox --grant inbox/to-sam:readwrite --grant inbox/to-nick:readwrite"), "{out}");
    assert!(out.contains("vault add-token nick nick-inbox"), "{out}");
    assert!(d.join("notes/inbox/to-sam").is_dir() && d.join("notes/inbox/to-nick").is_dir());

    let (ok, nick_out, e) = cli(&d, &["add-token", "nick", "nick-inbox", "--grant", "inbox/to-sam:readwrite", "--grant", "inbox/to-nick:readwrite"]);
    assert!(ok, "{e}");
    let (ok, sam_out, e) = cli(&d, &["add-token", "sam", "sam-inbox", "--grant", "inbox/to-sam:readwrite", "--grant", "inbox/to-nick:readwrite"]);
    assert!(ok, "{e}");
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    let nick = cfg.authenticate(&token_of(&nick_out)).unwrap();
    let sam = cfg.authenticate(&token_of(&sam_out)).unwrap();
    let store = Store::open(&d).unwrap();

    store.write(&nick, "inbox/to-sam/x.md", "---\ntype: status\n---\nhello\n", false, None).unwrap();
    let r = store.read(&sam, "inbox/to-sam/x.md").unwrap();
    assert!(r.content.contains("hello"));
    // Bob sees his own sent mail too, and nothing else.
    store.read(&nick, "inbox/to-sam/x.md").unwrap();
    let e = store.read(&nick, "notes/secret.md").unwrap_err();
    assert!(matches!(e.kind, Kind::Forbidden | Kind::NotFound), "{e:?}");
    let e = store.write(&nick, "notes/other.md", "x", false, None).unwrap_err();
    assert!(matches!(e.kind, Kind::Forbidden | Kind::NotFound), "{e:?}");
    // The users' own grants: each has the two inbox folders and an own archive (sam keeps his old grant).
    let nick_user = cfg.user("nick").unwrap();
    let mut f: Vec<&str> = nick_user.grants.iter().map(|g| g.folder.as_str()).collect();
    f.sort();
    assert_eq!(f, ["inbox/to-nick", "inbox/to-sam", "nick/mail-archive"]);
}

#[test]
fn rerun_changes_nothing() {
    let d = data("rerun");
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick"]);
    assert!(ok, "{e}");
    let before = fs::read_to_string(d.join("vault.toml")).unwrap();
    let mtime = fs::metadata(d.join("vault.toml")).unwrap().modified().unwrap();
    let (ok, out, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick"]);
    assert!(ok, "{e}");
    assert!(out.contains("no changes"), "{out}");
    assert_eq!(fs::read_to_string(d.join("vault.toml")).unwrap(), before);
    assert_eq!(fs::metadata(d.join("vault.toml")).unwrap().modified().unwrap(), mtime);
}

#[test]
fn custom_pattern_and_input_checks() {
    let d = data("pattern");
    let (ok, out, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--pattern", "mail/for-{name}/"]);
    assert!(ok, "{e}");
    assert!(d.join("notes/mail/for-sam").is_dir() && d.join("notes/mail/for-nick").is_dir(), "{out}");
    assert!(!d.join("notes/inbox").exists());
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--pattern", "mail/shared/"]);
    assert!(!ok && e.contains("{name}"), "{e}");
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "ghost"]);
    assert!(!ok && e.contains("no user 'ghost'") && e.contains("sam, nick"), "{e}");
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "sam"]);
    assert!(!ok && e.contains("different"), "{e}");
    let (ok, _, e) = cli(&d, &["inbox", "frobnicate"]);
    assert!(!ok && e.contains("valid options: setup"), "{e}");
}
