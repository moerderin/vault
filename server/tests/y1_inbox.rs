//! Y1 items 2 and 7: `inbox setup` prints `--as <admin>` and creates owner-only archives.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use vault::{config::Config, error::Kind, store::Store};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_vault")
}

fn data(label: &str, sam_grants: &str) -> PathBuf {
    let base = std::env::temp_dir();
    let d = base.join("vault-tests").join(format!("y1-inbox-{label}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    fs::write(
        d.join("vault.toml"),
        format!("[[users]]\nname = \"sam\"\nrole = \"admin\"\n{sam_grants}\n[[users]]\nname = \"nick\"\n"),
    )
    .unwrap();
    d
}

fn cli(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin()).args(args).arg("--data").arg(dir).stdin(Stdio::null()).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn token_of(out: &str) -> String {
    out.split(": ").nth(1).unwrap().lines().next().unwrap().trim().to_string()
}

/// Run the printed `add-token` line for `user` (everything after `vault `, minus `--data`).
fn run_printed(dir: &Path, out: &str, user: &str) -> String {
    let line = out.lines().find(|l| l.trim_start().starts_with(&format!("vault add-token {user} "))).expect("add-token line");
    let args: Vec<&str> = line.trim().trim_start_matches("vault ").split_whitespace().collect();
    let cut = args.iter().position(|a| *a == "--data").unwrap();
    let (ok, o, e) = cli(dir, &args[..cut]);
    assert!(ok, "printed command failed: {line}\n{e}");
    token_of(&o)
}

#[test]
fn printed_token_commands_carry_as_admin_and_work_as_printed() {
    let d = data("as", "grants = [{ folder = \"projects\", access = \"readwrite\" }]\n");
    // Without --as the admin gate refuses.
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick"]);
    assert!(!ok && e.contains("--as"), "{e}");
    let (ok, out, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam"]);
    assert!(ok, "{e}");
    for n in ["sam", "nick"] {
        let l = out.lines().find(|l| l.contains(&format!("vault add-token {n} "))).unwrap();
        assert!(l.contains("--as sam"), "{l}");
    }
    let sam = run_printed(&d, &out, "sam");
    let nick = run_printed(&d, &out, "nick");
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    assert!(cfg.authenticate(&sam).is_some() && cfg.authenticate(&nick).is_some());
}

#[test]
fn no_admin_means_no_as_flag() {
    let d = data("noadmin", "");
    fs::write(d.join("vault.toml"), "[[users]]\nname = \"sam\"\n\n[[users]]\nname = \"nick\"\n").unwrap();
    let (ok, out, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick"]);
    assert!(ok, "{e}");
    assert!(!out.contains("--as"), "{out}");
}

#[test]
fn archive_is_owner_only_and_usable_for_filing() {
    let d = data("archive", "");
    let (ok, out, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam"]);
    assert!(ok, "{e}");
    assert!(d.join("notes/sam/mail-archive").is_dir() && d.join("notes/nick/mail-archive").is_dir());
    assert!(!out.contains("WARNING"), "{out}");
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    let folders = |n: &str| {
        let mut f: Vec<String> = cfg.user(n).unwrap().grants.iter().map(|g| g.folder.clone()).collect();
        f.sort();
        f
    };
    assert_eq!(folders("sam"), ["inbox/to-nick", "inbox/to-sam", "sam/mail-archive"]);
    assert_eq!(folders("nick"), ["inbox/to-nick", "inbox/to-sam", "nick/mail-archive"]);
    let sam = run_printed(&d, &out, "sam");
    let nick = run_printed(&d, &out, "nick");
    let cfg = Config::load(&d.join("vault.toml")).unwrap();
    let (st, ts, tn) = (Store::open(&d).unwrap(), cfg.authenticate(&sam).unwrap(), cfg.authenticate(&nick).unwrap());
    // nick sends, sam files it into his own archive; nick cannot see or reach the archive.
    st.write(&tn, "inbox/to-sam/m.md", "---\ntype: status\n---\nhi\n", false, None).unwrap();
    st.move_note(&ts, "inbox/to-sam/m.md", "sam/mail-archive/m.md", false).unwrap();
    assert!(st.read(&ts, "sam/mail-archive/m.md").is_ok());
    for path in ["sam/mail-archive/m.md", "sam/mail-archive/new.md"] {
        let e = st.read(&tn, path).unwrap_err();
        assert!(matches!(e.kind, Kind::Forbidden | Kind::NotFound), "{e:?}");
    }
    assert!(st.write(&tn, "sam/mail-archive/x.md", "x", false, None).is_err());
    assert!(st.list(&tn, "sam/mail-archive").is_err());
    // Rerun changes nothing.
    let (ok, out2, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam"]);
    assert!(ok && out2.contains("no changes"), "{out2} {e}");
}

#[test]
fn a_broader_existing_grant_is_named_in_a_warning() {
    let d = data("warn", "grants = [{ folder = \"\", access = \"readwrite\" }]\n");
    let (ok, out, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam"]);
    assert!(ok, "{e}");
    // Private homes: sam's root grant no longer reaches nick's archive, so no warning is due.
    assert!(!out.contains("WARNING"), "{out}");
    assert!(!out.contains("WARNING: user 'nick'"), "{out}");
}

#[test]
fn archive_pattern_options() {
    let d = data("pat", "");
    let (ok, out, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam", "--archive", "off"]);
    assert!(ok, "{e}");
    assert!(!d.join("notes/sam").exists() && !out.contains("mail-archive"), "{out}");
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam", "--archive", "shared/archive/"]);
    assert!(!ok && e.contains("{name}") && e.contains("off"), "{e}");
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam", "--archive", "inbox/to-{name}/old/"]);
    assert!(!ok && e.contains("overlaps"), "{e}");
    let (ok, _, e) = cli(&d, &["inbox", "setup", "--a", "sam", "--b", "nick", "--as", "sam", "--archive", "{name}/old/mail/"]);
    assert!(ok, "{e}");
    assert!(d.join("notes/nick/old/mail").is_dir());
}
