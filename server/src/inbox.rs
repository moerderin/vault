//! Inbox convention (`vault inbox ...`). Only command: `setup`.
//!
//! `vault inbox setup --a sam --b nick [--pattern inbox/to-{name}/] [--archive {name}/mail-archive/]
//! [--data DIR] [--as ADMIN]` creates one mail folder per user (the pattern with `{name}`
//! replaced) and gives each of the two users readwrite on both folders (the sender can see what
//! was sent), and nothing else. It also creates one archive folder per user (default
//! `<user>/mail-archive/`, `--archive off` skips it) with a readwrite grant for that user alone;
//! the other user gets nothing there. Any other user whose existing grants still cover an archive
//! folder (a whole-tree grant, say) is named in a warning, because setup cannot take that away.
//! It prints the `add-token` commands, with `--as <admin>` once the server has an admin.
//! Running it again changes nothing. The note format inside
//! the folders is configured separately (`[[inbox_schema]]`, see `status.rs`).

use std::{env, fs, path::PathBuf};

use crate::{
    config::{allows, Access, Config, Grant, Role},
    paths,
};

/// Commands `vault inbox` accepts.
pub const COMMANDS: &[&str] = &["setup"];
pub const DEFAULT_PATTERN: &str = "inbox/to-{name}/";
pub const DEFAULT_ARCHIVE: &str = "{name}/mail-archive/";

const USAGE: &str = "usage: vault inbox setup --a USER --b USER [--pattern inbox/to-{name}/] [--archive {name}/mail-archive/ | off] [--data DIR] [--as ADMIN]
  commands: setup";

/// Run `vault inbox <args>`. Returns the process exit code (0 ok, 1 failed, 2 usage).
pub fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("setup") => {}
        Some("--help") | Some("-h") | Some("help") => {
            println!("{USAGE}");
            return 0;
        }
        Some(other) => {
            eprintln!("unknown inbox command '{other}'; valid options: {}\n{USAGE}", COMMANDS.join(", "));
            return 2;
        }
        None => {
            eprintln!("{USAGE}");
            return 2;
        }
    }
    let (mut a, mut b, mut pattern, mut acting) = (None, None, DEFAULT_PATTERN.to_string(), None);
    let mut archive = DEFAULT_ARCHIVE.to_string();
    let mut data = env::var("VAULT_DATA").ok().map(PathBuf::from);
    let mut i = 1;
    while i < args.len() {
        let key = args[i].as_str();
        let Some(val) = args.get(i + 1) else {
            eprintln!("{key} needs a value\n{USAGE}");
            return 2;
        };
        match key {
            "--a" => a = Some(val.clone()),
            "--b" => b = Some(val.clone()),
            "--pattern" => pattern = val.clone(),
            "--archive" => archive = val.clone(),
            "--data" => data = Some(PathBuf::from(val)),
            "--as" => acting = Some(val.clone()),
            other => {
                eprintln!("unknown option '{other}'; valid options: --a, --b, --pattern, --archive, --data, --as\n{USAGE}");
                return 2;
            }
        }
        i += 2;
    }
    let (Some(a), Some(b)) = (a, b) else {
        eprintln!("--a and --b (two user names) are required\n{USAGE}");
        return 2;
    };
    let Some(data) = data else {
        eprintln!("--data DIR or VAULT_DATA is required");
        return 2;
    };
    let path = data.join("vault.toml");
    let _lock = match Config::lock(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot lock {}: {e}", path.display());
            return 1;
        }
    };
    let mut cfg = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if let Err(e) = cfg.require_admin(acting.as_deref()) {
        eprintln!("{e}");
        return 1;
    }
    let archive = if archive == "off" { None } else { Some(archive.as_str()) };
    match setup(&mut cfg, &data, &a, &b, &pattern, archive, acting.as_deref()) {
        Ok(out) => {
            if out.config_changed {
                if let Err(e) = cfg.save(&path) {
                    eprintln!("cannot write {}: {e}", path.display());
                    return 1;
                }
            }
            for l in out.lines {
                println!("{l}");
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

pub struct SetupOutcome {
    pub config_changed: bool,
    pub lines: Vec<String>,
}

/// Folder for `name` under `pattern`.
pub fn folder_for(pattern: &str, name: &str) -> Result<String, String> {
    if !pattern.contains("{name}") {
        return Err(format!("--pattern must contain {{name}}, for example {DEFAULT_PATTERN} (got '{pattern}')"));
    }
    paths::normalize(&pattern.replace("{name}", name)).map_err(|e| format!("folder for '{name}': {}", e.message))
}

/// Archive folder for `name` under the archive pattern.
pub fn archive_for(pattern: &str, name: &str) -> Result<String, String> {
    if !pattern.contains("{name}") {
        return Err(format!("--archive must contain {{name}}, for example {DEFAULT_ARCHIVE}, or be 'off' (got '{pattern}')"));
    }
    let f = paths::normalize(&pattern.replace("{name}", name)).map_err(|e| format!("archive folder for '{name}': {}", e.message))?;
    if f.is_empty() {
        return Err("--archive must name a folder, not the whole tree".to_string());
    }
    Ok(f)
}

/// Create the two folders and grants in `cfg` (the caller saves it). Idempotent.
pub fn setup(
    cfg: &mut Config,
    data: &std::path::Path,
    a: &str,
    b: &str,
    pattern: &str,
    archive: Option<&str>,
    acting: Option<&str>,
) -> Result<SetupOutcome, String> {
    if a == b {
        return Err("--a and --b must be two different users".to_string());
    }
    for n in [a, b] {
        if cfg.user(n).is_none() {
            let known: Vec<&str> = cfg.users.iter().map(|u| u.name.as_str()).collect();
            return Err(format!("no user '{n}' (add it first with `vault add-user`); existing users: {}", if known.is_empty() { "none".into() } else { known.join(", ") }));
        }
    }
    let fa = folder_for(pattern, a)?;
    let fb = folder_for(pattern, b)?;
    if fa == fb || paths::related(&fa, &fb) {
        return Err(format!("the folders for '{a}' and '{b}' overlap ({fa}, {fb}); the pattern must give each user a separate folder"));
    }
    // Owner-only archive folders (none when `--archive off`).
    let archives: Option<(String, String)> = match archive {
        None => None,
        Some(ap) => {
            let (xa, xb) = (archive_for(ap, a)?, archive_for(ap, b)?);
            if xa == xb || paths::related(&xa, &xb) {
                return Err(format!("the archive folders for '{a}' and '{b}' overlap ({xa}, {xb}); give each user a separate archive"));
            }
            for x in [&xa, &xb] {
                for f in [&fa, &fb] {
                    if paths::related(x, f) {
                        return Err(format!("archive folder '{x}' overlaps the mail folder '{f}'; the archive must be separate (it is readable by its owner only)"));
                    }
                }
            }
            Some((xa, xb))
        }
    };
    let mut lines = Vec::new();
    let mut changed = false;
    let archive_list: Vec<&String> = archives.iter().flat_map(|(x, y)| [x, y]).collect();
    for f in [&fa, &fb].into_iter().chain(archive_list.iter().copied()) {
        let dir = data.join("notes").join(f);
        if !dir.is_dir() {
            fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            lines.push(format!("created folder {f}/"));
            changed = true;
        }
    }
    let mut config_changed = false;
    for n in [a, b] {
        let user = cfg.users.iter_mut().find(|u| u.name == n).expect("checked above");
        for f in [&fa, &fb] {
            let g = Grant { folder: f.clone(), access: Access::ReadWrite };
            if !allows(&user.grants, &g) {
                user.grants.retain(|x| !(x.folder == g.folder));
                user.grants.push(g);
                lines.push(format!("granted {n}: {f} (readwrite)"));
                config_changed = true;
                changed = true;
            }
        }
    }
    if let Some((xa, xb)) = &archives {
        for (n, x) in [(a, xa), (b, xb)] {
            let user = cfg.users.iter_mut().find(|u| u.name == n).expect("checked above");
            let g = Grant { folder: x.clone(), access: Access::ReadWrite };
            if !allows(&user.grants, &g) {
                user.grants.retain(|y| y.folder != g.folder);
                user.grants.push(g);
                lines.push(format!("granted {n}: {x} (readwrite, archive: {n} only)"));
                config_changed = true;
                changed = true;
            }
        }
        // Who else can read an archive through grants that already existed?
        for (owner, x) in [(a, xa), (b, xb)] {
            for u in cfg.users.iter().filter(|u| u.name != owner) {
                // Inside a user's private home a broader grant does not open it (PRIVATE-HOMES.md).
                if crate::config::home_owner(cfg, x).is_none() && u.grants.iter().any(|g| paths::covers(&g.folder, x)) {
                    lines.push(format!(
                        "WARNING: user '{}' can also read {x} (owner: {owner}) through an existing broader grant ({}); narrow that grant if the archive must be private",
                        u.name,
                        u.grants.iter().filter(|g| paths::covers(&g.folder, x)).map(|g| paths::show_folder(&g.folder)).collect::<Vec<_>>().join(", ")
                    ));
                }
            }
        }
    }
    if !changed {
        lines.push("inbox already set up, no changes".to_string());
    }
    // Once an admin exists every user/grant command needs `--as <admin>`.
    let as_admin = match acting {
        Some(n) => format!(" --as {n}"),
        None => cfg.users.iter().find(|u| u.role == Role::Admin).map(|u| format!(" --as {}", u.name)).unwrap_or_default(),
    };
    lines.push("create tokens (only their hashes are stored, so run these and keep the output):".to_string());
    for n in [a, b] {
        let (own, theirs) = if n == a { (&fa, &fb) } else { (&fb, &fa) };
        // Private homes: only the home's owner may have a token issued that reaches it, so the
        // archive grant is printed only for the user running the command (anyone else makes that
        // token themself on the account page).
        let caller = acting.map(str::to_string).or_else(|| cfg.users.iter().find(|u| u.role == Role::Admin).map(|u| u.name.clone()));
        let arch = archives
            .as_ref()
            .filter(|_| caller.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(n)))
            .map(|(xa, xb)| format!(" --grant {}:readwrite", if n == a { xa } else { xb }))
            .unwrap_or_default();
        lines.push(format!(
            "  vault add-token {n} {n}-inbox --grant {own}:readwrite --grant {theirs}:readwrite{arch}{as_admin} --data {}",
            data.display()
        ));
    }
    Ok(SetupOutcome { config_changed, lines })
}
