use std::{
    env, fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use shelf::{
    auth,
    config::{allows, now_secs, check_token_strength, hash_token, sha256_hex, Access, Config, Grant, Role, Token, User},
    http,
    paths,
    util::{b64url, random_bytes},
};

const USAGE: &str = "usage:
  shelf --version | healthcheck [--bind ADDR]   (healthcheck: GET /healthz, exit 0 or 1)
  shelf init --data DIR [--bind ADDR] [--host NAME] [--public]   (--public: https site, needs --host; first run: data dir, shelf.toml, server key; never overwrites)
  shelf serve --data DIR [--bind ADDR]          (SHELF_DATA; address: --bind, SHELF_BIND, `bind` in shelf.toml, else 127.0.0.1:8787)
  shelf add-user NAME [--admin] [--as ADMIN] [--data DIR]   (password: prompt, or one line on stdin)
  shelf set-password NAME [--as ADMIN] [--data DIR]         (password: prompt, or one line on stdin)
  shelf grant NAME FOLDER read|readwrite [--as ADMIN] [--data DIR]
  shelf add-token USER LABEL [--grant FOLDER:read|readwrite]... [--as ADMIN] [--data DIR]
  shelf add-user NAME [--role owner|member]     (owner = admin role, member = user)
  shelf new-token --user U --root P[,P] --access read|readwrite --label L [--expires-days N] [--as ADMIN] [--data DIR]
  shelf list-tokens [--user U]  |  shelf revoke-token LABEL (or --label L)
  shelf grant add|list|rm --user U --folder F --access A     (rm and list need no --access)
  shelf hash-token                              (token on stdin, min 32 chars, prints sha256)
  Once any admin user exists, user/grant commands need --as <admin>. There is no web admin.
  shelf peer ...  |  shelf inbox ...            (federation; inbox: setup --a U --b U [--pattern inbox/to-{name}/] [--archive {name}/mail-archive/|off])
  shelf new-token                               (prints a fresh token and its sha256)";

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("--version") | Some("-V") | Some("version") => {
            println!("shelf {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("peer") => shelf::peer::cli::run(&args[2..]),
        Some("inbox") => shelf::inbox::run(&args[2..]),
        Some("healthcheck") => healthcheck(&args[2..]),
        Some("init") => init(&args[2..]),
        Some("serve") => serve(&args[2..]).await,
        Some("add-user") => with_config(&args[2..], cmd_add_user),
        Some("set-password") => with_config(&args[2..], cmd_set_password),
        Some("grant") => with_config(&args[2..], cmd_grant_dispatch),
        Some("list-tokens") => with_config(&args[2..], cmd_list_tokens),
        Some("revoke-token") => with_config(&args[2..], cmd_revoke_token),
        Some("add-token") => with_config(&args[2..], cmd_add_token),
        Some("hash-token") => hash_token_cmd(),
        Some("new-token") if args[2..].is_empty() => new_token_cmd(),
        Some("new-token") => with_config(&args[2..], cmd_new_token),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

/// Split `--data DIR` (or SHELF_DATA) and `--admin` etc. from positional arguments.
struct Opts {
    data: Option<PathBuf>,
    positional: Vec<String>,
    admin: bool,
    acting: Option<String>,
    grants: Vec<String>,
    bind: Option<String>,
    user: Option<String>,
    root: Option<String>,
    access: Option<String>,
    label: Option<String>,
    folder: Option<String>,
    role: Option<String>,
    expires_days: Option<String>,
    host: Option<String>,
    public: bool,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        data: env::var("SHELF_DATA").ok().map(PathBuf::from),
        positional: Vec::new(),
        admin: false,
        acting: None,
        grants: Vec::new(),
        bind: None,
        user: None,
        root: None,
        access: None,
        label: None,
        folder: None,
        role: None,
        expires_days: None,
        host: None,
        public: false,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data" => {
                o.data = Some(PathBuf::from(args.get(i + 1).ok_or("--data needs a value")?));
                i += 1;
            }
            "--admin" => o.admin = true,
            "--public" => o.public = true,
            "--as" => {
                o.acting = Some(args.get(i + 1).ok_or("--as needs an admin name")?.clone());
                i += 1;
            }
            "--bind" => {
                o.bind = Some(args.get(i + 1).ok_or("--bind needs ADDR")?.clone());
                i += 1;
            }
            "--user" | "--root" | "--access" | "--label" | "--folder" | "--role" | "--expires-days" | "--host" => {
                let v = args.get(i + 1).ok_or_else(|| format!("{} needs a value", args[i]))?.clone();
                match args[i].as_str() {
                    "--user" => o.user = Some(v),
                    "--root" => o.root = Some(v),
                    "--access" => o.access = Some(v),
                    "--label" => o.label = Some(v),
                    "--folder" => o.folder = Some(v),
                    "--role" => o.role = Some(v),
                    "--host" => o.host = Some(v),
                    _ => o.expires_days = Some(v),
                }
                i += 1;
            }
            "--grant" => {
                o.grants.push(args.get(i + 1).ok_or("--grant needs FOLDER:ACCESS")?.clone());
                i += 1;
            }
            other if other.starts_with("--") => return Err(format!("unknown argument '{other}'")),
            other => o.positional.push(other.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

fn parse_access(s: &str) -> Result<Access, String> {
    match s {
        "read" => Ok(Access::Read),
        "readwrite" => Ok(Access::ReadWrite),
        other => Err(format!("access must be 'read' or 'readwrite', not '{other}'")),
    }
}

fn parse_grant(folder: &str, access: &str) -> Result<Grant, String> {
    let folder = paths::grant_folder(folder).map_err(|e| e.message)?;
    Ok(Grant { folder, access: parse_access(access)? })
}

/// Load `shelf.toml`, run the command on it, and save on success.
fn with_config(args: &[String], f: fn(&mut Config, &Opts, &Path) -> Result<String, String>) -> i32 {
    let opts = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    let Some(data) = opts.data.clone() else {
        eprintln!("--data DIR or SHELF_DATA is required");
        return 2;
    };
    if let Err(e) = fs::create_dir_all(&data) {
        eprintln!("cannot create {}: {e}", data.display());
        return 1;
    }
    let path = data.join("shelf.toml");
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
    if let Err(e) = cfg.require_admin(opts.acting.as_deref()) {
        eprintln!("{e}");
        return 1;
    }
    match f(&mut cfg, &opts, &data) {
        Ok(msg) => {
            if let Err(e) = cfg.save(&path) {
                eprintln!("cannot write {}: {e}", path.display());
                return 1;
            }
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

/// Read a password. On a terminal: prompt with echo off (refuses to continue if echo cannot be
/// turned off). Otherwise: one line from stdin. Never echoed, never logged.
fn read_password(prompt: &str) -> Result<String, String> {
    let line = if io::stdin().is_terminal() {
        eprint!("{prompt}");
        io::stderr().flush().ok();
        stty(false)?;
        let mut buf = String::new();
        let read = io::stdin().lock().read_line(&mut buf);
        let _ = stty(true);
        eprintln!();
        read.map_err(|e| e.to_string())?;
        buf
    } else {
        let mut buf = String::new();
        io::stdin().lock().read_line(&mut buf).map_err(|e| e.to_string())?;
        buf
    };
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    if pw.chars().count() < auth::MIN_PASSWORD_LEN {
        return Err(format!("password must be at least {} characters", auth::MIN_PASSWORD_LEN));
    }
    Ok(pw)
}

fn stty(echo: bool) -> Result<(), String> {
    let arg = if echo { "echo" } else { "-echo" };
    let status = Command::new("stty")
        .arg(arg)
        .stdin(Stdio::inherit())
        .status()
        .map_err(|e| format!("cannot run stty to hide input: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("cannot turn off terminal echo; pipe the password on stdin instead".to_string())
    }
}

fn name_arg(o: &Opts) -> Result<String, String> {
    match o.positional.first() {
        Some(n) if !n.is_empty() => Ok(n.clone()),
        _ => Err("a user name is required".to_string()),
    }
}

fn cmd_add_user(cfg: &mut Config, o: &Opts, _data: &Path) -> Result<String, String> {
    let name = name_arg(o)?;
    shelf::config::check_user_name(&name).map_err(|e| e.message)?;
    if cfg.user(&name).is_some() {
        return Err(format!("user '{name}' already exists (use set-password)"));
    }
    let pw = read_password("New password: ")?;
    let hash = auth::hash_password(&pw).map_err(|e| e.message)?;
    cfg.users.push(User {
        name: name.clone(),
        role: match o.role.as_deref() {
            Some("owner") => Role::Admin,
            Some("member") | None => if o.admin { Role::Admin } else { Role::User },
            Some(other) => return Err(format!("role must be 'owner' or 'member', not '{other}'")),
        },
        quota_mb: None,
        password_hash: Some(hash),
        grants: Vec::new(),
    });
    Ok(format!("added user {name}"))
}

fn cmd_set_password(cfg: &mut Config, o: &Opts, _data: &Path) -> Result<String, String> {
    let name = name_arg(o)?;
    if cfg.user(&name).is_none() {
        return Err(format!("no user '{name}'"));
    }
    let pw = read_password("New password: ")?;
    let hash = auth::hash_password(&pw).map_err(|e| e.message)?;
    if let Some(u) = cfg.users.iter_mut().find(|u| u.name == name) {
        u.password_hash = Some(hash);
    }
    // The running server ends this user's sessions on its own: a session carries a fingerprint
    // of the password hash it was made under.
    Ok(format!("password set for {name}"))
}

fn cmd_grant(cfg: &mut Config, o: &Opts, _data: &Path) -> Result<String, String> {
    let (name, folder, access) = match o.positional.as_slice() {
        [n, f, a] => (n.clone(), f.clone(), a.clone()),
        _ => return Err("usage: shelf grant NAME FOLDER read|readwrite".to_string()),
    };
    let grant = parse_grant(&folder, &access)?;
    let user = cfg
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| format!("no user '{name}'"))?;
    match user.grants.iter_mut().find(|g| g.folder == grant.folder) {
        Some(existing) => existing.access = existing.access.max(grant.access),
        None => user.grants.push(grant.clone()),
    }
    let access = if grant.access == Access::ReadWrite { "readwrite" } else { "read" };
    Ok(format!("granted {name}: {} ({access})", paths::show_folder(&grant.folder)))
}

fn cmd_add_token(cfg: &mut Config, o: &Opts, _data: &Path) -> Result<String, String> {
    let (user, label) = match o.positional.as_slice() {
        [u, l] => (u.clone(), l.clone()),
        _ => return Err("usage: shelf add-token USER LABEL [--grant FOLDER:read|readwrite]...".to_string()),
    };
    if cfg.tokens.iter().any(|t| t.label == label) {
        return Err(format!("token label '{label}' already exists"));
    }
    let owner = cfg.user(&user).ok_or_else(|| format!("no user '{user}'"))?.grants.clone();
    let mut grants = Vec::new();
    for spec in &o.grants {
        let (folder, access) = spec
            .rsplit_once(':')
            .ok_or_else(|| format!("--grant needs FOLDER:ACCESS, got '{spec}'"))?;
        let g = parse_grant(folder, access)?;
        if !allows(&owner, &g) {
            return Err(format!("user '{user}' does not have {access} on '{}'; a token cannot exceed its user", paths::show_folder(&g.folder)));
        }
        grants.push(g);
    }
    let token = format!("shelf_at_{}", b64url(&random_bytes::<32>()));
    let hash = hash_token(&token);
    cfg.tokens.push(Token { label: label.clone(), user: user.clone(), sha256: hash, grants });
    Ok(format!("token for {user} ({label}): {token}\nstore it now; only its hash is kept"))
}

/// `shelf healthcheck [--bind ADDR]`: GET /healthz on the bind address (default `SHELF_BIND` or
/// 127.0.0.1:8787; a wildcard host becomes loopback). Exit 0 when it answers 200 with `"ok":true`.
fn healthcheck(args: &[String]) -> i32 {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;
    let opts = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    let cfg_bind = opts.data.as_ref().and_then(|d| Config::load(&d.join("shelf.toml")).ok()).and_then(|c| c.bind);
    let bind = shelf::config::resolve_bind(opts.bind.as_deref(), env::var("SHELF_BIND").ok().as_deref(), cfg_bind.as_deref());
    let (host, port) = match bind.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(['[', ']']).to_string(), p.to_string()),
        None => ("127.0.0.1".to_string(), bind.clone()),
    };
    let host = if host.is_empty() || host == "0.0.0.0" {
        "127.0.0.1".to_string()
    } else if host == "::" {
        "::1".to_string()
    } else {
        host
    };
    let result = (|| -> Result<(), String> {
        let addr = (host.as_str(), port.parse::<u16>().map_err(|e| format!("bad port: {e}"))?)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .next()
            .ok_or("no address")?;
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(3))).ok();
        s.set_write_timeout(Some(Duration::from_secs(3))).ok();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf);
        if text.starts_with("HTTP/1.1 200") && text.contains("\"ok\":true") {
            Ok(())
        } else {
            Err("unexpected answer".to_string())
        }
    })();
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("unhealthy ({bind}): {e}");
            1
        }
    }
}

fn cmd_grant_dispatch(cfg: &mut Config, o: &Opts, data: &Path) -> Result<String, String> {
    match o.positional.as_slice() {
        [sub] if matches!(sub.as_str(), "add" | "list" | "rm") => {
            let sub = sub.clone();
            let user_name = o.user.clone();
            match sub.as_str() {
                "list" => {
                    let mut out = Vec::new();
                    for u in cfg.users.iter().filter(|u| user_name.as_deref().is_none_or(|n| n == u.name)) {
                        for g in &u.grants {
                            let a = if g.access == Access::ReadWrite { "readwrite" } else { "read" };
                            out.push(format!("{}\t{}\t{a}", u.name, g.folder));
                        }
                    }
                    Ok(if out.is_empty() { "(no grants)".to_string() } else { out.join("\n") })
                }
                "add" => {
                    let (n, f, a) = (need(&o.user, "--user")?, need_folder(&o.folder)?, need(&o.access, "--access")?);
                    let mut o2 = Opts { positional: vec![n, f, a], ..clone_opts(o) };
                    o2.user = None;
                    cmd_grant(cfg, &o2, data)
                }
                _ => {
                    let n = need(&o.user, "--user")?;
                    let folder = paths::grant_folder(&need_folder(&o.folder)?).map_err(|e| e.message)?;
                    let user = cfg.users.iter_mut().find(|u| u.name == n).ok_or_else(|| format!("no user '{n}'"))?;
                    let before = user.grants.len();
                    user.grants.retain(|g| g.folder != folder);
                    if user.grants.len() == before {
                        return Err(format!("{n} has no grant on '{}'", paths::show_folder(&folder)));
                    }
                    // A token cannot outlive its user's grant: authenticate() intersects, so
                    // token grants on this folder stop working at once.
                    Ok(format!("removed grant {n}: {}", paths::show_folder(&folder)))
                }
            }
        }
        _ => cmd_grant(cfg, o, data),
    }
}

fn clone_opts(o: &Opts) -> Opts {
    Opts {
        data: o.data.clone(),
        positional: o.positional.clone(),
        admin: o.admin,
        acting: o.acting.clone(),
        grants: o.grants.clone(),
        bind: o.bind.clone(),
        user: o.user.clone(),
        root: o.root.clone(),
        access: o.access.clone(),
        label: o.label.clone(),
        folder: o.folder.clone(),
        role: o.role.clone(),
        public: o.public,
        expires_days: o.expires_days.clone(),
        host: o.host.clone(),
    }
}

fn need(v: &Option<String>, flag: &str) -> Result<String, String> {
    v.clone().filter(|s| !s.is_empty()).ok_or_else(|| format!("{flag} is required"))
}

/// `--folder`: present (it may be empty, `.` or `/`, which all mean the whole tree).
fn need_folder(v: &Option<String>) -> Result<String, String> {
    v.clone().ok_or_else(|| "--folder is required (use \"\", . or / for the whole tree)".to_string())
}

fn cmd_new_token(cfg: &mut Config, o: &Opts, _data: &Path) -> Result<String, String> {
    let user = need(&o.user, "--user")?;
    let label = need(&o.label, "--label")?;
    let access = need(&o.access, "--access")?;
    let roots = o.root.clone().ok_or("--root is required (use \"\", . or / for the whole tree)")?;
    if cfg.tokens.iter().any(|t| t.label == label) {
        return Err(format!("token label '{label}' already exists"));
    }
    let owner = cfg.user(&user).ok_or_else(|| format!("no user '{user}'"))?.grants.clone();
    let mut grants = Vec::new();
    // A lone "", "." or "/" is the whole tree. Inside a list an empty item is a typo (a stray
    // comma must never widen a token to everything), so it is refused.
    let items: Vec<&str> = if matches!(roots.trim(), "" | "." | "/" | "./") { vec!["/"] } else { roots.split(',').collect() };
    for r in items {
        if r.trim().is_empty() {
            return Err("--root has an empty item; write the whole tree as a single / (or .)".to_string());
        }
        let g = parse_grant(r.trim(), &access)?;
        if !allows(&owner, &g) {
            return Err(format!("user '{user}' does not have {access} on '{}'; a token cannot exceed its user", paths::show_folder(&g.folder)));
        }
        grants.push(g);
    }
    let expires = match &o.expires_days {
        Some(d) => {
            let n: u64 = d.parse().map_err(|_| "--expires-days must be a whole number of days".to_string())?;
            if n == 0 {
                return Err("--expires-days must be at least 1".to_string());
            }
            Some(now_secs() + n * 86_400)
        }
        None => None,
    };
    let token = format!("shelf_at_{}", b64url(&random_bytes::<32>()));
    cfg.tokens.push(Token { label: label.clone(), user: user.clone(), sha256: hash_token(&token), grants });
    if let Some(e) = expires {
        cfg.token_expiry.insert(label.clone(), e);
    }
    Ok(format!("token for {user} ({label}): {token}\nstore it now; only its hash is kept"))
}

fn cmd_list_tokens(cfg: &mut Config, o: &Opts, _data: &Path) -> Result<String, String> {
    let mut out = Vec::new();
    for t in cfg.tokens.iter().filter(|t| o.user.as_deref().is_none_or(|n| n == t.user)) {
        let roots: Vec<String> = t
            .grants
            .iter()
            .map(|g| format!("{}:{}", g.folder, if g.access == Access::ReadWrite { "readwrite" } else { "read" }))
            .collect();
        let exp = match cfg.token_expiry.get(&t.label) {
            Some(e) if *e <= now_secs() => "expired".to_string(),
            Some(e) => format!("expires_unix={e}"),
            None => "no expiry".to_string(),
        };
        out.push(format!("{}\t{}\t{}\t{exp}", t.label, t.user, roots.join(",")));
    }
    Ok(if out.is_empty() { "(no tokens)".to_string() } else { out.join("\n") })
}

fn cmd_revoke_token(cfg: &mut Config, o: &Opts, _data: &Path) -> Result<String, String> {
    let label = o.label.clone().or_else(|| o.positional.first().cloned()).ok_or("token label required")?;
    let before = cfg.tokens.len();
    cfg.tokens.retain(|t| t.label != label);
    if cfg.tokens.len() == before {
        return Err(format!("no token '{label}'"));
    }
    cfg.token_expiry.remove(&label);
    Ok(format!("revoked token {label}"))
}

async fn serve(args: &[String]) -> i32 {
    let opts = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    let Some(data) = opts.data else {
        eprintln!("--data DIR or SHELF_DATA is required");
        return 2;
    };
    let cfg_loaded = Config::load(&data.join("shelf.toml"));
    // Precedence: --bind, SHELF_BIND, `bind` in shelf.toml, 127.0.0.1:8787.
    let bind = shelf::config::resolve_bind(
        opts.bind.as_deref(),
        env::var("SHELF_BIND").ok().as_deref(),
        cfg_loaded.as_ref().ok().and_then(|c| c.bind.as_deref()),
    );
    if let Err(e) = shelf::config::check_bind(&bind) {
        eprintln!("bad bind address: {e}");
        return 2;
    }
    let mut trust_proxy = Vec::new();
    if let Ok(cfg) = cfg_loaded {
        if let Err(e) = shelf::config::check_http_loopback(cfg.allow_http_loopback, &bind) {
            eprintln!("{e}");
            return 1;
        }
        for w in shelf::config::public_warnings(&bind, &cfg) {
            if w.starts_with("WARNING") {
                eprintln!("shelf: {w}");
            } else {
                eprintln!("shelf: warning: {w}");
            }
        }
        trust_proxy = cfg.trust_proxy.clone();
    }
    let app = match http::app(&data) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {bind}: {e}");
            return 1;
        }
    };
    let addr = listener.local_addr().map(|a| a.to_string()).unwrap_or(bind);
    println!("shelf listening on {addr}, data dir {}", data.display());
    match http::serve_with(listener, app, http::ServeLimits { exempt: trust_proxy, ..Default::default() }).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("server error: {e}");
            1
        }
    }
}

/// `shelf init --data DIR [--bind ADDR] [--host NAME]`: first-run setup. Creates the data
/// directory, `notes/`, a default `shelf.toml` (no users, no tokens, no secrets, `trust_proxy`
/// empty) and the server key, then prints the next steps. Safe to run again: an existing
/// `shelf.toml` and key are kept untouched.
fn init(args: &[String]) -> i32 {
    let opts = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    let Some(data) = opts.data.clone() else {
        eprintln!("--data DIR or SHELF_DATA is required");
        return 2;
    };
    match init_at(&data, opts.bind.as_deref(), opts.host.as_deref(), opts.public) {
        Ok(lines) => {
            for l in lines {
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

fn init_at(data: &Path, bind: Option<&str>, host: Option<&str>, public: bool) -> Result<Vec<String>, String> {
    if public && host.is_none() {
        return Err("--public needs --host NAME (the public DNS name of this server, for example notes.example.com)".to_string());
    }
    if let Some(b) = bind {
        shelf::config::check_bind(b)?;
    }
    let host = match host {
        Some(h) => {
            let h = h.trim().to_ascii_lowercase();
            if !shelf::peer::registry::valid_peer_name(&h) {
                return Err(format!("--host '{h}' must be a lowercase DNS name (optional :port), for example notes.example.com"));
            }
            Some(h)
        }
        None => None,
    };
    let mut lines = Vec::new();
    for d in [data.to_path_buf(), data.join("notes")] {
        if !d.is_dir() {
            fs::create_dir_all(&d).map_err(|e| format!("cannot create {}: {e}", d.display()))?;
            lines.push(format!("created {}", d.display()));
        }
    }
    let path = data.join("shelf.toml");
    let path_existed = path.exists();
    if path_existed {
        let cfg = Config::load(&path).map_err(|e| format!("existing {} is not valid, left untouched: {e}", path.display()))?;
        lines.push(format!("kept existing {} ({} user(s)); --bind and --host were not applied, edit the file to change them", path.display(), cfg.users.len()));
    } else {
        let mut text = String::from(
            "# Shelf config. Created by `shelf init`. `shelf add-user`, `grant` and `add-token` rewrite this file\n\
# (comments are not kept), so keep notes elsewhere. No secrets belong here except password hashes.\n\n",
        );
        match bind {
            Some(b) => text.push_str(&format!("# Address `shelf serve` listens on (--bind and SHELF_BIND override it).\nbind = \"{b}\"\n\n")),
            None => text.push_str("# Address `shelf serve` listens on (--bind and SHELF_BIND override it). Default 127.0.0.1:8787.\n# bind = \"0.0.0.0:8787\"\n\n"),
        }
        if public {
            text.push_str(
                "# Public https site (`shelf init --public`): every cookie is Secure and HSTS is sent.\n\
# Logging in over plain http (for example the LAN address) will not work; use the public name.\n\
public_https = true\n\n\
# !!! MUST be set to the reverse proxy's / tunnel's address (as the server sees it) before real use !!!\n\
# Until then every visitor looks like one client: one person can rate-limit or lock out everybody, and\n\
# the audit log names the proxy. `shelf serve` prints a WARNING while this is empty. Measure the address\n\
# first, then list it as a single /32, for example trust_proxy = [\"172.17.0.1/32\"]; avoid wide ranges.\n\
# trust_proxy = []\n\n",
            );
        } else {
            text.push_str(
                "# Reverse proxies whose X-Forwarded-For / CF-Connecting-IP headers are believed, as addresses or CIDR\n\
# ranges, for example [\"192.0.2.5/32\"] or [\"172.16.0.0/12\"]. Empty trusts nothing. `true` is refused.\n\
trust_proxy = []\n\n",
            );
        }
        match &host {
            Some(h) => text.push_str(&format!("[peer]\n# This server's public name as other Shelf servers address it.\nhost = \"{h}\"\n")),
            None => text.push_str("# [peer]\n# host = \"notes.example.com\"   # this server's public name, needed before pairing with another Shelf\n"),
        }
        Config::parse(&text).map_err(|e| format!("internal error, default config does not parse: {}", e.message))?;
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            f.write_all(text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            f.sync_all().ok();
        }
        lines.push(format!("wrote {}", path.display()));
    }
    let key_existed = shelf::peer::identity::key_path(data).exists();
    let id = shelf::peer::identity::Identity::load_or_create(data).map_err(|e| format!("server key: {}", e.message))?;
    lines.push(format!(
        "{} server key {} (fingerprint {})",
        if key_existed { "kept" } else { "created" },
        shelf::peer::identity::key_path(data).display(),
        id.fingerprint_groups()
    ));
    let d = data.display();
    lines.push("next steps:".to_string());
    lines.push(format!("  1. shelf add-user NAME --admin --data {d}     (first user; the password is asked, never typed on the command line)"));
    lines.push(format!("  2. shelf grant add --user NAME --folder / --access readwrite --as NAME --data {d}     (/ is the whole tree)"));
    lines.push(format!("  3. shelf add-token NAME agent --grant /:readwrite --as NAME --data {d}     (a bearer token for agents, shown once)"));
    lines.push(format!("  4. shelf serve --data {d}{}", bind.map(|b| format!(" --bind {b}")).unwrap_or_default()));
    if public && !path_existed {
        lines.push(format!("  !! before real use: set trust_proxy = [\"<proxy address>/32\"] in {} (uncomment the line); serve warns until it is set", path.display()));
    }
    Ok(lines)
}

fn hash_token_cmd() -> i32 {
    let mut input = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut input) {
        eprintln!("cannot read stdin: {e}");
        return 1;
    }
    let token = input.trim();
    if let Err(e) = check_token_strength(token) {
        eprintln!("{e}");
        return 1;
    }
    println!("{}", hash_token(token));
    0
}

fn new_token_cmd() -> i32 {
    let mut buf = [0u8; 32];
    let read = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf));
    if let Err(e) = read {
        eprintln!("cannot read /dev/urandom: {e}");
        return 1;
    }
    let token: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    println!("token:  {token}");
    println!("sha256: {}", sha256_hex(token.as_bytes()));
    0
}
