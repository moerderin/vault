use std::{
    env, fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use shelf::{
    auth,
    config::{allows, check_token_strength, hash_token, sha256_hex, Access, Config, Grant, Role, Token, User},
    http,
    paths,
    util::{b64url, random_bytes},
};

const USAGE: &str = "usage:
  shelf serve --data DIR [--bind ADDR]          (default 127.0.0.1:8787, or SHELF_DATA)
  shelf add-user NAME [--admin] [--as ADMIN] [--data DIR]   (password: prompt, or one line on stdin)
  shelf set-password NAME [--as ADMIN] [--data DIR]         (password: prompt, or one line on stdin)
  shelf grant NAME FOLDER read|readwrite [--as ADMIN] [--data DIR]
  shelf add-token USER LABEL [--grant FOLDER:read|readwrite]... [--as ADMIN] [--data DIR]
  shelf hash-token                              (token on stdin, min 32 chars, prints sha256)
  Once any admin user exists, user/grant commands need --as <admin>. There is no web admin.
  shelf new-token                               (prints a fresh token and its sha256)";

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("serve") => serve(&args[2..]).await,
        Some("add-user") => with_config(&args[2..], cmd_add_user),
        Some("set-password") => with_config(&args[2..], cmd_set_password),
        Some("grant") => with_config(&args[2..], cmd_grant),
        Some("add-token") => with_config(&args[2..], cmd_add_token),
        Some("hash-token") => hash_token_cmd(),
        Some("new-token") => new_token_cmd(),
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
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        data: env::var("SHELF_DATA").ok().map(PathBuf::from),
        positional: Vec::new(),
        admin: false,
        acting: None,
        grants: Vec::new(),
        bind: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data" => {
                o.data = Some(PathBuf::from(args.get(i + 1).ok_or("--data needs a value")?));
                i += 1;
            }
            "--admin" => o.admin = true,
            "--as" => {
                o.acting = Some(args.get(i + 1).ok_or("--as needs an admin name")?.clone());
                i += 1;
            }
            "--bind" => {
                o.bind = Some(args.get(i + 1).ok_or("--bind needs ADDR")?.clone());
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
    let folder = paths::normalize(folder).map_err(|e| e.message)?;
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
    if cfg.user(&name).is_some() {
        return Err(format!("user '{name}' already exists (use set-password)"));
    }
    let pw = read_password("New password: ")?;
    let hash = auth::hash_password(&pw).map_err(|e| e.message)?;
    cfg.users.push(User {
        name: name.clone(),
        role: if o.admin { Role::Admin } else { Role::User },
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
    Ok(format!("granted {name}: {} ({access})", grant.folder))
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
            return Err(format!("user '{user}' does not have {access} on '{}'; a token cannot exceed its user", g.folder));
        }
        grants.push(g);
    }
    let token = format!("shelf_at_{}", b64url(&random_bytes::<32>()));
    let hash = hash_token(&token);
    cfg.tokens.push(Token { label: label.clone(), user: user.clone(), sha256: hash, grants });
    Ok(format!("token for {user} ({label}): {token}\nstore it now; only its hash is kept"))
}

async fn serve(args: &[String]) -> i32 {
    let opts = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    let bind = opts.bind.clone().unwrap_or_else(|| String::from("127.0.0.1:8787"));
    let Some(data) = opts.data else {
        eprintln!("--data DIR or SHELF_DATA is required");
        return 2;
    };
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
    match http::serve(listener, app).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("server error: {e}");
            1
        }
    }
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
