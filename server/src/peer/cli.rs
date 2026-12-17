//! Federation: `vault peer ...` CLI. A thin client over the admin endpoints of a RUNNING server
//! (`/v1/admin/peers/...`, handshake.rs); it never touches `peers.toml` itself, so the server's
//! registry lock and audit trail always apply.
//!
//! ```text
//! vault peer invite  [--expires 1h|6h|24h]
//! vault peer accept  INVITE [--alias A] [--fingerprint FP] [--yes]
//! vault peer approve NAME   [--alias A] [--fingerprint FP] [--yes]
//! vault peer list    [--format table|json]
//! vault peer revoke  NAME [--yes]
//! vault peer alias   NAME ALIAS
//! vault peer grant add  --peer P --user U --folder F --access read|readwrite [--expires-days N]
//! vault peer grant list [--peer P] [--user U] [--all] [--format table|json]
//! vault peer grant rm   --id ID | --peer P --user U --folder F
//! common: --url URL (default $VAULT_URL or http://127.0.0.1:8787)
//!         --token-file F (else $VAULT_TOKEN: bearer token of an admin user)
//!         --server NAME  (this server's public name; default: the Host of --url)
//! ```
//!
//! Fingerprints are shown in groups of four. Pairing needs a human check against the value the
//! other admin read out over another channel: `accept` and `approve` ask for it (typed or via
//! `--fingerprint`), and the server compares it again. `--yes` skips every prompt for scripts;
//! with `--yes` and no `--fingerprint` the fingerprint shown is trusted as is (and a warning says
//! so). Exit codes: 0 ok, 1 refused or failed, 2 usage.

use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, Write},
    time::Duration,
};

use serde_json::{json, Value};

use crate::{
    config,
    error::{Result, VaultError},
    peer::{
        client::{remote_error, Http},
        handshake::decode_invite,
        identity,
    },
    util,
};

const DEFAULT_URL: &str = "http://127.0.0.1:8787";
const EXPIRES: &[&str] = &["1h", "6h", "24h"];
const ACCESS: &[&str] = &["read", "readwrite"];
const FORMATS: &[&str] = &["table", "json"];
const TIMEOUT: Duration = Duration::from_secs(15);

const USAGE: &str = "usage:
  vault peer invite  [--expires 1h|6h|24h]
  vault peer accept  INVITE [--alias A] [--fingerprint FP] [--yes]
  vault peer approve NAME   [--alias A] [--fingerprint FP] [--yes]
  vault peer list    [--format table|json]
  vault peer revoke  NAME [--yes]
  vault peer alias   NAME ALIAS
  vault peer rotate-key [--force]   (new server key, announced to every active peer; old key works 24 h more)
  vault peer grant add  --peer P --user U --folder F --access read|readwrite [--expires-days N]
  vault peer grant list [--peer P] [--user U] [--all] [--format table|json]
  vault peer grant rm   --id ID | --peer P --user U --folder F   (revokes; takes effect on the peer's next call)
  common: --url URL (or $VAULT_URL; default http://127.0.0.1:8787), --token-file F (or $VAULT_TOKEN),
          --server NAME (this server's public name; default: the host of --url)";

/// Settings that normally come from the environment (a struct so tests need no env vars).
#[derive(Debug, Clone, Default)]
pub struct Env {
    pub url: Option<String>,
    pub token: Option<String>,
}

/// Run `vault peer <args>` against the real environment, stdin and stdout.
pub fn run(args: &[String]) -> i32 {
    let env = Env { url: std::env::var("VAULT_URL").ok(), token: std::env::var("VAULT_TOKEN").ok() };
    let stdin = std::io::stdin();
    run_with(args, &env, &mut stdin.lock(), &mut std::io::stdout(), &mut std::io::stderr())
}

/// The testable entry point: all input and output go through the given streams.
pub fn run_with(args: &[String], env: &Env, input: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match dispatch(args, env, input, out) {
        Ok(code) => code,
        Err(Fail::Usage(m)) => {
            let _ = writeln!(err, "vault peer: {m}\n{USAGE}");
            2
        }
        Err(Fail::Refused(m)) => {
            let _ = writeln!(err, "vault peer: {m}");
            1
        }
        Err(Fail::Api(e)) => {
            let reason = e.details.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str).map(|r| format!(" ({r})")).unwrap_or_default();
            let _ = writeln!(err, "vault peer: {}{reason}: {}", e.code(), e.message);
            1
        }
    }
}

enum Fail {
    Usage(String),
    Refused(String),
    Api(VaultError),
}

impl From<VaultError> for Fail {
    fn from(e: VaultError) -> Fail {
        Fail::Api(e)
    }
}

fn usage(m: impl Into<String>) -> Fail {
    Fail::Usage(m.into())
}

/// Parsed arguments of one command.
pub(crate) struct Args {
    pub positional: Vec<String>,
    valued: HashMap<String, String>,
    flags: HashSet<String>,
}

impl Args {
    pub(crate) fn get(&self, k: &str) -> Option<&str> {
        self.valued.get(k).map(String::as_str)
    }
    pub(crate) fn flag(&self, k: &str) -> bool {
        self.flags.contains(k)
    }
}

/// `valued` options take one value, `flags` take none; anything else is refused with the list.
fn parse_args(args: &[String], valued: &[&str], flags: &[&str]) -> std::result::Result<Args, String> {
    let (mut positional, mut v, mut f) = (Vec::new(), HashMap::new(), HashSet::new());
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if valued.contains(&a) {
            let val = args.get(i + 1).ok_or_else(|| format!("{a} needs a value"))?;
            if v.insert(a.to_string(), val.clone()).is_some() {
                return Err(format!("{a} given twice"));
            }
            i += 1;
        } else if flags.contains(&a) {
            f.insert(a.to_string());
        } else if a.starts_with("--") {
            let mut all: Vec<&str> = valued.iter().chain(flags.iter()).copied().collect();
            all.sort_unstable();
            return Err(format!("unknown option '{a}'; valid options here: {}", all.join(", ")));
        } else {
            positional.push(a.to_string());
        }
        i += 1;
    }
    Ok(Args { positional, valued: v, flags: f })
}

/// A choice from a fixed list: anything else is rejected with the valid names.
pub(crate) fn choice(name: &str, value: &str, valid: &[&str]) -> std::result::Result<String, String> {
    if valid.contains(&value) {
        Ok(value.to_string())
    } else {
        Err(format!("invalid {name} '{value}'; valid options: {}", valid.join(", ")))
    }
}

/// Connection to the running server's admin API.
pub(crate) struct Api {
    base: String,
    authority: String,
    token: String,
    pub server: Option<String>,
}

impl Api {
    fn from_args(a: &Args, env: &Env) -> std::result::Result<Api, Fail> {
        let url = a.get("--url").map(str::to_string).or_else(|| env.url.clone()).unwrap_or_else(|| DEFAULT_URL.to_string());
        let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).ok_or_else(|| usage("--url must start with https:// or http://"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("").to_string();
        if authority.is_empty() || authority.contains('@') {
            return Err(usage("--url has no valid host"));
        }
        // The admin token must not cross the network in clear text: http only for loopback.
        if url.starts_with("http://") {
            config::check_http_loopback(true, &url).map_err(|_| usage("plain http is only allowed for a loopback --url (the admin token would travel in clear text); use https://"))?;
        }
        let token = match a.get("--token-file") {
            Some(f) => std::fs::read_to_string(f).map_err(|e| Fail::Refused(format!("cannot read token file {f}: {e}")))?.trim().to_string(),
            None => env.token.clone().unwrap_or_default().trim().to_string(),
        };
        if token.is_empty() {
            return Err(usage("no admin token: set VAULT_TOKEN or pass --token-file FILE"));
        }
        let server = a.get("--server").map(str::to_string);
        Ok(Api { base: url.trim_end_matches('/').to_string(), authority, token, server })
    }

    /// One call; blocks the current thread. The runtime lives in its own thread so this also
    /// works when the caller sits inside another runtime (tests, `#[tokio::main]`).
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let url = format!("{}{}", self.base, path);
        let mut headers = vec![("authorization".to_string(), format!("Bearer {}", self.token))];
        if body.is_some() {
            headers.push(("content-type".to_string(), "application/json".to_string()));
        }
        let raw = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
        let authority = self.authority.clone();
        let method = method.to_string();
        let res = std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| VaultError::internal(format!("cannot start a runtime: {e}")))?;
                rt.block_on(async {
                    let http = Http::new(TIMEOUT);
                    http.request(&method, &url, &headers, raw, &authority, true, TIMEOUT).await
                })
            })
            .join()
        });
        let (status, bytes) = res.map_err(|_| VaultError::internal("the request thread panicked"))??;
        if (200..300).contains(&status) {
            serde_json::from_slice(&bytes).map_err(|_| VaultError::internal("the server answered with something that is not JSON"))
        } else {
            Err(remote_error(&self.authority, status, &bytes))
        }
    }

    fn with_server(&self, mut body: Value) -> Value {
        if let (Some(s), Some(o)) = (&self.server, body.as_object_mut()) {
            o.insert("server".into(), json!(s));
        }
        body
    }
}

fn read_line(input: &mut dyn BufRead) -> String {
    let mut s = String::new();
    let _ = input.read_line(&mut s);
    s.trim().to_string()
}

fn ask_yes(input: &mut dyn BufRead, out: &mut dyn Write, question: &str) -> bool {
    let _ = write!(out, "{question} [y/N] ");
    let _ = out.flush();
    matches!(read_line(input).to_ascii_lowercase().as_str(), "y" | "yes")
}

/// The human check of PROTOCOL section 2: returns the fingerprint to send to the server, or
/// refuses. `shown` is what this server knows (invite or pending record).
fn confirm_fingerprint(a: &Args, shown: &str, who: &str, input: &mut dyn BufRead, out: &mut dyn Write) -> std::result::Result<String, Fail> {
    let _ = writeln!(out, "Fingerprint of {who}:\n  {}", identity::group4(shown));
    let yes = a.flag("--yes");
    let typed = match a.get("--fingerprint") {
        Some(f) => f.to_string(),
        None if yes => {
            let _ = writeln!(out, "WARNING: --yes without --fingerprint: the fingerprint above was NOT checked against what the other admin reads out.");
            shown.to_string()
        }
        None => {
            let _ = write!(out, "Type the fingerprint the other admin read out to you (another channel: phone, Signal): ");
            let _ = out.flush();
            read_line(input)
        }
    };
    if typed.is_empty() {
        return Err(Fail::Refused("no fingerprint typed; nothing was done".into()));
    }
    if !identity::fingerprints_match(&typed, shown) {
        return Err(Fail::Refused(format!("the fingerprint you typed does not match {who}; nothing was done (no network call was made)")));
    }
    // Typed at the prompt means confirmed; a --fingerprint from a script still gets the y/N.
    if a.get("--fingerprint").is_some() && !yes && !ask_yes(input, out, &format!("It matches. Continue with {who}?")) {
        return Err(Fail::Refused("cancelled".into()));
    }
    Ok(typed)
}

fn dispatch(args: &[String], env: &Env, input: &mut dyn BufRead, out: &mut dyn Write) -> std::result::Result<i32, Fail> {
    let Some(cmd) = args.first() else { return Err(usage("missing command")) };
    let rest = &args[1..];
    let with = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut v: Vec<&'static str> = vec!["--url", "--token-file", "--server"];
        v.extend_from_slice(extra);
        v
    };
    match cmd.as_str() {
        "invite" => {
            let a = parse_args(rest, &with(&["--expires"]), &[]).map_err(usage)?;
            if !a.positional.is_empty() {
                return Err(usage("invite takes no arguments"));
            }
            let mut body = json!({});
            if let Some(e) = a.get("--expires") {
                body["expires"] = json!(choice("--expires", e, EXPIRES).map_err(usage)?);
            }
            let api = Api::from_args(&a, env)?;
            let v = api.call("POST", "/v1/admin/peers/invites", Some(api.with_server(body)))?;
            let _ = writeln!(out, "Invite for {} (single use, valid until unix time {}):\n", v["server"].as_str().unwrap_or("?"), v["expires_at"]);
            let _ = writeln!(out, "{}\n", v["invite"].as_str().unwrap_or(""));
            let _ = writeln!(out, "This server's fingerprint (read it out to the other admin over another channel):\n  {}", v["fingerprint"].as_str().unwrap_or(""));
            let _ = writeln!(out, "The invite is a secret while valid: send it only to the admin you mean to pair with.");
            Ok(0)
        }
        "accept" => {
            let a = parse_args(rest, &with(&["--alias", "--fingerprint"]), &["--yes"]).map_err(usage)?;
            let [invite] = a.positional.as_slice() else { return Err(usage("accept needs exactly one INVITE")) };
            let info = decode_invite(invite)?;
            if info.expires <= util::now_secs() {
                return Err(Fail::Refused("this invite has expired; ask the other admin for a new one".into()));
            }
            let _ = writeln!(out, "Invite from {} (valid until unix time {})", info.server, info.expires);
            let fp = confirm_fingerprint(&a, &info.fingerprint, &info.server, input, out)?;
            let api = Api::from_args(&a, env)?;
            let mut body = json!({ "invite": invite, "fingerprint": fp });
            if let Some(al) = a.get("--alias") {
                body["alias"] = json!(al);
            }
            let v = api.call("POST", "/v1/admin/peers/accept", Some(api.with_server(body)))?;
            let _ = writeln!(out, "Handshake sent. {} is {} here (alias '{}').", v["peer"].as_str().unwrap_or("?"), v["status"].as_str().unwrap_or("?"), v["alias"].as_str().unwrap_or(""));
            let _ = writeln!(out, "Next: the other admin runs `vault peer approve` for this server.");
            Ok(0)
        }
        "approve" => {
            let a = parse_args(rest, &with(&["--alias", "--fingerprint"]), &["--yes"]).map_err(usage)?;
            let [name] = a.positional.as_slice() else { return Err(usage("approve needs exactly one peer NAME")) };
            let api = Api::from_args(&a, env)?;
            let list = api.call("GET", "/v1/admin/peers", None)?;
            let peer = list["peers"].as_array().and_then(|p| p.iter().find(|p| p["name"] == json!(name))).cloned();
            let Some(peer) = peer else { return Err(Fail::Refused(format!("no peer named {name}; `vault peer list` shows the known peers"))) };
            if peer["status"] != json!("pending") {
                return Err(Fail::Refused(format!("peer {name} is {}; only pending peers can be approved", peer["status"].as_str().unwrap_or("?"))));
            }
            let fp = confirm_fingerprint(&a, peer["fingerprint"].as_str().unwrap_or(""), name, input, out)?;
            let mut body = json!({ "fingerprint": fp });
            if let Some(al) = a.get("--alias") {
                body["alias"] = json!(al);
            }
            let v = api.call("POST", &format!("/v1/admin/peers/{name}/approve"), Some(api.with_server(body)))?;
            let _ = writeln!(out, "{} is now {} (alias '{}').", v["peer"].as_str().unwrap_or("?"), v["status"].as_str().unwrap_or("?"), v["alias"].as_str().unwrap_or(""));
            Ok(0)
        }
        "list" => {
            let a = parse_args(rest, &with(&["--format"]), &[]).map_err(usage)?;
            if !a.positional.is_empty() {
                return Err(usage("list takes no arguments"));
            }
            let format = choice("--format", a.get("--format").unwrap_or("table"), FORMATS).map_err(usage)?;
            let api = Api::from_args(&a, env)?;
            let v = api.call("GET", "/v1/admin/peers", None)?;
            if format == "json" {
                let _ = writeln!(out, "{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                return Ok(0);
            }
            let peers = v["peers"].as_array().cloned().unwrap_or_default();
            if peers.is_empty() {
                let _ = writeln!(out, "no peers ({} open invites)", v["pending_invites"]);
            }
            for p in &peers {
                let _ = writeln!(out, "{}  {}  alias={}\n    {}", p["name"].as_str().unwrap_or("?"), p["status"].as_str().unwrap_or("?"), p["alias"].as_str().unwrap_or("-"), p["fingerprint"].as_str().unwrap_or(""));
            }
            if !peers.is_empty() {
                let _ = writeln!(out, "({} open invites)", v["pending_invites"]);
            }
            Ok(0)
        }
        "revoke" => {
            let a = parse_args(rest, &with(&[]), &["--yes"]).map_err(usage)?;
            let [name] = a.positional.as_slice() else { return Err(usage("revoke needs exactly one peer NAME")) };
            let api = Api::from_args(&a, env)?;
            if !a.flag("--yes") && !ask_yes(input, out, &format!("Revoke peer {name}? Its calls will be refused at once and re-pairing needs a new invite.")) {
                return Err(Fail::Refused("cancelled".into()));
            }
            let v = api.call("POST", &format!("/v1/admin/peers/{name}/revoke"), Some(json!({})))?;
            let _ = writeln!(out, "{name} is revoked ({} grants ended).", v["grants_revoked"].as_u64().unwrap_or(0));
            if v["notified"] == true {
                let _ = writeln!(out, "The peer was told.");
            } else if let Some(why) = v["notify_error"].as_str() {
                let _ = writeln!(out, "The peer could not be told ({why}); it finds out on its next call.");
            }
            Ok(0)
        }
        "alias" => {
            let a = parse_args(rest, &with(&[]), &[]).map_err(usage)?;
            let [name, alias] = a.positional.as_slice() else { return Err(usage("alias needs NAME and ALIAS")) };
            let api = Api::from_args(&a, env)?;
            let v = api.call("POST", &format!("/v1/admin/peers/{name}/alias"), Some(json!({ "alias": alias })))?;
            let _ = writeln!(out, "{} now has alias '{}'.", v["peer"].as_str().unwrap_or(name), v["alias"].as_str().unwrap_or(alias));
            Ok(0)
        }
        "rotate-key" => {
            let a = parse_args(rest, &with(&[]), &["--force"]).map_err(usage)?;
            if !a.positional.is_empty() {
                return Err(usage("rotate-key takes only --force"));
            }
            let api = Api::from_args(&a, env)?;
            let v = api.call("POST", "/v1/admin/peers/rotate-key", Some(json!({ "force": a.flag("--force") })))?;
            for p in v["peers"].as_array().cloned().unwrap_or_default() {
                let _ = writeln!(out, "  {}  {}{}", p["peer"].as_str().unwrap_or("?"), p["status"].as_str().unwrap_or("?"), p["message"].as_str().map(|m| format!(": {m}")).unwrap_or_default());
            }
            if v["rotated"] == true {
                let _ = writeln!(out, "Key rotated (seq {}). New fingerprint: {}", v["seq"], v["fingerprint"].as_str().unwrap_or("?"));
                if v["forced"] == true {
                    let _ = writeln!(out, "Peers marked failed above did not get the new key and must be paired again.");
                }
                Ok(0)
            } else {
                let _ = writeln!(out, "{}", v["message"].as_str().unwrap_or("not rotated"));
                Ok(1)
            }
        }
        "grant" => grant(rest, env, out),
        other => Err(usage(format!("unknown command '{other}'; valid commands: invite, accept, approve, list, revoke, alias, rotate-key, grant"))),
    }
}

/// `vault peer grant add|list|rm`: the owner's grants to users of a peer (`peer-grants.toml`,
/// edited by the server through `/v1/admin/peer-grants`; the peer's next call sees the change).
fn grant(args: &[String], env: &Env, out: &mut dyn Write) -> std::result::Result<i32, Fail> {
    let Some(sub) = args.first() else { return Err(usage("grant needs add, list or rm")) };
    let rest = &args[1..];
    let base = ["--url", "--token-file", "--server", "--peer", "--user"];
    let with = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut v: Vec<&'static str> = base.to_vec();
        v.extend_from_slice(extra);
        v
    };
    let no_positional = |a: &Args| if a.positional.is_empty() { Ok(()) } else { Err(usage("grant takes only --options")) };
    match sub.as_str() {
        "add" => {
            let a = parse_args(rest, &with(&["--folder", "--access", "--expires-days"]), &[]).map_err(usage)?;
            no_positional(&a)?;
            let need = |k: &str| a.get(k).map(str::to_string).ok_or_else(|| usage(format!("grant add needs {k}")));
            let (peer, user, folder) = (need("--peer")?, need("--user")?, need("--folder")?);
            let access = choice("--access", &need("--access")?, ACCESS).map_err(usage)?;
            let mut body = json!({ "peer": peer, "user": user, "folder": folder, "access": access });
            if let Some(d) = a.get("--expires-days") {
                body["expires_days"] = json!(d.parse::<u64>().map_err(|_| usage("--expires-days must be a whole number"))?);
            }
            let api = Api::from_args(&a, env)?;
            let g = api.call("POST", "/v1/admin/peer-grants", Some(body))?;
            let _ = writeln!(out, "granted {} {} on '{}' (id {})", g["grantee"].as_str().unwrap_or("?"), g["access"].as_str().unwrap_or("?"), g["folder"].as_str().unwrap_or(""), g["id"].as_str().unwrap_or("?"));
            Ok(0)
        }
        "list" => {
            let a = parse_args(rest, &with(&["--format"]), &["--all"]).map_err(usage)?;
            no_positional(&a)?;
            let format = choice("--format", a.get("--format").unwrap_or("table"), FORMATS).map_err(usage)?;
            let api = Api::from_args(&a, env)?;
            let mut q = vec![format!("all={}", u8::from(a.flag("--all")))];
            for (k, f) in [("peer", "--peer"), ("user", "--user")] {
                if let Some(v) = a.get(f) {
                    q.push(format!("{k}={}", query_escape(v)));
                }
            }
            let v = api.call("GET", &format!("/v1/admin/peer-grants?{}", q.join("&")), None)?;
            if format == "json" {
                let _ = writeln!(out, "{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                return Ok(0);
            }
            let rows = v["grants"].as_array().cloned().unwrap_or_default();
            if rows.is_empty() {
                let _ = writeln!(out, "no grants");
            }
            for g in &rows {
                let state = if g["revoked_at"].is_null() { "" } else { "  REVOKED" };
                let _ = writeln!(out, "{}  {}  {}  '{}'{state}", g["id"].as_str().unwrap_or("?"), g["grantee"].as_str().unwrap_or("?"), g["access"].as_str().unwrap_or("?"), g["folder"].as_str().unwrap_or(""));
            }
            Ok(0)
        }
        "rm" => {
            let a = parse_args(rest, &with(&["--folder", "--id"]), &[]).map_err(usage)?;
            no_positional(&a)?;
            let body = match (a.get("--id"), a.get("--peer"), a.get("--user"), a.get("--folder")) {
                (Some(id), None, None, None) => json!({ "id": id }),
                (None, Some(p), Some(u), Some(f)) => json!({ "peer": p, "user": u, "folder": f }),
                _ => return Err(usage("grant rm needs either --id ID, or all of --peer, --user and --folder")),
            };
            let api = Api::from_args(&a, env)?;
            let v = api.call("POST", "/v1/admin/peer-grants/revoke", Some(body))?;
            let n = v["revoked"].as_array().map_or(0, Vec::len);
            let _ = writeln!(out, "revoked {n} grant(s); the peer loses access on its next call");
            Ok(0)
        }
        other => Err(usage(format!("unknown grant command '{other}'; valid options: add, list, rm"))),
    }
}

/// Percent-encode a query value (everything but unreserved characters).
fn query_escape(v: &str) -> String {
    v.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}
