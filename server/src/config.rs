//! Config file (`<data>/vault.toml`): users (role, password hash, grants), agent tokens
//! (stored as sha256), and the `trust_proxy` flag. Missing file means no users and no tokens,
//! so everything is denied (default deny).
//!
//! Grant rule for tokens: a token's effective grants are the pairwise intersection of its own
//! grants and its user's grants (see `intersect`). A token can therefore narrow its user but
//! never widen it, whatever the file says. Creation (`vault add-token`) also refuses a wider grant.

use std::{collections::{HashMap, HashSet}, fs, io::Write, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::{Result, VaultError},
    paths,
    util::Cidr,
};

/// Default session limits: idle 8 hours, absolute 14 days.
pub const DEFAULT_SESSION_IDLE_SECS: u64 = 8 * 3600;
pub const DEFAULT_SESSION_MAX_SECS: u64 = 14 * 86_400;

/// Ordered so that `ReadWrite > Read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    ReadWrite,
}

/// Kind of one frontmatter field in an inbox schema. Named options, nothing else is accepted
/// (a typo in the config file is refused with the list, because serde names the valid variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    Text,
    Date,
    Bool,
    Choice,
}

impl FieldKind {
    pub const OPTIONS: &'static [&'static str] = &["text", "date", "bool", "choice"];
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// One frontmatter field of an inbox schema (`[[inbox_schema.field]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaField {
    pub name: String,
    pub kind: FieldKind,
    /// Missing field is `invalid` unless a `default` fills it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// Allowed values of a `choice` field (the explicit options).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Filled in when the field is missing. For `date`, the word `today` means the current
    /// UTC date at write time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
}

/// Note-format rules for one folder (`[[inbox_schema]]`). Notes under `folder` (longest match
/// wins) are checked and completed on write; notes elsewhere are never touched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxSchema {
    /// Folder prefix the rules apply to ("" is the whole vault).
    pub folder: String,
    /// `false` turns the checks off for this folder (and for anything below it that has no
    /// more specific entry).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enforce: bool,
    /// Frontmatter field the server stamps with the authenticated author; a different value
    /// supplied by the writer is rejected. Absent: nothing is stamped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp_author: Option<String>,
    #[serde(default, rename = "field", skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<SchemaField>,
}

fn validate_schemas(list: &mut [InboxSchema]) -> std::result::Result<(), String> {
    let mut seen = HashSet::new();
    for s in list.iter_mut() {
        s.folder = paths::normalize(&s.folder).map_err(|e| format!("inbox_schema folder: {}", e.message))?;
        if !seen.insert(s.folder.clone()) {
            return Err(format!("inbox_schema: folder '{}' is listed twice", s.folder));
        }
        let mut names = HashSet::new();
        let bad_name = |n: &str| n.is_empty() || n.contains(|c: char| c.is_whitespace() || c == ':' || c == '#');
        if let Some(a) = &s.stamp_author {
            if bad_name(a) {
                return Err(format!("inbox_schema '{}': stamp_author '{a}' is not a valid field name", s.folder));
            }
            names.insert(a.clone());
        }
        for f in &s.fields {
            if bad_name(&f.name) {
                return Err(format!("inbox_schema '{}': '{}' is not a valid field name", s.folder, f.name));
            }
            if !names.insert(f.name.clone()) {
                return Err(format!("inbox_schema '{}': field '{}' is listed twice (or is the stamp_author field)", s.folder, f.name));
            }
            match f.kind {
                FieldKind::Choice if f.values.is_empty() => {
                    return Err(format!("inbox_schema '{}': choice field '{}' needs `values`", s.folder, f.name));
                }
                FieldKind::Choice => {}
                _ if !f.values.is_empty() => {
                    return Err(format!(
                        "inbox_schema '{}': `values` only applies to kind = \"choice\" (field '{}' is {:?}); valid kinds: {}",
                        s.folder, f.name, f.kind, FieldKind::OPTIONS.join(", ")
                    ));
                }
                _ => {}
            }
            if let Some(d) = &f.default {
                crate::status::check_default(f, d)
                    .map_err(|e| format!("inbox_schema '{}': default of '{}': {e}", s.folder, f.name))?;
            }
        }
    }
    Ok(())
}

/// `admin` or `user`. The only effect: once any admin exists, the CLI user and grant
/// management commands need `--as <admin>` (`Config::require_admin`). There is no web or API admin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    #[default]
    User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grant {
    /// Normalized folder prefix. "" is the whole notes root.
    pub folder: String,
    pub access: Access,
}

/// How token reads (`list`, `find`, `read`, `search`, `backlinks`) reach the audit log (SR6 #5).
/// Named options only: `off`, `aggregate` (one line per token, address and minute, with a
/// count) and `all` (one line per read). Anything else is refused with this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditReads {
    Off,
    #[default]
    Aggregate,
    All,
}

impl AuditReads {
    pub const OPTIONS: &'static [&'static str] = &["off", "aggregate", "all"];
}

/// Defaults for the disk limits (SR6 #8). `0` means "no limit" only for the quotas.
pub const DEFAULT_TRASH_MAX_MB: u64 = 512;
pub const DEFAULT_TRASH_KEEP_DAYS: u64 = 30;
pub const DEFAULT_QUOTA_MB: u64 = 4096;
/// Hard size limit of one note in KiB (default and maximum: 2 MiB; the request body limit is 4 MiB).
pub const DEFAULT_MAX_NOTE_KB: u64 = 2048;

/// Guard from `Config::lock`; unlocks on drop.
#[derive(Debug)]
pub struct ConfigLock(fs::File);

impl Drop for ConfigLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Warnings for a server that listens beyond this machine with unsafe-looking settings (SR6 #10):
/// no `trust_proxy` (every client looks like the proxy, so per-address limits collapse), or
/// `public_https` off (session cookies without `Secure`). Empty for a loopback bind unless
/// `public_https = true` (public mode), which is checked whatever the bind address: there an
/// empty `trust_proxy` and an unset `[peer] host` are each reported as a loud WARNING (K).
pub fn public_warnings(bind: &str, cfg: &Config) -> Vec<String> {
    let host = bind.rsplit_once(':').map_or(bind, |(h, _)| h).trim_matches(['[', ']']);
    let loopback = is_loopback_host(host);
    let mut w = Vec::new();
    if cfg.public_https {
        if cfg.trust_proxy.is_empty() {
            w.push(
                "WARNING: public_https = true but trust_proxy is empty: behind a reverse proxy or tunnel every client shares ONE address, so one visitor can rate-limit or lock out everybody and the audit log names the proxy. Set trust_proxy = [\"<the proxy's address>/32\"] in vault.toml (measure the address first; no wide ranges)"
                    .to_string(),
            );
        }
        if cfg.peer_host.is_none() {
            w.push(
                "WARNING: public_https = true but [peer] host is not set: /.well-known/vault answers peer_host_unset and federation pairing is unsafe. Set [peer] host = \"<public name>\" in vault.toml"
                    .to_string(),
            );
        }
    }
    if loopback {
        return w;
    }
    if cfg.trust_proxy.is_empty() && !cfg.public_https {
        w.push(format!(
            "listening on {bind} (not loopback) with trust_proxy empty: if a reverse proxy fronts this server, set trust_proxy = [\"<proxy address>\"] or every client shares one address and the per-address limits and the audit log lose their meaning"
        ));
    }
    if !cfg.public_https {
        w.push(format!(
            "listening on {bind} (not loopback) with public_https = false: session cookies are sent without the Secure flag; set public_https = true when the site is served over https"
        ));
    }
    w
}

/// Account state. `Disabled`: no login, sessions end, tokens refuse (`Config::authenticate`,
/// `Config::session_principal`). Default `Active`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    #[default]
    Active,
    Disabled,
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// `[access]` (ACCESS-REQUESTS.md section 12): cross-server access requests. All optional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessConfig {
    pub enabled: bool,
    pub introductions: bool,
    pub allow_readwrite: bool,
    pub readwrite_needs_verified_key: bool,
    pub allow_root_delegation: bool,
    pub request_ttl_days: u64,
    pub max_paths: u64,
    pub reason_max_bytes: u64,
    pub max_pending_per_user: u64,
    pub max_pending_per_host_per_user: u64,
    pub max_pending_total: u64,
    pub new_hosts_per_day: u64,
    pub out_per_user_per_day: u64,
    pub out_pending_per_user: u64,
    /// 0 = no cap.
    pub max_grant_days: u64,
    pub block_hosts: Vec<String>,
}

impl Default for AccessConfig {
    fn default() -> Self {
        AccessConfig {
            enabled: true,
            introductions: true,
            allow_readwrite: true,
            readwrite_needs_verified_key: true,
            allow_root_delegation: false,
            request_ttl_days: 14,
            max_paths: 5,
            reason_max_bytes: 500,
            max_pending_per_user: 20,
            max_pending_per_host_per_user: 10,
            max_pending_total: 500,
            new_hosts_per_day: 20,
            out_per_user_per_day: 30,
            out_pending_per_user: 10,
            max_grant_days: 0,
            block_hosts: Vec::new(),
        }
    }
}

/// `[user_settings]` (the design calls it `[users]`, which TOML cannot hold next to the
/// `[[users]]` array): user-management limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsersConfig {
    pub min_password_len: u64,
    pub invite_ttl_hours: u64,
    pub admin_reauth_secs: u64,
}

impl Default for UsersConfig {
    fn default() -> Self {
        UsersConfig { min_password_len: 8, invite_ttl_hours: 72, admin_reauth_secs: 300 }
    }
}

impl AccessConfig {
    fn validate(&mut self) -> std::result::Result<(), String> {
        if !(1..=30).contains(&self.request_ttl_days) {
            return Err(format!("[access] request_ttl_days must be 1 to 30, got {}", self.request_ttl_days));
        }
        if self.max_paths == 0 {
            return Err("[access] max_paths must be at least 1".into());
        }
        let mut hosts = Vec::new();
        for h in &self.block_hosts {
            let h = h.trim().to_ascii_lowercase();
            if !crate::peer::registry::valid_peer_name(&h) {
                return Err(format!("[access] block_hosts entry '{h}' must be a lowercase DNS host"));
            }
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
        self.block_hosts = hosts;
        Ok(())
    }
}

impl UsersConfig {
    fn validate(&self) -> std::result::Result<(), String> {
        if self.min_password_len == 0 {
            return Err("[user_settings] min_password_len must be at least 1".into());
        }
        if !(1..=336).contains(&self.invite_ttl_hours) {
            return Err(format!("[user_settings] invite_ttl_hours must be 1 to 336 (14 days), got {}", self.invite_ttl_hours));
        }
        if self.admin_reauth_secs == 0 {
            return Err("[user_settings] admin_reauth_secs must be at least 1".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub role: Role,
    /// `Disabled` users cannot log in or use tokens.
    pub status: UserStatus,
    /// Unix seconds and creating user (audit and display only).
    pub created_at: Option<u64>,
    pub created_by: Option<String>,
    /// Display name for UIs (at most 64 characters).
    pub display_name: Option<String>,
    /// Normalized folders of this user's grants that carry `delegate = true` (may be handed to
    /// other servers' users). Kept beside `grants` so the `Grant` struct is unchanged.
    pub delegate: Vec<String>,
    /// Notes quota in MiB for this user; `None`: `Config::default_quota_mb`. `0`: no limit.
    pub quota_mb: Option<u64>,
    /// Argon2id PHC string. `None` means the user cannot log in with a password.
    pub password_hash: Option<String>,
    pub grants: Vec<Grant>,
}

impl User {
    pub fn is_active(&self) -> bool {
        self.status == UserStatus::Active
    }

    /// Grants marked `delegate = true`.
    pub fn delegable_grants(&self) -> Vec<Grant> {
        self.grants.iter().filter(|g| self.delegate.contains(&g.folder)).cloned().collect()
    }
}

#[derive(Debug, Clone)]
pub struct Token {
    pub label: String,
    pub user: String,
    /// Lowercase hex sha256 of the bearer token (empty for synthetic principals).
    pub sha256: String,
    /// Effective grants when returned by `Config::authenticate`; declared grants otherwise.
    pub grants: Vec<Grant>,
    /// Private homes (docs/PRIVATE-HOMES.md): which `<user>/` folders this principal may not
    /// enter whatever its grants say. Live principals get it from `Private::for_user`; stored
    /// tokens (`Config::tokens`) carry the default (nothing blocked) and are never used as is.
    pub private: Private,
}

/// The private-homes rule. Every user `U` has a home folder `U/` (named after the user, compared
/// ignoring ASCII case). A path inside a home is reachable only when some `allow` prefix covers
/// it; grants cannot override that. Default: no homes, nothing blocked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Private {
    /// Lowercased names of all users (every user has a home, active or not).
    pub homes: Vec<String>,
    /// Prefixes inside homes this principal may enter (first component lowercased).
    pub allow: Vec<String>,
}

/// `rel` with its first component lowercased (the home name is compared ignoring case).
fn lower_head(rel: &str) -> String {
    match rel.split_once('/') {
        Some((h, rest)) => format!("{}/{rest}", h.to_ascii_lowercase()),
        None => rel.to_ascii_lowercase(),
    }
}

impl Private {
    /// The principal of user `user`: all homes are blocked except the user's own.
    pub fn for_user(cfg: &Config, user: &str) -> Private {
        let u = user.to_ascii_lowercase();
        let homes: Vec<String> = cfg.users.iter().map(|x| x.name.to_ascii_lowercase()).collect();
        let allow = if homes.contains(&u) { vec![u] } else { Vec::new() };
        Private { homes, allow }
    }

    /// Every home blocked, nothing allowed (audit redaction, pages that show no home content).
    pub fn all_homes(cfg: &Config) -> Private {
        Private { homes: cfg.users.iter().map(|x| x.name.to_ascii_lowercase()).collect(), allow: Vec::new() }
    }

    /// The path as it may be written to an audit log: inside any home only the home name is kept
    /// (`nick/(private)`), so a log reader learns no note titles or folder names from it.
    pub fn redact(&self, path: &str) -> String {
        let head = path.split('/').next().unwrap_or("");
        if !head.is_empty() && self.homes.iter().any(|h| h.eq_ignore_ascii_case(head)) {
            format!("{head}/(private)")
        } else {
            path.to_string()
        }
    }

    /// True when `rel` is inside some home (or is one) the principal may not enter.
    pub fn blocks(&self, rel: &str) -> bool {
        if self.homes.is_empty() {
            return false;
        }
        let head = rel.split('/').next().unwrap_or("").to_ascii_lowercase();
        if !self.homes.iter().any(|h| *h == head) {
            return false;
        }
        let l = lower_head(rel);
        !self.allow.iter().any(|a| paths::covers(a, &l))
    }

    /// True when the folder `rel` is a home (or inside one) that must not even be listed:
    /// no allowed prefix lies on its path or below it.
    pub fn hides_dir(&self, rel: &str) -> bool {
        if self.homes.is_empty() || rel.is_empty() {
            return false;
        }
        let head = rel.split('/').next().unwrap_or("").to_ascii_lowercase();
        if !self.homes.iter().any(|h| *h == head) {
            return false;
        }
        let l = lower_head(rel);
        !self.allow.iter().any(|a| paths::related(a, &l))
    }
}

/// The name of the user whose home `folder` lies in (or is), if any. Case-insensitive.
pub fn home_owner<'a>(cfg: &'a Config, folder: &str) -> Option<&'a str> {
    let head = folder.split('/').next().unwrap_or("");
    if head.is_empty() {
        return None;
    }
    cfg.users.iter().find(|u| u.name.eq_ignore_ascii_case(head)).map(|u| u.name.as_str())
}

/// Refuse `folder` as a grant (user, token or peer grant) for `grantee` when it lies inside
/// another user's home. A folder that merely covers homes (the root) is fine: the rule at use
/// time keeps homes out. `grantee` is compared ignoring case.
pub fn check_home_grant(cfg: &Config, grantee: &str, folder: &str) -> std::result::Result<(), String> {
    match home_owner(cfg, folder) {
        Some(owner) if !owner.eq_ignore_ascii_case(grantee) => Err(format!(
            "folder '{folder}' is inside the private home of user '{owner}'; only '{owner}' can be given access to it (docs/PRIVATE-HOMES.md)"
        )),
        _ => Ok(()),
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Addresses and ranges of reverse proxies whose `CF-Connecting-IP` / `X-Forwarded-For`
    /// headers are believed (only when the TCP peer is one of them). Empty: trust nothing.
    pub trust_proxy: Vec<Cidr>,
    /// Force `Secure` cookies and HSTS even when no proxy header says https.
    pub public_https: bool,
    /// Seconds without use after which a browser session ends (default 8 h).
    pub session_idle_secs: u64,
    /// Seconds after login at which a browser session ends regardless of use (default 14 days).
    pub session_max_secs: u64,
    pub users: Vec<User>,
    pub tokens: Vec<Token>,
    /// Token label -> expiry (unix seconds). Absent: the token never expires. Kept beside
    /// `tokens` so the `Token` struct (built in other modules) is unchanged.
    pub token_expiry: HashMap<String, u64>,
    /// Token label -> creation time (unix seconds), for display only. Absent for tokens made
    /// before this field existed.
    pub token_created: HashMap<String, u64>,
    /// Labels of tokens with `answer_access = true` (may answer access requests with the
    /// confirmation code). Default: none.
    pub token_answer_access: HashSet<String>,
    /// `[access]` section.
    pub access: AccessConfig,
    /// `[user_settings]` section.
    pub user_settings: UsersConfig,
    /// `[peer] allow_http_loopback = true`: peers may talk plain http, but only over loopback
    /// (test setups). Default false. Refused for any non-loopback bind or peer URL; see
    /// `check_http_loopback`.
    pub allow_http_loopback: bool,
    /// `[peer] host = "host-b.example"`: this server's own public name as peers address it
    /// (the authority they sign). Optional; without it the `Host` header of each request is used,
    /// which gives no protection against replay of a signed pairing request to a third server.
    pub peer_host: Option<String>,
    /// `[[inbox_schema]]` entries. Empty: the built-in default (`status::default_schema`) applies.
    pub inbox_schema: Vec<InboxSchema>,
    /// `bind = "0.0.0.0:8787"`: the address `vault serve` listens on when neither `--bind` nor
    /// `VAULT_BIND` is given. Absent: 127.0.0.1:8787.
    pub bind: Option<String>,
    /// How token reads are audited (default `aggregate`).
    pub audit_reads: AuditReads,
    /// Trash is purged oldest first beyond this many MiB (default 512, at least 1).
    pub trash_max_mb: u64,
    /// Trash entries older than this many days are purged (default 30, at least 1).
    pub trash_keep_days: u64,
    /// Notes quota per user in MiB (default 4096); `0` means no limit. Overridden by a user's `quota_mb`.
    pub default_quota_mb: u64,
    /// Hard limit for one note in KiB (default 2048, range 1 to 2048). Larger notes are refused on
    /// write and reported as `too_large` on read; search skips and reports them.
    pub max_note_kb: u64,
}

/// True for `localhost`, `127.0.0.0/8` and `::1` (brackets allowed).
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// A listen address is `host:port` (host may be empty, `0.0.0.0`, a name or `[::1]`) with a
/// numeric port.
pub fn check_bind(addr: &str) -> std::result::Result<(), String> {
    match addr.rsplit_once(':') {
        Some((_, p)) if p.parse::<u16>().is_ok() => Ok(()),
        _ => Err(format!("'{addr}' is not an address like 127.0.0.1:8787 or 0.0.0.0:8787")),
    }
}

/// Address `vault serve` and `vault healthcheck` use. Precedence: `--bind`, then `VAULT_BIND`
/// (when not empty), then the config's `bind`, then 127.0.0.1:8787.
pub fn resolve_bind(flag: Option<&str>, env_value: Option<&str>, cfg: Option<&str>) -> String {
    [flag, env_value, cfg]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BIND)
        .to_string()
}

pub const DEFAULT_BIND: &str = "127.0.0.1:8787";

/// Gate for `peer.allow_http_loopback`: with the flag set, `addr` (a `host:port` bind address
/// or an `http://host:port/...` URL) must be loopback. With the flag unset, plain `http://`
/// peer URLs are refused outright. `https://` URLs are always fine.
pub fn check_http_loopback(allow: bool, addr: &str) -> Result<()> {
    let (plain_http, rest) = match addr.strip_prefix("http://") {
        Some(r) => (true, r),
        None if addr.starts_with("https://") => return Ok(()),
        None => (false, addr),
    };
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => hostport,
    };
    if plain_http && !allow {
        return Err(VaultError::bad_request("plain http peer URLs need peer.allow_http_loopback = true (and loopback)"));
    }
    if allow && !is_loopback_host(host) {
        return Err(VaultError::bad_request(format!(
            "peer.allow_http_loopback is only allowed for loopback addresses, not '{host}'"
        )));
    }
    Ok(())
}

impl Default for Config {
    fn default() -> Self {
        Config {
            trust_proxy: Vec::new(),
            public_https: false,
            session_idle_secs: DEFAULT_SESSION_IDLE_SECS,
            session_max_secs: DEFAULT_SESSION_MAX_SECS,
            users: Vec::new(),
            tokens: Vec::new(),
            token_expiry: HashMap::new(),
            token_created: HashMap::new(),
            token_answer_access: HashSet::new(),
            access: AccessConfig::default(),
            user_settings: UsersConfig::default(),
            allow_http_loopback: false,
            peer_host: None,
            inbox_schema: Vec::new(),
            bind: None,
            audit_reads: AuditReads::default(),
            trash_max_mb: DEFAULT_TRASH_MAX_MB,
            trash_keep_days: DEFAULT_TRASH_KEEP_DAYS,
            default_quota_mb: DEFAULT_QUOTA_MB,
            max_note_kb: DEFAULT_MAX_NOTE_KB,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `trust_proxy` is a list of addresses or CIDR ranges. `false` or `[]` mean none; `true` is
/// refused on purpose (it used to mean "trust everyone", which lets any client forge its IP).
fn de_trust_proxy<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Flag(bool),
        List(Vec<String>),
    }
    match Raw::deserialize(d)? {
        Raw::Flag(false) => Ok(Vec::new()),
        Raw::Flag(true) => Err(serde::de::Error::custom(
            "trust_proxy must be a list of proxy addresses or CIDR ranges, for example [\"192.0.2.5/32\"]; `true` is no longer accepted",
        )),
        Raw::List(l) => Ok(l),
    }
}

#[derive(Serialize, Deserialize, Default)]
struct RawFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bind: Option<String>,
    #[serde(default, deserialize_with = "de_trust_proxy", skip_serializing_if = "Vec::is_empty")]
    trust_proxy: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    public_https: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_idle_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_max_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_reads: Option<AuditReads>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trash_max_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trash_keep_days: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_quota_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_note_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer: Option<RawPeer>,
    #[serde(default, skip_serializing_if = "is_default")]
    access: AccessConfig,
    #[serde(default, skip_serializing_if = "is_default")]
    user_settings: UsersConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    users: Vec<RawUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tokens: Vec<RawToken>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inbox_schema: Vec<InboxSchema>,
}

#[derive(Serialize, Deserialize, Default)]
struct RawPeer {
    #[serde(default)]
    allow_http_loopback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct RawUser {
    name: String,
    #[serde(default)]
    role: Role,
    #[serde(default, skip_serializing_if = "is_default")]
    status: UserStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quota_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    grants: Vec<RawGrant>,
}

#[derive(Serialize, Deserialize)]
struct RawToken {
    label: String,
    user: String,
    sha256: String,
    #[serde(default)]
    grants: Vec<RawGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    answer_access: bool,
}

#[derive(Serialize, Deserialize, Clone)]
struct RawGrant {
    folder: String,
    access: Access,
    #[serde(default, skip_serializing_if = "is_false")]
    delegate: bool,
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Constant-time byte comparison (no early exit on the first mismatch).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Shortest token `vault hash-token` accepts (characters). Tokens made by `vault new-token` and
/// `vault add-token` are 256-bit random values, far above this. Unsalted SHA-256 is acceptable
/// for such tokens (nothing to brute-force, and a lookup table is useless), unlike passwords,
/// which use argon2id.
pub const MIN_TOKEN_LEN: usize = 32;

/// Refuse a human-chosen weak token before it is hashed into a config.
pub fn check_token_strength(token: &str) -> std::result::Result<(), String> {
    if token.chars().count() < MIN_TOKEN_LEN {
        return Err(format!(
            "token must be at least {MIN_TOKEN_LEN} characters; use `vault new-token` for a random one"
        ));
    }
    Ok(())
}

/// Hash a bearer token for storage or lookup.
pub fn hash_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Pairwise intersection of two grant sets. For every pair of related folders the result has
/// the deeper folder and the lower access. For any path this gives
/// `min(max access of a, max access of b)`, which is exactly the access both sets allow.
pub fn intersect(a: &[Grant], b: &[Grant]) -> Vec<Grant> {
    let mut out = Vec::new();
    for x in a {
        for y in b {
            if paths::related(&x.folder, &y.folder) {
                let folder = if paths::covers(&x.folder, &y.folder) {
                    y.folder.clone()
                } else {
                    x.folder.clone()
                };
                out.push(Grant { folder, access: x.access.min(y.access) });
            }
        }
    }
    out
}

/// True when `user_grants` allow `wanted` on its whole folder subtree.
pub fn allows(user_grants: &[Grant], wanted: &Grant) -> bool {
    user_grants
        .iter()
        .any(|g| paths::covers(&g.folder, &wanted.folder) && g.access >= wanted.access)
}

fn to_raw(grants: &[Grant], delegate: &[String]) -> Vec<RawGrant> {
    grants
        .iter()
        .map(|g| RawGrant { folder: g.folder.clone(), access: g.access, delegate: delegate.contains(&g.folder) })
        .collect()
}

/// Names no user may take (the server stamps notes it writes itself as `vault`).
pub const RESERVED_USER_NAMES: &[&str] = &["vault", "system"];

/// A local user name: 1 to 64 characters of letters, digits, `.`, `_` and `-`. `@` is out so a
/// local name can never look like a peer user `name@host` (SR5 #21). The names in
/// `RESERVED_USER_NAMES` are the server's own author names and are refused.
pub fn check_user_name(name: &str) -> Result<()> {
    if RESERVED_USER_NAMES.iter().any(|r| name.eq_ignore_ascii_case(r)) {
        return Err(VaultError::bad_request(format!("user name {name:?} is reserved for the server")));
    }
    let ok = (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(VaultError::bad_request(format!(
            "user name {name:?} is not allowed: use 1 to 64 letters, digits, '.', '_' or '-' (no '@', spaces or slashes)"
        )))
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let invalid = |m: String| VaultError::internal(format!("invalid config: {m}"));
        // Only the message and position: toml's Display quotes the offending source line, which
        // can be a `password_hash = ...` line, and that must not reach logs.
        let raw: RawFile = toml::from_str(text).map_err(|e| {
            let at = e
                .span()
                .map(|s| format!(" (line {})", text[..s.start.min(text.len())].matches('\n').count() + 1))
                .unwrap_or_default();
            invalid(format!("{}{at}", e.message()))
        })?;
        let mut trust_proxy = Vec::new();
        for c in &raw.trust_proxy {
            trust_proxy.push(Cidr::parse(c).map_err(|m| invalid(format!("trust_proxy: {m}")))?);
        }
        let mut names = HashSet::new();
        let mut users = Vec::new();
        for u in raw.users {
            check_user_name(&u.name).map_err(|e| invalid(e.message))?;
            if !names.insert(u.name.clone()) {
                return Err(invalid(format!("duplicate user '{}'", u.name)));
            }
            let mut grants = Vec::new();
            let mut delegate = Vec::new();
            for g in u.grants {
                let folder = paths::normalize(&g.folder).map_err(|e| invalid(e.message))?;
                if g.delegate && !delegate.contains(&folder) {
                    delegate.push(folder.clone());
                }
                grants.push(Grant { folder, access: g.access });
            }
            if let Some(d) = &u.display_name {
                if d.chars().count() > 64 || d.chars().any(char::is_control) {
                    return Err(invalid(format!("user '{}': display_name must be at most 64 characters, no control characters", u.name)));
                }
            }
            users.push(User {
                name: u.name,
                role: u.role,
                status: u.status,
                created_at: u.created_at,
                created_by: u.created_by,
                display_name: u.display_name,
                delegate,
                quota_mb: u.quota_mb,
                password_hash: u.password_hash,
                grants,
            });
        }
        let mut labels = HashSet::new();
        let mut tokens = Vec::new();
        let mut token_expiry = HashMap::new();
        let mut token_created = HashMap::new();
        let mut token_answer_access = HashSet::new();
        for t in raw.tokens {
            if !labels.insert(t.label.clone()) {
                return Err(invalid(format!("duplicate token label '{}'", t.label)));
            }
            if !names.contains(&t.user) {
                return Err(invalid(format!("token '{}' names unknown user '{}'", t.label, t.user)));
            }
            let hash_ok = t.sha256.len() == 64
                && t.sha256.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
            if !hash_ok {
                return Err(invalid(format!("token '{}' sha256 must be 64 lowercase hex chars", t.label)));
            }
            let mut grants = Vec::new();
            for g in t.grants {
                let folder = paths::normalize(&g.folder).map_err(|e| invalid(e.message))?;
                grants.push(Grant { folder, access: g.access });
            }
            if let Some(e) = t.expires_at {
                token_expiry.insert(t.label.clone(), e);
            }
            if let Some(c) = t.created_at {
                token_created.insert(t.label.clone(), c);
            }
            if t.answer_access {
                token_answer_access.insert(t.label.clone());
            }
            tokens.push(Token { label: t.label, user: t.user, sha256: t.sha256, grants, private: Private::default() });
        }
        let peer_host = match raw.peer.as_ref().and_then(|p| p.host.as_deref()) {
            None => None,
            Some(h) => {
                let h = h.trim().to_ascii_lowercase();
                if !crate::peer::registry::valid_peer_name(&h) {
                    return Err(VaultError::bad_request(format!("[peer] host '{h}' must be a lowercase DNS host (optional :port)")));
                }
                Some(h)
            }
        };
        let bind = match raw.bind.as_deref().map(str::trim) {
            None => None,
            Some(b) => {
                check_bind(b).map_err(|m| invalid(format!("bind: {m}")))?;
                Some(b.to_string())
            }
        };
        let mut access = raw.access;
        access.validate().map_err(invalid)?;
        raw.user_settings.validate().map_err(invalid)?;
        let mut inbox_schema = raw.inbox_schema;
        validate_schemas(&mut inbox_schema).map_err(invalid)?;
        let max_note_kb = raw.max_note_kb.unwrap_or(DEFAULT_MAX_NOTE_KB);
        if !(1..=DEFAULT_MAX_NOTE_KB).contains(&max_note_kb) {
            return Err(invalid(format!(
                "max_note_kb must be between 1 and {DEFAULT_MAX_NOTE_KB} (KiB; default {DEFAULT_MAX_NOTE_KB}), got {max_note_kb}"
            )));
        }
        let cfg = Config {
            max_note_kb,
            trust_proxy,
            public_https: raw.public_https,
            session_idle_secs: raw.session_idle_secs.unwrap_or(DEFAULT_SESSION_IDLE_SECS).max(1),
            session_max_secs: raw.session_max_secs.unwrap_or(DEFAULT_SESSION_MAX_SECS).max(1),
            users,
            tokens,
            token_expiry,
            token_created,
            token_answer_access,
            access,
            user_settings: raw.user_settings,
            allow_http_loopback: raw.peer.as_ref().map(|p| p.allow_http_loopback).unwrap_or(false),
            peer_host,
            inbox_schema,
            bind,
            audit_reads: raw.audit_reads.unwrap_or_default(),
            trash_max_mb: raw.trash_max_mb.unwrap_or(DEFAULT_TRASH_MAX_MB).max(1),
            trash_keep_days: raw.trash_keep_days.unwrap_or(DEFAULT_TRASH_KEEP_DAYS).max(1),
            default_quota_mb: raw.default_quota_mb.unwrap_or(DEFAULT_QUOTA_MB),
        };
        cfg.check_private_homes().map_err(invalid)?;
        Ok(cfg)
    }

    /// Private homes at rest: no user or token may hold a grant inside another user's home.
    /// Returns the first violation as a message naming the user or token and the folder.
    pub fn check_private_homes(&self) -> std::result::Result<(), String> {
        for u in &self.users {
            for g in &u.grants {
                check_home_grant(self, &u.name, &g.folder).map_err(|m| format!("user '{}': {m}", u.name))?;
            }
        }
        for t in &self.tokens {
            for g in &t.grants {
                check_home_grant(self, &t.user, &g.folder).map_err(|m| format!("token '{}': {m}", t.label))?;
            }
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Config> {
        match fs::read_to_string(path) {
            Ok(text) => Config::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Write the config back (atomic: temp file, fsync, rename). Comments in the old file are lost.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.check_private_homes().map_err(|m| VaultError::bad_request(format!("not saved: {m}")))?;
        if let Some(dir) = path.parent() {
            if crate::util::fault_hit(dir, "config") {
                return Err(VaultError::internal("injected test failure saving the config"));
            }
        }
        let raw = RawFile {
            bind: self.bind.clone(),
            trust_proxy: self.trust_proxy.iter().map(|c| c.to_string()).collect(),
            public_https: self.public_https,
            session_idle_secs: Some(self.session_idle_secs).filter(|v| *v != DEFAULT_SESSION_IDLE_SECS),
            session_max_secs: Some(self.session_max_secs).filter(|v| *v != DEFAULT_SESSION_MAX_SECS),
            audit_reads: Some(self.audit_reads).filter(|v| *v != AuditReads::default()),
            trash_max_mb: Some(self.trash_max_mb).filter(|v| *v != DEFAULT_TRASH_MAX_MB),
            trash_keep_days: Some(self.trash_keep_days).filter(|v| *v != DEFAULT_TRASH_KEEP_DAYS),
            default_quota_mb: Some(self.default_quota_mb).filter(|v| *v != DEFAULT_QUOTA_MB),
            max_note_kb: Some(self.max_note_kb).filter(|v| *v != DEFAULT_MAX_NOTE_KB),
            peer: (self.allow_http_loopback || self.peer_host.is_some())
                .then(|| RawPeer { allow_http_loopback: self.allow_http_loopback, host: self.peer_host.clone() }),
            access: self.access.clone(),
            user_settings: self.user_settings.clone(),
            users: self
                .users
                .iter()
                .map(|u| RawUser {
                    name: u.name.clone(),
                    role: u.role,
                    status: u.status,
                    created_at: u.created_at,
                    created_by: u.created_by.clone(),
                    display_name: u.display_name.clone(),
                    password_hash: u.password_hash.clone(),
                    quota_mb: u.quota_mb,
                    grants: to_raw(&u.grants, &u.delegate),
                })
                .collect(),
            tokens: self
                .tokens
                .iter()
                .map(|t| RawToken {
                    label: t.label.clone(),
                    user: t.user.clone(),
                    sha256: t.sha256.clone(),
                    grants: to_raw(&t.grants, &[]),
                    expires_at: self.token_expiry.get(&t.label).copied(),
                    created_at: self.token_created.get(&t.label).copied(),
                    answer_access: self.token_answer_access.contains(&t.label),
                })
                .collect(),
            inbox_schema: self.inbox_schema.clone(),
        };
        let text = toml::to_string(&raw).map_err(|e| VaultError::internal(format!("serialize config: {e}")))?;
        // A uniquely named temp file (pid and counter), created new: two writers never share one.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("toml.{}.{n}.tmp", std::process::id()));
        let written = (|| -> std::io::Result<()> {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, path)
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    /// Exclusive advisory lock (`vault.toml.lock`, flock) for a load-modify-save of the config,
    /// across processes (the CLI and the running server). Hold it from before `load` until after
    /// `save`; it is released when the guard drops. `save` itself does not lock.
    pub fn lock(path: &Path) -> Result<ConfigLock> {
        use std::os::unix::fs::OpenOptionsExt;
        let lock_path = path.with_extension("toml.lock");
        let f = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&lock_path)?;
        f.lock()?;
        Ok(ConfigLock(f))
    }

    /// Gate for CLI user/grant management. With no admin in the config anyone with host access
    /// may bootstrap; once an admin exists the caller must name one with `--as`. This is a
    /// policy marker, not a security boundary: whoever can run the CLI can also edit the file.
    pub fn require_admin(&self, acting: Option<&str>) -> std::result::Result<(), String> {
        if !self.users.iter().any(|u| u.role == Role::Admin) {
            return Ok(());
        }
        match acting.and_then(|n| self.user(n)) {
            Some(u) if u.role == Role::Admin => Ok(()),
            _ => Err("this server has an admin user: pass --as <admin name> (the name of an admin)".to_string()),
        }
    }

    pub fn user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }

    /// Principal for a logged-in browser session: the user's own grants, no token.
    pub fn session_principal(&self, name: &str) -> Option<Token> {
        let user = self.user(name).filter(|u| u.is_active())?;
        Some(Token {
            label: format!("session:{name}"),
            user: name.to_string(),
            sha256: String::new(),
            grants: user.grants.clone(),
            private: Private::for_user(self, name),
        })
    }

    /// Look up the token whose stored sha256 matches `bearer`. Every stored hash is compared
    /// in constant time and the loop never exits early, so timing does not reveal which
    /// token matched or how many matched. The returned token carries effective grants:
    /// its own grants intersected with its user's grants.
    pub fn authenticate(&self, bearer: &str) -> Option<Token> {
        let h = hash_token(bearer);
        let mut found = None;
        for t in &self.tokens {
            if ct_eq(t.sha256.as_bytes(), h.as_bytes()) && found.is_none() {
                found = Some(t);
            }
        }
        let t = found?;
        if let Some(exp) = self.token_expiry.get(&t.label) {
            if now_secs() >= *exp {
                return None;
            }
        }
        let user = self.user(&t.user).filter(|u| u.is_active())?;
        let mut effective = t.clone();
        effective.grants = intersect(&t.grants, &user.grants);
        effective.private = Private::for_user(self, &t.user);
        Some(effective)
    }
}
