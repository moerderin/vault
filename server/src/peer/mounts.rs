//! Federation: mounts (PROTOCOL sections 5, 6, 8, 11, 16.2; F9).
//!
//! A mount is a remote folder of a peer shown in the local tree under `@alias/...`. Local agents
//! use the ordinary tools with such paths; `api::dispatch` calls `resolve` (a pure parse of the
//! path) and then `handle`, which
//!
//! 1. normalizes the whole path (so `@bob/../x` is refused like any `..`),
//! 2. checks the agent token's scope on the LOCAL form `@bob/projects/demo/a.md`, before
//!    anything else and before any network call (a token narrows, never widens),
//! 3. looks the alias up in the peer registry (unknown/pending: `not_found`; revoked: `forbidden`
//!    with `reason: peer_revoked`, no call is made),
//! 4. rewrites the prefix (`@bob/x.md` becomes `x.md` on the owner), and forwards ONE signed call
//!    through the F8 client with the acting user `<token user>@<this server>`. The agent token is
//!    never forwarded,
//! 5. returns the owner's answer with paths rewritten back and provenance fields added
//!    (`source`, `server`, `untrusted`, `remote_path`), or the owner's error UNCHANGED (it
//!    already carries `peer`).
//!
//! Nothing is copied into the local tree. The root listing shows every mount of the caller with
//! `status` (`active|revoked|unreachable`), see `decorate_root_list`.

use std::{
    collections::HashMap,
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use serde_json::{json, Value};

use crate::{
    api::Args,
    config::{Access, Config, Token},
    error::{Kind, Result, VaultError},
    paths,
    peer::{
        client::{PeerCall, PeerClient},
        identity::Identity,
        registry::{valid_alias, Peer, PeerStatus, Registry},
    },
    store::Store,
    util,
};

/// Operations an agent can run on a mount (the peer operations of PROTOCOL 6 that take a path).
pub const MOUNT_OPS: &[&str] = &["list", "read", "search", "write", "edit", "delete", "move"];

/// How long the root listing trusts an answer to `grants` (UI only; never permits an action).
const GRANTS_CACHE_OK: Duration = Duration::from_secs(60);
/// A failed `grants` call is remembered briefly so a dead peer does not stall every listing.
const GRANTS_CACHE_ERR: Duration = Duration::from_secs(10);

/// A resolved mount: which peer owns the path and the path on the owner's side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub alias: String,
    /// The peer's server name. Empty after `resolve` (a pure parse); `handle` fills it from the
    /// registry.
    pub peer: String,
    /// Path below the mount as written (not yet normalized).
    pub remote_path: String,
}

/// Map a client path (or folder) to a mount, or `None` when it is a local path. Only the form
/// `@<alias>` or `@<alias>/<rest>` with a syntactically valid alias counts; whether the alias
/// exists is decided by `handle`.
pub fn resolve(path: &str) -> Option<Mount> {
    let rest = path.strip_prefix('@')?;
    let (alias, remote) = rest.split_once('/').unwrap_or((rest, ""));
    if !valid_alias(alias) {
        return None;
    }
    Some(Mount { alias: alias.to_string(), peer: String::new(), remote_path: remote.to_string() })
}

// ---- counters, bridge to async -----------------------------------------------------------------

fn forwards() -> &'static Mutex<HashMap<PathBuf, u64>> {
    static M: OnceLock<Mutex<HashMap<PathBuf, u64>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Number of calls this process has forwarded to peers on behalf of the server whose data
/// directory is `data_dir` (agent-side mount calls and fan-out). Tests use it to show that a
/// refusal happened before any network call.
pub fn forwarded_calls(data_dir: &Path) -> u64 {
    forwards().lock().map(|m| m.get(data_dir).copied().unwrap_or(0)).unwrap_or(0)
}

pub(crate) fn count_forward(data_dir: &Path, n: u64) {
    if let Ok(mut m) = forwards().lock() {
        *m.entry(data_dir.to_path_buf()).or_insert(0) += n;
    }
}

/// Run a future to completion from synchronous code (`api::dispatch` is sync and runs on a
/// blocking worker). Works with or without a Tokio runtime around: with one, the future runs on
/// a helper thread through the runtime handle (never `block_on` inside the caller's thread).
pub(crate) fn block_on<F>(f: F) -> F::Output
where
    F: Future + Send,
    F::Output: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(h) => std::thread::scope(|s| match s.spawn(move || h.block_on(f)).join() {
            Ok(v) => v,
            Err(e) => std::panic::resume_unwind(e),
        }),
        Err(_) => tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime").block_on(f),
    }
}

// ---- context -----------------------------------------------------------------------------------

/// What a forwarding call needs: this server's name, its signing client, the peer registry.
pub struct MountCtx {
    pub data_dir: PathBuf,
    pub my_host: String,
    pub client: Arc<PeerClient>,
    pub registry: Registry,
    /// Per-user mount aliases of introduced peers (`access/mounts-user.json`).
    pub aliases: UserAliases,
}

/// Load the context from the data directory (config, identity, registry are read fresh, so a
/// revoked peer or a changed alias applies on the next call).
pub fn ctx(store: &Store) -> Result<MountCtx> {
    let data_dir = store.data_dir().to_path_buf();
    let cfg = Config::load(&data_dir.join("vault.toml"))?;
    let my_host = cfg.peer_host.clone().ok_or_else(|| {
        VaultError::bad_request("mounts need this server's name: set [peer] host in vault.toml")
            .with_details(json!({ "reason": "no_peer_host" }))
    })?;
    let identity = Identity::load_or_create(&data_dir)?;
    let client = Arc::new(PeerClient::new(identity, &my_host, cfg.allow_http_loopback));
    let registry = Registry::load(&data_dir)?;
    let aliases = UserAliases::load(&data_dir)?;
    Ok(MountCtx { data_dir, my_host, client, registry, aliases })
}

impl MountCtx {
    /// `name@thishost`: the acting user as the owner sees it.
    pub fn acting_user(&self, token: &Token) -> String {
        format!("{}@{}", token.user, self.my_host)
    }

    /// The peer behind `alias`, if it may be called now.
    pub fn active_peer(&self, alias: &str) -> Result<&Peer> {
        let peer = self
            .registry
            .peer_by_alias(alias)
            .filter(|p| !matches!(p.status, PeerStatus::Pending | PeerStatus::Introduced))
            .ok_or_else(|| VaultError::not_found(format!("no mount @{alias}")))?;
        if peer.status == PeerStatus::Revoked {
            return Err(VaultError::forbidden(format!("the peer behind @{alias} was revoked; nothing is forwarded to it"))
                .with_peer(&peer.name)
                .with_details(json!({ "reason": "peer_revoked", "status": "revoked" })));
        }
        Ok(peer)
    }
}

impl MountCtx {
    /// The peer `user` reaches as `@alias`: first the user's own alias (introduced peers, visible
    /// to that user only), then a peer-wide alias. The peer is returned with the alias the user
    /// sees. Another user's alias is an unknown mount (`not_found`), exactly like a typo.
    pub fn peer_for(&self, user: &str, alias: &str) -> Result<Peer> {
        if let Some(name) = self.aliases.peer_of(user, alias) {
            let peer = self.registry.peer(name).filter(|p| p.status != PeerStatus::Pending).ok_or_else(|| VaultError::not_found(format!("no mount @{alias}")))?;
            if peer.status == PeerStatus::Revoked {
                return Err(VaultError::forbidden(format!("the peer behind @{alias} was revoked; nothing is forwarded to it"))
                    .with_peer(&peer.name)
                    .with_details(json!({ "reason": "peer_revoked", "status": "revoked" })));
            }
            let mut p = peer.clone();
            p.alias = alias.to_string();
            return Ok(p);
        }
        self.active_peer(alias).cloned()
    }

    /// Every peer `user` may use as a mount, with the alias that user sees.
    pub fn peers_for(&self, user: &str) -> Vec<Peer> {
        visible_peers(&self.registry, &self.aliases, user)
    }
}

/// The peers `user` may use as mounts: the peer-wide ones (paired, or revoked after pairing) and
/// the introduced ones that user has an alias for, under that alias. A user-scoped peer (never
/// paired) is never in the peer-wide set, so its internal alias is nobody's mount.
pub fn visible_peers(registry: &Registry, aliases: &UserAliases, user: &str) -> Vec<Peer> {
    let mut out: Vec<Peer> = registry
        .peers
        .iter()
        .filter(|p| !matches!(p.status, PeerStatus::Pending | PeerStatus::Introduced) && p.alias_scope.as_deref() != Some("user"))
        .cloned()
        .collect();
    for e in aliases.entries.iter().filter(|e| e.user == user) {
        let Some(p) = registry.peer(&e.peer) else { continue };
        let own = p.alias_scope.as_deref() == Some("user") || p.status == PeerStatus::Introduced;
        if own && p.status != PeerStatus::Pending {
            let mut p = p.clone();
            p.alias = e.alias.clone();
            out.push(p);
        }
    }
    out
}

// ---- per-user aliases of introduced peers (ACCESS-REQUESTS.md 10.1, 10.2, D9) --------------------

/// One user's mount of one peer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UserAlias {
    pub user: String,
    pub peer: String,
    pub alias: String,
}

/// `access/mounts-user.json`: `(user, peer) -> alias`. Only the named user can resolve the alias.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UserAliases {
    #[serde(default)]
    pub entries: Vec<UserAlias>,
}

pub(crate) const USER_ALIASES_FILE: &str = "mounts-user.json";
const MAX_USER_ALIASES: usize = 5_000;

impl UserAliases {
    /// A missing file is empty; a damaged one is an error (mounts then fail closed).
    pub fn load(data_dir: &Path) -> Result<UserAliases> {
        if !data_dir.join("access").join(USER_ALIASES_FILE).exists() {
            return Ok(UserAliases::default());
        }
        crate::access::store::AccessStore::open(data_dir)?.load(USER_ALIASES_FILE)
    }

    pub fn peer_of(&self, user: &str, alias: &str) -> Option<&str> {
        self.entries.iter().find(|e| e.user == user && e.alias == alias).map(|e| e.peer.as_str())
    }

    pub fn alias_of(&self, user: &str, peer: &str) -> Option<&str> {
        self.entries.iter().find(|e| e.user == user && e.peer == peer).map(|e| e.alias.as_str())
    }

    /// Is `alias` free for `user`: not a local user name, not a peer-wide alias of any peer, not
    /// another alias of the same user.
    fn free(&self, registry: &Registry, local_users: &[String], user: &str, peer: &str, alias: &str) -> bool {
        valid_alias(alias)
            && !local_users.iter().any(|u| u == alias)
            && !registry.peers.iter().any(|p| p.alias == alias && p.alias_scope.as_deref() != Some("user"))
            && !self.entries.iter().any(|e| e.user == user && e.alias == alias && e.peer != peer)
    }

    /// Give `user` an alias for `peer`: keep the one it has, else `preferred`, else `preferred-2`,
    /// `-3`, ... (cut to 32 characters). Pure; `assign_alias` persists.
    pub fn assign(&mut self, registry: &Registry, local_users: &[String], user: &str, peer: &str, preferred: &str) -> Result<String> {
        if let Some(a) = self.alias_of(user, peer) {
            return Ok(a.to_string());
        }
        if self.entries.len() >= MAX_USER_ALIASES {
            return Err(VaultError::rate_limited(3600, "too many mount aliases"));
        }
        let base: String = preferred.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-').take(28).collect();
        let base = if base.len() < 2 { format!("mount-{base}").trim_end_matches('-').to_string() } else { base };
        let mut candidate = base.clone();
        for n in 2..200u32 {
            if self.free(registry, local_users, user, peer, &candidate) {
                self.entries.push(UserAlias { user: user.to_string(), peer: peer.to_string(), alias: candidate.clone() });
                return Ok(candidate);
            }
            candidate = format!("{base}-{n}");
        }
        Err(VaultError::conflict("no free mount alias; choose one with a different name"))
    }

    /// Change the alias `user` has for `peer` (the user chooses; collisions are refused).
    pub fn rename(&mut self, registry: &Registry, local_users: &[String], user: &str, peer: &str, alias: &str) -> Result<()> {
        if !valid_alias(alias) {
            return Err(VaultError::bad_request("alias must be 2-32 characters of a-z, 0-9 and -"));
        }
        if self.alias_of(user, peer).is_none() {
            return Err(VaultError::not_found("you have no mount for that server"));
        }
        if !self.free(registry, local_users, user, peer, alias) {
            return Err(VaultError::conflict(format!("alias {alias:?} is already taken")));
        }
        if let Some(e) = self.entries.iter_mut().find(|e| e.user == user && e.peer == peer) {
            e.alias = alias.to_string();
        }
        Ok(())
    }
}

/// Persist an alias for `user` and `peer` (under the access lock, so two answers never lose
/// each other's entry). Returns the alias in force.
pub fn assign_alias(data_dir: &Path, local_users: &[String], user: &str, peer: &str, preferred: &str) -> Result<String> {
    let store = crate::access::store::AccessStore::open(data_dir)?;
    let _g = store.lock()?;
    let registry = Registry::load(data_dir)?;
    let mut book: UserAliases = store.load(USER_ALIASES_FILE)?;
    let before = book.entries.len();
    let alias = book.assign(&registry, local_users, user, peer, preferred)?;
    if book.entries.len() != before {
        store.save(USER_ALIASES_FILE, &book)?;
    }
    Ok(alias)
}

/// Persist a user's own choice of alias.
pub fn rename_alias(data_dir: &Path, local_users: &[String], user: &str, peer: &str, alias: &str) -> Result<()> {
    let store = crate::access::store::AccessStore::open(data_dir)?;
    let _g = store.lock()?;
    let registry = Registry::load(data_dir)?;
    let mut book: UserAliases = store.load(USER_ALIASES_FILE)?;
    book.rename(&registry, local_users, user, peer, alias)?;
    store.save(USER_ALIASES_FILE, &book)
}

/// Forget the cached `grants` answers of `peer` (after an `answer` or `revoked` push, so the
/// next listing asks again).
pub fn forget_grants_cache(data_dir: &Path, peer: &str) {
    if let Ok(mut c) = grants_cache().lock() {
        c.retain(|k, _| !(k.0 == data_dir && k.1 == peer));
    }
}

/// `@alias/rest` (or `@alias` for the mount root).
pub fn mount_path(alias: &str, rest: &str) -> String {
    if rest.is_empty() {
        format!("@{alias}")
    } else {
        format!("@{alias}/{rest}")
    }
}

/// Check the agent token's scope on a LOCAL mount path. Called before any forwarding.
pub fn check_scope(token: &Token, full: &str, need: Access) -> Result<()> {
    if token.grants.iter().any(|g| paths::covers(&g.folder, full) && g.access >= need) {
        return Ok(());
    }
    let what = if need == Access::ReadWrite { "write" } else { "read" };
    Err(VaultError::forbidden(format!("this token may not {what} '{full}'"))
        .with_details(json!({ "reason": "token_scope", "required": if need == Access::ReadWrite { "readwrite" } else { "read" } })))
}

fn unsupported(op: &str) -> VaultError {
    VaultError::bad_request(format!("operation '{op}' is not available on mounts; valid options: {}", MOUNT_OPS.join(", ")))
        .with_details(json!({ "reason": "unsupported_on_mount", "valid": MOUNT_OPS }))
}

fn need_str<'a>(v: &'a Option<String>, what: &str) -> Result<&'a str> {
    v.as_deref().ok_or_else(|| VaultError::bad_request(format!("{what} is required")))
}

/// `sha256:<hex>` for a checksum given as bare hex or already prefixed; `absent` stays.
fn wire_sum(s: &str) -> String {
    if s == "absent" || s.starts_with("sha256:") {
        s.to_string()
    } else {
        format!("sha256:{s}")
    }
}

fn idempotency_key() -> String {
    util::b64url(&util::random_bytes::<16>())
}

// ---- provenance and path rewriting -------------------------------------------------------------

/// Add `source`, `server`, `untrusted` (PROTOCOL 11) to an object.
pub(crate) fn add_provenance(v: &mut Value, alias: &str, peer: &str) {
    if let Value::Object(m) = v {
        m.insert("source".into(), json!(format!("{alias}@{peer}")));
        m.insert("server".into(), json!(peer));
        m.insert("untrusted".into(), json!(true));
    }
}

/// Rewrite the owner's paths (`path`, `from`, `to`) back to mount paths and keep the owner's
/// form in `remote_path`; descend into `entries` and `results`.
pub(crate) fn rewrite_paths(v: &mut Value, alias: &str, peer: &str) {
    let Value::Object(m) = v else { return };
    for key in ["path", "from", "to"] {
        if let Some(Value::String(s)) = m.get_mut(key) {
            let owner_form = std::mem::replace(s, String::new());
            *s = mount_path(alias, owner_form.trim_end_matches('/'));
            if key == "path" {
                m.insert("remote_path".into(), json!(owner_form));
            }
        }
    }
    for key in ["entries", "results"] {
        if let Some(Value::Array(items)) = m.get_mut(key) {
            for it in items {
                rewrite_paths(it, alias, peer);
                add_provenance(it, alias, peer);
            }
        }
    }
}

// ---- the operations ----------------------------------------------------------------------------

/// The owner-side operation and body for one agent call. `rel` is the path on the owner.
fn build_call(op: &str, a: &Args, rel: &str, to_rel: Option<&str>) -> Result<(&'static str, Value)> {
    Ok(match op {
        "list" => ("list", json!({ "path": rel, "depth": 1 })),
        "read" => ("read", json!({ "path": rel })),
        "search" => {
            let q = need_str(&a.q, "q (query)")?;
            ("search", json!({ "query": q, "scope": rel }))
        }
        "write" => {
            let content = need_str(&a.content, "content")?;
            if a.append == Some(true) {
                ("append", json!({ "path": rel, "content": content, "create": true, "idempotency_key": idempotency_key() }))
            } else {
                // PROTOCOL 6: new notes default to `absent`; an existing note needs its checksum.
                let cond = a.expected_checksum.as_deref().map(wire_sum).unwrap_or_else(|| "absent".to_string());
                ("write", json!({ "path": rel, "content": content, "if_checksum": cond, "idempotency_key": idempotency_key() }))
            }
        }
        "edit" => {
            let sum = a.expected_checksum.as_deref().ok_or_else(|| {
                VaultError::bad_request("checksum is required to edit a note on a mount (read it first)")
                    .with_details(json!({ "reason": "checksum_required" }))
            })?;
            let old = need_str(&a.old, "old")?;
            let new = a.new.as_deref().unwrap_or("");
            ("edit", json!({ "path": rel, "checksum": wire_sum(sum), "old_text": old, "new_text": new, "idempotency_key": idempotency_key() }))
        }
        "delete" => {
            let mut b = json!({ "path": rel });
            if let Some(s) = a.expected_checksum.as_deref() {
                b["if_checksum"] = json!(wire_sum(s));
            }
            ("delete", b)
        }
        "move" => {
            let to = to_rel.ok_or_else(|| VaultError::bad_request("to (destination) is required"))?;
            let mut b = json!({ "from": rel, "to": to });
            if let Some(s) = a.expected_checksum.as_deref() {
                b["if_checksum"] = json!(wire_sum(s));
            }
            ("move", b)
        }
        other => return Err(unsupported(other)),
    })
}

/// Run one operation on a resolved mount. See the module docs for the order of the checks.
pub fn handle(store: &Store, token: &Token, op: &str, a: &Args, _mount: &Mount) -> Result<Value> {
    if !MOUNT_OPS.contains(&op) {
        return Err(unsupported(op));
    }
    let need = if matches!(op, "write" | "edit" | "delete" | "move") { Access::ReadWrite } else { Access::Read };
    let raw = if op == "move" { a.path.as_deref() } else { a.path.as_deref().or(a.folder.as_deref()) };

    // Normalize first (`..` and friends are refused whatever the alias), then the token scope.
    let full = match raw {
        Some(p) => paths::normalize(p)?,
        None => return Err(VaultError::bad_request("path (or folder) is required")),
    };
    let to_full = if op == "move" { Some(paths::normalize(need_str(&a.to, "to (destination)")?)?) } else { None };
    let (alias, rel) = match resolve(&full) {
        Some(m) => (m.alias, m.remote_path),
        None => {
            // `move` from a local note to a mount.
            return Err(VaultError::bad_request("a move cannot cross servers; read the note and write it to the other side")
                .with_details(json!({ "reason": "cross_server" })));
        }
    };
    check_scope(token, &full, need)?;
    let mut to_rel = None;
    if let Some(tf) = &to_full {
        let (to_alias, to_r) = match resolve(tf) {
            Some(m) => (m.alias, m.remote_path),
            None => {
                return Err(VaultError::bad_request("a move cannot cross servers; read the note and write it to the other side")
                    .with_details(json!({ "reason": "cross_server" })))
            }
        };
        if to_alias != alias {
            return Err(VaultError::bad_request("a move cannot cross servers; read the note and write it to the other side")
                .with_details(json!({ "reason": "cross_server" })));
        }
        check_scope(token, tf, Access::ReadWrite)?;
        to_rel = Some(to_r);
    }

    let (peer_op, body) = build_call(op, a, &rel, to_rel.as_deref())?;
    let ctx = ctx(store)?;
    let peer = ctx.peer_for(&token.user, &alias)?;
    let acting = ctx.acting_user(token);
    count_forward(&ctx.data_dir, 1);
    let client = Arc::clone(&ctx.client);
    let name = peer.name.clone();
    let mut v = block_on(async move { client.call(&name, peer_op, &acting, &body).await })?;
    rewrite_paths(&mut v, &alias, &peer.name);
    add_provenance(&mut v, &alias, &peer.name);
    if let Value::Object(m) = &mut v {
        m.insert("mount".into(), json!(format!("@{alias}/")));
    }
    Ok(v)
}

// ---- root listing with mount status ------------------------------------------------------------

type CacheKey = (PathBuf, String, String);

fn grants_cache() -> &'static Mutex<HashMap<CacheKey, (Instant, std::result::Result<Value, (String, String)>)>> {
    static M: OnceLock<Mutex<HashMap<CacheKey, (Instant, std::result::Result<Value, (String, String)>)>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

fn is_root(folder: Option<&str>) -> bool {
    folder.is_none_or(|f| paths::normalize(f).map(|n| n.is_empty()).unwrap_or(false))
}

/// Add `mounts` to the answer of a root `list`: every mount the caller's token may see, with
/// `status` (`active|revoked|unreachable`), `status_reason`, `status_since` and the folders
/// granted. Errors here never break the local listing.
pub fn decorate_root_list(store: &Store, token: &Token, a: &Args, out: &mut Value) {
    if !is_root(a.folder.as_deref()) {
        return;
    }
    let Ok(list) = mount_listing(store, token) else { return };
    if list.is_empty() {
        return;
    }
    if let Value::Object(m) = out {
        m.insert("mounts".into(), Value::Array(list));
    }
}

/// The mounts of `token`'s user. `grants` of each active peer is called in parallel and cached
/// (60 s). Revoked peers are shown as such without a call; pending ones are not shown.
pub fn mount_listing(store: &Store, token: &Token) -> Result<Vec<Value>> {
    let ctx = ctx(store)?;
    let acting = ctx.acting_user(token);
    let visible = |alias: &str| {
        let m = format!("@{alias}");
        token.grants.iter().any(|g| paths::related(&g.folder, &m))
    };
    let all = ctx.peers_for(&token.user);
    let mut peers: Vec<&Peer> = all.iter().filter(|p| visible(&p.alias)).collect();
    peers.sort_by(|x, y| x.alias.cmp(&y.alias));

    // Which active peers need a fresh call.
    let now = Instant::now();
    let mut fresh: Vec<&Peer> = Vec::new();
    if let Ok(cache) = grants_cache().lock() {
        for p in peers.iter().filter(|p| matches!(p.status, PeerStatus::Active | PeerStatus::Introduced)) {
            let key = (ctx.data_dir.clone(), p.name.clone(), acting.clone());
            let ttl = match cache.get(&key) {
                Some((at, Ok(_))) => GRANTS_CACHE_OK.checked_sub(now.duration_since(*at)),
                Some((at, Err(_))) => GRANTS_CACHE_ERR.checked_sub(now.duration_since(*at)),
                None => None,
            };
            if ttl.is_none() {
                fresh.push(p);
            }
        }
    }
    if !fresh.is_empty() {
        let calls: Vec<PeerCall> = fresh
            .iter()
            .map(|p| PeerCall { peer: p.name.clone(), op: "grants".into(), acting_user: acting.clone(), body: json!({}) })
            .collect();
        count_forward(&ctx.data_dir, calls.len() as u64);
        let client = Arc::clone(&ctx.client);
        let answers = block_on(async move { client.call_many(calls).await });
        if let Ok(mut cache) = grants_cache().lock() {
            for (p, r) in fresh.iter().zip(answers) {
                let entry = match r {
                    Ok(v) => Ok(v),
                    Err(e) => Err((e.code().to_string(), cause_of(&e).unwrap_or_else(|| e.message.clone()))),
                };
                cache.insert((ctx.data_dir.clone(), p.name.clone(), acting.clone()), (Instant::now(), entry));
            }
        }
    }

    let cache = grants_cache().lock().map_err(|_| VaultError::internal("mount cache poisoned"))?;
    let mut out = Vec::new();
    for p in peers {
        let mut row = json!({ "mount": format!("@{}/", p.alias), "alias": p.alias, "peer": p.name });
        if p.status == PeerStatus::Revoked {
            row["status"] = json!("revoked");
            row["status_reason"] = json!("peer_revoked");
            row["granted"] = json!([]);
            out.push(row);
            continue;
        }
        let key = (ctx.data_dir.clone(), p.name.clone(), acting.clone());
        match cache.get(&key) {
            Some((_, Ok(v))) => {
                let granted: Vec<Value> = v["grants"]
                    .as_array()
                    .map(|a| a.iter().map(|g| json!({ "path": mount_path(&p.alias, g["folder"].as_str().unwrap_or("")), "access": g["access"] })).collect())
                    .unwrap_or_default();
                if granted.is_empty() {
                    continue; // a mount the caller never had is not shown
                }
                row["status"] = json!("active");
                if let Some(t) = p.approved_at {
                    row["status_since"] = json!(t);
                }
                row["granted"] = Value::Array(granted);
            }
            Some((_, Err((code, why)))) => {
                // The owner refusing us (forbidden) means our access ended there: revoked.
                let status = if code == "forbidden" { "revoked" } else { "unreachable" };
                row["status"] = json!(status);
                row["status_reason"] = json!(if code == "peer_unreachable" { why.clone() } else { code.clone() });
                row["status_since"] = json!(util::now_secs());
                row["granted"] = json!([]);
            }
            None => {
                row["status"] = json!("unreachable");
                row["status_reason"] = json!("unknown");
                row["granted"] = json!([]);
            }
        }
        out.push(row);
    }
    Ok(out)
}

/// The `cause` of a `peer_unreachable` error.
pub(crate) fn cause_of(e: &VaultError) -> Option<String> {
    if e.kind != Kind::PeerUnreachable {
        return None;
    }
    e.details.as_ref().and_then(|d| d.get("cause")).and_then(Value::as_str).map(str::to_string)
}
