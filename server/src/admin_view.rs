//! A3: the admin web pages for user management.
//!
//! - `GET /admin/users`: users with status, role, last seen, token count, open invites (filter `?q=`).
//! - `GET|POST /admin/users/new`: create one user, or paste many (preview = dry run, then commit).
//! - `GET /admin/users/{name}`, `POST /admin/users/{name}/{action}`: role, profile, disable, enable,
//!   delete, grants, invites, tokens.
//! - `GET /admin/users/audit`: read-only view of the user-admin audit events.
//! - `GET|POST /admin/reauth`: the password step before sensitive actions.
//!
//! Rules (design sections 3.3 and 3.5):
//! - Needs a browser session of an active admin. No session: 303 to `/login`. A member: 403.
//! - Every POST needs the double-submit CSRF field, and `Origin`, when present, must be this host.
//! - Sensitive actions (`role`, `disable`, `delete`, `ungrant`, `invite`, `token-new`, creating users)
//!   need a password confirmation within `[user_settings] admin_reauth_secs`; otherwise 303 to
//!   `/admin/reauth` and nothing changes. The mark lives in memory against the hashed session id.
//! - Invite links and new tokens are shown exactly once, in the response to the POST that made them
//!   (`Cache-Control: no-store`, never in a URL, redirect, flash text or audit event). Later GETs show
//!   only ids, states and dates.
//! - No script is used (the viewer CSP forbids it); everything dynamic is escaped with `view::esc`.
//!
//! The logic is the A1 functions (`users_admin`, `invites`), run under the same lock and save order as
//! the JSON routes (invites first, then `vault.toml`), so a running server sees the change on the next
//! request. Audit actions are the ones the JSON routes write.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxPath, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use serde::Deserialize;

use crate::{
    audit,
    auth::{self, now_ms, CONFIG_REWRITE, CSRF_COOKIE, MAX_PASSWORD_LEN, SESSION_COOKIE},
    config::{sha256_hex, Config, Grant, Role},
    error::{Result, VaultError},
    http::{AppState, Peer},
    invites::{self, Invite, InviteKind, InviteState, InviteStore},
    paths,
    peer::registry::Registry,
    users_admin::{self as ua, CreateCtx, GrantSpec, NewUser},
    util::{self, b64url, cookie_value, ip_bucket, now_secs, random_bytes, rfc3339},
    view::{self, esc, Access},
};

/// Largest form body (a bulk paste of 100 lines is far below this).
const BODY_LIMIT: usize = 64 * 1024;
/// Names that are routes of their own and so cannot be user names.
pub(crate) const ROUTE_NAMES: &[&str] = &["new", "audit", "bulk"];
const AUDIT_PREFIXES: &[&str] = &["user.", "invite.", "grant.", "token.", "login", "access."];

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/users", get(users_page))
        .route("/admin/users/new", get(new_page).post(new_post).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .route("/admin/users/audit", get(audit_page))
        .route("/admin/users/{name}", get(detail_page))
        .route("/admin/users/{name}/{action}", post(action_post).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .route("/admin/reauth", get(reauth_page).post(reauth_post).layer(DefaultBodyLimit::max(auth::LOGIN_BODY_LIMIT)))
}

// ---- nav hook (view.rs) --------------------------------------------------------------------------

static ADMIN_NAMES: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// Remember whether `user` is an active admin right now, so the page header can show the link.
/// Called by the viewer where it already holds the config. The pages still check the role themselves.
pub(crate) fn note_role(cfg: &Config, user: &str) {
    let admin = cfg.user(user).is_some_and(|u| u.is_active() && u.role == Role::Admin);
    let mut g = ADMIN_NAMES.lock().unwrap_or_else(|p| p.into_inner());
    let set = g.get_or_insert_with(HashSet::new);
    if admin {
        set.insert(user.to_string());
    } else {
        set.remove(user);
    }
}

/// The header link for admins, empty for everyone else.
pub(crate) fn nav_link(user: &str) -> &'static str {
    let g = ADMIN_NAMES.lock().unwrap_or_else(|p| p.into_inner());
    if g.as_ref().is_some_and(|s| s.contains(user)) {
        "<a class=\"who\" href=\"/admin/users\">Users</a>"
    } else {
        ""
    }
}

// ---- re-auth marks -------------------------------------------------------------------------------

static REAUTH: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);
const REAUTH_CAP: usize = 5000;

fn reauth_mark(skey: &str, now: u64) {
    let mut g = REAUTH.lock().unwrap_or_else(|p| p.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() >= REAUTH_CAP {
        m.retain(|_, t| now.saturating_sub(*t) < 86_400);
        if m.len() >= REAUTH_CAP {
            m.clear();
        }
    }
    m.insert(skey.to_string(), now);
}

/// Seconds left on the password confirmation of this session (0 = none).
fn reauth_left(skey: &str, window: u64, now: u64) -> u64 {
    let g = REAUTH.lock().unwrap_or_else(|p| p.into_inner());
    g.as_ref().and_then(|m| m.get(skey)).map_or(0, |t| (t + window).saturating_sub(now))
}

fn reauth_clear(skey: &str) {
    if let Some(m) = REAUTH.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
        m.remove(skey);
    }
}

// ---- helpers -------------------------------------------------------------------------------------

type Pairs = Vec<(String, String)>;

fn field<'a>(p: &'a Pairs, k: &str) -> &'a str {
    p.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn checked(p: &Pairs, k: &str) -> bool {
    p.iter().any(|(n, v)| n == k && matches!(v.as_str(), "1" | "on" | "yes" | "true"))
}

fn redirect(to: &str) -> Response {
    view::respond(StatusCode::SEE_OTHER, String::new(), &[("location", to.to_string())])
}

fn login_redirect() -> Response {
    redirect("/login?next=%2Fadmin%2Fusers")
}

fn plain(status: StatusCode, title: &str, msg: &str) -> Response {
    view::respond(status, view::text_page(title, msg), &[])
}

async fn run<F: FnOnce() -> Response + Send + 'static>(f: F) -> Response {
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|_| plain(StatusCode::INTERNAL_SERVER_ERROR, "Error", "worker failed"))
}

fn when(secs: u64) -> String {
    let s = rfc3339(secs);
    match (s.get(..10), s.get(11..16)) {
        (Some(d), Some(t)) => format!("{d} {t} UTC"),
        _ => s,
    }
}

fn audit_ev(state: &AppState, action: &str, actor: &str, target: Option<&str>, result: &str, ip: &str) {
    audit::record(&state.data_dir, &audit::Event { action, actor, via: "session", path: target, result, ip });
}

struct Who {
    user: String,
    ip: String,
    /// Hash of the session cookie: the key of the re-auth mark.
    skey: String,
}

/// The signed-in active admin, or the response to send instead.
fn gate(state: &AppState, headers: &HeaderMap, peer: &Peer) -> std::result::Result<Who, Response> {
    let ip = state.client_ip(headers, peer.0);
    let Some(user) = auth::session_user(state, headers) else { return Err(login_redirect()) };
    let cfg = state.config();
    note_role(&cfg, &user);
    if !cfg.user(&user).is_some_and(|u| u.is_active() && u.role == Role::Admin) {
        audit_ev(state, "user.admin", &user, None, "forbidden", &ip);
        return Err(plain(StatusCode::FORBIDDEN, "Forbidden", "This page is for administrators."));
    }
    let skey = sha256_hex(cookie_value(headers, SESSION_COOKIE).unwrap_or_default().as_bytes());
    Ok(Who { user, ip, skey })
}

/// `Origin`, when the browser sends it, must be this server (a cross-site POST is refused).
fn origin_ok(cfg: &Config, headers: &HeaderMap) -> bool {
    let Some(o) = headers.get(header::ORIGIN) else { return true };
    let Ok(o) = o.to_str() else { return false };
    let host = o.strip_prefix("https://").or_else(|| o.strip_prefix("http://")).unwrap_or("");
    if host.is_empty() || host.contains('/') {
        return false;
    }
    let same = |h: Option<&HeaderValue>| h.and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case(host));
    same(headers.get(header::HOST)) || same(headers.get("x-forwarded-host")) || cfg.peer_host.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(host))
}

/// Gate, form parse, Origin and CSRF for a POST.
fn post_prelude(state: &AppState, headers: &HeaderMap, peer: &Peer, body: &[u8], action: &str) -> std::result::Result<(Who, Pairs), Response> {
    let who = gate(state, headers, peer)?;
    let pairs: Pairs = match serde_urlencoded::from_bytes(body) {
        Ok(p) => p,
        Err(_) => return Err(plain(StatusCode::BAD_REQUEST, "Bad request", "The form could not be understood.")),
    };
    if !origin_ok(&state.config(), headers) || !auth::csrf_ok(headers, field(&pairs, "csrf")) {
        audit_ev(state, action, &who.user, None, "csrf_failed", &who.ip);
        return Err(plain(StatusCode::FORBIDDEN, "Forbidden", "The form expired. Reload the page and try again."));
    }
    Ok((who, pairs))
}

fn needs_reauth(state: &AppState, who: &Who) -> bool {
    reauth_left(&who.skey, state.config().user_settings.admin_reauth_secs, now_secs()) == 0
}

/// Only the admin user pages, with plain path characters.
fn safe_next(next: &str) -> String {
    let ok = next.starts_with("/admin/users") && !next.contains("//") && next.chars().all(|c| c.is_ascii_alphanumeric() || "/-_.".contains(c));
    if ok { next.to_string() } else { "/admin/users".to_string() }
}

/// Sensitive POSTs: when the password was not confirmed lately, answer with a page that holds the
/// same fields and asks for the password; the next POST carries `password`, which is checked here
/// and, if right, the action goes ahead in the same request. `None` = go on.
fn password_gate(state: &AppState, headers: &HeaderMap, who: &Who, f: &Pairs, url: &str, title: &str) -> Option<Response> {
    if !needs_reauth(state, who) {
        return None;
    }
    let pg = page_ctx(state, headers);
    let show = |status: StatusCode, msg: Option<&str>| render(state, headers, who, &pg, status, title, &confirm_html(&pg, url, f, msg));
    let pw = field(f, "password");
    if pw.is_empty() {
        return Some(show(StatusCode::OK, None));
    }
    if pw.len() > MAX_PASSWORD_LEN {
        return Some(show(StatusCode::BAD_REQUEST, Some("Enter your password.")));
    }
    let ip_key = ip_bucket(&who.ip);
    let user_key = format!("adminreauth:{}", who.user);
    let reserved = state.guard.lock().unwrap_or_else(|p| p.into_inner()).reserve(&ip_key, &user_key, now_ms());
    if let Err(reject) = reserved {
        audit_ev(state, "user.reauth", &who.user, None, reject.audit_result(), &who.ip);
        let mut r = show(StatusCode::TOO_MANY_REQUESTS, Some("Too many attempts. Try again later."));
        if let Ok(v) = HeaderValue::from_str(&reject.retry_secs().to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return Some(r);
    }
    let Ok(permit) = state.login_sem.clone().try_acquire_owned() else {
        state.guard.lock().unwrap_or_else(|p| p.into_inner()).refund(&ip_key, &user_key);
        let mut r = show(StatusCode::TOO_MANY_REQUESTS, Some("The server is busy. Try again in a moment."));
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return Some(r);
    };
    let _permit = permit;
    let cfg = state.config();
    let ok = match cfg.user(&who.user).filter(|x| x.is_active()).and_then(|x| x.password_hash.clone()) {
        Some(h) => auth::verify_password(&h, pw),
        None => {
            let _ = auth::verify_password(&state.dummy_hash, pw);
            false
        }
    };
    state.guard.lock().unwrap_or_else(|p| p.into_inner()).finish(&ip_key, &user_key, ok, now_ms());
    if !ok {
        audit_ev(state, "user.reauth", &who.user, None, "failed", &who.ip);
        return Some(show(StatusCode::FORBIDDEN, Some("The password is not right.")));
    }
    reauth_mark(&who.skey, now_secs());
    audit_ev(state, "user.reauth", &who.user, None, "ok", &who.ip);
    None
}

/// The "confirm with your password" page: the submitted fields kept as hidden inputs.
fn confirm_html(pg: &Page, url: &str, f: &Pairs, error: Option<&str>) -> String {
    let hidden: String = f
        .iter()
        .filter(|(k, _)| k != "csrf" && k != "password")
        .map(|(k, v)| format!("<input type=\"hidden\" name=\"{}\" value=\"{}\">", esc(k), esc(v)))
        .collect();
    let back = url.rsplit_once('/').map(|(a, _)| a).unwrap_or("/admin/users");
    let back = if back.starts_with("/admin/users") { back } else { "/admin/users" };
    format!(
        "<div class=\"narrow\"><h1>Confirm with your password</h1>{err}<p class=\"muted\">This change needs your password. Nothing has been saved yet.</p>\
<form class=\"form card\" method=\"post\" action=\"{url}\">{csrf}{hidden}\
<label>Your password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required autofocus></label>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Confirm and save</button> <a class=\"btn\" href=\"{back}\">Cancel</a></div></form></div>",
        err = error.map(|e| banner(false, e)).unwrap_or_default(),
        csrf = csrf_input(pg),
        url = esc(url),
        back = esc(back),
    )
}

struct Page {
    csrf: String,
    set_cookie: Option<String>,
}

fn page_ctx(state: &AppState, headers: &HeaderMap) -> Page {
    match cookie_value(headers, CSRF_COOKIE).filter(|v| !v.is_empty()) {
        Some(t) => Page { csrf: t, set_cookie: None },
        None => {
            let t = b64url(&random_bytes::<24>());
            let secure = state.config().public_https || util::is_https(headers);
            let c = format!("{CSRF_COOKIE}={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}", if secure { "; Secure" } else { "" });
            Page { csrf: t, set_cookie: Some(c) }
        }
    }
}

fn csrf_input(pg: &Page) -> String {
    format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(&pg.csrf))
}

/// Wrap `body` in the viewer shell (header, search, account, logout, the Users link).
fn render(state: &AppState, headers: &HeaderMap, who: &Who, pg: &Page, status: StatusCode, title: &str, body: &str) -> Response {
    let mut h = headers.clone();
    if pg.set_cookie.is_some() {
        // So the shell finds the token the forms already carry and sets no second cookie.
        if let Ok(v) = HeaderValue::from_str(&format!("{CSRF_COOKIE}={}", pg.csrf)) {
            h.append(header::COOKIE, v);
        }
    }
    let token = state.config().session_principal(&who.user).unwrap_or(crate::config::Token {
        label: format!("session:{}", who.user),
        user: who.user.clone(),
        sha256: String::new(),
        grants: Vec::new(),
        private: Default::default(),
    });
    let access = Access::Session { token, user: who.user.clone() };
    let mut r = view::page_response(&h, &access, title, body);
    *r.status_mut() = status;
    if let Some(c) = &pg.set_cookie {
        if let Ok(v) = HeaderValue::from_str(c) {
            r.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    r
}

fn flash_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "role" => "Role changed.",
        "profile" => "Profile saved.",
        "disabled" => "User disabled. Their sessions ended and their tokens stopped working.",
        "enabled" => "User enabled.",
        "granted" => "Grant saved.",
        "ungranted" => "Grant removed.",
        "invite-revoked" => "Invite revoked.",
        "token-revoked" => "Token revoked.",
        "deleted" => "User deleted. Their notes stay on disk.",
        "reauth" => "Password confirmed.",
        _ => return None,
    })
}

fn banner(ok: bool, msg: &str) -> String {
    format!("<p class=\"alert {}\" role=\"{}\">{}</p>", if ok { "ok" } else { "error" }, if ok { "status" } else { "alert" }, esc(msg))
}

/// Tabs shared by the admin pages. `cur` is one of "users", "new", "audit".
fn admin_tabs(cur: &str) -> String {
    let tab = |id: &str, href: &str, label: &str| {
        if id == cur {
            format!("<a href=\"{href}\" aria-current=\"page\">{label}</a>")
        } else {
            format!("<a href=\"{href}\">{label}</a>")
        }
    };
    format!(
        "<nav class=\"tabs\" aria-label=\"Admin\">{}{}{}</nav>",
        tab("users", "/admin/users", "Users"),
        tab("new", "/admin/users/new", "New user"),
        tab("audit", "/admin/users/audit", "Audit log"),
    )
}

/// Page title row: heading, optional one-line help, optional right-hand actions.
fn page_head(title: &str, help: &str, actions: &str) -> String {
    let help = if help.is_empty() { String::new() } else { format!("<p class=\"muted lede\">{help}</p>") };
    format!("<div class=\"pagehead\"><div><h1>{title}</h1>{help}</div><div class=\"actions\">{actions}</div></div>")
}

fn badge(kind: &str, text: &str) -> String {
    format!("<span class=\"badge {kind}\">{text}</span>")
}

fn err_status(e: &VaultError) -> StatusCode {
    StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// `https://<host>` for invite links: the configured peer host, else the request's `Host`.
fn base_url(state: &AppState, headers: &HeaderMap) -> String {
    let cfg = state.config();
    if let Some(h) = &cfg.peer_host {
        return format!("https://{h}");
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.len() < 256 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)));
    match host {
        Some(h) => format!("{}://{h}", if cfg.public_https || util::is_https(headers) { "https" } else { "http" }),
        None => String::new(),
    }
}

fn route_name_ok(name: &str) -> Result<()> {
    if ROUTE_NAMES.contains(&name) {
        return Err(VaultError::bad_request(format!("'{name}' is a page name and cannot be a user name")));
    }
    Ok(())
}

// ---- writes: one transaction ---------------------------------------------------------------------

struct Tx {
    cfg: Config,
    invites: InviteStore,
    now: u64,
    actor: String,
    base: String,
    reserved: Vec<String>,
    audits: Vec<(&'static str, String)>,
    purge: Vec<String>,
    forget: Vec<String>,
}

impl Tx {
    fn audit(&mut self, action: &'static str, target: &str) {
        self.audits.push((action, target.to_string()));
    }

    fn ctx(&self, confirm_root: bool) -> CreateCtx {
        CreateCtx { actor: Some(self.actor.clone()), now: self.now, reserved_names: self.reserved.clone(), confirm_root }
    }

    fn link(&self, token: &str) -> String {
        format!("{}/invite/{token}", self.base)
    }
}

/// Lock, load, change, save (invites first, then `vault.toml`), end sessions, audit.
fn mutate<T>(state: &AppState, who: &Who, base: String, f: impl FnOnce(&mut Tx) -> Result<T>) -> Result<T> {
    let dd = &state.data_dir;
    let _g = CONFIG_REWRITE.lock().unwrap_or_else(|p| p.into_inner());
    let path = dd.join("vault.toml");
    let _lock = Config::lock(&path)?;
    let cfg = Config::load(&path)?;
    let reserved = Registry::load(dd).map(|r| r.peers.iter().map(|p| p.alias.clone()).collect()).unwrap_or_default();
    let mut tx = Tx { cfg, invites: InviteStore::load(dd)?, now: now_secs(), actor: who.user.clone(), base, reserved, audits: Vec::new(), purge: Vec::new(), forget: Vec::new() };
    let out = f(&mut tx)?;
    tx.invites.prune(tx.now);
    tx.invites.save(dd)?;
    for u in &tx.forget {
        crate::access::forget_user(dd, u, tx.now)?;
    }
    tx.cfg.save(&path)?;
    for u in &tx.purge {
        // The running server keeps sessions in memory, so end them there as well as on disk.
        state.sessions.lock().unwrap_or_else(|p| p.into_inner()).retain(|_, s| &s.user != u);
        ua::purge_sessions(dd, u);
    }
    for (action, target) in &tx.audits {
        audit_ev(state, action, &who.user, Some(target), "ok", &who.ip);
    }
    Ok(out)
}

// ---- GET /admin/users ----------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct ListQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    done: Option<String>,
}

async fn users_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Query(q): Query<ListQuery>) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let cfg = state.config();
        let store = InviteStore::load(&state.data_dir).unwrap_or_default();
        let now = now_secs();
        let seen = last_seen_map(&state);
        let needle = q.q.trim().to_lowercase();
        let mut rows = String::new();
        let mut shown = 0;
        for s in ua::list_users(&cfg, &store, now) {
            if !needle.is_empty() && !s.name.to_lowercase().contains(&needle) && !s.display_name.as_deref().unwrap_or("").to_lowercase().contains(&needle) {
                continue;
            }
            shown += 1;
            let last = seen.get(&s.name).map(|t| when(*t)).unwrap_or_else(|| "never".to_string());
            let status = match (s.status, s.has_password) {
                (crate::config::UserStatus::Disabled, _) => badge("off", "disabled"),
                (_, false) => badge("warn", "invited"),
                _ => badge("good", "active"),
            };
            let role_b = if s.role == Role::Admin { badge("info", "admin") } else { badge("", "member") };
            rows.push_str(&format!(
                "<tr><td><a class=\"rowlink\" href=\"/admin/users/{n}\">{n}</a>{disp}</td><td>{role}</td><td>{status}</td><td>{last}</td><td class=\"num\">{tok}</td><td class=\"num\">{inv}</td></tr>",
                n = esc(&s.name),
                disp = s.display_name.as_deref().map(|d| format!("<div class=\"muted small\">{}</div>", esc(d))).unwrap_or_default(),
                role = role_b,
                last = esc(&last),
                tok = s.tokens,
                inv = s.open_invites,
            ));
        }
        let pg = page_ctx(&state, &headers);
        let table = if rows.is_empty() {
            "<div class=\"empty\"><p><strong>No users match.</strong></p><p class=\"muted\">Try a shorter name, or <a href=\"/admin/users\">clear the filter</a>.</p></div>".to_string()
        } else {
            format!("<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last seen</th><th class=\"num\">Tokens</th><th class=\"num\">Open invites</th></tr></thead><tbody>{rows}</tbody></table></div>")
        };
        let flash = q.done.as_deref().and_then(flash_text).map(|t| banner(true, t)).unwrap_or_default();
        let body = format!(
            "{tabs}{head}{flash}\
<form class=\"toolbar\" method=\"get\" action=\"/admin/users\" role=\"search\"><input name=\"q\" type=\"search\" value=\"{qv}\" placeholder=\"Filter by name\" aria-label=\"Filter by name\">\
<button class=\"btn\" type=\"submit\">Filter</button></form>\
<p class=\"muted small\">{shown} shown. Last seen is the latest browser session activity; tokens and invites do not count.</p>{table}{open}",
            tabs = admin_tabs("users"),
            head = page_head("Users", "Everyone who can sign in to this server. Each user's folder named after them is private: not even admins can open it through Vault. Anyone with access to the server's disk or its config file still can; see docs/PRIVATE-HOMES.md.", "<a class=\"btn primary\" href=\"/admin/users/new\">New user</a>"),
            qv = esc(&q.q),
            open = open_invites_card(&store, &pg, now),
        );
        render(&state, &headers, &who, &pg, StatusCode::OK, "Users", &body)
    })
    .await
}

/// Name-less invites that have no user row: the open ones and the ones that ran out. Empty
/// string when there are none.
fn open_invites_card(store: &InviteStore, pg: &Page, now: u64) -> String {
    let mut rows = String::new();
    for i in store.list(None).into_iter().filter(|i| i.kind == InviteKind::NewUser) {
        let st = i.state(now);
        if !matches!(st, InviteState::Open | InviteState::Expired) {
            continue;
        }
        let revoke = if st == InviteState::Open {
            format!(
                "<form method=\"post\" action=\"/admin/users/new\">{}<input type=\"hidden\" name=\"mode\" value=\"invite-revoke\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn small\" type=\"submit\">Revoke</button></form>",
                csrf_input(pg),
                esc(&i.id)
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&i.id),
            if st == InviteState::Open { badge("warn", "open") } else { badge("off", "expired") },
            esc(&i.created_by),
            esc(&when(i.expires_at)),
            revoke
        ));
    }
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "<section class=\"card\"><h2>Open invite links</h2><p class=\"muted small\">Links where the person chooses their own name. They are not users yet, so they are listed here.</p>\
<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>Id</th><th>State</th><th>Made by</th><th>Expires</th><th></th></tr></thead><tbody>{rows}</tbody></table></div></section>"
    )
}

fn role_word(r: Role) -> &'static str {
    if r == Role::Admin { "admin" } else { "member" }
}

/// Newest session `last_seen` per user.
fn last_seen_map(state: &AppState) -> HashMap<String, u64> {
    let mut m: HashMap<String, u64> = HashMap::new();
    for s in state.sessions.lock().unwrap_or_else(|p| p.into_inner()).values() {
        let e = m.entry(s.user.clone()).or_insert(0);
        *e = (*e).max(s.last_seen);
    }
    m.retain(|_, t| *t > 0);
    m
}

// ---- GET/POST /admin/users/new -------------------------------------------------------------------

fn new_form_html(pg: &Page, error: Option<&str>, lines: &str, preview: &str) -> String {
    let err = error.map(|e| banner(false, e)).unwrap_or_default();
    let csrf = csrf_input(pg);
    // The plain page is one field. Preview/bulk output (from a direct POST) still renders its table.
    let bulk = if lines.is_empty() && preview.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"card\"><h2>Many users</h2><form class=\"form\" method=\"post\" action=\"/admin/users/new\">{csrf}<input type=\"hidden\" name=\"mode\" value=\"preview\">\
<label>Users<textarea class=\"mono\" name=\"lines\" rows=\"8\">{lines}</textarea></label>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Preview</button></div></form></section>{preview}",
            lines = esc(lines),
        )
    };
    format!(
        "{tabs}{head}{err}\
<section class=\"card narrow\"><form class=\"form\" method=\"post\" action=\"/admin/users/new\">{csrf}<input type=\"hidden\" name=\"mode\" value=\"invite-link\">\
<p class=\"muted\">One link for one new person. They choose their own name and password when they open it.</p>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\" autofocus>Create invite link</button></div></form></section>\
<ol class=\"steps muted\"><li>You send them the link. It works once and expires in a few days.</li>\
<li>They choose their own name and password.</li>\
<li>They add an agent token from their account page and take it from there.</li></ol>\
<p class=\"muted small\">They get a normal member account with a home folder named after the name they choose. Roles, other folders, quotas or many users at once are done by an agent through the <code>admin_create_users</code> and <code>admin_set_grant</code> tools, or from the user's page after you create them.</p>{bulk}",
        tabs = admin_tabs("new"),
        head = page_head("New user", "", ""),
    )
}

async fn new_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let pg = page_ctx(&state, &headers);
        let body = format!("{}{}", reauth_hint(&state, &who, "/admin/users/new"), new_form_html(&pg, None, "", ""));
        render(&state, &headers, &who, &pg, StatusCode::OK, "New user", &body)
    })
    .await
}

fn reauth_hint(_state: &AppState, _who: &Who, _next: &str) -> String {
    // The password is asked for when you press save (see `password_gate`), not up front.
    String::new()
}

fn parse_grant_lines(text: &str) -> std::result::Result<Vec<GrantSpec>, String> {
    let mut out = Vec::new();
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (rest, delegate) = match l.strip_suffix(":delegate") {
            Some(r) => (r, true),
            None => (l, false),
        };
        let (folder, access) = rest.rsplit_once(':').ok_or_else(|| format!("grant line '{l}' needs folder:read|readwrite[:delegate]"))?;
        let access = ua::parse_access(access).map_err(|e| e.message)?;
        out.push(GrantSpec { folder: folder.trim().to_string(), access, delegate });
    }
    Ok(out)
}

fn opt_num(s: &str, what: &str) -> Result<Option<u64>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    s.parse::<u64>().map(Some).map_err(|_| VaultError::bad_request(format!("{what} must be a whole number")))
}

/// What a finished write shows: a redirect, or a one-time page holding secrets.
enum Done {
    Redirect(String),
    /// An ordinary page with no secret in it.
    Page { title: String, html: String },
    Secret { title: String, html: String },
}

async fn new_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, f) = match post_prelude(&state, &headers, &peer, &body, "user.create") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let mode = field(&f, "mode").to_string();
        let lines = field(&f, "lines").to_string();
        let sensitive = matches!(mode.as_str(), "single" | "commit" | "invite-link");
        if sensitive {
            if let Some(r) = password_gate(&state, &headers, &who, &f, "/admin/users/new", "Confirm password") {
                return r;
            }
        }
        let base = base_url(&state, &headers);
        let pg = page_ctx(&state, &headers);
        let fail = |e: &VaultError, lines: &str, preview: &str| {
            audit_ev(&state, "user.create", &who.user, None, e.code(), &who.ip);
            render(&state, &headers, &who, &pg, err_status(e), "New user", &new_form_html(&pg, Some(&e.message), lines, preview))
        };
        let out: Result<Done> = match mode.as_str() {
            "single" => create_single(&state, &who, base, &f),
            "invite-link" => create_open_invite(&state, &who, base, &f),
            "invite-revoke" => revoke_open_invite(&state, &who, base, &f),
            "preview" | "commit" => bulk(&state, &who, base, &f, mode == "preview", &pg),
            _ => Err(VaultError::bad_request("unknown form")),
        };
        match out {
            Ok(Done::Redirect(to)) => redirect(&to),
            Ok(Done::Page { title, html }) => render(&state, &headers, &who, &pg, StatusCode::OK, &title, &html),
            Ok(Done::Secret { title, html }) => {
                let mut r = render(&state, &headers, &who, &pg, StatusCode::OK, &title, &html);
                r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
                r
            }
            Err(e) => fail(&e, &lines, ""),
        }
    })
    .await
}

fn create_single(state: &AppState, who: &Who, base: String, f: &Pairs) -> Result<Done> {
    let name = field(f, "name").trim().to_string();
    route_name_ok(&name)?;
    let display = field(f, "display_name").trim();
    let mut nu = NewUser::new(&name);
    nu.role = ua::parse_role(if field(f, "role").is_empty() { "user" } else { field(f, "role") })?;
    nu.display_name = (!display.is_empty()).then(|| display.to_string());
    nu.quota_mb = opt_num(field(f, "quota_mb"), "quota")?;
    nu.home_folder = checked(f, "home_folder");
    nu.grants = parse_grant_lines(field(f, "grants")).map_err(VaultError::bad_request)?;
    let ttl = opt_num(field(f, "ttl_hours"), "invite lifetime")?;
    let confirm_root = checked(f, "confirm_root");
    let issued = mutate(state, who, base, |tx| {
        let ctx = tx.ctx(confirm_root);
        ua::create_user(&mut tx.cfg, &nu, &ctx)?;
        let i = invites::create(&mut tx.invites, &tx.cfg, &nu.name, InviteKind::SetPassword, Some(&tx.actor.clone()), ttl, tx.now)?;
        tx.audit("user.create", &nu.name);
        tx.audit("invite.new", &nu.name);
        let link = tx.link(&i.token);
        Ok((link, i.expires_at))
    })?;
    Ok(Done::Secret { title: "User created".into(), html: invite_reveal(&name, &issued.0, issued.1, "User created") })
}

/// A name-less invite: the person chooses their own name and password on the invite page.
fn create_open_invite(state: &AppState, who: &Who, base: String, f: &Pairs) -> Result<Done> {
    let ttl = opt_num(field(f, "ttl_hours"), "invite lifetime")?;
    let (link, exp) = mutate(state, who, base, |tx| {
        let i = invites::create_new_user(&mut tx.invites, &tx.cfg, Some(&tx.actor.clone()), ttl, tx.now)?;
        tx.audit("invite.new", OPEN_INVITE_TARGET);
        Ok((tx.link(&i.token), i.expires_at))
    })?;
    let html = format!(
        "<div class=\"newtoken\" role=\"status\"><h1>Invite link created</h1>\
<p>Hand it over through a channel you trust. It is shown only once and cannot be shown again; it works once, until {exp}.</p>\
<p><input class=\"tokenbox\" readonly size=\"60\" value=\"{l}\" aria-label=\"Invite link\"></p>\
<p class=\"muted\">Next: they open the link and choose their own name and password, then add an agent token from their account page. If this page is reloaded the form is sent again and makes a second link. Until it is used, the link is listed on the Users page.</p></div>\
<p><a href=\"/admin/users\">All users</a></p>",
        exp = esc(&when(exp)),
        l = esc(&link),
    );
    Ok(Done::Secret { title: "Invite link".into(), html })
}

/// Revoke a name-less invite (it has no user page to hang a button on).
fn revoke_open_invite(state: &AppState, who: &Who, base: String, f: &Pairs) -> Result<Done> {
    let id = field(f, "id").to_string();
    mutate(state, who, base, |tx| {
        if !tx.invites.invites.iter().any(|i| i.id == id && i.kind == InviteKind::NewUser) {
            return Err(VaultError::not_found("no such invite"));
        }
        invites::revoke(&mut tx.invites, &id, tx.now)?;
        tx.audit("invite.revoke", OPEN_INVITE_TARGET);
        Ok(())
    })?;
    Ok(Done::Redirect("/admin/users?done=invite-revoked".into()))
}

/// Audit target of a name-less invite (there is no user yet).
const OPEN_INVITE_TARGET: &str = "(new user)";

/// The one-time box with an invite link.
fn invite_reveal(user: &str, link: &str, expires_at: u64, heading: &str) -> String {
    format!(
        "<div class=\"newtoken\" role=\"status\"><h1>{h}</h1>\
<p>Invite link for <strong>{u}</strong>. Hand it over through a channel you trust. It is shown only once and cannot be shown again; \
it works once, until {exp}.</p>\
<p><input class=\"tokenbox\" readonly size=\"60\" value=\"{l}\" aria-label=\"Invite link\"></p>\
<p class=\"muted\">Next: they open the link and choose a password, then add an agent token from their account page. If this page is reloaded the form is sent again. Make a new invite from the user page if you lose the link.</p></div>\
<p><a href=\"/admin/users/{u}\">Back to {u}</a> &middot; <a href=\"/admin/users\">All users</a></p>",
        h = esc(heading),
        u = esc(user),
        exp = esc(&when(expires_at)),
        l = esc(link),
    )
}

fn bulk(state: &AppState, who: &Who, base: String, f: &Pairs, dry: bool, pg: &Page) -> Result<Done> {
    let text = field(f, "lines").to_string();
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        route_name_ok(l.split_whitespace().next().unwrap_or(""))?;
    }
    let ttl = opt_num(field(f, "ttl_hours"), "invite lifetime")?;
    let confirm_root = checked(f, "confirm_root");
    if dry {
        let cfg = state.config();
        let store = InviteStore::load(&state.data_dir).unwrap_or_default();
        let reserved: Vec<String> = Registry::load(&state.data_dir).map(|r| r.peers.iter().map(|p| p.alias.clone()).collect()).unwrap_or_default();
        let ctx = CreateCtx { actor: Some(who.user.clone()), now: now_secs(), reserved_names: reserved, confirm_root };
        let rep = ua::bulk_create(&mut (*cfg).clone(), &mut store.clone(), &text, &ctx, true, ttl)?;
        let mut rows = String::new();
        for r in &rep.lines {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                r.line_no,
                esc(r.name.as_deref().unwrap_or("-")),
                r.error.as_deref().map(|e| format!("<span class=\"error\">{}</span>", esc(e))).unwrap_or_else(|| "<span class=\"ok\">ok, would be created</span>".to_string()),
            ));
        }
        let commit = if rep.all_ok() && !rep.lines.is_empty() {
            format!(
                "<form class=\"form\" method=\"post\" action=\"/admin/users/new\">{}<input type=\"hidden\" name=\"mode\" value=\"commit\">\
<input type=\"hidden\" name=\"lines\" value=\"{}\"><input type=\"hidden\" name=\"ttl_hours\" value=\"{}\">{}\
<button class=\"btn primary\" type=\"submit\">Create {} users and invite links</button></form>\
<p class=\"muted\">Creating asks for your password first if you have not confirmed it in the last few minutes; then send this form again.</p>",
                csrf_input(pg),
                esc(&text),
                esc(field(f, "ttl_hours")),
                if confirm_root { "<input type=\"hidden\" name=\"confirm_root\" value=\"1\">" } else { "" },
                rep.lines.len(),
            )
        } else if rep.lines.is_empty() {
            banner(false, "No users found in the text.")
        } else {
            banner(false, "Fix the lines marked in red, then preview again. Nothing was written.")
        };
        let preview = format!(
            "<h2>Preview (nothing written yet)</h2><div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>Line</th><th>Name</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table></div>{commit}"
        );
        return Ok(Done::Page { title: "Preview".into(), html: format!("{}{}", new_form_html(pg, None, &text, ""), preview) });
    }
    let html = mutate(state, who, base, |tx| {
        let ctx = tx.ctx(confirm_root);
        let rep = ua::bulk_create(&mut tx.cfg, &mut tx.invites, &text, &ctx, false, ttl)?;
        if !rep.all_ok() {
            let first = rep.lines.iter().find_map(|r| r.error.as_ref().map(|e| format!("line {}: {e}", r.line_no))).unwrap_or_default();
            return Err(VaultError::bad_request(format!("some lines are invalid, nothing was created ({first})")));
        }
        tx.audit("user.bulk", &format!("{} users", rep.lines.len()));
        let mut rows = String::new();
        let mut copy = String::new();
        for r in &rep.lines {
            let (Some(n), Some(i)) = (&r.name, &r.invite) else { continue };
            tx.audits.push(("user.create", n.clone()));
            let link = tx.link(&i.token);
            rows.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>", esc(n), esc(&when(i.expires_at))));
            copy.push_str(&format!("{n}\t{link}\n"));
        }
        Ok(format!(
            "<div class=\"newtoken\" role=\"status\"><h1>{} users created</h1>\
<p>The invite links are shown only once. Copy them now. Each works once.</p>\
<p><textarea class=\"tokenbox\" readonly rows=\"{}\" cols=\"70\" aria-label=\"Invite links\">{}</textarea></p>\
<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>Name</th><th>Link works until</th></tr></thead><tbody>{rows}</tbody></table></div></div>\
<p><a href=\"/admin/users\">All users</a></p>",
            rep.lines.len(),
            rep.lines.len().clamp(3, 20),
            esc(&copy),
        ))
    })?;
    Ok(Done::Secret { title: "Users created".into(), html })
}

// ---- GET /admin/users/{name} ---------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct DetailQuery {
    #[serde(default)]
    done: Option<String>,
}

fn detail_html(state: &AppState, who: &Who, pg: &Page, name: &str, flash: Option<(bool, String)>) -> Option<String> {
    let cfg = state.config();
    let u = cfg.user(name)?;
    let store = InviteStore::load(&state.data_dir).unwrap_or_default();
    let now = now_secs();
    let seen = last_seen_map(state).get(name).copied();
    let csrf = csrf_input(pg);
    let n = esc(name);
    let action = |a: &str| format!("/admin/users/{n}/{a}");
    let status = if !u.is_active() { badge("off", "disabled") } else if u.password_hash.is_none() { badge("warn", "invited (no password yet)") } else { badge("good", "active") };
    let role_b = if u.role == Role::Admin { badge("info", "admin") } else { badge("", "member") };
    let mut b = format!(
        "{}<p class=\"crumbs\"><a href=\"/admin/users\">Users</a> / {n}</p>{}",
        admin_tabs("users"),
        page_head(&format!("{n} {role_b}"), "", "")
    );
    if let Some((ok, m)) = flash {
        b.push_str(&banner(ok, &m));
    }
    b.push_str(&reauth_hint(state, who, &format!("/admin/users/{name}")));
    b.push_str(&format!(
        "<section class=\"card\"><table class=\"kv\"><tbody><tr><th>Status</th><td>{status}</td></tr><tr><th>Role</th><td>{role}</td></tr>\
<tr><th>Display name</th><td>{disp}</td></tr><tr><th>Last seen</th><td>{seen}</td></tr><tr><th>Created</th><td>{created}</td></tr>\
<tr><th>Quota</th><td>{quota}</td></tr></tbody></table></section>",
        role = role_word(u.role),
        disp = u.display_name.as_deref().map(esc).unwrap_or_else(|| "-".into()),
        seen = seen.map(|t| esc(&when(t))).unwrap_or_else(|| "never".into()),
        created = u.created_at.map(|t| esc(&when(t))).unwrap_or_else(|| "unknown".into()),
        quota = match u.quota_mb { None => "server default".to_string(), Some(0) => "unlimited".to_string(), Some(m) => format!("{m} MB") },
    ));
    // Profile and role.
    b.push_str(&format!(
        "<div class=\"cols\"><section class=\"card\"><h2>Profile</h2><form class=\"form\" method=\"post\" action=\"{act}\">{csrf}\
<label>Display name <input name=\"display_name\" maxlength=\"64\" value=\"{disp}\"></label>\
<label>Quota in MB <span class=\"hint\">blank = server default, 0 = unlimited</span><input name=\"quota_mb\" inputmode=\"numeric\" value=\"{q}\"></label>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Save</button></div></form></section>\
<section class=\"card\"><h2>Role</h2><form class=\"form\" method=\"post\" action=\"{role_act}\">{csrf}\
<label>Role <select name=\"role\"><option value=\"user\"{su}>Member</option><option value=\"admin\"{sa}>Admin</option></select></label>\
<p class=\"muted small\">Admins can manage every user, grant and token.</p>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Change role</button></div></form></section></div>",
        act = action("profile"),
        role_act = action("role"),
        disp = esc(u.display_name.as_deref().unwrap_or("")),
        q = u.quota_mb.map(|m| m.to_string()).unwrap_or_default(),
        su = if u.role == Role::User { " selected" } else { "" },
        sa = if u.role == Role::Admin { " selected" } else { "" },
    ));
    // Grants.
    b.push_str("<section class=\"card\"><h2>Grants</h2>");
    if u.grants.is_empty() {
        b.push_str("<p class=\"empty muted\">No grants: this user can open nothing.</p>");
    } else {
        let mut rows = String::new();
        for g in &u.grants {
            rows.push_str(&format!(
                "<tr><td>{f}</td><td>{a}</td><td>{d}</td><td><form method=\"post\" action=\"{act}\">{csrf}<input type=\"hidden\" name=\"folder\" value=\"{fv}\"><button class=\"btn small\" type=\"submit\">Remove</button></form></td></tr>",
                f = esc(&paths::show_folder(&g.folder)),
                a = ua::access_word(g.access),
                d = if u.delegate.contains(&g.folder) { "yes" } else { "no" },
                act = action("ungrant"),
                fv = esc(&g.folder),
            ));
        }
        b.push_str(&format!("<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>Folder</th><th>Access</th><th>Delegable</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>"));
    }
    b.push_str(&format!(
        "<h3>Add or change a grant</h3><form class=\"form\" method=\"post\" action=\"{}\">{csrf}\
<label>Folder <span class=\"hint\">empty = the whole tree</span><input name=\"folder\" maxlength=\"200\"></label>\
<fieldset><legend>Access</legend><label class=\"opt\"><input type=\"radio\" name=\"access\" value=\"read\" checked> Read</label>\
<label class=\"opt\"><input type=\"radio\" name=\"access\" value=\"readwrite\"> Read and write</label></fieldset>\
<label class=\"opt\"><input type=\"checkbox\" name=\"delegate\" value=\"1\"> Delegable to other servers' users</label>\
<label class=\"opt\"><input type=\"checkbox\" name=\"confirm_root\" value=\"1\"> I mean the whole tree (needed when the folder is empty)</label>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Save grant</button></div></form></section>",
        action("grant")
    ));
    // Tokens.
    b.push_str("<section class=\"card\"><h2>Tokens</h2>");
    let toks = ua::list_tokens(&cfg, Some(name));
    if toks.is_empty() {
        b.push_str("<p class=\"muted\">No tokens.</p>");
    } else {
        let mut rows = String::new();
        for t in &toks {
            let scope = if t.grants.is_empty() {
                "nothing".to_string()
            } else {
                t.grants.iter().map(|g| format!("{} ({})", esc(&paths::show_folder(&g.folder)), ua::access_word(g.access))).collect::<Vec<_>>().join(", ")
            };
            let exp = match t.expires_at {
                Some(e) if e <= now => format!("expired {}", when(e)),
                Some(e) => when(e),
                None => "never".to_string(),
            };
            rows.push_str(&format!(
                "<tr><td>{l}</td><td>{scope}</td><td>{c}</td><td>{e}</td><td>{aa}</td><td><form method=\"post\" action=\"{act}\">{csrf}<input type=\"hidden\" name=\"label\" value=\"{l}\"><button class=\"btn small\" type=\"submit\">Revoke</button></form></td></tr>",
                l = esc(&t.label),
                c = t.created_at.map(|c| esc(&when(c))).unwrap_or_else(|| "unknown".into()),
                e = esc(&exp),
                aa = if t.answer_access { "yes" } else { "no" },
                act = action("token-revoke"),
            ));
        }
        b.push_str(&format!("<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>Label</th><th>Folders</th><th>Created</th><th>Expires</th><th>May answer access</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>"));
    }
    b.push_str(&format!(
        "<h3>New token</h3><form class=\"form\" method=\"post\" action=\"{}\">{csrf}\
<div class=\"grid2\"><label>Label <span class=\"hint\">letters, digits, - _ .</span><input name=\"label\" maxlength=\"64\" required></label>\
<label>Expires in days <span class=\"hint\">1 to 3650, blank = never</span><input name=\"days\" inputmode=\"numeric\"></label></div>\
<label class=\"opt\"><input type=\"checkbox\" name=\"answer_access\" value=\"1\"> May answer access requests</label>\
<p class=\"muted small\">The token gets this user's grants, except the user's private home when you are not that user (only the user can have a token made that opens their own home). It is shown once.</p>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Create token</button></div></form></section>",
        action("token-new")
    ));
    // Invites.
    b.push_str("<div class=\"cols\"><section class=\"card\"><h2>Password links</h2>");
    let invs: Vec<&Invite> = store.list(Some(name));
    if invs.is_empty() {
        b.push_str("<p class=\"muted\">No links made yet.</p>");
    } else {
        let mut rows = String::new();
        for i in &invs {
            let st = i.state(now);
            let rev = if st == InviteState::Open {
                format!("<form method=\"post\" action=\"{}\">{csrf}<input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn small\" type=\"submit\">Revoke</button></form>", action("invite-revoke"), esc(&i.id))
            } else {
                String::new()
            };
            rows.push_str(&format!(
                "<tr><td>{id}</td><td>{k}</td><td>{st}</td><td>{by}</td><td>{exp}</td><td>{rev}</td></tr>",
                id = esc(&i.id),
                k = if i.kind == InviteKind::SetPassword { "set password" } else { "reset password" },
                st = st.as_str(),
                by = esc(&i.created_by),
                exp = esc(&when(i.expires_at)),
            ));
        }
        b.push_str(&format!("<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>Id</th><th>Kind</th><th>State</th><th>Made by</th><th>Expires</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>"));
    }
    let has_pw = u.password_hash.is_some();
    let (heading, blurb) = if has_pw {
        ("Forgot their password?", "Make a link they can use to choose a new password. It works once. Their old password stops working and they are signed out everywhere. You never see the new password.")
    } else {
        ("They have not set a password yet", "Make a fresh link they can use to choose their password. Any older link stops working. The link works once.")
    };
    let tokens_opt = if has_pw {
        "<label class=\"opt\"><input type=\"checkbox\" name=\"revoke_tokens\" value=\"1\"> Also turn off their agent tokens <span class=\"hint\">Tick this if you think a token leaked. Leave it off for a plain forgotten password: their agents keep working.</span></label>"
    } else {
        ""
    };
    b.push_str(&format!(
        "<h3>{heading}</h3><p class=\"muted small\">{blurb} The link is shown once, right after you make it.</p>\
<p class=\"muted small\"><strong>Warning:</strong> whoever opens a link made here can sign in as this user and read their private folder. Do not make one unless the user asked for it. Making one is always written to the audit log.</p>\
<form class=\"form\" method=\"post\" action=\"{}\">{csrf}\
<label>Link works for (hours) <span class=\"hint\">1 to 336. Leave blank for the default.</span><input name=\"ttl_hours\" inputmode=\"numeric\"></label>\
{tokens_opt}\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">{btn}</button></div></form></section>",
        action("invite"),
        btn = if has_pw { "Create password reset link" } else { "Create new link" },
    ));
    // Disable, enable, delete.
    b.push_str("<section class=\"card danger-zone\"><h2>Danger zone</h2>");
    if u.is_active() {
        b.push_str(&format!(
            "<form class=\"form\" method=\"post\" action=\"{}\">{csrf}\
<label class=\"opt\"><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> Yes, disable {n}: no login, sessions end, tokens stop</label>\
<div class=\"formactions\"><button class=\"btn danger\" type=\"submit\">Disable user</button></div></form></section>",
            action("disable")
        ));
    } else {
        b.push_str(&format!(
            "<form class=\"form\" method=\"post\" action=\"{}\">{csrf}<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Enable user</button></div></form><hr>\
<form class=\"form\" method=\"post\" action=\"{}\">{csrf}\
<label>Type the name <strong>{n}</strong> to delete this user for good (notes stay on disk) <input name=\"confirm_name\" autocomplete=\"off\" required></label>\
<div class=\"formactions\"><button class=\"btn danger\" type=\"submit\">Delete user</button></div></form></section>",
            action("enable"),
            action("delete")
        ));
    }
    b.push_str("</div>");
    Some(b)
}

async fn detail_page(State(state): State<Arc<AppState>>, AxPath(name): AxPath<String>, peer: Peer, headers: HeaderMap, Query(q): Query<DetailQuery>) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let pg = page_ctx(&state, &headers);
        let flash = q.done.as_deref().and_then(flash_text).map(|t| (true, t.to_string()));
        match detail_html(&state, &who, &pg, &name, flash) {
            Some(body) => render(&state, &headers, &who, &pg, StatusCode::OK, &format!("User {name}"), &body),
            None => render(&state, &headers, &who, &pg, StatusCode::NOT_FOUND, "Not found", "<h1>No such user</h1><p><a href=\"/admin/users\">All users</a></p>"),
        }
    })
    .await
}

// ---- POST /admin/users/{name}/{action} -----------------------------------------------------------

async fn action_post(State(state): State<Arc<AppState>>, AxPath((name, action)): AxPath<(String, String)>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let audit_name = audit_action(&action);
        let (who, f) = match post_prelude(&state, &headers, &peer, &body, audit_name) {
            Ok(x) => x,
            Err(r) => return r,
        };
        if !matches!(
            action.as_str(),
            "role" | "profile" | "disable" | "enable" | "delete" | "grant" | "ungrant" | "invite" | "invite-revoke" | "token-new" | "token-revoke"
        ) {
            return plain(StatusCode::NOT_FOUND, "Not found", "No such action.");
        }
        let sensitive = matches!(action.as_str(), "role" | "disable" | "delete" | "ungrant" | "invite" | "token-new");
        if sensitive {
            if let Some(r) = password_gate(&state, &headers, &who, &f, &format!("/admin/users/{name}/{action}"), "Confirm password") {
                return r;
            }
        }
        let base = base_url(&state, &headers);
        let pg = page_ctx(&state, &headers);
        match do_action(&state, &who, base, &name, &action, &f) {
            Ok(Done::Redirect(to)) => redirect(&to),
            Ok(Done::Page { title, html }) => render(&state, &headers, &who, &pg, StatusCode::OK, &title, &html),
            Ok(Done::Secret { title, html }) => {
                let mut r = render(&state, &headers, &who, &pg, StatusCode::OK, &title, &html);
                r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
                r
            }
            Err(e) => {
                audit_ev(&state, audit_name, &who.user, Some(&name), e.code(), &who.ip);
                let body = detail_html(&state, &who, &pg, &name, Some((false, e.message.clone())))
                    .unwrap_or_else(|| format!("{}<p><a href=\"/admin/users\">All users</a></p>", banner(false, &e.message)));
                render(&state, &headers, &who, &pg, err_status(&e), "User", &body)
            }
        }
    })
    .await
}

fn audit_action(action: &str) -> &'static str {
    match action {
        "role" => "user.role",
        "profile" => "user.update",
        "disable" => "user.disable",
        "enable" => "user.enable",
        "delete" => "user.delete",
        "grant" => "grant.add",
        "ungrant" => "grant.rm",
        "invite" => "invite.new",
        "invite-revoke" => "invite.revoke",
        "token-new" => "token.new",
        "token-revoke" => "token.revoke",
        _ => "user.admin",
    }
}

fn no_user(name: &str) -> VaultError {
    VaultError::not_found(format!("no user '{name}'"))
}

fn do_action(state: &AppState, who: &Who, base: String, name: &str, action: &str, f: &Pairs) -> Result<Done> {
    let to = |code: &str| Done::Redirect(format!("/admin/users/{name}?done={code}"));
    match action {
        "role" => {
            let role = ua::parse_role(field(f, "role"))?;
            mutate(state, who, base, |tx| {
                let before = tx.cfg.user(name).ok_or_else(|| no_user(name))?.role;
                if before != role {
                    ua::set_role(&mut tx.cfg, name, role)?;
                    tx.audit("user.role", name);
                }
                Ok(())
            })?;
            Ok(to("role"))
        }
        "profile" => {
            let display = field(f, "display_name").trim().to_string();
            let quota = opt_num(field(f, "quota_mb"), "quota")?;
            mutate(state, who, base, |tx| {
                ua::set_display_name(&mut tx.cfg, name, (!display.is_empty()).then_some(display.as_str()))?;
                ua::set_quota(&mut tx.cfg, name, quota)?;
                tx.audit("user.update", name);
                Ok(())
            })?;
            Ok(to("profile"))
        }
        "disable" => {
            if !checked(f, "confirm") {
                return Err(VaultError::bad_request("tick the box to confirm disabling the user"));
            }
            mutate(state, who, base, |tx| {
                ua::disable_user(&mut tx.cfg, name)?;
                tx.purge.push(name.to_string());
                tx.audit("user.disable", name);
                Ok(())
            })?;
            Ok(to("disabled"))
        }
        "enable" => {
            mutate(state, who, base, |tx| {
                ua::enable_user(&mut tx.cfg, name)?;
                tx.audit("user.enable", name);
                Ok(())
            })?;
            Ok(to("enabled"))
        }
        "delete" => {
            let confirm = field(f, "confirm_name").to_string();
            mutate(state, who, base, |tx| {
                ua::delete_user(&mut tx.cfg, &mut tx.invites, name, &confirm)?;
                tx.purge.push(name.to_string());
                tx.forget.push(name.to_string());
                tx.audit("user.delete", name);
                Ok(())
            })?;
            reauth_clear_if_self(who, name);
            Ok(Done::Redirect("/admin/users?done=deleted".into()))
        }
        "grant" => {
            let access = ua::parse_access(field(f, "access"))?;
            let (folder, delegate, root) = (field(f, "folder").trim().to_string(), checked(f, "delegate"), checked(f, "confirm_root"));
            mutate(state, who, base, |tx| {
                ua::set_grant(&mut tx.cfg, name, &folder, access, delegate, root)?;
                tx.audit("grant.add", name);
                Ok(())
            })?;
            Ok(to("granted"))
        }
        "ungrant" => {
            let folder = field(f, "folder").to_string();
            mutate(state, who, base, |tx| {
                ua::remove_grant(&mut tx.cfg, name, &folder)?;
                tx.audit("grant.rm", name);
                Ok(())
            })?;
            Ok(to("ungranted"))
        }
        "invite" => {
            let ttl = opt_num(field(f, "ttl_hours"), "invite lifetime")?;
            let revoke = checked(f, "revoke_tokens");
            let (link, exp, revoked) = mutate(state, who, base, |tx| {
                let u = tx.cfg.user(name).ok_or_else(|| no_user(name))?;
                let kind = if u.password_hash.is_some() { InviteKind::ResetPassword } else { InviteKind::SetPassword };
                if revoke && kind != InviteKind::ResetPassword {
                    return Err(VaultError::bad_request("revoking tokens only applies to a reset-password invite"));
                }
                let i = invites::create(&mut tx.invites, &tx.cfg, name, kind, Some(&tx.actor.clone()), ttl, tx.now)?;
                tx.audit("invite.new", name);
                let mut n = 0;
                if revoke {
                    n = ua::revoke_user_tokens(&mut tx.cfg, name);
                    tx.audit("token.revoke", name);
                }
                Ok((tx.link(&i.token), i.expires_at, n))
            })?;
            let mut html = invite_reveal(name, &link, exp, "Invite link created");
            if revoke {
                html = format!("<p class=\"ok\" role=\"status\">{revoked} token(s) revoked.</p>{html}");
            }
            Ok(Done::Secret { title: "Invite link".into(), html })
        }
        "invite-revoke" => {
            let id = field(f, "id").to_string();
            mutate(state, who, base, |tx| {
                // Only an invite of this user: any other id looks like a missing one.
                if !tx.invites.invites.iter().any(|i| i.id == id && i.user == name) {
                    return Err(VaultError::not_found("no such invite"));
                }
                invites::revoke(&mut tx.invites, &id, tx.now)?;
                tx.audit("invite.revoke", name);
                Ok(())
            })?;
            Ok(to("invite-revoked"))
        }
        "token-new" => {
            let label = field(f, "label").trim().to_string();
            if label.is_empty() || label.len() > 64 || !label.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
                return Err(VaultError::bad_request("label must be 1 to 64 characters of letters, digits and - _ ."));
            }
            let days = opt_num(field(f, "days"), "expiry")?;
            if days.is_some_and(|d| !(1..=3650).contains(&d)) {
                return Err(VaultError::bad_request("expiry must be 1 to 3650 days"));
            }
            let answer = checked(f, "answer_access");
            let token = mutate(state, who, base, |tx| {
                let mut grants: Vec<Grant> = tx.cfg.user(name).ok_or_else(|| no_user(name))?.grants.clone();
                if !tx.actor.eq_ignore_ascii_case(name) {
                    grants.retain(|g| crate::config::home_owner(&tx.cfg, &g.folder).is_none());
                }
                let exp = days.map(|d| tx.now + d * 86_400);
                let actor = tx.actor.clone();
                let t = ua::issue_token_by(&mut tx.cfg, Some(&actor), name, &label, grants, exp, answer, tx.now)?;
                tx.audit("token.new", name);
                Ok(t)
            })?;
            let html = format!(
                "<div class=\"newtoken\" role=\"status\"><h1>Token created</h1><p>For <strong>{u}</strong>, label <strong>{l}</strong>. \
Copy it now. It is shown only once and cannot be shown again.</p>\
<p><input class=\"tokenbox\" readonly size=\"60\" value=\"{t}\" aria-label=\"New token\"></p>\
<p class=\"muted\">If this page is reloaded the form is sent again and makes a second token.</p></div>\
<p><a href=\"/admin/users/{u}\">Back to {u}</a></p>",
                u = esc(name),
                l = esc(&label),
                t = esc(&token),
            );
            Ok(Done::Secret { title: "Token created".into(), html })
        }
        "token-revoke" => {
            let label = field(f, "label").to_string();
            mutate(state, who, base, |tx| {
                if !tx.cfg.tokens.iter().any(|t| t.label == label && t.user == name) {
                    return Err(VaultError::not_found("no such token"));
                }
                ua::revoke_token(&mut tx.cfg, &label)?;
                tx.audit("token.revoke", name);
                Ok(())
            })?;
            Ok(to("token-revoked"))
        }
        _ => Err(VaultError::not_found("no such action")),
    }
}

/// Deleting yourself ends your own sessions; drop the mark with them.
fn reauth_clear_if_self(who: &Who, name: &str) {
    if who.user == name {
        reauth_clear(&who.skey);
    }
}

// ---- audit view ----------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct AuditQuery {
    #[serde(default)]
    actor: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    since: String,
    #[serde(default)]
    limit: Option<usize>,
}

async fn audit_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Query(q): Query<AuditQuery>) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let limit = q.limit.filter(|n| (1..=500).contains(n)).unwrap_or(100);
        let since_ok = q.since.is_empty() || (q.since.len() >= 10 && q.since.len() <= 25 && q.since.chars().all(|c| c.is_ascii_digit() || "-:TZ.".contains(c)));
        let mut rows = String::new();
        let mut count = 0;
        let files: Vec<String> = std::iter::once("audit.log".to_string()).chain((1..=audit::KEEP_FILES).map(|i| format!("audit.log.{i}"))).collect();
        'files: for fname in files {
            let Ok(text) = std::fs::read_to_string(state.data_dir.join(&fname)) else { continue };
            for line in text.lines().rev() {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
                let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
                let action = s("action");
                if !AUDIT_PREFIXES.iter().any(|p| action.starts_with(p)) {
                    continue;
                }
                if (!q.actor.is_empty() && s("actor") != q.actor) || (!q.action.is_empty() && action != q.action) {
                    continue;
                }
                if since_ok && !q.since.is_empty() && s("ts").as_str() < q.since.as_str() {
                    break;
                }
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&s("ts")),
                    esc(&s("actor")),
                    esc(&action),
                    esc(&s("path")),
                    esc(&s("result")),
                    esc(&s("ip")),
                ));
                count += 1;
                if count >= limit {
                    break 'files;
                }
            }
        }
        let table = if rows.is_empty() {
            "<div class=\"empty\"><p class=\"muted\">No matching events.</p></div>".to_string()
        } else {
            format!("<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th><th>Address</th></tr></thead><tbody>{rows}</tbody></table></div>")
        };
        let err = if since_ok { String::new() } else { banner(false, "since must look like 2026-12-14 or 2026-12-14T10:00:00Z; it was ignored.") };
        let body = format!(
            "{tabs}{head}{err}\
<form class=\"form card\" method=\"get\" action=\"/admin/users/audit\">\
<div class=\"grid4\"><label>Actor <input name=\"actor\" value=\"{a}\"></label><label>Action <span class=\"hint\">for example user.create</span><input name=\"action\" value=\"{ac}\"></label>\
<label>Since <span class=\"hint\">UTC date or time</span><input name=\"since\" value=\"{s}\"></label><label>Rows <span class=\"hint\">1 to 500</span><input name=\"limit\" inputmode=\"numeric\" value=\"{limit}\"></label></div>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Filter</button> <a class=\"btn\" href=\"/admin/users/audit\">Reset</a></div></form>{table}",
            tabs = admin_tabs("audit"),
            head = page_head("Audit log", "Newest first. Events about users, invites, grants, tokens and logins. Secrets, passwords and note text are never logged.", ""),
            a = esc(&q.actor),
            ac = esc(&q.action),
            s = esc(&q.since),
        );
        let pg = page_ctx(&state, &headers);
        render(&state, &headers, &who, &pg, StatusCode::OK, "User audit", &body)
    })
    .await
}

// ---- re-auth -------------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct ReauthQuery {
    #[serde(default)]
    next: String,
}

fn reauth_html(pg: &Page, next: &str, error: Option<&str>) -> String {
    format!(
        "<div class=\"narrow\"><h1>Confirm your password</h1>{err}<p class=\"muted\">Sensitive admin actions need your password again. It stays confirmed for a few minutes.</p>\
<form class=\"form card\" method=\"post\" action=\"/admin/reauth\">{csrf}<input type=\"hidden\" name=\"next\" value=\"{next}\">\
<label>Your password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required autofocus></label>\
<div class=\"formactions\"><button class=\"btn primary\" type=\"submit\">Confirm</button></div></form></div>",
        err = error.map(|e| banner(false, e)).unwrap_or_default(),
        csrf = csrf_input(pg),
        next = esc(next),
    )
}

async fn reauth_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Query(q): Query<ReauthQuery>) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let pg = page_ctx(&state, &headers);
        render(&state, &headers, &who, &pg, StatusCode::OK, "Confirm password", &reauth_html(&pg, &safe_next(&q.next), None))
    })
    .await
}

async fn reauth_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    let (who, f) = match post_prelude(&state, &headers, &peer, &body, "user.reauth") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let next = safe_next(field(&f, "next"));
    let pg = page_ctx(&state, &headers);
    let again = |status: StatusCode, msg: &str| render(&state, &headers, &who, &pg, status, "Confirm password", &reauth_html(&pg, &next, Some(msg)));
    let pw = field(&f, "password").to_string();
    if pw.is_empty() || pw.len() > MAX_PASSWORD_LEN {
        return again(StatusCode::BAD_REQUEST, "Enter your password.");
    }
    let ip_key = ip_bucket(&who.ip);
    let user_key = format!("adminreauth:{}", who.user);
    let reserved = state.guard.lock().unwrap_or_else(|p| p.into_inner()).reserve(&ip_key, &user_key, now_ms());
    if let Err(reject) = reserved {
        audit_ev(&state, "user.reauth", &who.user, None, reject.audit_result(), &who.ip);
        let mut r = again(StatusCode::TOO_MANY_REQUESTS, "Too many attempts. Try again later.");
        if let Ok(v) = HeaderValue::from_str(&reject.retry_secs().to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return r;
    }
    let Ok(permit) = state.login_sem.clone().try_acquire_owned() else {
        state.guard.lock().unwrap_or_else(|p| p.into_inner()).refund(&ip_key, &user_key);
        let mut r = again(StatusCode::TOO_MANY_REQUESTS, "The server is busy. Try again in a moment.");
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return r;
    };
    let (st, u) = (state.clone(), who.user.clone());
    let ok = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let cfg = st.config();
        match cfg.user(&u).filter(|x| x.is_active()).and_then(|x| x.password_hash.clone()) {
            Some(h) => auth::verify_password(&h, &pw),
            None => {
                let _ = auth::verify_password(&st.dummy_hash, &pw);
                false
            }
        }
    })
    .await
    .unwrap_or(false);
    state.guard.lock().unwrap_or_else(|p| p.into_inner()).finish(&ip_key, &user_key, ok, now_ms());
    if !ok {
        audit_ev(&state, "user.reauth", &who.user, None, "failed", &who.ip);
        return again(StatusCode::FORBIDDEN, "The password is not right.");
    }
    reauth_mark(&who.skey, now_secs());
    audit_ev(&state, "user.reauth", &who.user, None, "ok", &who.ip);
    redirect(&next)
}
