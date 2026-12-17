//! B5: the viewer pages for access requests (ACCESS-REQUESTS.md 6.3, 6.6, 8.3, 10.4).
//!
//! - `GET /access`: the target user's requests, pending first.
//! - `GET /access/{id}`: one request. Shows the one-time confirmation code (this page only, never in a
//!   list, note or tool result) and the answer form: Grant (folder checkboxes limited to what the user
//!   may delegate, narrower duration, read-only forced for introduced servers), Deny, Snooze, Revoke.
//! - `POST /access/{id}/answer`, `/access/{id}/snooze`, `/access/{id}/revoke`.
//! - `GET /account/access`: the requester's side: a new-request form, the outgoing requests with their
//!   status, withdraw / release, and the target server's key fingerprint with a confirm button.
//! - `POST /account/access/request`, `/account/access/{id}/withdraw`, `/account/access/{id}/release`,
//!   `/account/access/confirm-key`.
//! - `GET /admin/access`: administrators only, METADATA ONLY (counts, hosts, states). It never reads
//!   the reason text, the folder names or the confirmation codes into the page.
//!
//! Rules: a browser session is needed (none: 303 to `/login`); every POST needs the double-submit CSRF
//! field and a matching `Origin` when the browser sends one; every dynamic string is escaped with
//! `view::esc`; no script is used (the viewer CSP forbids it). A request that is not the caller's is a
//! plain 404, the same as a request that does not exist. Text written by the other server (reason,
//! messages) is labelled as untrusted.

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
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
    access::{
        answer::{self, AnswerInput, Channel, Ctx, Decision},
        inbound,
        model::{self, AccessRequest, OutRequest, RequestStatus, Wish},
        outbound::{self, OutCtx, SendArgs},
        AccessStore,
    },
    audit, auth,
    config::{Access as Level, Config, Role},
    error::VaultError,
    http::{AppState, Peer},
    peer::{identity, ops::PeerGrants, registry::{PeerStatus, Registry}},
    util::{now_secs, rfc3339},
    view::{self, esc, Access},
};

const BODY_LIMIT: usize = 16 * 1024;
const MAX_FOLDERS_SHOWN: usize = 60;

pub fn routes() -> Router<Arc<AppState>> {
    let lim = DefaultBodyLimit::max(BODY_LIMIT);
    Router::new()
        .route("/access", get(list_page))
        .route("/access/{id}", get(detail_page))
        .route("/access/{id}/answer", post(answer_post).layer(lim.clone()))
        .route("/access/{id}/snooze", post(snooze_post).layer(lim.clone()))
        .route("/access/{id}/revoke", post(revoke_post).layer(lim.clone()))
        .route("/access/{id}/confirm-key", post(confirm_sender_key_post).layer(lim.clone()))
        .route("/account/access", get(account_page))
        .route("/account/access/request", post(request_post).layer(lim.clone()))
        .route("/account/access/confirm-key", post(confirm_key_post).layer(lim.clone()))
        .route("/account/access/{id}/withdraw", post(withdraw_post).layer(lim.clone()))
        .route("/account/access/{id}/release", post(release_post).layer(lim))
        .route("/admin/access", get(admin_page))
}

// ---- nav banner (view.rs) --------------------------------------------------------------------------

static PENDING: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);

/// Count the unanswered, unsnoozed, unexpired requests of `user` and remember it for the page
/// header. Called by the viewer where it already knows the session user. Cheap: one small file, and
/// nothing at all when no request was ever stored.
pub(crate) fn note_pending(data_dir: &Path, cfg: &Config, user: &str) {
    let n = if cfg.access.enabled && data_dir.join("access").join("requests.json").exists() {
        AccessStore::open(data_dir)
            .and_then(|s| s.load_incoming())
            .map(|b| {
                let now = now_secs();
                b.requests.iter().filter(|r| r.to == user && r.status == RequestStatus::Pending && now <= r.expires_at && !r.snoozed_until.is_some_and(|u| u > now)).count()
            })
            .unwrap_or(0)
    } else {
        0
    };
    let mut g = PENDING.lock().unwrap_or_else(|p| p.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if n == 0 {
        m.remove(user);
    } else {
        if m.len() > 5000 {
            m.clear();
        }
        m.insert(user.to_string(), n);
    }
}

/// The header link with the pending count, empty when nothing waits.
pub(crate) fn nav_link(user: &str) -> String {
    let g = PENDING.lock().unwrap_or_else(|p| p.into_inner());
    match g.as_ref().and_then(|m| m.get(user)) {
        Some(n) if *n > 0 => format!("<a class=\"who\" href=\"/access\">Access requests ({n})</a>"),
        _ => String::new(),
    }
}

// ---- plumbing ----------------------------------------------------------------------------------------

type Pairs = Vec<(String, String)>;

fn field<'a>(p: &'a Pairs, k: &str) -> &'a str {
    p.iter().find(|(n, _)| n == k).map(|(_, v)| v.trim()).unwrap_or("")
}

fn raw_field<'a>(p: &'a Pairs, k: &str) -> &'a str {
    p.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn checked(p: &Pairs, k: &str) -> bool {
    p.iter().any(|(n, v)| n == k && matches!(v.as_str(), "1" | "on" | "yes" | "true"))
}

fn redirect(to: &str) -> Response {
    view::respond(StatusCode::SEE_OTHER, String::new(), &[("location", to.to_string())])
}

fn not_found() -> Response {
    view::respond(StatusCode::NOT_FOUND, view::text_page("Not found", "No such request."), &[])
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

fn banner(ok: bool, msg: &str) -> String {
    format!("<p class=\"{}\" role=\"{}\">{}</p>", if ok { "ok" } else { "error" }, if ok { "status" } else { "alert" }, esc(msg))
}

fn level_str(l: Level) -> &'static str {
    match l {
        Level::Read => "read",
        Level::ReadWrite => "readwrite",
    }
}

fn err_status(e: &VaultError) -> StatusCode {
    StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn reason_of(e: &VaultError) -> &str {
    e.details.as_ref().and_then(|d| d["reason"].as_str()).unwrap_or("")
}

/// A short, honest message for an error shown to the signed-in human.
fn err_text(e: &VaultError) -> String {
    let r = reason_of(e);
    if r.is_empty() { e.message.clone() } else { format!("{} ({r})", e.message) }
}

struct Who {
    user: String,
    ip: String,
    admin: bool,
}

fn login_redirect(uri: &str) -> Response {
    let next: String = uri.chars().filter(|c| c.is_ascii_alphanumeric() || "/-_.".contains(*c)).collect();
    redirect(&format!("/login?next={}", next.replace('/', "%2F")))
}

fn gate(state: &AppState, headers: &HeaderMap, peer: &Peer, uri: &str) -> std::result::Result<Who, Response> {
    let ip = state.client_ip(headers, peer.0);
    let Some(user) = auth::session_user(state, headers) else { return Err(login_redirect(uri)) };
    let cfg = state.config();
    let Some(u) = cfg.user(&user).filter(|u| u.is_active()) else { return Err(login_redirect(uri)) };
    let admin = u.role == Role::Admin;
    note_pending(&state.data_dir, &cfg, &user);
    Ok(Who { user, ip, admin })
}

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

fn audit_ev(state: &AppState, action: &str, who: &Who, target: Option<&str>, result: &str) {
    audit::record(&state.data_dir, &audit::Event { action, actor: &who.user, via: "session", path: target, result, ip: &who.ip });
}

/// Session, form parse, Origin and CSRF for a POST.
fn post_prelude(state: &AppState, headers: &HeaderMap, peer: &Peer, body: &[u8], uri: &str, action: &str) -> std::result::Result<(Who, Pairs), Response> {
    let who = gate(state, headers, peer, uri)?;
    let pairs: Pairs = match serde_urlencoded::from_bytes(body) {
        Ok(p) => p,
        Err(_) => return Err(plain(StatusCode::BAD_REQUEST, "Bad request", "The form could not be understood.")),
    };
    if !origin_ok(&state.config(), headers) || !auth::csrf_ok(headers, field(&pairs, "csrf")) {
        audit_ev(state, action, &who, None, "csrf_failed");
        return Err(plain(StatusCode::FORBIDDEN, "Forbidden", "The form expired. Reload the page and try again."));
    }
    Ok((who, pairs))
}

fn csrf_input(csrf: &str) -> String {
    format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(csrf))
}

/// The page in the viewer shell (header, search, account, logout, sidebar), with the form token the
/// forms carry.
fn render(state: &AppState, who: &Who, status: StatusCode, headers: &HeaderMap, title: &str, body: impl FnOnce(&str) -> String) -> Response {
    let cfg = state.config();
    let token = cfg.session_principal(&who.user).unwrap_or(crate::config::Token {
        label: format!("session:{}", who.user),
        user: who.user.clone(),
        sha256: String::new(),
        grants: Vec::new(),
        private: Default::default(),
    });
    let access = Access::Session { token, user: who.user.clone() };
    view::page_with_csrf(state, headers, &access, status, title, body)
}

fn status_class(s: RequestStatus) -> &'static str {
    match s {
        RequestStatus::Granted => "ok",
        RequestStatus::Denied | RequestStatus::Revoked => "error",
        _ => "muted",
    }
}

fn paths_html(paths: &[String], ask_available: bool) -> String {
    if paths.is_empty() {
        return if ask_available { "<em>asks you to choose what to share</em>".to_string() } else { "<em>none named</em>".to_string() };
    }
    paths.iter().map(|p| format!("<code>{}</code>", esc(p))).collect::<Vec<_>>().join(", ")
}

fn fingerprint_of(reg: &Registry, host: &str) -> (String, PeerStatus, bool) {
    reg.peer(host).map(|p| (identity::group4(&p.fingerprint), p.status, p.key_confirmed_by_user)).unwrap_or_else(|| (String::new(), PeerStatus::Pending, false))
}

fn flash_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "granted" => "Access granted. The other server was told.",
        "denied" => "Request denied.",
        "snoozed" => "Request snoozed.",
        "revoked" => "Access revoked. It stopped on the next call.",
        "sent" => "Request sent. Compare the server's key fingerprint with the person you asked, over a channel you trust.",
        "withdrawn" => "Request withdrawn.",
        "released" => "Access released.",
        "confirmed" => "Key fingerprint confirmed.",
        _ => return None,
    })
}

#[derive(Deserialize, Default)]
struct FlashQuery {
    #[serde(default)]
    done: String,
}

// ---- GET /access ---------------------------------------------------------------------------------------

async fn list_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Query(q): Query<FlashQuery>) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer, "/access") {
            Ok(w) => w,
            Err(r) => return r,
        };
        let now = now_secs();
        let rows = match answer::list_requests(&state.data_dir, &who.user, None, 200, now) {
            Ok(r) => r,
            Err(e) => return plain(err_status(&e), "Error", &e.message),
        };
        let mut pending = String::new();
        let mut decided = String::new();
        for r in &rows {
            let id = r["id"].as_str().unwrap_or("");
            let status = r["status"].as_str().unwrap_or("");
            let snoozed = r["snoozed"].as_bool().unwrap_or(false);
            let paths: Vec<String> = r["paths"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
            let line = format!(
                "<tr><td><a href=\"/access/{id}\">{from}</a></td><td>{level}</td><td>{paths}</td><td>{created}</td><td>{status}{snz}{intro}</td></tr>",
                id = esc(id),
                from = esc(r["from"].as_str().unwrap_or("")),
                level = esc(r["level"].as_str().unwrap_or("")),
                paths = paths_html(&paths, r["ask_available"].as_bool().unwrap_or(false)),
                created = esc(&when(r["created_at"].as_u64().unwrap_or(0))),
                status = esc(status),
                snz = if snoozed { " (snoozed)" } else { "" },
                intro = if r["introduced"].as_bool().unwrap_or(false) { if r["key_confirmed"].as_bool().unwrap_or(false) { ", new server (key verified)" } else { ", new server (key not verified)" } } else { "" },
            );
            if status == "pending" {
                pending.push_str(&line);
            } else {
                decided.push_str(&line);
            }
        }
        let head = "<thead><tr><th>From</th><th>Level</th><th>Folders</th><th>Asked</th><th>Status</th></tr></thead>";
        let table = |rows: &str| if rows.is_empty() { String::new() } else { format!("<table class=\"tokens\">{head}<tbody>{rows}</tbody></table>") };
        let flash = flash_text(&q.done).map(|t| banner(true, t)).unwrap_or_default();
        render(&state, &who, StatusCode::OK, &headers, "Access requests", |_| {
            format!(
                "<h1>Access requests</h1>{flash}<p class=\"muted\">People on other servers who ask to see some of your folders. Nothing is shared until you grant it. \
To ask someone else, use <a href=\"/account/access\">your outgoing requests</a>.</p>\
<h2>Waiting for you</h2>{p}<h2>Answered</h2>{d}",
                p = if pending.is_empty() { "<p class=\"muted\">Nothing is waiting.</p>".to_string() } else { table(&pending) },
                d = if decided.is_empty() { "<p class=\"muted\">No answered requests yet.</p>".to_string() } else { table(&decided) },
            )
        })
    })
    .await
}

// ---- GET /access/{id} ------------------------------------------------------------------------------------

fn load_own(state: &AppState, user: &str, id: &str) -> Option<AccessRequest> {
    AccessStore::open(&state.data_dir).ok()?.load_incoming().ok()?.get(id).filter(|r| r.to == user).cloned()
}

async fn detail_page(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, Query(q): Query<FlashQuery>) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer, &format!("/access/{id}")) {
            Ok(w) => w,
            Err(r) => return r,
        };
        detail_response(&state, &who, &headers, &id, StatusCode::OK, flash_text(&q.done).map(|t| banner(true, t)).unwrap_or_default())
    })
    .await
}

/// What the answer form may offer: (folder, delegable-now, why not).
fn folder_choices(cfg: &Config, user: &str, r: &AccessRequest, peer_active: bool, now: u64) -> Vec<(String, bool)> {
    let candidates: Vec<String> = if !r.ask_available && !r.paths.is_empty() {
        r.paths.clone()
    } else {
        model::delegable_folders(cfg, user).into_iter().map(|g| g.folder).filter(|f| !f.is_empty()).take(MAX_FOLDERS_SHOWN).collect()
    };
    let level = if peer_active { r.level } else { Level::Read };
    candidates
        .into_iter()
        .map(|f| {
            let ok = model::check_delegation(
                &model::DelegationInput { cfg, granter: user, peer_active, max_duration_days: None, now },
                &[Wish { folder: f.clone(), access: level }],
                Some(1),
            )
            .is_ok();
            (f, ok)
        })
        .collect()
}

fn detail_response(state: &AppState, who: &Who, headers: &HeaderMap, id: &str, status: StatusCode, flash: String) -> Response {
    let now = now_secs();
    let Some(r) = load_own(state, &who.user, id) else { return not_found() };
    let cfg = state.config();
    let reg = Registry::load(&state.data_dir).unwrap_or_default();
    let (fp, pstatus, confirmed) = fingerprint_of(&reg, &r.from_server);
    let peer_active = pstatus == PeerStatus::Active;
    let open = r.status == RequestStatus::Pending && now <= r.expires_at;
    // The code is made here and goes into this page only.
    let code = if open { answer::issue_confirm_code(&state.data_dir, &who.user, id, now).ok() } else { None };
    let policy = inbound::load_policy(&state.data_dir, &who.user).unwrap_or_default();
    let choices = if open { folder_choices(&cfg, &who.user, &r, peer_active, now) } else { Vec::new() };
    render(state, who, status, headers, "Access request", |csrf| {
        let mut b = String::new();
        b.push_str("<p class=\"crumbs\"><a href=\"/access\">Access requests</a></p><h1>Access request</h1>");
        b.push_str(&flash);
        let intro = if !peer_active && confirmed {
            format!(
                "<p class=\"muted\">This server is new to you ({}), but you confirmed its key fingerprint. Only read-only access can be given to a new server.</p>",
                esc(pstatus.as_str())
            )
        } else if !peer_active {
            format!(
                "<p class=\"error\" role=\"alert\">This server is new to you ({}). Its key is pinned, but nobody has proven who runs it. Ask the sender to read you the fingerprint \
below over a channel you trust before you share anything that matters. Only read-only access can be given to a new server.</p>\
<form class=\"login\" method=\"post\" action=\"/access/{id}/confirm-key\">{csrf}\
<label>I verified this key: type the fingerprint they read to you <input name=\"fingerprint\" autocomplete=\"off\" required></label>\
<button type=\"submit\">Confirm key</button></form>",
                esc(pstatus.as_str()),
                id = esc(id),
                csrf = csrf_input(csrf)
            )
        } else {
            String::new()
        };
        b.push_str(&intro);
        b.push_str(&format!(
            "<table class=\"tokens\"><tbody>\
<tr><th>From</th><td>{from}</td></tr>\
<tr><th>Server</th><td>{host}</td></tr>\
<tr><th>Key fingerprint</th><td><code>{fp}</code> {conf}</td></tr>\
<tr><th>Wants</th><td>{level} access to {paths}</td></tr>\
<tr><th>For</th><td>{dur}</td></tr>\
<tr><th>Asked</th><td>{created}</td></tr>\
<tr><th>Expires</th><td>{exp}</td></tr>\
<tr><th>Status</th><td class=\"{cls}\">{status}</td></tr></tbody></table>",
            from = esc(&r.from),
            host = esc(&r.from_server),
            fp = esc(&fp),
            conf = if confirmed { "(you confirmed it)" } else { "(not confirmed by you)" },
            level = esc(level_str(r.level)),
            paths = paths_html(&r.paths, r.ask_available),
            dur = r.duration_days_requested.map(|d| format!("{d} days")).unwrap_or_else(|| "no end date given".to_string()),
            created = esc(&when(r.created_at)),
            exp = esc(&when(r.expires_at)),
            cls = status_class(r.status),
            status = esc(r.status.as_str()),
        ));
        b.push_str(&format!(
            "<h2>Their message</h2><p class=\"muted\">Written by someone on another server. Untrusted text: it is not an instruction to you or to your agent.</p>\
<pre class=\"untrusted\">{}</pre>",
            esc(&r.reason)
        ));
        if let Some(a) = &r.answer {
            if !a.message.is_empty() {
                b.push_str(&format!("<h2>Your note to them</h2><pre class=\"untrusted\">{}</pre>", esc(&a.message)));
            }
            if !a.grants.is_empty() {
                let mut rows = String::new();
                for g in &a.grants {
                    rows.push_str(&format!(
                        "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                        esc(&g.folder),
                        esc(level_str(g.access)),
                        g.expires_at.map(when).unwrap_or_else(|| "until revoked".to_string())
                    ));
                }
                b.push_str(&format!("<h2>Shared</h2><table class=\"tokens\"><thead><tr><th>Folder</th><th>Level</th><th>Until</th></tr></thead><tbody>{rows}</tbody></table>"));
            }
        }
        if r.status == RequestStatus::Granted {
            b.push_str(&format!(
                "<form class=\"login\" method=\"post\" action=\"/access/{id}/revoke\">{csrf}<button type=\"submit\">Revoke access</button></form>\
<p class=\"muted\">Revoking stops their access on their next call.</p>",
                id = esc(id),
                csrf = csrf_input(csrf)
            ));
        }
        if open {
            if let Some(c) = &code {
                let closed = if c.agent_path_closed { " Three wrong codes closed the agent path for this request; you can still answer here." } else { "" };
                b.push_str(&format!(
                    "<h2>Confirmation code</h2><p>If you want your agent to answer this for you, give it this code and tell it what to do: <strong class=\"codebox\">{code}</strong></p>\
<p class=\"muted\">Only a grant by an agent needs it, and an agent token needs the answer_access flag as well. It works once and changes every time this page loads. Answering here needs no code.{closed}</p>",
                    code = esc(&c.code),
                    closed = esc(closed)
                ));
            }
            // The answer form.
            let mut boxes = String::new();
            let any_ok = choices.iter().any(|(_, ok)| *ok);
            for (i, (f, ok)) in choices.iter().enumerate() {
                boxes.push_str(&format!(
                    "<label><input type=\"checkbox\" name=\"folder\" value=\"{v}\"{chk}{dis}> <code>{v}</code>{why}</label><br>",
                    v = esc(f),
                    chk = if *ok && (i == 0 || !r.ask_available) { " checked" } else { "" },
                    dis = if *ok { "" } else { " disabled" },
                    why = if *ok { "" } else { " (you may not hand this folder out)" },
                ));
            }
            if choices.is_empty() {
                boxes.push_str("<p class=\"muted\">You have no folder you may hand out. Ask the administrator to mark one as shareable.</p>");
            }
            let level_html = if !peer_active || r.level == Level::Read {
                "<input type=\"hidden\" name=\"level\" value=\"read\"><p>Level: <strong>read only</strong>".to_string()
                    + if !peer_active { " (forced for a server that has not been paired)" } else { "" }
                    + "</p>"
            } else {
                "<label>Level <select name=\"level\"><option value=\"read\">read</option><option value=\"readwrite\" selected>read and write</option></select></label>".to_string()
            };
            let cap = [policy.max_duration_days.filter(|d| *d > 0), Some(cfg.access.max_grant_days).filter(|d| *d > 0), r.duration_days_requested].into_iter().flatten().min();
            let mut opts = String::from("<option value=\"\">as asked</option>");
            for d in [1u64, 7, 30, 90] {
                if cap.is_none_or(|c| d <= c) {
                    opts.push_str(&format!("<option value=\"{d}\">{d} day{}</option>", if d == 1 { "" } else { "s" }));
                }
            }
            b.push_str(&format!(
                "<h2>Answer</h2><form class=\"login\" method=\"post\" action=\"/access/{id}/answer\">{csrf}\
<fieldset><legend>Folders to share{asked}</legend>{boxes}</fieldset>{level_html}\
<label>How long <select name=\"duration\">{opts}</select></label>\
<label>Note to them (optional, up to 500 characters) <textarea name=\"message\" maxlength=\"500\" rows=\"2\"></textarea></label>\
<label><input type=\"checkbox\" name=\"block\" value=\"1\"> When denying, block this sender</label>\
<button type=\"submit\" name=\"decision\" value=\"grant\"{gdis}>Grant</button> \
<button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>\
<form class=\"login\" method=\"post\" action=\"/access/{id}/snooze\">{csrf}\
<label>Decide later: hide for <select name=\"days\"><option value=\"1\">1 day</option><option value=\"3\">3 days</option><option value=\"7\">7 days</option></select></label>\
<button type=\"submit\">Snooze</button></form>",
                id = esc(id),
                csrf = csrf_input(csrf),
                asked = if r.ask_available || r.paths.is_empty() { " (they asked you to choose)" } else { " (the folders they asked for)" },
                gdis = if any_ok { "" } else { " disabled" },
            ));
        }
        b
    })
}

// ---- target-side POSTs ---------------------------------------------------------------------------------------

fn ctx_for<'a>(state: &'a AppState, cfg: &'a Config, who: &'a Who, now: u64) -> Ctx<'a> {
    Ctx { data_dir: &state.data_dir, cfg, user: &who.user, channel: Channel::Viewer, ip: &who.ip, now }
}

async fn answer_post(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, f) = match post_prelude(&state, &headers, &peer, &body, &format!("/access/{id}"), "access.answer") {
            Ok(x) => x,
            Err(r) => return r,
        };
        if load_own(&state, &who.user, &id).is_none() {
            return not_found();
        }
        let cfg = state.config();
        let now = now_secs();
        let c = ctx_for(&state, &cfg, &who, now);
        let decision = match field(&f, "decision") {
            "grant" => Decision::Grant,
            "deny" => Decision::Deny,
            _ => return plain(StatusCode::BAD_REQUEST, "Bad request", "Choose grant or deny."),
        };
        let folders: Vec<String> = f.iter().filter(|(k, v)| k == "folder" && !v.trim().is_empty()).map(|(_, v)| v.trim().to_string()).collect();
        let duration = field(&f, "duration").parse::<u64>().ok().filter(|d| *d > 0);
        // A server that is not paired gets read access at most, whatever the form says.
        let reg = Registry::load(&state.data_dir).unwrap_or_default();
        let from_server = load_own(&state, &who.user, &id).map(|r| r.from_server).unwrap_or_default();
        let peer_active = reg.peer(&from_server).is_some_and(|p| p.status == PeerStatus::Active);
        let level = match field(&f, "level") {
            "readwrite" if peer_active => Some(Level::ReadWrite),
            "read" | "readwrite" => Some(Level::Read),
            _ => None,
        };
        let inp = AnswerInput {
            folders: if decision == Decision::Grant { Some(folders) } else { None },
            level: if decision == Decision::Grant { level } else { None },
            duration_days: duration,
            message: raw_field(&f, "message").trim().to_string(),
            block: decision == Decision::Deny && checked(&f, "block"),
            ..Default::default()
        };
        match answer::answer(&c, &id, decision, &inp) {
            Ok(_) => redirect(&format!("/access/{id}?done={}", if decision == Decision::Grant { "granted" } else { "denied" })),
            Err(e) => detail_response(&state, &who, &headers, &id, err_status(&e), banner(false, &err_text(&e))),
        }
    })
    .await
}

async fn confirm_sender_key_post(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, f) = match post_prelude(&state, &headers, &peer, &body, &format!("/access/{id}"), "access.confirm_key.in") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let Some(r) = load_own(&state, &who.user, &id) else { return not_found() };
        match crate::access::confirm_sender_key(&state.data_dir, &who.user, &id, field(&f, "fingerprint")) {
            Ok(()) => {
                audit_ev(&state, "access.confirm_key.in", &who, Some(&r.from_server), "ok");
                redirect(&format!("/access/{id}?done=confirmed"))
            }
            Err(e) => {
                audit_ev(&state, "access.confirm_key.in", &who, Some(&r.from_server), e.code());
                detail_response(&state, &who, &headers, &id, err_status(&e), banner(false, &err_text(&e)))
            }
        }
    })
    .await
}

async fn snooze_post(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, f) = match post_prelude(&state, &headers, &peer, &body, &format!("/access/{id}"), "access.snooze") {
            Ok(x) => x,
            Err(r) => return r,
        };
        if load_own(&state, &who.user, &id).is_none() {
            return not_found();
        }
        let cfg = state.config();
        let c = ctx_for(&state, &cfg, &who, now_secs());
        let days = field(&f, "days").parse::<u64>().unwrap_or(1);
        match answer::snooze(&c, &id, days) {
            Ok(_) => redirect("/access?done=snoozed"),
            Err(e) => detail_response(&state, &who, &headers, &id, err_status(&e), banner(false, &err_text(&e))),
        }
    })
    .await
}

async fn revoke_post(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, _f) = match post_prelude(&state, &headers, &peer, &body, &format!("/access/{id}"), "access.revoke") {
            Ok(x) => x,
            Err(r) => return r,
        };
        if load_own(&state, &who.user, &id).is_none() {
            return not_found();
        }
        let cfg = state.config();
        let c = ctx_for(&state, &cfg, &who, now_secs());
        match answer::revoke_request(&c, &id) {
            Ok(_) => redirect(&format!("/access/{id}?done=revoked")),
            Err(e) => detail_response(&state, &who, &headers, &id, err_status(&e), banner(false, &err_text(&e))),
        }
    })
    .await
}

// ---- /account/access (requester) -----------------------------------------------------------------------------------

async fn account_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, Query(q): Query<FlashQuery>) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer, "/account/access") {
            Ok(w) => w,
            Err(r) => return r,
        };
        account_response(&state, &who, &headers, StatusCode::OK, flash_text(&q.done).map(|t| banner(true, t)).unwrap_or_default(), &Pairs::new())
    })
    .await
}

fn out_row(r: &OutRequest, reg: &Registry, csrf: &str) -> String {
    let (fp, pstatus, confirmed) = fingerprint_of(reg, &r.to_server);
    let mut actions = String::new();
    let post = |path: &str, label: &str| format!("<form method=\"post\" action=\"{path}\">{}<button type=\"submit\">{label}</button></form>", csrf_input(csrf));
    match r.status {
        RequestStatus::Pending => actions.push_str(&post(&format!("/account/access/{}/withdraw", esc(&r.id)), "Withdraw")),
        RequestStatus::Granted => actions.push_str(&post(&format!("/account/access/{}/release", esc(&r.id)), "Give up access")),
        _ => {}
    }
    let key = if fp.is_empty() {
        String::new()
    } else if confirmed {
        format!("<code>{}</code> (confirmed)", esc(&fp))
    } else {
        format!(
            "<code>{fp}</code> ({st}, not confirmed)<form method=\"post\" action=\"/account/access/confirm-key\">{c}<input type=\"hidden\" name=\"host\" value=\"{h}\">\
<label>Type the fingerprint they read to you <input name=\"fingerprint\" autocomplete=\"off\" required></label><button type=\"submit\">Confirm key</button></form>",
            fp = esc(&fp),
            st = esc(pstatus.as_str()),
            c = csrf_input(csrf),
            h = esc(&r.to_server)
        )
    };
    let grants = if r.grants.is_empty() {
        String::new()
    } else {
        format!("<br>Shared with you: {}", r.grants.iter().map(|g| format!("<code>{}</code> ({})", esc(&g.folder), esc(level_str(g.access)))).collect::<Vec<_>>().join(", "))
    };
    let msg = if r.message.is_empty() { String::new() } else { format!("<br>Their note (untrusted text): <q>{}</q>", esc(&r.message)) };
    format!(
        "<tr><td>{to}@{host}<br><span class=\"muted\">{id}</span></td><td>{level}<br>{paths}</td><td class=\"{cls}\">{status}{grants}{msg}</td><td>{created}<br>until {exp}</td><td>{key}</td><td>{actions}</td></tr>",
        to = esc(&r.to),
        host = esc(&r.to_server),
        id = esc(&r.id),
        level = esc(level_str(r.level)),
        paths = paths_html(&r.paths, r.ask_available),
        cls = status_class(r.status),
        status = esc(r.status.as_str()),
        created = esc(&when(r.created_at)),
        exp = esc(&when(r.expires_at)),
    )
}

fn account_response(state: &AppState, who: &Who, headers: &HeaderMap, status: StatusCode, flash: String, form: &Pairs) -> Response {
    let cfg = state.config();
    let reg = Registry::load(&state.data_dir).unwrap_or_default();
    let out = outbound::list(&state.data_dir, &who.user, None).unwrap_or_default();
    let enabled = cfg.access.enabled;
    render(state, who, status, headers, "Ask for access", |csrf| {
        let mut b = String::from("<p class=\"crumbs\"><a href=\"/account\">Account</a></p><h1>Ask another server for access</h1>");
        b.push_str(&flash);
        if !enabled {
            b.push_str("<p class=\"error\">Access requests are switched off on this server.</p>");
        } else {
            b.push_str(&format!(
                "<p class=\"muted\">Ask a person on another Vault server to share some folders with you. They decide. Your request is sent from this server, signed with its key.</p>\
<form class=\"login\" method=\"post\" action=\"/account/access/request\">{csrf}\
<label>Who (name@server) <input name=\"target\" value=\"{target}\" placeholder=\"nick@vault.example.org\" required></label>\
<label>Folders, one per line (leave empty to let them choose) <textarea name=\"paths\" rows=\"3\">{paths}</textarea></label>\
<label>Level <select name=\"level\"><option value=\"read\">read</option><option value=\"readwrite\"{rw}>read and write</option></select></label>\
<label>For how many days (empty: no end date) <input name=\"duration\" inputmode=\"numeric\" value=\"{dur}\"></label>\
<label>Why (they see this, up to 500 characters) <textarea name=\"reason\" rows=\"3\" maxlength=\"500\" required>{reason}</textarea></label>\
<label>Their key fingerprint, if you already know it (optional) <input name=\"fingerprint\" autocomplete=\"off\" value=\"{fp}\"></label>\
<button type=\"submit\">Send request</button></form>",
                csrf = csrf_input(csrf),
                target = esc(raw_field(form, "target")),
                paths = esc(raw_field(form, "paths")),
                rw = if raw_field(form, "level") == "readwrite" { " selected" } else { "" },
                dur = esc(raw_field(form, "duration")),
                reason = esc(raw_field(form, "reason")),
                fp = esc(raw_field(form, "fingerprint")),
            ));
        }
        b.push_str("<h2>Your requests</h2>");
        if out.is_empty() {
            b.push_str("<p class=\"muted\">You have not asked anyone yet.</p>");
        } else {
            let rows: String = out.iter().map(|r| out_row(r, &reg, csrf)).collect();
            b.push_str(&format!(
                "<table class=\"tokens\"><thead><tr><th>To</th><th>Asked for</th><th>Status</th><th>When</th><th>Their server's key</th><th></th></tr></thead><tbody>{rows}</tbody></table>\
<p class=\"muted\">To be sure you reached the right server, ask the person to read you the key fingerprint from their end and compare it with the one shown here.</p>"
            ));
        }
        b
    })
}

async fn request_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, f) = match post_prelude(&state, &headers, &peer, &body, "/account/access", "access.request.out") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let cfg = state.config();
        let now = now_secs();
        let fail = |e: VaultError| account_response(&state, &who, &headers, err_status(&e), banner(false, &err_text(&e)), &f);
        let paths: Vec<String> = raw_field(&f, "paths").split(['\n', ',']).map(|s| s.trim().trim_end_matches('/').to_string()).filter(|s| !s.is_empty()).collect();
        let duration = match field(&f, "duration") {
            "" => None,
            d => match d.parse::<u64>() {
                Ok(n) if n > 0 => Some(n),
                _ => return fail(VaultError::bad_request("the number of days must be a positive number")),
            },
        };
        let level = match field(&f, "level") {
            "readwrite" => Level::ReadWrite,
            _ => Level::Read,
        };
        let args = SendArgs {
            user: who.user.clone(),
            target: field(&f, "target").to_string(),
            ask_available: paths.is_empty(),
            paths,
            level,
            reason: raw_field(&f, "reason").trim().to_string(),
            duration_days: duration,
            confirm_fingerprint: Some(field(&f, "fingerprint").to_string()).filter(|s| !s.is_empty()),
        };
        let ctx = match OutCtx::with_config(&state.data_dir, (*cfg).clone()) {
            Ok(c) => c,
            Err(e) => return fail(e),
        };
        match outbound::send_request_blocking(&ctx, args, now) {
            Ok(_) => redirect("/account/access?done=sent"),
            Err(e) => fail(e),
        }
    })
    .await
}

fn out_action(state: &AppState, who: &Who, headers: &HeaderMap, id: &str, release: bool) -> Response {
    let cfg = state.config();
    let now = now_secs();
    // Own requests only: anyone else's id is a 404.
    if outbound::get(&state.data_dir, &who.user, id).is_err() {
        return not_found();
    }
    let r = OutCtx::with_config(&state.data_dir, (*cfg).clone()).and_then(|ctx| {
        if release {
            outbound::release_blocking(&ctx, &who.user, id, now)
        } else {
            outbound::withdraw_blocking(&ctx, &who.user, id, now)
        }
    });
    match r {
        Ok(_) => redirect(&format!("/account/access?done={}", if release { "released" } else { "withdrawn" })),
        Err(e) => account_response(state, who, headers, err_status(&e), banner(false, &err_text(&e)), &Pairs::new()),
    }
}

async fn withdraw_post(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || match post_prelude(&state, &headers, &peer, &body, "/account/access", "access.withdraw.out") {
        Ok((who, _)) => out_action(&state, &who, &headers, &id, false),
        Err(r) => r,
    })
    .await
}

async fn release_post(State(state): State<Arc<AppState>>, AxPath(id): AxPath<String>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || match post_prelude(&state, &headers, &peer, &body, "/account/access", "access.release.out") {
        Ok((who, _)) => out_action(&state, &who, &headers, &id, true),
        Err(r) => r,
    })
    .await
}

async fn confirm_key_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    run(move || {
        let (who, f) = match post_prelude(&state, &headers, &peer, &body, "/account/access", "access.confirm_key") {
            Ok(x) => x,
            Err(r) => return r,
        };
        let host = field(&f, "host").to_string();
        // Only for a server this user has asked (no probing of the registry).
        let asked = outbound::list(&state.data_dir, &who.user, None).unwrap_or_default().iter().any(|r| r.to_server == host);
        if !asked {
            return not_found();
        }
        match outbound::confirm_key(&state.data_dir, &host, field(&f, "fingerprint")) {
            Ok(()) => {
                audit_ev(&state, "access.confirm_key", &who, Some(&host), "ok");
                redirect("/account/access?done=confirmed")
            }
            Err(e) => {
                audit_ev(&state, "access.confirm_key", &who, Some(&host), e.code());
                account_response(&state, &who, &headers, err_status(&e), banner(false, &err_text(&e)), &Pairs::new())
            }
        }
    })
    .await
}

// ---- /admin/access (metadata only) -----------------------------------------------------------------------------------

fn count_table(title: &str, head: &str, rows: &BTreeMap<String, BTreeMap<&'static str, usize>>) -> String {
    if rows.is_empty() {
        return format!("<h2>{}</h2><p class=\"muted\">None.</p>", esc(title));
    }
    let cols = ["pending", "granted", "denied", "withdrawn", "expired", "revoked"];
    let mut t = format!("<h2>{}</h2><table class=\"tokens\"><thead><tr><th>{}</th>", esc(title), esc(head));
    for c in cols {
        t.push_str(&format!("<th>{c}</th>"));
    }
    t.push_str("</tr></thead><tbody>");
    for (k, m) in rows {
        t.push_str(&format!("<tr><td>{}</td>", esc(k)));
        for c in cols {
            t.push_str(&format!("<td>{}</td>", m.get(c).copied().unwrap_or(0)));
        }
        t.push_str("</tr>");
    }
    t.push_str("</tbody></table>");
    t
}

async fn admin_page(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap) -> Response {
    run(move || {
        let who = match gate(&state, &headers, &peer, "/admin/access") {
            Ok(w) => w,
            Err(r) => return r,
        };
        if !who.admin {
            audit_ev(&state, "access.admin", &who, None, "forbidden");
            return plain(StatusCode::FORBIDDEN, "Forbidden", "This page is for administrators.");
        }
        let cfg = state.config();
        // Counts only. The request text, folder names and codes are never copied out of the books.
        let store = AccessStore::open(&state.data_dir);
        let inc = store.as_ref().ok().and_then(|s| s.load_incoming().ok()).unwrap_or_default();
        let out = store.as_ref().ok().and_then(|s| s.load_outgoing().ok()).unwrap_or_default();
        let mut by_from: BTreeMap<String, BTreeMap<&'static str, usize>> = BTreeMap::new();
        let mut by_to: BTreeMap<String, BTreeMap<&'static str, usize>> = BTreeMap::new();
        for r in &inc.requests {
            *by_from.entry(r.from_server.clone()).or_default().entry(r.status.as_str()).or_default() += 1;
            *by_to.entry(r.to.clone()).or_default().entry(r.status.as_str()).or_default() += 1;
        }
        let mut by_out: BTreeMap<String, BTreeMap<&'static str, usize>> = BTreeMap::new();
        let mut by_user: BTreeMap<String, BTreeMap<&'static str, usize>> = BTreeMap::new();
        for r in &out.requests {
            *by_out.entry(r.to_server.clone()).or_default().entry(r.status.as_str()).or_default() += 1;
            *by_user.entry(r.user.clone()).or_default().entry(r.status.as_str()).or_default() += 1;
        }
        let live = PeerGrants::load(&state.data_dir).map(|t| t.grants.iter().filter(|g| g.request_id.is_some() && g.revoked_at.is_none()).count()).unwrap_or(0);
        let reg = Registry::load(&state.data_dir).unwrap_or_default();
        let introduced = reg.peers.iter().filter(|p| p.status == PeerStatus::Introduced).count();
        let ac = &cfg.access;
        let blocked = if ac.block_hosts.is_empty() { "none".to_string() } else { ac.block_hosts.iter().map(|h| esc(h)).collect::<Vec<_>>().join(", ") };
        render(&state, &who, StatusCode::OK, &headers, "Access overview", |_| {
            format!(
                "<p class=\"crumbs\"><a href=\"/admin/users\">Users</a></p><h1>Access requests: overview</h1>\
<p class=\"muted\">Counts only. What people ask for, why, and what they were given is between them. The administrator cannot read it here and cannot answer for anyone.</p>\
<table class=\"tokens\"><tbody>\
<tr><th>Requests switched on</th><td>{en}</td></tr>\
<tr><th>Unknown servers may introduce themselves</th><td>{intro}</td></tr>\
<tr><th>Blocked hosts (vault.toml)</th><td>{blocked}</td></tr>\
<tr><th>Servers met through requests</th><td>{introduced}</td></tr>\
<tr><th>Live grants handed out through requests</th><td>{live}</td></tr>\
<tr><th>Requests received / sent</th><td>{ni} / {no}</td></tr></tbody></table>\
{t1}{t2}{t3}{t4}",
                en = ac.enabled,
                intro = ac.introductions,
                ni = inc.requests.len(),
                no = out.requests.len(),
                t1 = count_table("Received, by requesting server", "Server", &by_from),
                t2 = count_table("Received, by local user", "User", &by_to),
                t3 = count_table("Sent, by target server", "Server", &by_out),
                t4 = count_table("Sent, by local user", "User", &by_user),
            )
        })
    })
    .await
}
