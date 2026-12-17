//! Self-service access tokens on the account page (`/account`).
//!
//! Any signed-in user (member or admin) can list, create and revoke tokens for their own
//! account. Nothing here is reachable without a session cookie, and share links never carry one.
//!
//! - `POST /account/tokens`: needs the CSRF field and the account password (so a stolen session
//!   cookie cannot mint a long-lived credential). The token is shown once, in the response to
//!   that POST (`Cache-Control: no-store`); it is never put in a URL, a redirect or a log, and only
//!   its sha256 is stored.
//! - `POST /account/tokens/revoke`: CSRF only. Only the signed-in user's own tokens can be revoked.
//!
//! Scope rules are the CLI's (`add-token`/`new-token`): a token can never exceed its user's own
//! grants (`config::allows`), and `Config::authenticate` still intersects at use time, so a token
//! cannot keep a grant its user lost.
//!
//! Storage and reload: the CLI rewrites `vault.toml` under the flock `vault.toml.lock`
//! (`Config::lock`, load, change, `Config::save` = temp file, fsync, rename). The running server
//! has no in-memory token table: `AppState::config()` re-reads the file on every request
//! (cached against the file's mtime, ctime, size and inode), so a rename is seen at once and no
//! SIGHUP exists or is needed. The web path therefore uses exactly the same sequence (in-process
//! mutex `CONFIG_REWRITE`, then the file lock, load, change, save) and the new or revoked token
//! applies on the next request. Tokens made here are stored under the label
//! `web/<user>/<label>`, so labels are unique per user while the file keeps its global
//! uniqueness, and they show up in `vault list-tokens` and can be revoked with
//! `vault revoke-token` like any other.
//!
//! Limits: at most 20 unexpired tokens per user (CLI-made ones count), at most 10 creations per
//! user per hour, and the password check goes through the login throttle under its own key
//! (`tokcreate:<user>`), with the same argon2 worker cap as login.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::Response,
};

use crate::{
    audit,
    auth::{self, csrf_ok, now_ms, session_user, CONFIG_REWRITE},
    config::{allows, hash_token, now_secs, Access, Config, Grant, Token},
    error::{Result, VaultError},
    http::{AppState, Peer},
    paths,
    util::{b64url, ip_bucket, random_bytes, rfc3339},
    view::{self, esc},
};

pub const MAX_ACTIVE: usize = 20;
pub const LABEL_MAX: usize = 40;
pub const MAX_FOLDERS: usize = 20;
pub const CREATES_PER_HOUR: usize = 10;
/// Named expiry choices: (form value, text, days). `None` days: never.
pub const EXPIRY_OPTIONS: &[(&str, &str, Option<u64>)] = &[
    ("7d", "7 days", Some(7)),
    ("30d", "30 days", Some(30)),
    ("90d", "90 days (default)", Some(90)),
    ("1y", "1 year", Some(365)),
    ("never", "Never expires", None),
];

static CREATES: Mutex<Option<HashMap<String, Vec<u64>>>> = Mutex::new(None);

fn recent_creates(user: &str, now: u64) -> usize {
    let mut g = CREATES.lock().unwrap_or_else(|p| p.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    let v = map.entry(user.to_string()).or_default();
    v.retain(|t| now.saturating_sub(*t) < 3600);
    v.len()
}

fn note_create(user: &str, now: u64) {
    let mut g = CREATES.lock().unwrap_or_else(|p| p.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    if map.len() > 10_000 {
        map.retain(|_, v| v.iter().any(|t| now.saturating_sub(*t) < 3600));
    }
    map.entry(user.to_string()).or_default().push(now);
}

fn prefix(user: &str) -> String {
    format!("web/{user}/")
}

fn access_word(a: Access) -> &'static str {
    if a == Access::ReadWrite { "read and write" } else { "read" }
}

fn expired(cfg: &Config, label: &str, now: u64) -> bool {
    cfg.token_expiry.get(label).is_some_and(|e| *e <= now)
}

fn date(secs: u64) -> String {
    rfc3339(secs).chars().take(10).collect()
}

/// The "Tokens" section of the account page: the user's tokens, the create form and, when
/// `cfg` has none, a short hint. Never contains a token or a hash.
pub fn section_html(cfg: &Config, user: &str, csrf: &str) -> String {
    let now = now_secs();
    let csrf = esc(csrf);
    let pre = prefix(user);
    let mut rows = String::new();
    let mut mine: Vec<&Token> = cfg.tokens.iter().filter(|t| t.user == user).collect();
    mine.sort_by_key(|t| std::cmp::Reverse(cfg.token_created.get(&t.label).copied().unwrap_or(0)));
    for t in &mine {
        let shown = t.label.strip_prefix(&pre).unwrap_or(&t.label);
        let scope = if t.grants.is_empty() {
            "nothing".to_string()
        } else {
            t.grants
                .iter()
                .map(|g| format!("{} ({})", esc(&paths::show_folder(&g.folder)), access_word(g.access)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let created = cfg.token_created.get(&t.label).map(|c| date(*c)).unwrap_or_else(|| "unknown".to_string());
        let exp = match cfg.token_expiry.get(&t.label) {
            Some(e) if *e <= now => format!("expired {}", date(*e)),
            Some(e) => date(*e),
            None => "never".to_string(),
        };
        rows.push_str(&format!(
            "<tr><td>{shown}</td><td>{scope}</td><td>{created}</td><td>{exp}</td>\
<td><form method=\"post\" action=\"/account/tokens/revoke\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input type=\"hidden\" name=\"label\" value=\"{full}\"><button type=\"submit\">Revoke</button></form></td></tr>",
            shown = esc(shown),
            full = esc(&t.label),
        ));
    }
    let table = if rows.is_empty() {
        "<p class=\"muted\">You have no tokens yet.</p>".to_string()
    } else {
        format!(
            "<table class=\"tokens\"><thead><tr><th>Label</th><th>Folders</th><th>Created</th><th>Expires</th><th></th></tr></thead><tbody>{rows}</tbody></table>"
        )
    };
    let grants = cfg.user(user).map(|u| u.grants.clone()).unwrap_or_default();
    let form = if grants.is_empty() {
        "<p class=\"muted\">You have no folders yet, so there is nothing a token could open.</p>".to_string()
    } else {
        let mut boxes = String::new();
        for g in &grants {
            let v = if g.folder.is_empty() { "/".to_string() } else { g.folder.clone() };
            boxes.push_str(&format!(
                "<label class=\"opt\"><input type=\"checkbox\" name=\"folder\" value=\"{v}\"> {name} <span class=\"muted\">(you can {acc})</span></label>",
                v = esc(&v),
                name = esc(&paths::show_folder(&g.folder)),
                acc = access_word(g.access),
            ));
        }
        let mut opts = String::new();
        for (v, text, _) in EXPIRY_OPTIONS {
            opts.push_str(&format!("<option value=\"{v}\"{}>{text}</option>", if *v == "90d" { " selected" } else { "" }));
        }
        format!(
            "<form class=\"login\" method=\"post\" action=\"/account/tokens\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label>Label (letters, digits, space, . _ -; at most {LABEL_MAX}) <input name=\"label\" maxlength=\"{LABEL_MAX}\" required></label>\
<fieldset><legend>Folders</legend>{boxes}</fieldset>\
<fieldset><legend>Access</legend>\
<label class=\"opt\"><input type=\"radio\" name=\"access\" value=\"read\" checked> Read only</label>\
<label class=\"opt\"><input type=\"radio\" name=\"access\" value=\"readwrite\"> Read and write</label></fieldset>\
<label>Expires <select name=\"expiry\">{opts}</select></label>\
<label>Your password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>\
<button type=\"submit\">Create token</button></form>\
<p class=\"muted\">A token is a secret for apps and agents. It is shown once, right after you create it. \
It can open at most the folders you can, even if your own access changes later. At most {MAX_ACTIVE} unexpired tokens.</p>"
        )
    };
    format!("<h2>Tokens</h2>{table}<h3>New token</h3>{form}")
}

/// The one-time box shown in the response to a successful create.
fn reveal_html(shown_label: &str, token: &str) -> String {
    format!(
        "<div class=\"newtoken\" role=\"status\"><h2>Token created</h2>\
<p>Copy it now. It is shown only once and cannot be shown again.</p>\
<p>Label: <strong>{}</strong></p>\
<p><input class=\"tokenbox\" readonly size=\"60\" value=\"{}\" aria-label=\"New token\"></p>\
<p class=\"muted\">If this page is reloaded, the form is sent again and makes a second token.</p></div>",
        esc(shown_label),
        esc(token)
    )
}

fn form_pairs(body: &[u8]) -> std::result::Result<Vec<(String, String)>, String> {
    serde_urlencoded::from_bytes(body).map_err(|e| format!("invalid form: {e}"))
}

fn field<'a>(p: &'a [(String, String)], k: &str) -> &'a str {
    p.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn tok_audit(state: &AppState, action: &str, user: &str, label: Option<&str>, result: &str, ip: &str) {
    audit::record(&state.data_dir, &audit::Event { action, actor: user, via: "session", path: label, result, ip });
}

fn login_redirect() -> Response {
    view::respond(StatusCode::SEE_OTHER, String::new(), &[("location", "/login?next=%2Faccount".to_string())])
}

fn forbidden_form() -> Response {
    view::respond(StatusCode::FORBIDDEN, view::text_page("Forbidden", "The form expired. Reload the account page and try again."), &[])
}

/// A validated create request.
struct Wanted {
    label: String,
    folders: Vec<String>,
    access: Access,
    days: Option<u64>,
    password: String,
}

fn validate_label(l: &str) -> std::result::Result<String, String> {
    let l = l.trim();
    if l.is_empty() {
        return Err("give the token a label".into());
    }
    if l.chars().count() > LABEL_MAX {
        return Err(format!("the label may be at most {LABEL_MAX} characters"));
    }
    if !l.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-')) {
        return Err("the label may use letters, digits, space, . _ and - only".into());
    }
    Ok(l.to_string())
}

fn parse_wanted(p: &[(String, String)]) -> std::result::Result<Wanted, String> {
    let label = validate_label(field(p, "label"))?;
    let access = match field(p, "access") {
        "read" => Access::Read,
        "readwrite" => Access::ReadWrite,
        _ => return Err("choose read or read and write".into()),
    };
    let days = match EXPIRY_OPTIONS.iter().find(|(v, _, _)| *v == field(p, "expiry")) {
        Some((_, _, d)) => *d,
        None => {
            let names: Vec<&str> = EXPIRY_OPTIONS.iter().map(|(v, _, _)| *v).collect();
            return Err(format!("choose an expiry: {}", names.join(", ")));
        }
    };
    let mut folders: Vec<String> = Vec::new();
    for (k, v) in p {
        if k == "folder" && !folders.contains(v) {
            folders.push(v.clone());
        }
    }
    if folders.is_empty() {
        return Err("choose at least one folder".into());
    }
    if folders.len() > MAX_FOLDERS {
        return Err(format!("at most {MAX_FOLDERS} folders per token"));
    }
    Ok(Wanted { label, folders, access, days, password: field(p, "password").to_string() })
}

enum Created {
    Ok { shown: String, token: String },
    WrongPassword,
    Refused(StatusCode, String),
}

/// Blocking: check the password, then add the token under the config lock.
fn create(state: &AppState, user: &str, w: &Wanted) -> Result<Created> {
    let cfg = state.config();
    let hash = cfg.user(user).filter(|u| u.is_active()).and_then(|u| u.password_hash.clone());
    let ok = match &hash {
        Some(h) => auth::verify_password(h, &w.password),
        None => {
            let _ = auth::verify_password(&state.dummy_hash, &w.password);
            false
        }
    };
    if !ok {
        return Ok(Created::WrongPassword);
    }
    let _g = CONFIG_REWRITE.lock().unwrap_or_else(|p| p.into_inner());
    let path = state.data_dir.join("vault.toml");
    let _lock = Config::lock(&path)?;
    let mut cfg = Config::load(&path)?;
    let Some(u) = cfg.user(user).filter(|u| u.is_active()) else {
        return Ok(Created::Refused(StatusCode::FORBIDDEN, "this account cannot make tokens".into()));
    };
    // The password the form proved must still be the stored one (a concurrent change wins).
    if u.password_hash != hash {
        return Ok(Created::Refused(StatusCode::CONFLICT, "the password was changed at the same time. Try again.".into()));
    }
    let owner = u.grants.clone();
    let now = now_secs();
    let mut grants: Vec<Grant> = Vec::new();
    for f in &w.folders {
        let folder = match paths::grant_folder(f) {
            Ok(x) => x,
            Err(_) => return Ok(Created::Refused(StatusCode::BAD_REQUEST, "that folder name is not valid".into())),
        };
        let g = Grant { folder, access: w.access };
        if let Err(m) = crate::config::check_home_grant(&cfg, user, &g.folder) {
            return Ok(Created::Refused(StatusCode::FORBIDDEN, m));
        }
        if !allows(&owner, &g) {
            return Ok(Created::Refused(
                StatusCode::FORBIDDEN,
                format!("you do not have {} access on {}; a token cannot exceed your own access", access_word(w.access), paths::show_folder(&g.folder)),
            ));
        }
        grants.push(g);
    }
    let active = cfg.tokens.iter().filter(|t| t.user == user && !expired(&cfg, &t.label, now)).count();
    if active >= MAX_ACTIVE {
        return Ok(Created::Refused(StatusCode::CONFLICT, format!("you already have {MAX_ACTIVE} unexpired tokens; revoke one first")));
    }
    let full = format!("{}{}", prefix(user), w.label);
    if cfg.tokens.iter().any(|t| t.label == full) {
        return Ok(Created::Refused(StatusCode::CONFLICT, format!("you already have a token labelled '{}'", w.label)));
    }
    if recent_creates(user, now) >= CREATES_PER_HOUR {
        return Ok(Created::Refused(StatusCode::TOO_MANY_REQUESTS, "too many tokens created in the last hour; try again later".into()));
    }
    let token = format!("vault_at_{}", b64url(&random_bytes::<32>()));
    cfg.tokens.push(Token { label: full.clone(), user: user.to_string(), sha256: hash_token(&token), grants, private: Default::default() });
    cfg.token_created.insert(full.clone(), now);
    if let Some(d) = w.days {
        cfg.token_expiry.insert(full, now + d * 86_400);
    }
    cfg.save(&path)?;
    note_create(user, now);
    Ok(Created::Ok { shown: w.label.clone(), token })
}

/// `POST /account/tokens`
pub async fn create_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let Some(user) = session_user(&state, &headers) else { return login_redirect() };
    let pairs = match form_pairs(&body) {
        Ok(p) => p,
        Err(m) => return view::account_response(&state, &headers, &user, StatusCode::BAD_REQUEST, Some((false, &m)), ""),
    };
    if !csrf_ok(&headers, field(&pairs, "csrf")) {
        tok_audit(&state, "token.create", &user, None, "csrf_failed", &ip);
        return forbidden_form();
    }
    let fail = |status: StatusCode, msg: &str| view::account_response(&state, &headers, &user, status, Some((false, msg)), "");
    let w = match parse_wanted(&pairs) {
        Ok(w) => w,
        Err(m) => {
            tok_audit(&state, "token.create", &user, None, "bad_request", &ip);
            return fail(StatusCode::BAD_REQUEST, &m);
        }
    };
    if recent_creates(&user, now_secs()) >= CREATES_PER_HOUR {
        tok_audit(&state, "token.create", &user, None, "rate_limited", &ip);
        let mut r = fail(StatusCode::TOO_MANY_REQUESTS, "Too many tokens created in the last hour. Try again later.");
        r.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("3600"));
        return r;
    }
    let ip_key = ip_bucket(&ip);
    let user_key = format!("tokcreate:{user}");
    let reserved = state.guard.lock().unwrap_or_else(|p| p.into_inner()).reserve(&ip_key, &user_key, now_ms());
    if let Err(reject) = reserved {
        tok_audit(&state, "token.create", &user, None, reject.audit_result(), &ip);
        let mut r = fail(StatusCode::TOO_MANY_REQUESTS, "Too many attempts. Try again later.");
        if let Ok(v) = header::HeaderValue::from_str(&reject.retry_secs().to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return r;
    }
    let permit = match state.login_sem.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            state.guard.lock().unwrap_or_else(|p| p.into_inner()).refund(&ip_key, &user_key);
            tok_audit(&state, "token.create", &user, None, "busy", &ip);
            let mut r = fail(StatusCode::TOO_MANY_REQUESTS, "The server is busy. Try again in a moment.");
            r.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
            return r;
        }
    };
    let (st, u) = (state.clone(), user.clone());
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        create(&st, &u, &w)
    })
    .await
    .unwrap_or_else(|_| Err(VaultError::internal("request worker failed")));
    // Only a wrong password counts against the throttle.
    let wrong = matches!(outcome, Ok(Created::WrongPassword));
    state.guard.lock().unwrap_or_else(|p| p.into_inner()).finish(&ip_key, &user_key, !wrong, now_ms());
    match outcome {
        Ok(Created::Ok { shown, token }) => {
            tok_audit(&state, "token.create", &user, Some(&format!("{}{shown}", prefix(&user))), "ok", &ip);
            let mut r = view::account_response(&state, &headers, &user, StatusCode::OK, None, &reveal_html(&shown, &token));
            r.headers_mut().insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
            r
        }
        Ok(Created::WrongPassword) => {
            tok_audit(&state, "token.create", &user, None, "failed", &ip);
            fail(StatusCode::FORBIDDEN, "The password is not right.")
        }
        Ok(Created::Refused(status, m)) => {
            tok_audit(&state, "token.create", &user, None, if status == StatusCode::FORBIDDEN { "forbidden" } else { "refused" }, &ip);
            fail(status, &m)
        }
        Err(e) => {
            tok_audit(&state, "token.create", &user, None, "error", &ip);
            fail(StatusCode::INTERNAL_SERVER_ERROR, &e.message)
        }
    }
}

/// `POST /account/tokens/revoke`
pub async fn revoke_post(State(state): State<Arc<AppState>>, peer: Peer, headers: HeaderMap, body: Bytes) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let Some(user) = session_user(&state, &headers) else { return login_redirect() };
    let pairs = match form_pairs(&body) {
        Ok(p) => p,
        Err(m) => return view::account_response(&state, &headers, &user, StatusCode::BAD_REQUEST, Some((false, &m)), ""),
    };
    if !csrf_ok(&headers, field(&pairs, "csrf")) {
        tok_audit(&state, "token.revoke", &user, None, "csrf_failed", &ip);
        return forbidden_form();
    }
    let label = field(&pairs, "label").to_string();
    let (st, u, l) = (state.clone(), user.clone(), label.clone());
    let done = tokio::task::spawn_blocking(move || -> Result<bool> {
        let _g = CONFIG_REWRITE.lock().unwrap_or_else(|p| p.into_inner());
        let path = st.data_dir.join("vault.toml");
        let _lock = Config::lock(&path)?;
        let mut cfg = Config::load(&path)?;
        // Only the signed-in user's own tokens; any other label looks like a missing one.
        let before = cfg.tokens.len();
        cfg.tokens.retain(|t| !(t.label == l && t.user == u));
        if cfg.tokens.len() == before {
            return Ok(false);
        }
        cfg.token_expiry.remove(&l);
        cfg.token_created.remove(&l);
        cfg.save(&path)?;
        Ok(true)
    })
    .await
    .unwrap_or_else(|_| Err(VaultError::internal("request worker failed")));
    match done {
        Ok(true) => {
            tok_audit(&state, "token.revoke", &user, Some(&label), "ok", &ip);
            view::respond(StatusCode::SEE_OTHER, String::new(), &[("location", "/account?revoked=1".to_string())])
        }
        Ok(false) => {
            tok_audit(&state, "token.revoke", &user, None, "not_found", &ip);
            view::account_response(&state, &headers, &user, StatusCode::NOT_FOUND, Some((false, "No such token.")), "")
        }
        Err(e) => {
            tok_audit(&state, "token.revoke", &user, None, "error", &ip);
            view::account_response(&state, &headers, &user, StatusCode::INTERNAL_SERVER_ERROR, Some((false, &e.message)), "")
        }
    }
}
