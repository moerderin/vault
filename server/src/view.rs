//! Human viewer: `/view/<path>`, `/view` (root), `/search`, `/static/vault.css`, and the HTML
//! shell shared with the login page.
//!
//! Who may look:
//! - A logged-in session sees what its user's grants cover (the same grants as tokens).
//! - A share link (`?share=shl_...`) sees exactly its target through `/view` and `?raw=1`.
//!   Folder listings are only shown inside the target, backlinks and search are off, and
//!   wikilinks resolve only inside the share.
//! - Anyone else is sent to `/login`. Paths outside the viewer's grants get 404, never 403,
//!   so existence is not leaked.
//!
//! Every page is `no-store` and carries the CSP and nosniff headers from `respond`.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::{
    audit,
    auth::{self, CSRF_COOKIE},
    config::Token,
    http::{AppState, Peer},
    paths, render,
    share::{self, ShareRecord},
    store::{ListResult, ReadResult, SearchResult},
    util::{self, now_secs},
};

pub const CSP: &str = "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'; \
base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

/// Response with the viewer's security headers. `extra` may repeat names (Set-Cookie).
pub fn respond_bytes(status: StatusCode, ctype: &str, body: Vec<u8>, extra: &[(&str, String)]) -> Response {
    let mut b = axum::http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ctype)
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header(header::CACHE_CONTROL, "no-store")
        .header("content-security-policy", CSP);
    for (k, v) in extra {
        if let Ok(val) = axum::http::HeaderValue::from_str(v) {
            b = b.header(*k, val);
        }
    }
    b.body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub fn respond(status: StatusCode, html: String, extra: &[(&str, String)]) -> Response {
    respond_bytes(status, "text/html; charset=utf-8", html.into_bytes(), extra)
}

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn shell(title: &str, nav: &str, body: &str) -> String {
    shell_with_head(title, "", nav, body)
}

fn shell_with_head(title: &str, head_extra: &str, nav: &str, body: &str) -> String {
    shell_side(title, head_extra, nav, body, "")
}

fn shell_side(title: &str, head_extra: &str, nav: &str, body: &str, side: &str) -> String {
    let (open, close) = if side.is_empty() { ("", "") } else { ("<div class=\"layout\">", "</div>") };
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"robots\" content=\"noindex\">\
<title>{title} - Vault</title>\
<link rel=\"stylesheet\" href=\"/static/vault.css\">{head_extra}</head>\
<body><header class=\"top\"><a class=\"brand\" href=\"/view/\">Vault</a>{nav}</header>\
{open}{side}<main>{body}</main>{close}</body></html>\n",
        title = esc(title),
        head_extra = head_extra,
    )
}

pub fn text_page(title: &str, message: &str) -> String {
    shell(title, "", &format!("<h1>{}</h1><p>{}</p>", esc(title), esc(message)))
}

/// The login form. `next` must already be validated by `auth::safe_next`.
pub fn login_html(next: &str, csrf: &str, error: Option<&str>) -> String {
    let err = error
        .map(|e| format!("<p class=\"error\" role=\"alert\">{}</p>", esc(e)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Log in</h1>{err}<form class=\"login\" method=\"post\" action=\"/login\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input type=\"hidden\" name=\"next\" value=\"{next}\">\
<label>User <input name=\"username\" autocomplete=\"username\" required autofocus></label>\
<label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>\
<button type=\"submit\">Log in</button></form>",
        csrf = esc(csrf),
        next = esc(next),
    );
    shell("Log in", "", &body)
}

/// The account page: change own password. `message` is `(ok, text)`.
pub(crate) fn account_response(state: &AppState, headers: &HeaderMap, user: &str, status: StatusCode, message: Option<(bool, &str)>, top_html: &str) -> Response {
    let (csrf, set_cookie) = csrf_for(headers, util::is_https(headers));
    let note = message
        .map(|(ok, m)| format!("<p class=\"{}\" role=\"{}\">{}</p>", if ok { "ok" } else { "error" }, if ok { "status" } else { "alert" }, esc(m)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Account</h1><p class=\"muted\">Logged in as {user}.</p>{top_html}{note}<h2>Change password</h2>\
<form class=\"login\" method=\"post\" action=\"/account/password\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label>Current password <input name=\"current_password\" type=\"password\" autocomplete=\"current-password\" required></label>\
<label>New password (at least {min} characters) <input name=\"new_password\" type=\"password\" autocomplete=\"new-password\" minlength=\"{min}\" required></label>\
<label>New password again <input name=\"confirm_password\" type=\"password\" autocomplete=\"new-password\" minlength=\"{min}\" required></label>\
<button type=\"submit\">Change password</button></form>\
<p class=\"muted\">Your other logins end when you change it. Agent tokens are not affected.</p>{tokens}<p><a href=\"/account/access\">Ask another server for access</a> · <a href=\"/access\">Requests to you</a></p>",
        user = esc(user),
        tokens = crate::webtokens::section_html(&state.config(), user, &csrf),
        csrf = esc(&csrf),
        min = auth::MIN_PASSWORD_LEN,
    );
    let token = state.config().session_principal(user).unwrap_or(crate::config::Token { label: format!("session:{user}"), user: user.to_string(), sha256: String::new(), grants: Vec::new(), private: Default::default() });
    crate::admin_view::note_role(&state.config(), user);
    crate::access::view::note_pending(&state.data_dir, &state.config(), user);
    let access = Access::Session { token, user: user.to_string() };
    let side = sidebar(state, &access, "");
    let html = shell_side("Account", "", &nav_for(&access, &csrf), &body, &side);
    let mut extra = Vec::new();
    if let Some(c) = set_cookie {
        extra.push(("set-cookie", c));
    }
    respond(status, html, &extra)
}

#[derive(Deserialize, Default)]
pub struct AccountQuery {
    #[serde(default)]
    pub changed: Option<String>,
    #[serde(default)]
    pub revoked: Option<String>,
}

/// `GET /account`: session users only.
pub async fn account_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AccountQuery>,
) -> Response {
    blocking(move || match auth::session_user(&state, &headers) {
        Some(user) => {
            let msg = if q.changed.is_some() {
                Some((true, "Password changed."))
            } else {
                q.revoked.is_some().then_some((true, "Token revoked."))
            };
            account_response(&state, &headers, &user, StatusCode::OK, msg, "")
        }
        None => {
            let mut resp = respond(StatusCode::SEE_OTHER, String::new(), &[]);
            resp.headers_mut().insert(header::LOCATION, header::HeaderValue::from_static("/login?next=%2Faccount"));
            resp
        }
    })
    .await
}

/// Who is looking, and what they may see. `pub(crate)` for `peer::viewer` (F13).
pub(crate) enum Access {
    Session { token: Token, user: String },
    Share { token: Token, rec: ShareRecord, secret: String },
}

enum Denied {
    /// No session and no share link: send the browser to the login page.
    Login,
    /// A share link that is unknown, expired, revoked, or whose creator is gone.
    NotFound,
}

impl Access {
    fn token(&self) -> &Token {
        match self {
            Access::Session { token, .. } | Access::Share { token, .. } => token,
        }
    }

    /// `?share=...` for links inside the page, so navigation keeps the share.
    fn link_suffix(&self) -> String {
        match self {
            Access::Session { .. } => String::new(),
            Access::Share { secret, .. } => format!("?share={secret}"),
        }
    }
}

fn identify(state: &AppState, headers: &HeaderMap, share_param: Option<&str>, ip: &str, path: &str) -> std::result::Result<Access, Denied> {
    if let Some(secret) = share_param.filter(|s| !s.is_empty()) {
        let shares = share::load_cached(&state.data_dir).unwrap_or_default();
        // Checked against the creator's CURRENT grants on every use (never cached), so a link
        // dies the moment its creator, its creating token, or the creator's read access to
        // the target goes away, expiry or not.
        let cfg = state.config();
        let found = share::find_active(&shares, secret, now_secs()).and_then(|rec| {
            // F13: a link made by a peer user (`name@host`) is judged by that user's grants on
            // this server; local users cannot contain `@`.
            let principal = if rec.created_by.contains('@') {
                crate::peer::viewer::peer_share_principal(state, &rec)
            } else {
                share::principal(&rec, &cfg)
            };
            principal.map(|token| (rec, token))
        });
        return match found {
            Some((rec, token)) => Ok(Access::Share {
                token,
                secret: secret.to_string(),
                rec,
            }),
            None => {
                audit::record(
                    &state.data_dir,
                    &audit::Event { action: "share.use", actor: "-", via: "anonymous", path: Some(path), result: "invalid", ip },
                );
                state.web_gate.failed(ip);
                Err(Denied::NotFound)
            }
        };
    }
    let user = auth::session_user(state, headers).ok_or(Denied::Login)?;
    let token = state.config().session_principal(&user).ok_or(Denied::Login)?;
    crate::admin_view::note_role(&state.config(), &user);
    crate::access::view::note_pending(&state.data_dir, &state.config(), &user);
    Ok(Access::Session { token, user })
}

/// `GET /` (and HEAD): a live session goes to the viewer's landing page, anyone else to the
/// login page. Fixed targets only (no query is read, nothing is reflected), and the answer
/// does not depend on whether any user exists.
pub async fn root_redirect(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let target = blocking_value(move || {
        let live = auth::session_user(&state, &headers).and_then(|u| state.config().session_principal(&u)).is_some();
        if live { "/view/" } else { "/login" }
    })
    .await;
    let mut resp = respond(StatusCode::SEE_OTHER, String::new(), &[]);
    resp.headers_mut().insert(header::LOCATION, header::HeaderValue::from_static(target));
    resp
}

async fn blocking_value<F: FnOnce() -> &'static str + Send + 'static>(f: F) -> &'static str {
    tokio::task::spawn_blocking(f).await.unwrap_or("/login")
}

fn login_redirect(path: &str) -> Response {
    let next = format!("/view/{path}");
    let loc = format!("/login?next={}", render::encode_path(&next).replace('?', "%3F"));
    let mut resp = respond(StatusCode::SEE_OTHER, String::new(), &[]);
    resp.headers_mut().insert(header::LOCATION, loc.parse().unwrap_or_else(|_| header::HeaderValue::from_static("/login")));
    resp
}

pub(crate) fn not_found() -> Response {
    respond(StatusCode::NOT_FOUND, text_page("Not found", "No such note or folder."), &[])
}

#[derive(Deserialize, Default)]
pub struct ViewQuery {
    #[serde(default)]
    pub raw: Option<String>,
    #[serde(default)]
    pub share: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct SearchQuery {
    #[serde(default)]
    pub q: Option<String>,
}

/// `GET /view` (root listing).
pub async fn view_root(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<ViewQuery>,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    blocking(move || render_path(&state, &headers, &ip, "", &q)).await
}

/// `GET /view/<path>`.
pub async fn view_path(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<ViewQuery>,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    blocking(move || render_path(&state, &headers, &ip, &path, &q)).await
}

async fn blocking<F: FnOnce() -> Response + Send + 'static>(f: F) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r,
        Err(_) => respond(StatusCode::INTERNAL_SERVER_ERROR, text_page("Error", "worker failed"), &[]),
    }
}

fn render_path(state: &AppState, headers: &HeaderMap, ip: &str, raw_path: &str, q: &ViewQuery) -> Response {
    let rel_req = raw_path.trim_start_matches('/');
    let access = match identify(state, headers, q.share.as_deref(), ip, rel_req) {
        Ok(a) => a,
        Err(Denied::Login) => return login_redirect(rel_req),
        Err(Denied::NotFound) => return not_found(),
    };
    // F13: `/view/@alias/...` is rendered by the peer layer (fetched with the acting user).
    if rel_req.starts_with('@') {
        return crate::peer::viewer::render_mount(state, headers, &access, rel_req, q);
    }
    let Ok(norm) = paths::normalize(rel_req) else { return not_found() };
    let is_dir = rel_req.is_empty() || rel_req.ends_with('/');
    if let Access::Share { rec, .. } = &access {
        if !paths::covers(&rec.target, &norm) {
            return not_found();
        }
        audit::record(
            &state.data_dir,
            &audit::Event {
                action: "share.use",
                actor: &rec.created_by,
                via: &format!("share:{}", rec.id),
                path: Some(&access.token().private.redact(&norm)),
                result: "ok",
                ip,
            },
        );
    }
    let raw = matches!(q.raw.as_deref(), Some("1") | Some("true"));
    let store = &state.store;
    let token = access.token();

    if is_dir {
        if raw {
            return not_found();
        }
        return match store.list(token, &norm) {
            Ok(list) => folder_page(state, headers, &access, &list),
            Err(_) => not_found(),
        };
    }

    if raw {
        return match store.read(token, &norm) {
            Ok(r) => respond_bytes(StatusCode::OK, "text/plain; charset=utf-8", r.content.into_bytes(), &[]),
            Err(_) => not_found(),
        };
    }
    match store.read(token, &norm) {
        Ok(r) => note_page(state, headers, &access, &r),
        Err(e) if matches!(e.kind, crate::error::Kind::NotFound | crate::error::Kind::Forbidden) => {
            match store.list(token, &norm) {
                Ok(list) => folder_page(state, headers, &access, &list),
                Err(_) => not_found(),
            }
        }
        Err(e) => respond(StatusCode::BAD_REQUEST, text_page("Cannot show this note", &e.message), &[]),
    }
}

/// CSRF token for the page's logout form, plus a Set-Cookie when the browser has none yet.
fn csrf_for(headers: &HeaderMap, secure: bool) -> (String, Option<String>) {
    match util::cookie_value(headers, CSRF_COOKIE).filter(|v| !v.is_empty()) {
        Some(t) => (t, None),
        None => {
            let t = util::b64url(&util::random_bytes::<24>());
            let c = format!(
                "{CSRF_COOKIE}={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}",
                if secure { "; Secure" } else { "" }
            );
            (t, Some(c))
        }
    }
}

fn nav_for(access: &Access, csrf: &str) -> String {
    match access {
        Access::Session { user, .. } => format!(
            "<form class=\"search\" method=\"get\" action=\"/search\"><input name=\"q\" type=\"search\" placeholder=\"Search\" aria-label=\"Search\"></form>\
{admin}{pending}<a class=\"who\" href=\"/account\">{}</a>\
<form method=\"post\" action=\"/logout\" class=\"logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button type=\"submit\">Log out</button></form>",
            esc(user),
            esc(csrf),
            admin = crate::admin_view::nav_link(user),
            pending = crate::access::view::nav_link(user),
        ),
        Access::Share { .. } => "<span class=\"who\">Shared view (read only)</span>".to_string(),
    }
}

/// A page with the viewer shell, the sidebar tree and a form token (`body` gets the token that
/// the page's forms must carry). `status` is the response status.
pub(crate) fn page_with_csrf(state: &AppState, headers: &HeaderMap, access: &Access, status: StatusCode, title: &str, body: impl FnOnce(&str) -> String) -> Response {
    let (csrf, set_cookie) = csrf_for(headers, util::is_https(headers));
    let body = body(&csrf);
    let side = sidebar(state, access, "");
    let html = shell_side(title, "", &nav_for(access, &csrf), &body, &side);
    let mut extra = Vec::new();
    if let Some(c) = set_cookie {
        extra.push(("set-cookie", c));
    }
    respond(status, html, &extra)
}

pub(crate) fn page_response(headers: &HeaderMap, access: &Access, title: &str, body: &str) -> Response {
    page_response_with_head(headers, access, title, "", body)
}

fn page_response_with_head(headers: &HeaderMap, access: &Access, title: &str, head_extra: &str, body: &str) -> Response {
    page_response_side(headers, access, title, head_extra, body, "")
}

/// Like `page_response_with_head`, with a sidebar (already-built HTML, empty for none).
fn page_response_side(headers: &HeaderMap, access: &Access, title: &str, head_extra: &str, body: &str, side: &str) -> Response {
    let (csrf, set_cookie) = csrf_for(headers, util::is_https(headers));
    let html = shell_side(title, head_extra, &nav_for(access, &csrf), body, side);
    let mut extra = Vec::new();
    if let Some(c) = set_cookie {
        extra.push(("set-cookie", c));
    }
    respond(StatusCode::OK, html, &extra)
}

fn breadcrumbs(norm: &str, suffix: &str) -> String {
    let mut out = format!("<a href=\"/view/{suffix_q}\">root</a>", suffix_q = suffix);
    let mut acc = String::new();
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    for (i, p) in parts.iter().enumerate() {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(p);
        let last = i + 1 == parts.len();
        let href = if last && !norm.ends_with('/') {
            format!("/view/{}{suffix}", render::encode_path(&acc))
        } else {
            format!("/view/{}/{suffix}", render::encode_path(&acc))
        };
        out.push_str(&format!(" / <a href=\"{}\">{}</a>", esc(&href), esc(p)));
    }
    format!("<nav class=\"crumbs\">{out}</nav>")
}

fn folder_page(state: &AppState, headers: &HeaderMap, access: &Access, list: &ListResult) -> Response {
    let suffix = access.link_suffix();
    let mut rows = String::new();
    for e in &list.entries {
        let (href, label) = if e.kind == "dir" {
            (format!("/view/{}/{}", render::encode_path(&e.path), suffix), format!("{}/", e.name))
        } else {
            (format!("/view/{}{}", render::encode_path(&e.path), suffix), e.name.clone())
        };
        rows.push_str(&format!("<li><a href=\"{}\">{}</a></li>", esc(&href), esc(&label)));
    }
    if rows.is_empty() {
        rows.push_str("<li class=\"muted\">Nothing here yet.</li>");
    }
    let title = if list.folder.is_empty() { "Notes".to_string() } else { list.folder.clone() };
    let body = format!(
        "{crumbs}<h1>{title}</h1><ul class=\"listing\">{rows}</ul>",
        crumbs = breadcrumbs(&list.folder, &suffix),
        title = esc(&title),
    );
    let side = sidebar(state, access, &list.folder);
    page_response_side(headers, access, &title, "", &body, &side)
}

fn note_page(state: &AppState, headers: &HeaderMap, access: &Access, r: &ReadResult) -> Response {
    let suffix = access.link_suffix();
    let token = access.token();
    let index = match state.store.visible_index(token) {
        Ok(i) => i,
        Err(_) => return respond(StatusCode::INTERNAL_SERVER_ERROR, text_page("Error", "cannot load links"), &[]),
    };
    let resolver = |target: &str| {
        let c = index.resolve(target);
        if c.len() == 1 {
            render::WikiTarget::Found(c[0].clone())
        } else {
            render::WikiTarget::Missing
        }
    };
    let body_html = render::markdown(&r.body, &resolver, &suffix);

    let mut fm = String::new();
    if !r.frontmatter.is_empty() {
        fm.push_str("<table class=\"frontmatter\">");
        for (k, v) in &r.frontmatter {
            fm.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v)));
        }
        fm.push_str("</table>");
    }

    let mut backlinks = String::new();
    if let Access::Session { .. } = access {
        if let Ok(bl) = state.store.backlinks(token, &r.path) {
            if !bl.backlinks.is_empty() {
                backlinks.push_str("<aside class=\"backlinks\"><h2>Linked from</h2><ul>");
                for b in &bl.backlinks {
                    backlinks.push_str(&format!(
                        "<li><a href=\"/view/{}\">{}</a>{}</li>",
                        esc(&render::encode_path(&b.path)),
                        esc(&b.path),
                        if b.ambiguous { " <span class=\"muted\">(ambiguous name)</span>" } else { "" }
                    ));
                }
                backlinks.push_str("</ul></aside>");
            }
        }
    }

    let title = r
        .frontmatter
        .get("title")
        .cloned()
        .unwrap_or_else(|| r.path.rsplit('/').next().unwrap_or(&r.path).trim_end_matches(".md").to_string());
    let raw_href = format!("/view/{}?raw=1{}", render::encode_path(&r.path), suffix.replacen('?', "&", 1));
    // Absolute when the request names its host, so an agent that is pasted this page can reuse it.
    let agent_url = match headers.get(header::HOST).and_then(|h| h.to_str().ok()).filter(|h| {
        !h.is_empty() && h.len() <= 255 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
    }) {
        Some(host) => format!("{}://{host}{raw_href}", if util::is_https(headers) { "https" } else { "http" }),
        None => raw_href.clone(),
    };
    let head_extra = format!(
        "<link rel=\"alternate\" type=\"text/markdown\" href=\"{}\">",
        esc(&agent_url)
    );
    let body = format!(
        "{crumbs}<article class=\"note\"><div class=\"note-head\"><h1>{title}</h1>\
<a class=\"raw\" href=\"{raw}\">raw</a></div>{fm}<div class=\"md\">{body_html}</div></article>\
<p class=\"agent-hint muted\">Agents: raw markdown at {agent}</p>{backlinks}",
        agent = esc(&agent_url),
        crumbs = breadcrumbs(
            r.path.rsplit_once('/').map(|(d, _)| d).unwrap_or(""),
            &suffix
        ),
        title = esc(&title),
        raw = esc(&raw_href),
    );
    let side = sidebar(state, access, &r.path);
    page_response_side(headers, access, &title, &head_extra, &body, &side)
}

/// Most entries (folders and notes) the sidebar tree shows; the rest sit behind "more..." links.
pub const SIDEBAR_MAX_ENTRIES: usize = 2000;

/// The sidebar folder tree for a signed-in user: only what `Store::list` returns for the user's
/// grants (so ungranted, hidden and trash folders never appear). Empty for share links, for a
/// user with no grants, and for any failure. `current` is the open note or folder path.
pub(crate) fn sidebar(state: &AppState, access: &Access, current: &str) -> String {
    sidebar_capped(state, access, current, SIDEBAR_MAX_ENTRIES)
}

fn sidebar_capped(state: &AppState, access: &Access, current: &str, cap: usize) -> String {
    use std::collections::{HashMap, VecDeque};
    let Access::Session { token, .. } = access else { return String::new() };
    if token.grants.is_empty() {
        return String::new();
    }
    let mut children: HashMap<String, Vec<(String, String, bool)>> = HashMap::new();
    let mut more: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::from([String::new()]);
    let mut count = 0usize;
    // Breadth first: when the cap is hit the deepest folders are the ones left out.
    while let Some(folder) = queue.pop_front() {
        if count >= cap {
            more.insert(folder);
            continue;
        }
        let Ok(list) = state.store.list(token, &folder) else {
            if folder.is_empty() {
                return String::new();
            }
            continue;
        };
        let mut kids = Vec::new();
        for e in list.entries {
            if count >= cap {
                more.insert(folder.clone());
                break;
            }
            count += 1;
            let dir = e.kind == "dir";
            if dir {
                queue.push_back(e.path.clone());
            }
            kids.push((e.name, e.path, dir));
        }
        children.insert(folder, kids);
    }
    if children.get("").map_or(true, |k| k.is_empty()) {
        return String::new();
    }
    fn render_level(folder: &str, children: &HashMap<String, Vec<(String, String, bool)>>, more: &std::collections::HashSet<String>, current: &str, out: &mut String) {
        out.push_str("<ul>");
        for (name, path, dir) in children.get(folder).map(Vec::as_slice).unwrap_or(&[]) {
            let enc = render::encode_path(path);
            if *dir {
                let on_path = current == path || current.strip_prefix(path.as_str()).is_some_and(|r| r.starts_with('/'));
                let cur = current == path;
                out.push_str(&format!(
                    "<li><details{}><summary><a href=\"/view/{}/\"{}>{}/</a></summary>",
                    if on_path { " open" } else { "" },
                    esc(&enc),
                    if cur { " class=\"cur\" aria-current=\"page\"" } else { "" },
                    esc(name)
                ));
                render_level(path, children, more, current, out);
                out.push_str("</details></li>");
            } else {
                let cur = current == path;
                out.push_str(&format!(
                    "<li><a href=\"/view/{}\"{}>{}</a></li>",
                    esc(&enc),
                    if cur { " class=\"cur\" aria-current=\"page\"" } else { "" },
                    esc(name)
                ));
            }
        }
        if more.contains(folder) {
            out.push_str(&format!("<li class=\"muted\"><a href=\"/view/{}{}\">more...</a></li>", esc(&render::encode_path(folder)), if folder.is_empty() { "" } else { "/" }));
        }
        out.push_str("</ul>");
    }
    let mut out = String::from("<nav class=\"side\" aria-label=\"Folders\"><details class=\"sidewrap\" open><summary>Folders</summary>");
    render_level("", &children, &more, current, &mut out);
    out.push_str("</details></nav>");
    out
}

/// `GET /search?q=`: session users only. Share links have no search.
pub async fn search_page(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    blocking(move || {
        let access = match identify(&state, &headers, None, &ip, "search") {
            Ok(a @ Access::Session { .. }) => a,
            Ok(_) | Err(_) => return login_redirect("search"),
        };
        let query = q.q.unwrap_or_default();
        let mut body = String::from("<h1>Search</h1>");
        if !query.trim().is_empty() {
            match access.token().grants.is_empty() {
                true => body.push_str("<p class=\"muted\">No folders are granted to you.</p>"),
                false => match state.store.search(access.token(), &query, None) {
                    Ok(res) => body.push_str(&search_results(&res)),
                    Err(e) => body.push_str(&format!("<p class=\"error\">{}</p>", esc(&e.message))),
                },
            }
        }
        page_response(&headers, &access, "Search", &body)
    })
    .await
}

fn search_results(res: &SearchResult) -> String {
    let mut out = format!("<p class=\"muted\">{} hit(s) for &quot;{}&quot;{}</p><ul class=\"hits\">",
        res.hits.len(),
        esc(&res.query),
        if res.truncated { " (truncated)" } else { "" }
    );
    for h in &res.hits {
        out.push_str(&format!(
            "<li><a href=\"/view/{}\">{}</a>:{} <span class=\"snippet\">{}</span></li>",
            esc(&render::encode_path(&h.path)),
            esc(&h.path),
            h.line,
            esc(&h.text)
        ));
    }
    out.push_str("</ul>");
    if res.match_mode != "phrase" {
        out.push_str("<p class=\"muted\">The exact phrase was not found, so these lines match some of the words.</p>");
    }
    if let Some(h) = res.hint {
        out.push_str(&format!("<p class=\"muted\">{}</p>", esc(h)));
    }
    if res.skipped_count > 0 {
        out.push_str(&format!(
            "<p class=\"muted\">{} note(s) were not searched because they are too large or not valid UTF-8: {}</p>",
            res.skipped_count,
            res.skipped.iter().map(|s| esc(&s.path)).collect::<Vec<_>>().join(", ")
        ));
    }
    out
}

/// `GET /static/vault.css`.
pub async fn stylesheet() -> Response {
    respond_bytes(StatusCode::OK, "text/css; charset=utf-8", CSS.as_bytes().to_vec(), &[])
}

const CSS: &str = r#":root{--bg:#fbfaf7;--fg:#1d1d1b;--muted:#6b6a63;--line:#e2dfd6;--accent:#2e5e8c;--code:#f0eee8;--err:#a32020}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#17181a;--fg:#e8e6df;--muted:#9a988f;--line:#33353a;--accent:#8ab4e0;--code:#222428;--err:#ff8a8a}}
:root[data-theme="dark"]{--bg:#17181a;--fg:#e8e6df;--muted:#9a988f;--line:#33353a;--accent:#8ab4e0;--code:#222428;--err:#ff8a8a}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent)}
.top{display:flex;flex-wrap:wrap;align-items:center;gap:.75rem;padding:.6rem 16px;border-bottom:1px solid var(--line)}
.brand{font-weight:700;text-decoration:none;color:var(--fg);margin-right:auto}
.search input{font:inherit;padding:.3rem .5rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);width:12rem;max-width:45vw}
.who{color:var(--muted);font-size:.9rem}
.ok{color:#2a7a3a}
.logout button,.login button{font:inherit;padding:.35rem .8rem;border-radius:6px;border:1px solid var(--line);background:var(--code);color:var(--fg);cursor:pointer}
main{max-width:52rem;margin:0 auto;padding:1rem 16px 3rem}
h1{font-size:1.6rem;margin:.4rem 0 .6rem}
h2{font-size:1.15rem}
.crumbs{font-size:.9rem;color:var(--muted);margin-bottom:.4rem;word-break:break-word}
.crumbs a{color:var(--muted)}
.note-head{display:flex;justify-content:space-between;align-items:baseline;gap:1rem}
.raw{font-size:.85rem}
.agent-hint{font-size:.8rem;word-break:break-all}
.muted{color:var(--muted)}
.error{color:var(--err)}
.untrusted{white-space:pre-wrap;overflow-wrap:anywhere;margin:.4rem 0;padding:.5rem .8rem;border-left:3px solid var(--err);background:var(--code)}
.codebox{font:1.3rem/1.2 ui-monospace,monospace;letter-spacing:.2em;padding:.1rem .5rem;background:var(--code);border:1px solid var(--line);border-radius:6px}
.layout{display:flex;align-items:flex-start;gap:1rem;max-width:80rem;margin:0 auto}
.layout main{flex:1;min-width:0;margin:0}
.side{flex:0 0 16rem;max-width:16rem;padding:.8rem 0 1rem 16px;font-size:.9rem;overflow-wrap:anywhere}
.side ul{list-style:none;margin:0;padding-left:.9rem}
.side>details>ul{padding-left:0}
.side summary{cursor:pointer}
.side a{text-decoration:none}
.side a.cur{font-weight:700}
@media (max-width:760px){.layout{display:block}.side{max-width:none;padding:.5rem 16px;border-bottom:1px solid var(--line)}.side>details:not([open])>ul{display:none}}
.listing{list-style:none;padding:0}
.listing li{padding:.35rem 0;border-bottom:1px solid var(--line)}
.hits li{padding:.4rem 0;border-bottom:1px solid var(--line)}
.snippet{color:var(--muted);font-size:.92rem;word-break:break-word}
.frontmatter{border-collapse:collapse;margin:.5rem 0 1rem;font-size:.92rem}
.frontmatter th,.frontmatter td{border:1px solid var(--line);padding:.25rem .6rem;text-align:left;vertical-align:top}
.frontmatter th{color:var(--muted);font-weight:600}
.md{overflow-wrap:anywhere}
.md img{max-width:100%}
.md table{border-collapse:collapse;display:block;overflow-x:auto;max-width:100%}
.md th,.md td{border:1px solid var(--line);padding:.3rem .6rem}
.md th{background:var(--code)}
.md pre{background:var(--code);padding:.8rem;border-radius:6px;overflow-x:auto;font-size:.88rem;line-height:1.45}
.md code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em}
.md :not(pre)>code{background:var(--code);padding:.05rem .3rem;border-radius:4px}
.md blockquote{margin:.8rem 0;padding:.1rem 1rem;border-left:3px solid var(--line);color:var(--muted)}
.md hr{border:0;border-top:1px solid var(--line)}
.md .footnote-definition{font-size:.9rem;color:var(--muted)}
.wiki-missing{color:var(--muted);text-decoration:underline dotted}
.backlinks{margin-top:2rem;border-top:1px solid var(--line);padding-top:.5rem}
.login{display:flex;flex-direction:column;gap:.8rem;max-width:22rem}
.tokens{border-collapse:collapse;display:block;overflow-x:auto;max-width:100%}.tokens th,.tokens td{text-align:left;padding:.25rem .6rem;border-bottom:1px solid var(--line)}.tokens form{margin:0}
fieldset{border:1px solid var(--line);padding:.4rem .8rem}.opt{display:block}.newtoken{border:2px solid var(--line);padding:0 1rem;margin:1rem 0}.tokenbox{width:100%;max-width:40rem;font-family:monospace}
.login label{display:flex;flex-direction:column;gap:.25rem;color:var(--muted)}
.login input{font:inherit;padding:.5rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
/* ---- admin ---- */
:root{--card:#fff;--ok:#1f7a35;--ok-bg:#e4f3e7;--warn:#8a5a00;--warn-bg:#fdf1d6;--info:#1f4e7a;--info-bg:#e1ecf7;--off:#5a5a55;--off-bg:#ecebe6;--err-bg:#fbe7e7;--radius:10px;--focus:#2e5e8c}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--card:#1e2023;--ok:#7fd391;--ok-bg:#1c3324;--warn:#f0c36a;--warn-bg:#382d14;--info:#9ec5ec;--info-bg:#1b2c3f;--off:#aaa89f;--off-bg:#2a2c30;--err-bg:#3a1f1f;--focus:#8ab4e0}}
:root[data-theme="dark"]{--card:#1e2023;--ok:#7fd391;--ok-bg:#1c3324;--warn:#f0c36a;--warn-bg:#382d14;--info:#9ec5ec;--info-bg:#1b2c3f;--off:#aaa89f;--off-bg:#2a2c30;--err-bg:#3a1f1f;--focus:#8ab4e0}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.tabs{display:flex;gap:.25rem;border-bottom:1px solid var(--line);margin:.2rem 0 1rem;overflow-x:auto}
.tabs a{padding:.55rem .9rem;text-decoration:none;color:var(--muted);border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap}
.tabs a:hover{color:var(--fg)}
.tabs a[aria-current="page"]{color:var(--fg);font-weight:600;border-bottom-color:var(--accent)}
.pagehead{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap;margin:.2rem 0 1rem}
.pagehead h1{margin:0;display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}
.pagehead .lede{margin:.25rem 0 0}
.actions{display:flex;gap:.5rem;flex-wrap:wrap}
.small{font-size:.85rem}
.crumbs{margin:.2rem 0 0}
.badge{display:inline-block;padding:.1rem .6rem;border-radius:999px;font-size:.78rem;font-weight:600;line-height:1.5;background:var(--off-bg);color:var(--off);vertical-align:middle;white-space:nowrap}
.badge.good{background:var(--ok-bg);color:var(--ok)}
.badge.warn{background:var(--warn-bg);color:var(--warn)}
.badge.info{background:var(--info-bg);color:var(--info)}
.badge.off{background:var(--off-bg);color:var(--off)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:.4rem;font:inherit;font-size:.92rem;line-height:1.2;padding:.5rem .95rem;min-height:2.4rem;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer;text-decoration:none}
.btn:hover{border-color:var(--muted)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.primary:hover{filter:brightness(1.08)}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]) .btn.primary{color:#101214}}
:root[data-theme="dark"] .btn.primary{color:#101214}
.btn.danger{background:transparent;border-color:var(--err);color:var(--err)}
.btn.danger:hover{background:var(--err-bg)}
.btn.small{padding:.25rem .65rem;min-height:2rem;font-size:.85rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:1rem 1.2rem;margin:0 0 1rem}
.card h2{margin:0 0 .7rem;font-size:1.1rem}
.card h3{margin:1.2rem 0 .5rem;padding-top:1rem;border-top:1px solid var(--line);font-size:.98rem}
.card hr{border:0;border-top:1px solid var(--line);margin:1rem 0}
.danger-zone{border-color:var(--err)}
.danger-zone h2{color:var(--err)}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:1rem;align-items:start}
.cols .card{margin:0 0 1rem}
main:has(.tabs),main:has(.narrow){max-width:68rem}
main:has(.narrow){max-width:30rem}
.cols.wide{grid-template-columns:1fr 1fr}
.steps{padding-left:1.3rem;margin:.2rem 0 1rem}.steps li{margin:.15rem 0}
.card.narrow{max-width:30rem}
@media (max-width:700px){.cols{grid-template-columns:1fr}}
.alert{padding:.65rem .9rem;border-radius:8px;margin:0 0 1rem;border:1px solid transparent}
.alert.ok{background:var(--ok-bg);color:var(--ok);border-color:var(--ok)}
.alert.error{background:var(--err-bg);color:var(--err);border-color:var(--err)}
.notice{background:var(--code);border-radius:8px;padding:.5rem .8rem;margin:0 0 1rem;color:var(--muted);font-size:.9rem}
.toolbar{display:flex;gap:.5rem;margin:0 0 .5rem;max-width:30rem}
.toolbar input{flex:1;min-width:0}
form.form{display:flex;flex-direction:column;gap:.9rem;max-width:none}
.form label{display:flex;flex-direction:column;gap:.3rem;font-size:.92rem;font-weight:600;color:var(--fg)}
.form .hint{font-weight:400;color:var(--muted);font-size:.82rem}
.form input:not([type=checkbox]):not([type=radio]),.form select,.form textarea,.toolbar input{font:inherit;font-weight:400;padding:.5rem .65rem;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);width:100%;min-height:2.5rem}
.form textarea{resize:vertical}
.form textarea.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88rem}
.form input:focus,.form select:focus,.form textarea:focus,.toolbar input:focus{border-color:var(--focus);outline:2px solid var(--focus);outline-offset:0}
.form label.opt{flex-direction:row;align-items:flex-start;gap:.55rem;font-weight:400}
.form label.opt input{margin-top:.25rem;flex:0 0 auto;width:1rem;height:1rem;min-height:0}
.form fieldset{border:1px solid var(--line);border-radius:8px;padding:.5rem .9rem .7rem}
.form legend{font-weight:600;font-size:.92rem;padding:0 .3rem}
.formactions{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.2rem}
.grid2,.grid4{display:grid;gap:.9rem}
.grid2{grid-template-columns:1fr 1fr}
.grid4{grid-template-columns:repeat(4,1fr)}
@media (max-width:760px){.grid4{grid-template-columns:1fr 1fr}}
@media (max-width:520px){.grid2,.grid4{grid-template-columns:1fr}}
.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius);background:var(--card);margin:.4rem 0 1rem}
.card .tablewrap{margin-top:0}
.tbl{width:100%;border-collapse:collapse;font-size:.92rem}
.tbl th{text-align:left;font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600;padding:.6rem .9rem;border-bottom:1px solid var(--line);white-space:nowrap}
.tbl td{padding:.65rem .9rem;border-bottom:1px solid var(--line);vertical-align:middle}
.tbl tbody tr:last-child td{border-bottom:0}
.tbl tbody tr:hover{background:var(--code)}
.tbl .num{text-align:right;font-variant-numeric:tabular-nums}
.tbl form{margin:0}
.rowlink{font-weight:600;text-decoration:none}
.rowlink:hover{text-decoration:underline}
.kv{border-collapse:collapse;width:100%;font-size:.92rem}
.kv th{width:9rem;text-align:left;color:var(--muted);font-weight:600;padding:.4rem .6rem .4rem 0;vertical-align:top}
.kv td{padding:.4rem 0}
.empty{text-align:center;padding:1.5rem 1rem;color:var(--muted);border:1px dashed var(--line);border-radius:var(--radius);margin:.4rem 0 1rem}
.narrow{max-width:26rem}
.newtoken{border:1px solid var(--ok);background:var(--ok-bg);border-radius:var(--radius);padding:.2rem 1.2rem 1rem}
.tokenbox{width:100%;max-width:none;font:.9rem ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:.55rem .65rem;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg)}
@media (max-width:600px){main{padding:.8rem 16px 2rem}h1{font-size:1.35rem}.who{display:none}}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esc_covers_html_metacharacters() {
        assert_eq!(esc("<a href=\"x\">'&'</a>"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
    }
}
