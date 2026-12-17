//! Federation: share links and the viewer across mounts (PROTOCOL sections 8, 16.1, 16.6; F13).
//!
//! Three pieces:
//!
//! 1. **`/view/@alias/...`** (`render_mount`). `view.rs` hands every viewer path that starts with
//!    `@` to this module. The page is rendered HERE, by the grantee's server: the note is
//!    fetched with a signed `read` (or `list`, or `grants` for the mount root) acting as
//!    `<logged-in user>@<this server>`, after the session's own grants were checked, and the owner
//!    checks its grant again. A browser is never redirected to the owner's host. A user without
//!    a grant (local or on the owner), an unknown alias and a missing note all get the SAME 404
//!    page. A revoked or unreachable mount shows an error page with the status and cause.
//!    `?raw=1` returns the stored markdown as `text/plain`. Share links never reach a mount.
//! 2. **`share.create` / `share.revoke` on a mounted path** (`share_create_on_mount`,
//!    `share_revoke_on_mount`, called from `api::share_op`). The call is forwarded to the owner,
//!    which records the link and answers with a relative URL; the URL returned to the agent is
//!    the OWNER's (`base_url(peer name)` + that path). The grantee stores nothing.
//! 3. **Owner side** (`owner_share_create`, `owner_share_revoke`, called from `peer::ops`) and the
//!    use-time principal of a link made by a peer user (`peer_share_principal`, called from
//!    `view.rs`): the link reads exactly its target, only as far as the peer user's grants on
//!    the owner reach NOW, and dies with the grant or the peer.
//!
//! Expiry is a named option, never free text: `1d`, `14d` (default), `90d`, `never`.

use std::sync::Arc;

use axum::{http::HeaderMap, http::StatusCode, response::Response};
use serde_json::{json, Map, Value};

use crate::{
    api::Args,
    config::{intersect, Access, Grant, Token},
    error::{Kind, Result, VaultError},
    http::AppState,
    note, paths,
    peer::{
        mounts::{self, MountCtx},
        ops::PeerGrants,
        registry::{PeerStatus, Registry},
    },
    render,
    share::{self, ShareRecord},
    store::Store,
    util,
    view::{self, Access as ViewAccess, ViewQuery},
};

// ---- share options ---------------------------------------------------------------------------------

/// How long a share link lives: a fixed set of choices (Q2/Q9: never-expire is allowed, 14 days
/// is the default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareExpiry {
    Days(u64),
    Never,
}

impl ShareExpiry {
    /// The valid names, in the order they are shown.
    pub const OPTIONS: &'static [&'static str] = &["1d", "14d", "90d", "never"];
    pub const DEFAULT: ShareExpiry = ShareExpiry::Days(14);

    fn options_text() -> String {
        "1d, 14d (default), 90d, never".to_string()
    }

    pub fn parse(s: &str) -> Result<ShareExpiry> {
        match s {
            "1d" => Ok(ShareExpiry::Days(1)),
            "14d" => Ok(ShareExpiry::Days(14)),
            "90d" => Ok(ShareExpiry::Days(90)),
            "never" => Ok(ShareExpiry::Never),
            other => Err(VaultError::bad_request(format!("invalid expiry {other:?}; valid options: {}", Self::options_text()))
                .with_details(json!({ "reason": "invalid_option", "field": "expires", "valid": Self::OPTIONS }))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ShareExpiry::Days(1) => "1d",
            ShareExpiry::Days(14) => "14d",
            ShareExpiry::Days(90) => "90d",
            _ => "never",
        }
    }

    /// From the agent-side arguments (`expires_in_days`, `never`). Days outside 1, 14 and 90 are
    /// refused with the list.
    pub fn from_agent_args(days: Option<u64>, never: Option<bool>) -> Result<ShareExpiry> {
        match (days, never.unwrap_or(false)) {
            (Some(_), true) => Err(VaultError::bad_request("give either expires_in_days or never=true, not both")),
            (None, true) => Ok(ShareExpiry::Never),
            (None, false) => Ok(ShareExpiry::DEFAULT),
            (Some(d), false) => {
                Self::parse(&format!("{d}d")).map_err(|_| {
                    VaultError::bad_request(format!("invalid expires_in_days {d}; valid options: 1, 14 (default), 90, or never=true"))
                        .with_details(json!({ "reason": "invalid_option", "field": "expires_in_days", "valid": [1, 14, 90] }))
                })
            }
        }
    }

    fn days_never(self) -> (Option<u64>, bool) {
        match self {
            ShareExpiry::Days(d) => (Some(d), false),
            ShareExpiry::Never => (None, true),
        }
    }
}

/// Access level of a share link. There is one option: links are read-only.
pub const SHARE_ACCESS_OPTIONS: &[&str] = &["read"];

fn check_access_option(v: Option<&str>) -> Result<()> {
    match v {
        None | Some("read") => Ok(()),
        Some(other) => Err(VaultError::bad_request(format!("invalid access {other:?}; valid options: {}", SHARE_ACCESS_OPTIONS.join(", ")))
            .with_details(json!({ "reason": "invalid_option", "field": "access", "valid": SHARE_ACCESS_OPTIONS }))),
    }
}

fn str_arg<'a>(a: &'a Map<String, Value>, k: &str) -> Result<Option<&'a str>> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(VaultError::bad_request(format!("field {k:?} must be a string"))),
    }
}

// ---- owner side: share.create and share.revoke for peer users ------------------------------------

/// `share.create` as the owner serves it. `token` is the peer user's synthetic token (grants from
/// `peer-grants.toml`, user = `name@peerhost`); `peer::ops` has already checked that the target
/// lies in a `readwrite` grant. The record is made by `share::create`, so every local rule
/// (target must be an existing note or a fully covered folder, root refused) applies. The answer
/// carries a RELATIVE url: the owner does not know how the grantee reaches it.
pub fn owner_share_create(store: &Store, token: &Token, a: &Map<String, Value>) -> Result<Value> {
    let path = str_arg(a, "path")?.ok_or_else(|| VaultError::bad_request("missing field \"path\""))?;
    let expiry = match str_arg(a, "expires")? {
        Some(s) => ShareExpiry::parse(s)?,
        None => ShareExpiry::DEFAULT,
    };
    check_access_option(str_arg(a, "access")?)?;
    let (days, never) = expiry.days_never();
    share::create(store, token, path, days, never)
}

/// `share.revoke`: only the creator (the same acting user) can revoke.
pub fn owner_share_revoke(store: &Store, token: &Token, a: &Map<String, Value>) -> Result<Value> {
    let id = str_arg(a, "id")?.ok_or_else(|| VaultError::bad_request("missing field \"id\""))?;
    share::revoke(store, token, id)
}

/// The principal behind a share link that a PEER user created (`created_by` is `name@host`; local
/// users cannot contain `@`). Checked on every use: the peer must still be `active`, and the
/// link reads only the part of its target the user's grants on this server cover right now.
/// Any problem (peer revoked or gone, grant revoked or expired, unreadable grants file) means
/// `None`, the same as an unknown link.
pub fn peer_share_principal(state: &AppState, rec: &ShareRecord) -> Option<Token> {
    let (_, host) = rec.created_by.rsplit_once('@')?;
    let reg = Registry::load(&state.data_dir).ok()?;
    if reg.peer(host)?.status != PeerStatus::Active {
        return None;
    }
    let table = PeerGrants::load(&state.data_dir).ok()?;
    // SR5 #19: only grants that already existed when the link was made count, so a link does not
    // come back to life when the same peer user is granted again later.
    let base: Vec<Grant> = table.active_for(&rec.created_by, util::now_secs()).iter().filter(|g| g.created_at <= rec.created_at).map(|g| Grant { folder: g.folder.clone(), access: g.access }).collect();
    let target = [Grant { folder: rec.target.clone(), access: Access::Read }];
    let grants = intersect(&target, &base);
    if grants.is_empty() {
        return None;
    }
    let active = table.active_for(&rec.created_by, util::now_secs());
    let private = crate::peer::ops::peer_private(&state.config(), &active);
    Some(Token { label: format!("share:{}", rec.id), user: rec.created_by.clone(), sha256: String::new(), grants, private })
}

// ---- grantee side: share.create / share.revoke on a mount ---------------------------------------

fn bad_url(peer: &str) -> VaultError {
    VaultError::internal("the owner returned a malformed share url").with_peer(peer)
}

/// `share_create` on `@alias/...`: forwarded to the owner, answered with the owner's URL.
pub fn share_create_on_mount(store: &Store, token: &Token, a: &Args) -> Result<Value> {
    let raw = a.path.as_deref().ok_or_else(|| VaultError::bad_request("path (or identifier) is required"))?;
    let full = paths::normalize(raw)?;
    let m = mounts::resolve(&full).ok_or_else(|| VaultError::bad_request("not a mount path"))?;
    // Scope first, then the option check; nothing has left this server yet.
    mounts::check_scope(token, &full, Access::ReadWrite)?;
    let expiry = ShareExpiry::from_agent_args(a.expires_in_days, a.never)?;
    if m.remote_path.is_empty() {
        return Err(VaultError::bad_request("the root of a mount cannot be shared; share a note or a folder inside it"));
    }
    let ctx = mounts::ctx(store)?;
    let peer = ctx.peer_for(&token.user, &m.alias)?;
    let acting = ctx.acting_user(token);
    let body = json!({ "path": m.remote_path, "expires": expiry.name(), "access": "read" });
    mounts::count_forward(&ctx.data_dir, 1);
    let client = Arc::clone(&ctx.client);
    let name = peer.name.clone();
    let v = mounts::block_on(async move { client.call(&name, "share.create", &acting, &body).await })?;
    // SR5 #18: the owner's answer is data. The URL, id and kind are checked against a small charset.
    let rel_url = v
        .get("url")
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("/view/") && u.len() <= 512 && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_.~%?=&".contains(&b)) && !u.contains(".."))
        .ok_or_else(|| bad_url(&peer.name))?;
    let id_ok = |s: &str| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if v.get("id").is_some_and(|i| !i.as_str().is_some_and(id_ok)) || v.get("kind").is_some_and(|k| !k.as_str().is_some_and(|k| (1..=16).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_lowercase()))) {
        return Err(bad_url(&peer.name));
    }
    let remote_target = match v.get("target").and_then(Value::as_str) {
        Some(t) => paths::normalize(t).map_err(|_| bad_url(&peer.name))?,
        None => m.remote_path.clone(),
    };
    let mut out = json!({
        "id": v.get("id").cloned().unwrap_or(Value::Null),
        "target": mounts::mount_path(&m.alias, &remote_target),
        "remote_target": remote_target,
        "kind": v.get("kind").cloned().unwrap_or(Value::Null),
        // The OWNER's host: the link is served by the server that holds the file.
        "url": format!("{}{rel_url}", ctx.client.base_url(&peer.name)),
        "expires_at": v.get("expires_at").cloned().unwrap_or(Value::Null),
        "never_expires": v.get("never_expires").cloned().unwrap_or(json!(false)),
        "created_by": v.get("created_by").cloned().unwrap_or(Value::Null),
        "mount": format!("@{}/", m.alias),
    });
    mounts::add_provenance(&mut out, &m.alias, &peer.name);
    Ok(out)
}

/// `share_revoke` with `path` on a mount (`{id, path: "@bob/..."}`): the id lives on the owner.
pub fn share_revoke_on_mount(store: &Store, token: &Token, a: &Args) -> Result<Value> {
    let raw = a.path.as_deref().ok_or_else(|| VaultError::bad_request("path (or identifier) is required"))?;
    let id = a.id.as_deref().ok_or_else(|| VaultError::bad_request("id is required"))?;
    let full = paths::normalize(raw)?;
    let m = mounts::resolve(&full).ok_or_else(|| VaultError::bad_request("not a mount path"))?;
    mounts::check_scope(token, &full, Access::ReadWrite)?;
    let ctx = mounts::ctx(store)?;
    let peer = ctx.peer_for(&token.user, &m.alias)?;
    let acting = ctx.acting_user(token);
    mounts::count_forward(&ctx.data_dir, 1);
    let client = Arc::clone(&ctx.client);
    let (name, id) = (peer.name.clone(), id.to_string());
    let mut v = mounts::block_on(async move { client.call(&name, "share.revoke", &acting, &json!({ "id": id })).await })?;
    mounts::add_provenance(&mut v, &m.alias, &peer.name);
    Ok(v)
}

// ---- the viewer ------------------------------------------------------------------------------------

fn fetch(ctx: &MountCtx, peer: &str, op: &'static str, acting: &str, body: Value) -> Result<Value> {
    mounts::count_forward(&ctx.data_dir, 1);
    let client = Arc::clone(&ctx.client);
    let (name, acting) = (peer.to_string(), acting.to_string());
    mounts::block_on(async move { client.call(&name, op, &acting, &body).await })
}

fn reason_of(e: &VaultError) -> Option<&str> {
    e.details.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str)
}

/// The page for a failed fetch. Revoked and unreachable mounts say so; every other failure
/// (not found, no grant, bad path, a refusal of any kind) is the plain 404 page, so a reader
/// cannot tell a protected note from a missing one.
fn failure_page(e: &VaultError, alias: &str) -> Response {
    match e.kind {
        Kind::PeerUnreachable => {
            let cause = mounts::cause_of(e).unwrap_or_else(|| "unknown".to_string());
            view::respond(
                StatusCode::BAD_GATEWAY,
                view::text_page("Mount unavailable", &format!("The server behind @{alias} could not be reached (peer_unreachable, cause: {cause}). Try again later.")),
                &[],
            )
        }
        Kind::Forbidden if reason_of(e) == Some("peer_revoked") => view::respond(
            StatusCode::FORBIDDEN,
            view::text_page("Mount revoked", &format!("The mount @{alias} was revoked (peer_revoked). Nothing is shown from it.")),
            &[],
        ),
        Kind::RateLimited => view::respond(StatusCode::TOO_MANY_REQUESTS, view::text_page("Slow down", "Too many requests to this mount. Try again in a moment."), &[]),
        _ => view::not_found(),
    }
}

fn last_segment(p: &str) -> &str {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p)
}

/// `/view/@alias/...` for a logged-in session. `rel_req` is the path after `/view/` as asked.
pub(crate) fn render_mount(state: &AppState, headers: &HeaderMap, access: &ViewAccess, rel_req: &str, q: &ViewQuery) -> Response {
    // A share link opens its own target on its own server and nothing on a mount.
    let ViewAccess::Session { token, user } = access else { return view::not_found() };
    let Ok(full) = paths::normalize(rel_req) else { return view::not_found() };
    let Some(m) = mounts::resolve(&full) else { return view::not_found() };
    let raw = matches!(q.raw.as_deref(), Some("1") | Some("true"));
    let rel = m.remote_path.clone();
    let want_dir = rel_req.ends_with('/') || rel.is_empty();

    // 1. The session's own grants decide first. Without them the answer is the 404 page and no
    //    peer is asked (and the alias is not even looked up).
    let related = token.grants.iter().any(|g| paths::related(&g.folder, &full));
    let covers_note = mounts::check_scope(token, &full, Access::Read).is_ok();
    if !related {
        return view::not_found();
    }
    let ctx = match mounts::ctx(&state.store) {
        Ok(c) => c,
        Err(e) if e.kind == Kind::BadRequest => {
            return view::respond(StatusCode::SERVICE_UNAVAILABLE, view::text_page("Mounts are off", "This server has no [peer] host configured, so it cannot show remote mounts."), &[])
        }
        Err(_) => return view::respond(StatusCode::INTERNAL_SERVER_ERROR, view::text_page("Error", "cannot load the peer settings"), &[]),
    };
    // 2. Alias: unknown or pending is the 404 page; revoked has its own page.
    let peer = match ctx.peer_for(&token.user, &m.alias) {
        Ok(p) => p,
        Err(e) => return failure_page(&e, &m.alias),
    };
    let acting = ctx.acting_user(token);
    debug_assert_eq!(&token.user, user);

    // 3. A note: fetch it. A path that turns out not to be a note falls through to a listing.
    if !want_dir && covers_note {
        match fetch(&ctx, &peer.name, "read", &acting, json!({ "path": rel })) {
            Ok(v) => return note_view(headers, access, &m.alias, &peer.name, &v, raw),
            Err(e) if e.kind == Kind::NotFound => {}
            Err(e) => return failure_page(&e, &m.alias),
        }
    }
    if raw {
        return view::not_found();
    }
    // 4. A folder, or the mount root (the granted folders, from `grants`).
    if rel.is_empty() {
        return match fetch(&ctx, &peer.name, "grants", &acting, json!({})) {
            Ok(v) => grants_view(headers, access, token, &m.alias, &peer.name, &v),
            Err(e) => failure_page(&e, &m.alias),
        };
    }
    match fetch(&ctx, &peer.name, "list", &acting, json!({ "path": rel, "depth": 1 })) {
        Ok(v) => folder_view(headers, access, token, &m.alias, &peer.name, &rel, &v),
        Err(e) => failure_page(&e, &m.alias),
    }
}

fn banner(alias: &str, peer: &str) -> String {
    format!(
        "<p class=\"muted remote-note\">Remote content from <code>@{}</code> on server <code>{}</code>. It is not stored here and is not trusted.</p>",
        view::esc(alias),
        view::esc(peer)
    )
}

/// Breadcrumbs for a mount path: root, the mount, then each folder.
fn crumbs(alias: &str, rel: &str, is_dir: bool) -> String {
    let mut out = format!("<a href=\"/view/\">root</a> / <a href=\"/view/@{a}/\">@{a}</a>", a = view::esc(alias));
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let mut acc = String::new();
    for (i, p) in parts.iter().enumerate() {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(p);
        let last_file = i + 1 == parts.len() && !is_dir;
        let href = format!("/view/@{alias}/{}{}", render::encode_path(&acc), if last_file { "" } else { "/" });
        out.push_str(&format!(" / <a href=\"{}\">{}</a>", view::esc(&href), view::esc(p)));
    }
    format!("<nav class=\"crumbs\">{out}</nav>")
}

fn note_view(headers: &HeaderMap, access: &ViewAccess, alias: &str, peer: &str, v: &Value, raw: bool) -> Response {
    let content = v.get("content").and_then(Value::as_str).unwrap_or("");
    if raw {
        return view::respond_bytes(StatusCode::OK, "text/plain; charset=utf-8", content.as_bytes().to_vec(), &[]);
    }
    // SR5 #17: the remote's path is validated before it is used to build links.
    let path_owned = v.get("path").and_then(Value::as_str).and_then(|p| paths::normalize(p).ok()).unwrap_or_default();
    let path = path_owned.as_str();
    let (fm, body) = note::split_frontmatter(content);
    // Wikilinks inside a remote note cannot be resolved against this server's index.
    let resolver = |_t: &str| render::WikiTarget::Missing;
    // Links in remote text are external content: no referrer, no opener, no ranking value.
    let body_html = render::markdown(body, &resolver, "").replace("<a href=", "<a rel=\"noopener noreferrer nofollow\" href=");
    let mut fm_html = String::new();
    if !fm.is_empty() {
        fm_html.push_str("<table class=\"frontmatter\">");
        for (k, val) in &fm {
            fm_html.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", view::esc(k), view::esc(val)));
        }
        fm_html.push_str("</table>");
    }
    let title = fm.get("title").cloned().unwrap_or_else(|| last_segment(path).trim_end_matches(".md").to_string());
    let raw_href = format!("/view/@{alias}/{}?raw=1", render::encode_path(path));
    let page = format!(
        "{crumbs}{banner}<article class=\"note\"><div class=\"note-head\"><h1>{title}</h1><a class=\"raw\" href=\"{raw}\">raw</a></div>{fm}<div class=\"md\">{body_html}</div></article>",
        crumbs = crumbs(alias, path, false),
        banner = banner(alias, peer),
        title = view::esc(&title),
        raw = view::esc(&raw_href),
        fm = fm_html,
    );
    view::page_response(headers, access, &title, &page)
}

fn dir_page(headers: &HeaderMap, access: &ViewAccess, alias: &str, peer: &str, rel: &str, rows: Vec<(String, String)>) -> Response {
    let mut items = String::new();
    for (href, label) in rows {
        items.push_str(&format!("<li><a href=\"{}\">{}</a></li>", view::esc(&href), view::esc(&label)));
    }
    if items.is_empty() {
        items.push_str("<li class=\"muted\">Nothing here yet.</li>");
    }
    let title = if rel.is_empty() { format!("@{alias}") } else { format!("@{alias}/{rel}") };
    let page = format!(
        "{crumbs}{banner}<h1>{title}</h1><ul class=\"listing\">{items}</ul>",
        crumbs = crumbs(alias, rel, true),
        banner = banner(alias, peer),
        title = view::esc(&title),
    );
    view::page_response(headers, access, &title, &page)
}

fn grants_view(headers: &HeaderMap, access: &ViewAccess, token: &Token, alias: &str, peer: &str, v: &Value) -> Response {
    let mut rows = Vec::new();
    for g in v.get("grants").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
        let Some(folder) = g.get("folder").and_then(Value::as_str) else { continue };
        let folder = folder.trim_matches('/');
        // Only folders this session's own grants reach.
        if !token.grants.iter().any(|t| paths::related(&t.folder, &mounts::mount_path(alias, folder))) {
            continue;
        }
        let label = if folder.is_empty() { "/".to_string() } else { format!("{folder}/") };
        let href = if folder.is_empty() { format!("/view/@{alias}/") } else { format!("/view/@{alias}/{}/", render::encode_path(folder)) };
        rows.push((href, label));
    }
    dir_page(headers, access, alias, peer, "", rows)
}

fn folder_view(headers: &HeaderMap, access: &ViewAccess, token: &Token, alias: &str, peer: &str, rel: &str, v: &Value) -> Response {
    let mut rows = Vec::new();
    for e in v.get("entries").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
        let (Some(p), Some(kind)) = (e.get("path").and_then(Value::as_str), e.get("kind").and_then(Value::as_str)) else { continue };
        let Ok(p) = paths::normalize(p) else { continue };
        let p = p.as_str();
        if p.is_empty() || !token.grants.iter().any(|t| paths::related(&t.folder, &mounts::mount_path(alias, p))) {
            continue;
        }
        let name = last_segment(p);
        if kind == "dir" {
            rows.push((format!("/view/@{alias}/{}/", render::encode_path(p)), format!("{name}/")));
        } else {
            rows.push((format!("/view/@{alias}/{}", render::encode_path(p)), name.to_string()));
        }
    }
    dir_page(headers, access, alias, peer, rel, rows)
}
