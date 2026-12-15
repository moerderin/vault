//! Federation: cross-server wikilinks (PROTOCOL section 14; F12).
//!
//! `[[bob:projects/demo/plan|the plan]]` names a note in the mount `@bob/`. The link text
//! stays in the file exactly as written; it is resolved when a note is rendered or read through
//! the API, and nothing is copied into the local tree. Only the status of the target comes back
//! (never its body).
//!
//! - A link is a peer link only when the part before the first `:` is the alias of a known,
//!   non-pending peer. Plain `[[note]]` and `[[unknown:thing]]` are local links: this module never
//!   calls a peer for them.
//! - The four render states: `resolved` (with an `href` to the viewer path `/view/@bob/...`),
//!   `not_found`, `forbidden` and `peer_unreachable` (with the `cause`). `not_found` and
//!   `forbidden` carry the SAME `text`, so a reader without access cannot tell a missing note
//!   from a protected one (the owner already answers `not_found` outside the grants).
//! - Every check of F9 applies: the agent token's scope first (no call when it is outside), then
//!   one signed `read` per distinct link, all in parallel through the F8 client.
//! - Links inside fenced code blocks are ignored, like in the renderer.

use std::{collections::BTreeSet, sync::Arc};

use serde_json::{json, Value};

use crate::{
    api::Args,
    config::{Access, Token},
    error::{Kind, Result, ShelfError},
    note::{self, WikiLink},
    paths,
    peer::{
        client::PeerCall,
        mounts::{self, MountCtx},
        registry::{valid_alias, Registry},
    },
    render::encode_path,
    store::Store,
};

/// Most distinct peer links resolved for one note (the rest are left unresolved, not called).
pub const MAX_PEER_LINKS: usize = 20;

/// Shown for both `not_found` and `forbidden`.
pub const UNAVAILABLE_TEXT: &str = "linked note not found or not accessible";

/// The four render states, as named options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Resolved,
    NotFound,
    Forbidden,
    PeerUnreachable,
}

impl LinkState {
    pub const OPTIONS: &'static [&'static str] = &["resolved", "not_found", "forbidden", "peer_unreachable"];

    pub fn name(self) -> &'static str {
        Self::OPTIONS[self as usize]
    }

    pub fn parse(s: &str) -> Result<LinkState> {
        use LinkState::*;
        [Resolved, NotFound, Forbidden, PeerUnreachable]
            .into_iter()
            .find(|v| v.name() == s)
            .ok_or_else(|| ShelfError::bad_request(format!("unknown link state {s:?}; valid options: {}", Self::OPTIONS.join(", "))))
    }
}

/// One resolved peer link.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerLink {
    /// The link target as written, `bob:projects/demo/plan`.
    pub target: String,
    pub alias: String,
    /// The note part, `projects/demo/plan`.
    pub note: String,
    /// What to show: the `|alias` text, else the note part.
    pub label: String,
    pub heading: Option<String>,
    pub state: LinkState,
    /// Viewer path for a resolved link.
    pub href: Option<String>,
    /// Human text for the broken states.
    pub text: Option<String>,
    /// Why the peer could not be reached (`timeout`, `refused`, ...).
    pub cause: Option<String>,
    /// The peer's server name, when known.
    pub peer: Option<String>,
}

impl PeerLink {
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "target": self.target, "alias": self.alias, "note": self.note, "label": self.label, "state": self.state.name() });
        let m = v.as_object_mut().expect("object");
        if let Some(h) = &self.heading {
            m.insert("heading".into(), json!(h));
        }
        if let Some(h) = &self.href {
            m.insert("href".into(), json!(h));
        }
        if let Some(t) = &self.text {
            m.insert("text".into(), json!(t));
        }
        if let Some(c) = &self.cause {
            m.insert("cause".into(), json!(c));
        }
        if let Some(p) = &self.peer {
            m.insert("peer".into(), json!(p));
        }
        v
    }
}

/// `bob:projects/x` to `("bob", "projects/x")` when `bob` looks like an alias. Whether it is
/// one is decided against the registry by the caller.
pub fn split_target(target: &str) -> Option<(&str, &str)> {
    let (alias, note) = target.split_once(':')?;
    let note = note.trim();
    (valid_alias(alias) && !note.is_empty() && !note.starts_with('/')).then_some((alias, note))
}

/// Wikilinks of `text` outside fenced code blocks.
pub fn wikilinks_outside_fences(text: &str) -> Vec<WikiLink> {
    let mut kept = String::new();
    let mut fence: Option<&str> = None;
    for line in text.split_inclusive('\n') {
        let t = line.trim_start();
        let marker = if t.starts_with("```") {
            Some("```")
        } else if t.starts_with("~~~") {
            Some("~~~")
        } else {
            None
        };
        match (fence, marker) {
            (None, Some(m)) => fence = Some(m),
            (Some(open), Some(m)) if open == m => fence = None,
            (None, None) => kept.push_str(line),
            _ => {}
        }
    }
    note::wikilinks(&kept)
}

fn broken(link: &WikiLink, alias: &str, note: &str, state: LinkState, cause: Option<String>, peer: Option<&str>) -> PeerLink {
    let text = match state {
        LinkState::NotFound | LinkState::Forbidden => Some(UNAVAILABLE_TEXT.to_string()),
        LinkState::PeerUnreachable => Some(match (&cause, peer) {
            (Some(c), Some(p)) => format!("peer {p} is unreachable ({c}); link not resolved"),
            _ => "peer is unreachable; link not resolved".to_string(),
        }),
        LinkState::Resolved => None,
    };
    PeerLink {
        target: link.target.clone(),
        alias: alias.to_string(),
        note: note.to_string(),
        label: link.alias.clone().unwrap_or_else(|| note.to_string()),
        heading: link.heading.clone(),
        state,
        href: None,
        text,
        cause,
        peer: peer.map(str::to_string),
    }
}

/// Map an owner or transport error to the render state. `not_found` and `forbidden` stay apart
/// in `state` but share their text; everything transient is `peer_unreachable` with a cause.
fn state_of(e: &ShelfError) -> (LinkState, Option<String>) {
    match e.kind {
        Kind::NotFound | Kind::BadRequest => (LinkState::NotFound, None),
        Kind::Forbidden => (LinkState::Forbidden, None),
        Kind::PeerUnreachable => (LinkState::PeerUnreachable, Some(mounts::cause_of(e).unwrap_or_else(|| "unknown".into()))),
        _ => (LinkState::PeerUnreachable, Some(e.code().to_string())),
    }
}

/// Resolve the peer links among `links`, in order of first appearance, distinct by target.
/// Local links (plain, or an unknown alias) are left out and cause no call. Errors only for
/// setup problems (no `[peer] host`, unreadable registry), never for one broken link.
pub fn resolve_links(store: &Store, token: &Token, links: &[WikiLink]) -> Result<Vec<PeerLink>> {
    let registry = Registry::load(store.data_dir())?;
    let mine = mounts::visible_peers(&registry, &mounts::UserAliases::load(store.data_dir())?, &token.user);
    let mut seen = BTreeSet::new();
    let mut peer_links: Vec<(&WikiLink, &str, &str)> = Vec::new();
    for l in links {
        let Some((alias, note)) = split_target(&l.target) else { continue };
        if !mine.iter().any(|p| p.alias == alias) {
            continue; // not a mount alias: a local link
        }
        if seen.insert(l.target.clone()) && peer_links.len() < MAX_PEER_LINKS {
            peer_links.push((l, alias, note));
        }
    }
    if peer_links.is_empty() {
        return Ok(Vec::new());
    }
    let ctx = mounts::ctx(store)?;

    // Decide locally what needs no call; collect the reads for the rest.
    let mut out: Vec<Option<PeerLink>> = vec![None; peer_links.len()];
    let mut calls: Vec<PeerCall> = Vec::new();
    let mut call_for: Vec<usize> = Vec::new();
    for (i, (link, alias, note)) in peer_links.iter().enumerate() {
        match prepare(&ctx, token, link, alias, note) {
            Ok(call) => {
                call_for.push(i);
                calls.push(call);
            }
            Err(done) => out[i] = Some(done),
        }
    }
    if !calls.is_empty() {
        mounts::count_forward(&ctx.data_dir, calls.len() as u64);
        let client = Arc::clone(&ctx.client);
        let answers = mounts::block_on(async move { client.call_many(calls).await });
        for (&i, r) in call_for.iter().zip(answers) {
            let (link, alias, note) = peer_links[i];
            let peer = ctx.peer_for(&token.user, alias).ok().map(|p| p.name);
            out[i] = Some(match r {
                Ok(v) => {
                    let remote = v.get("path").and_then(Value::as_str).unwrap_or(note).to_string();
                    PeerLink {
                        target: link.target.clone(),
                        alias: alias.to_string(),
                        note: note.to_string(),
                        label: link.alias.clone().unwrap_or_else(|| note.to_string()),
                        heading: link.heading.clone(),
                        state: LinkState::Resolved,
                        href: Some(format!("/view/@{alias}/{}", encode_path(&remote))),
                        text: None,
                        cause: None,
                        peer,
                    }
                }
                Err(e) => {
                    let (state, cause) = state_of(&e);
                    broken(link, alias, note, state, cause, peer.as_deref())
                }
            });
        }
    }
    Ok(out.into_iter().flatten().collect())
}

/// Checks that need no network. `Ok(call)`: ask the owner. `Err(link)`: already decided.
fn prepare(ctx: &MountCtx, token: &Token, link: &WikiLink, alias: &str, note: &str) -> std::result::Result<PeerCall, PeerLink> {
    let decided = |state, cause: Option<String>, peer: Option<&str>| Err(broken(link, alias, note, state, cause, peer));
    let Ok(rel) = paths::note_path(note) else { return decided(LinkState::NotFound, None, None) };
    let full = mounts::mount_path(alias, &rel);
    if mounts::check_scope(token, &full, Access::Read).is_err() {
        return decided(LinkState::Forbidden, None, None);
    }
    match ctx.peer_for(&token.user, alias) {
        Ok(p) => Ok(PeerCall { peer: p.name.clone(), op: "read".into(), acting_user: ctx.acting_user(token), body: json!({ "path": rel }) }),
        Err(e) if e.kind == Kind::Forbidden => decided(LinkState::Forbidden, None, e.peer.as_deref()),
        Err(_) => decided(LinkState::NotFound, None, None),
    }
}

/// Peer links of a note's text (fences ignored).
pub fn resolve_text(store: &Store, token: &Token, content: &str) -> Result<Vec<PeerLink>> {
    // Cheap pre-check: no `[[` with a colon, nothing to resolve and no registry read.
    if !content.contains("[[") || !content.contains(':') {
        return Ok(Vec::new());
    }
    resolve_links(store, token, &wikilinks_outside_fences(content))
}

/// API time: add `peer_links` to the answer of a local `read` when the note has peer links.
/// A setup problem leaves the answer unchanged.
pub fn decorate_read(store: &Store, token: &Token, a: &Args, out: &mut Value) {
    let _ = a;
    let Some(content) = out.get("content").and_then(Value::as_str) else { return };
    let Ok(links) = resolve_text(store, token, content) else { return };
    if links.is_empty() {
        return;
    }
    out["peer_links"] = Value::Array(links.iter().map(PeerLink::to_json).collect());
}
