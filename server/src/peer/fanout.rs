//! Search fan-out, pure part (PROTOCOL section 10, F10a): Reciprocal Rank Fusion, the opaque
//! cursor, the `sources[]` report and the `partial` flag. No I/O here; F10b wires it to the
//! local index and the peer calls.
//!
//! - Each source returns its own ordered hit list. Hit `rank` (1-based) in its source scores
//!   `1 / (60 + rank)`; scores of different servers are never compared directly.
//! - Merged order: score descending, ties on `(source, path)` ascending, so the result is
//!   stable whatever order the sources answered in.
//! - A page asks every source for `offset + limit` hits (`per_source_want`); `merge` keeps the
//!   window `[offset, offset + limit)` of the merged list. The merged list is capped at 1,000.
//! - A source that failed keeps the cursor state it had in the incoming cursor, so the next
//!   page retries it; it is reported in `sources[]` with its status and `partial` is true.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    error::{Result, ShelfError},
    util::b64url,
};

pub const RRF_K: f64 = 60.0;
/// Hard cap on merged results a cursor can page through.
pub const MAX_MERGED: usize = 1_000;
pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 100;
/// Longest cursor text accepted (it comes from a client).
pub const MAX_CURSOR_LEN: usize = 8 * 1024;
const CURSOR_VERSION: u8 = 1;

/// Per-source outcome (PROTOCOL 10). Named options; anything else is refused with the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceStatus {
    Ok,
    PeerUnreachable,
    Forbidden,
    RateLimited,
    Invalid,
}

impl SourceStatus {
    pub const OPTIONS: &'static [&'static str] = &["ok", "peer_unreachable", "forbidden", "rate_limited", "invalid"];

    pub fn name(self) -> &'static str {
        Self::OPTIONS[self as usize]
    }

    pub fn parse(s: &str) -> Result<SourceStatus> {
        use SourceStatus::*;
        [Ok, PeerUnreachable, Forbidden, RateLimited, Invalid]
            .into_iter()
            .find(|v| v.name() == s)
            .ok_or_else(|| {
                ShelfError::bad_request(format!("unknown source status {s:?}; valid options: {}", Self::OPTIONS.join(", ")))
            })
    }
}

/// One hit as a source returned it. `item` is the full result object (provenance fields and
/// all) and is passed through untouched.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub path: String,
    pub item: Value,
}

/// What one source answered for this page.
#[derive(Debug, Clone)]
pub struct SourceResult {
    /// `local` or `user@server`.
    pub source: String,
    /// Mount name such as `@bob/` (peers only).
    pub mount: Option<String>,
    pub status: SourceStatus,
    /// Why it failed (`timeout`, `dns`, `tls`, `refused`, ...), when it did.
    pub cause: Option<String>,
    /// Hits in the source's own order, best first. Ignored unless `status` is `Ok`.
    pub hits: Vec<Hit>,
    /// Cursor the source gave for continuing (None: it has no more).
    pub next_cursor: Option<String>,
}

impl SourceResult {
    pub fn ok(source: &str, hits: Vec<Hit>, next_cursor: Option<String>) -> SourceResult {
        SourceResult { source: source.to_string(), mount: None, status: SourceStatus::Ok, cause: None, hits, next_cursor }
    }
    pub fn failed(source: &str, status: SourceStatus, cause: Option<&str>) -> SourceResult {
        SourceResult { source: source.to_string(), mount: None, status, cause: cause.map(String::from), hits: Vec::new(), next_cursor: None }
    }
    pub fn with_mount(mut self, mount: &str) -> SourceResult {
        self.mount = Some(mount.to_string());
        self
    }
}

/// Where one source stands: its own continuation cursor and whether it ran dry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub done: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The decoded page cursor: merged offset and one state per source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    #[serde(rename = "v")]
    pub version: u8,
    #[serde(rename = "o")]
    pub offset: usize,
    #[serde(rename = "s")]
    pub sources: BTreeMap<String, SourceState>,
}

impl Cursor {
    pub fn start() -> Cursor {
        Cursor { version: CURSOR_VERSION, offset: 0, sources: BTreeMap::new() }
    }
    pub fn state(&self, source: &str) -> Option<&SourceState> {
        self.sources.get(source)
    }
}

pub fn encode_cursor(c: &Cursor) -> String {
    b64url(&serde_json::to_vec(c).expect("cursor serializes"))
}

/// Opaque text from a client back to a `Cursor`. Anything malformed is `bad_request`.
pub fn decode_cursor(text: &str) -> Result<Cursor> {
    let bad = |why: &str| ShelfError::bad_request(format!("invalid cursor: {why}"));
    if text.is_empty() || text.len() > MAX_CURSOR_LEN {
        return Err(bad("wrong length"));
    }
    let raw = URL_SAFE_NO_PAD.decode(text).map_err(|_| bad("not base64url"))?;
    let c: Cursor = serde_json::from_slice(&raw).map_err(|_| bad("not a cursor"))?;
    if c.version != CURSOR_VERSION {
        return Err(bad("unknown cursor version"));
    }
    if c.offset > MAX_MERGED {
        return Err(bad("offset beyond the result cap"));
    }
    Ok(c)
}

/// Check `limit` (default 20, 1..=100).
pub fn check_limit(limit: Option<usize>) -> Result<usize> {
    match limit {
        None => Ok(DEFAULT_LIMIT),
        Some(l) if (1..=MAX_LIMIT).contains(&l) => Ok(l),
        Some(l) => Err(ShelfError::bad_request(format!("limit must be between 1 and {MAX_LIMIT}, not {l}"))),
    }
}

/// How many hits to ask each source for to build the page at `offset` with `limit`.
pub fn per_source_want(offset: usize, limit: usize) -> usize {
    (offset + limit).min(MAX_MERGED)
}

/// RRF score of the hit at 1-based `rank` in its source.
pub fn rrf_score(rank: usize) -> f64 {
    1.0 / (RRF_K + rank as f64)
}

/// One row of `sources[]` in the response.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceReport {
    pub source: String,
    pub mount: Option<String>,
    pub status: SourceStatus,
    pub cause: Option<String>,
    /// Hits the source returned for this request (not just the window).
    pub count: usize,
}

impl SourceReport {
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "source": self.source, "status": self.status.name(), "count": self.count });
        if let Some(m) = &self.mount {
            v["mount"] = json!(m);
        }
        if let Some(c) = &self.cause {
            v["cause"] = json!(c);
        }
        v
    }
}

/// The merged page.
#[derive(Debug, Clone)]
pub struct Page {
    /// The window, best first. Each item is the source's `item` with `rrf` (score) added.
    pub results: Vec<Value>,
    /// Present when more results may exist or a source failed and wants a retry.
    pub next_cursor: Option<String>,
    pub partial: bool,
    pub sources: Vec<SourceReport>,
}

impl Page {
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "results": self.results,
            "partial": self.partial,
            "sources": self.sources.iter().map(SourceReport::to_json).collect::<Vec<_>>(),
        });
        if let Some(c) = &self.next_cursor {
            v["next_cursor"] = json!(c);
        }
        v
    }
}

/// Merge the sources' answers into the page at `prev.offset` with `limit`. `prev` is the cursor
/// the client sent (`Cursor::start()` for the first page). Pure and deterministic: the order
/// of `answers` does not matter.
pub fn merge(prev: &Cursor, limit: usize, answers: &[SourceResult]) -> Result<Page> {
    let limit = check_limit(Some(limit))?;
    let offset = prev.offset;
    if offset > MAX_MERGED {
        return Err(ShelfError::bad_request("offset beyond the result cap"));
    }
    // (score, source, path, item)
    let mut all: Vec<(f64, &str, &str, &Value)> = Vec::new();
    for a in answers.iter().filter(|a| a.status == SourceStatus::Ok) {
        for (i, h) in a.hits.iter().enumerate() {
            all.push((rrf_score(i + 1), a.source.as_str(), h.path.as_str(), &h.item));
        }
    }
    all.sort_by(|x, y| y.0.total_cmp(&x.0).then_with(|| x.1.cmp(y.1)).then_with(|| x.2.cmp(y.2)));
    all.truncate(MAX_MERGED);
    let end = (offset + limit).min(all.len());
    let window: &[(f64, &str, &str, &Value)] = if offset < all.len() { &all[offset..end] } else { &[] };
    let results: Vec<Value> = window
        .iter()
        .map(|(score, _, _, item)| {
            let mut it = (*item).clone();
            if let Value::Object(m) = &mut it {
                m.insert("rrf".to_string(), json!(score));
            }
            it
        })
        .collect();

    let mut sources = Vec::new();
    let mut next = Cursor { version: CURSOR_VERSION, offset: offset + results.len(), sources: BTreeMap::new() };
    let mut partial = false;
    let mut more = false;
    for a in answers {
        sources.push(SourceReport { source: a.source.clone(), mount: a.mount.clone(), status: a.status, cause: a.cause.clone(), count: if a.status == SourceStatus::Ok { a.hits.len() } else { 0 } });
        if a.status == SourceStatus::Ok {
            let st = SourceState { c: a.next_cursor.clone(), done: a.next_cursor.is_none() };
            more |= !st.done;
            next.sources.insert(a.source.clone(), st);
        } else {
            partial = true;
            // Keep what the client sent (or nothing, meaning "from the start") so the next page retries.
            if let Some(old) = prev.sources.get(&a.source) {
                next.sources.insert(a.source.clone(), old.clone());
            }
        }
    }
    let merged_more = end < all.len();
    let has_next = (merged_more || more || partial) && next.offset < MAX_MERGED;
    Ok(Page {
        results,
        next_cursor: has_next.then(|| encode_cursor(&next)),
        partial,
        sources,
    })
}

// ---- F10b: wiring to the local index and the peers ---------------------------------------------

use std::sync::Arc;

use crate::{
    api::Args,
    config::{Access, Token},
    error::Kind,
    paths,
    peer::{
        client::PeerCall,
        mounts,
        registry::{Peer, PeerStatus},
    },
    store::Store,
};

/// Rounds of per-peer calls for one page. A peer returns at most 100 hits per call.
const MAX_ROUNDS: usize = 10;

/// What one peer has given so far during one request.
struct PeerRun {
    peer: Peer,
    /// Scope on the owner's side ("" = all of my grants).
    scope: String,
    hits: Vec<Hit>,
    cursor: Option<String>,
    failed: Option<(SourceStatus, String)>,
    done: bool,
}

impl PeerRun {
    fn source(&self) -> String {
        format!("{}@{}", self.peer.alias, self.peer.name)
    }
    fn mount(&self) -> String {
        format!("@{}/", self.peer.alias)
    }
}

/// Failure of one peer call as a `sources[]` status and cause (never hidden, never fatal).
fn classify(e: &ShelfError) -> (SourceStatus, String) {
    match e.kind {
        Kind::PeerUnreachable => (SourceStatus::PeerUnreachable, mounts::cause_of(e).unwrap_or_else(|| "unknown".into())),
        Kind::RateLimited => (SourceStatus::RateLimited, "rate_limited".into()),
        // The owner answers `not_found` for a scope outside the grants; the page says `forbidden`
        // for both, so existence does not leak.
        Kind::NotFound => (SourceStatus::Forbidden, "not_found_or_forbidden".into()),
        Kind::Forbidden => (
            SourceStatus::Forbidden,
            e.details.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str).unwrap_or("forbidden").to_string(),
        ),
        _ => (SourceStatus::Invalid, e.code().to_string()),
    }
}

fn peer_hit(run: &PeerRun, item: &Value) -> Option<Hit> {
    let remote = item.get("path")?.as_str()?.to_string();
    let mut v = item.clone();
    let path = mounts::mount_path(&run.peer.alias, &remote);
    if let Value::Object(m) = &mut v {
        m.insert("path".into(), json!(path));
        m.insert("remote_path".into(), json!(remote));
        m.insert("source".into(), json!(run.source()));
        m.insert("server".into(), json!(run.peer.name));
        m.insert("untrusted".into(), json!(true));
        m.remove("score"); // owner scores are not comparable across servers (PROTOCOL 10)
    }
    Some(Hit { path, item: v })
}

/// Search with fan-out (PROTOCOL 10, 11), or `None` when no peer is involved (the caller then
/// runs the plain local search and the answer keeps its old shape).
///
/// - `folder` empty: local first, then every `active` peer the token's scope touches, in
///   parallel (3 s per peer, 5 s per round, the F8 client's budget).
/// - `folder` under a mount (`@bob/projects/`): only that peer, the token scope checked first.
/// - `folder` local: `None`.
/// Each page asks every source for `offset + limit` hits and merges them with RRF (`merge`).
/// A failed, slow or revoked source gets a `sources[]` row with its status and cause, `partial`
/// is true, and the next page asks it again.
pub fn search(store: &Store, token: &Token, a: &Args) -> Result<Option<Value>> {
    let Some(q) = a.q.as_deref() else { return Ok(None) };
    let scope = paths::normalize(a.folder.as_deref().unwrap_or(""))?;
    let scoped_mount = if scope.is_empty() {
        None
    } else {
        match mounts::resolve(&scope) {
            Some(m) => Some(m),
            None => return Ok(None), // a local folder: local search only
        }
    };
    if q.trim().is_empty() {
        return Ok(None); // the local search reports the empty query
    }

    let registry = crate::peer::registry::Registry::load(store.data_dir())?;
    let aliases = mounts::UserAliases::load(store.data_dir())?;
    let all = mounts::visible_peers(&registry, &aliases, &token.user);
    let visible = |p: &Peer| {
        let m = format!("@{}", p.alias);
        match &scoped_mount {
            Some(sm) => sm.alias == p.alias,
            None => token.grants.iter().any(|g| paths::related(&g.folder, &m)),
        }
    };
    let mut runs: Vec<PeerRun> = all
        .iter()
        .filter(|p| visible(p))
        .map(|p| PeerRun {
            scope: scoped_mount.as_ref().map(|m| m.remote_path.trim_matches('/').to_string()).unwrap_or_default(),
            peer: p.clone(),
            hits: Vec::new(),
            cursor: None,
            failed: None,
            done: false,
        })
        .collect();
    runs.sort_by(|x, y| x.peer.alias.cmp(&y.peer.alias));
    if let Some(sm) = &scoped_mount {
        // Token scope before anything else; an unknown alias is a plain `not_found`.
        mounts::check_scope(token, &scope, Access::Read)?;
        if runs.is_empty() {
            return Err(ShelfError::not_found(format!("no mount @{}", sm.alias)));
        }
    } else if runs.is_empty() {
        return Ok(None);
    }

    let limit = check_limit(a.limit)?;
    let prev = match a.cursor.as_deref() {
        Some(c) => decode_cursor(c)?,
        None => Cursor::start(),
    };
    let want = per_source_want(prev.offset, limit);
    let ctx = mounts::ctx(store)?;

    let mut answers: Vec<SourceResult> = Vec::new();

    // 1. Local index first (derived from the files).
    if scoped_mount.is_none() {
        let hits = match store.search(token, q, None) {
            Ok(r) => r.hits,
            Err(e) if e.kind == Kind::Forbidden => Vec::new(), // a token with only mount grants
            Err(e) => return Err(e),
        };
        let more = hits.len() > want;
        let hits: Vec<Hit> = hits
            .into_iter()
            .take(want)
            .map(|h| Hit {
                item: json!({ "path": h.path, "line": h.line, "snippet": h.text, "source": "local", "server": ctx.my_host, "untrusted": false }),
                path: h.path,
            })
            .collect();
        answers.push(SourceResult::ok("local", hits, more.then(|| "more".to_string())));
    }

    // 2. Peers: revoked ones are reported without a call; the rest in parallel rounds.
    let acting = ctx.acting_user(token);
    for run in runs.iter_mut().filter(|r| r.peer.status == PeerStatus::Revoked) {
        run.failed = Some((SourceStatus::Forbidden, "peer_revoked".into()));
    }
    for _ in 0..MAX_ROUNDS {
        let todo: Vec<usize> = (0..runs.len()).filter(|&i| runs[i].failed.is_none() && !runs[i].done).collect();
        if todo.is_empty() {
            break;
        }
        let calls: Vec<PeerCall> = todo
            .iter()
            .map(|&i| {
                let r = &runs[i];
                let mut body = json!({ "query": q, "limit": (want - r.hits.len()).clamp(1, 100) });
                if !r.scope.is_empty() {
                    body["scope"] = json!(r.scope);
                }
                if let Some(c) = &r.cursor {
                    body["cursor"] = json!(c);
                }
                PeerCall { peer: r.peer.name.clone(), op: "search".into(), acting_user: acting.clone(), body }
            })
            .collect();
        mounts::count_forward(&ctx.data_dir, calls.len() as u64);
        let client = Arc::clone(&ctx.client);
        let results = mounts::block_on(async move { client.call_many(calls).await });
        for (&i, r) in todo.iter().zip(results) {
            match r {
                Ok(v) => {
                    let items = v.get("results").and_then(Value::as_array).cloned().unwrap_or_default();
                    let next = v.get("next_cursor").and_then(Value::as_str).map(str::to_string);
                    let run = &mut runs[i];
                    let new: Vec<Hit> = items.iter().filter_map(|it| peer_hit(run, it)).collect();
                    run.hits.extend(new);
                    run.cursor = next;
                    run.done = run.cursor.is_none() || run.hits.len() >= want;
                }
                Err(e) => runs[i].failed = Some(classify(&e)),
            }
        }
    }
    for run in runs {
        let (source, mount) = (run.source(), run.mount());
        let ans = match run.failed {
            Some((status, cause)) => SourceResult::failed(&source, status, Some(&cause)),
            None => {
                let more = run.cursor.clone().or_else(|| (run.hits.len() > want).then(|| "more".to_string()));
                let mut hits = run.hits;
                hits.truncate(want);
                SourceResult::ok(&source, hits, more)
            }
        };
        answers.push(ans.with_mount(&mount));
    }

    let page = merge(&prev, limit, &answers)?;
    let mut out = page.to_json();
    out["query"] = json!(q);
    Ok(Some(out))
}
