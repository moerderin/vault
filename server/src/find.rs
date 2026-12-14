//! `find`: recursive listing of notes and folders by name pattern and frontmatter (the Basic
//! Memory `bm_find` gap). Grant-scoped exactly like `list` and `search`: only notes the caller
//! can read, and only folders that are inside a grant or ancestors of one, ever appear.
//!
//! Arguments (all optional):
//! - `folder`: where to start (default the root). Must be visible to the caller.
//! - `type`: `note`, `folder` or `all` (default `all`). Anything else is refused with the list.
//! - `prefix`: the path (from the notes root, with `.md`) starts with this text.
//! - `glob`: the path matches this pattern. `*` is any run of characters except `/`, `**` is any
//!   run including `/` (`**/` also matches no folder at all), `?` is one character except `/`.
//!   A glob without `/` is matched against the name only, at any depth (`*.md`, `2026-*`).
//! - `fm`: frontmatter filters, an object `{"status": "open"}` or a list of `"key=value"`
//!   strings. A value is compared exactly (after trimming); a `[a, b]` frontmatter list matches
//!   when one item equals the value. `{"key": null}` or `"key"` alone only needs the key. Only
//!   notes have frontmatter, so a filter leaves folders out. Case is significant everywhere.
//! - `limit` (1 to 500, default 100) and `cursor` (the `next_cursor` of the previous page).
//! - `with_frontmatter`: add each note's frontmatter to its entry (always on when `fm` is used).
//!
//! Entries are sorted by path, so a cursor is stable while the notes do not change.

use std::{collections::BTreeMap, fs, io::Read, path::{Path, PathBuf}};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

use crate::{
    config::Token,
    error::{Result, ShelfError},
    note, paths,
    store::{access_for, visible_dir, Store},
};

pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 500;
/// Entries examined before the scan stops (the reply says `scan_truncated`).
pub const MAX_SCAN: usize = 200_000;
/// Bytes of a note read to find its frontmatter.
const FM_READ_BYTES: u64 = 64 * 1024;
const MAX_PATTERN: usize = 256;
/// Valid values of `type`.
pub const TYPES: &[&str] = &["note", "folder", "all"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Note,
    Folder,
    All,
}

impl Kind {
    pub fn parse(s: Option<&str>) -> Result<Kind> {
        match s.map(str::trim) {
            None | Some("all") => Ok(Kind::All),
            Some("note") => Ok(Kind::Note),
            Some("folder") => Ok(Kind::Folder),
            Some(other) => Err(ShelfError::bad_request(format!(
                "type must be one of: {}; got '{other}'",
                TYPES.join(", ")
            ))
            .with_details(json!({ "reason": "invalid_option", "field": "type", "valid": TYPES }))),
        }
    }
}

#[derive(Default)]
pub struct FindQuery {
    pub folder: String,
    pub kind: Option<String>,
    pub prefix: Option<String>,
    pub glob: Option<String>,
    /// (key, wanted value); `None` value: the key only has to exist.
    pub fm: Vec<(String, Option<String>)>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub with_frontmatter: bool,
}

/// Turn the `fm` argument (object or list of `key=value`) into filters.
pub fn parse_fm(v: Option<&Value>) -> Result<Vec<(String, Option<String>)>> {
    let bad = |m: String| ShelfError::bad_request(m);
    let scalar = |v: &Value| -> Result<Option<String>> {
        match v {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s.trim().to_string())),
            Value::Bool(b) => Ok(Some(b.to_string())),
            Value::Number(n) => Ok(Some(n.to_string())),
            _ => Err(bad("fm values must be text, numbers or booleans".to_string())),
        }
    };
    let mut out = Vec::new();
    match v {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            for (k, v) in m {
                out.push((k.trim().to_string(), scalar(v)?));
            }
        }
        Some(Value::Array(items)) => {
            for it in items {
                let Some(s) = it.as_str() else { return Err(bad("fm list items must be \"key=value\" text".to_string())) };
                match s.split_once('=') {
                    Some((k, v)) => out.push((k.trim().to_string(), Some(v.trim().to_string()))),
                    None => out.push((s.trim().to_string(), None)),
                }
            }
        }
        Some(_) => return Err(bad("fm must be an object like {\"status\": \"open\"} or a list like [\"status=open\"]".to_string())),
    }
    if out.iter().any(|(k, _)| k.is_empty()) {
        return Err(bad("fm filter with an empty key".to_string()));
    }
    if out.len() > 16 {
        return Err(bad("at most 16 fm filters".to_string()));
    }
    Ok(out)
}

// ---- glob ---------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Tok {
    Lit(char),
    One,
    Star,
    Deep,
    DeepSlash,
}

fn tokens(glob: &str) -> Vec<Tok> {
    let c: Vec<char> = glob.chars().collect();
    let (mut i, mut out) = (0, Vec::new());
    while i < c.len() {
        match c[i] {
            '*' if c.get(i + 1) == Some(&'*') => {
                if c.get(i + 2) == Some(&'/') {
                    out.push(Tok::DeepSlash);
                    i += 3;
                } else {
                    out.push(Tok::Deep);
                    i += 2;
                }
                // `***` and longer runs are the same as `**`.
                while c.get(i) == Some(&'*') {
                    i += 1;
                }
            }
            '*' => {
                out.push(Tok::Star);
                i += 1;
            }
            '?' => {
                out.push(Tok::One);
                i += 1;
            }
            ch => {
                out.push(Tok::Lit(ch));
                i += 1;
            }
        }
    }
    out
}

/// Glob match in time linear in `pattern * text` (no backtracking blow-up).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let toks = tokens(pattern);
    let n = toks.len();
    let closure = |set: &mut Vec<bool>| {
        for i in 0..n {
            if set[i] && matches!(toks[i], Tok::Star | Tok::Deep | Tok::DeepSlash) {
                set[i + 1] = true;
            }
        }
    };
    let mut cur = vec![false; n + 1];
    cur[0] = true;
    closure(&mut cur);
    for ch in text.chars() {
        let mut next = vec![false; n + 1];
        for i in 0..n {
            if !cur[i] {
                continue;
            }
            match toks[i] {
                Tok::Lit(x) if x == ch => next[i + 1] = true,
                Tok::One if ch != '/' => next[i + 1] = true,
                Tok::Star if ch != '/' => next[i] = true,
                Tok::Deep => next[i] = true,
                Tok::DeepSlash => {
                    next[i] = true;
                    if ch == '/' {
                        next[i + 1] = true;
                    }
                }
                _ => {}
            }
        }
        closure(&mut next);
        cur = next;
        if !cur.iter().any(|b| *b) {
            return false;
        }
    }
    cur[n]
}

// ---- the scan -----------------------------------------------------------------------------

fn frontmatter_of(abs: &Path) -> Option<BTreeMap<String, String>> {
    let mut buf = Vec::new();
    fs::File::open(abs).ok()?.take(FM_READ_BYTES).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    Some(note::split_frontmatter(&text).0)
}

fn fm_matches(fm: &BTreeMap<String, String>, filters: &[(String, Option<String>)]) -> bool {
    filters.iter().all(|(k, want)| match (fm.get(k), want) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(have), Some(w)) => {
            have.trim() == w
                || have
                    .trim()
                    .strip_prefix('[')
                    .and_then(|r| r.strip_suffix(']'))
                    .is_some_and(|inner| inner.split(',').any(|x| x.trim().trim_matches(['"', '\'']) == w))
        }
    })
}

struct Node {
    rel: String,
    dir: bool,
    abs: PathBuf,
}

/// Visible nodes under `abs_dir`, depth first. Symlinks, hidden names and non-UTF-8 names are
/// skipped everywhere, as in `list` and `search`.
fn scan(token: &Token, rel_dir: &str, abs_dir: &Path, out: &mut Vec<Node>, scanned: &mut bool) -> Result<()> {
    let mut ents: Vec<fs::DirEntry> = fs::read_dir(abs_dir)?.collect::<std::io::Result<_>>()?;
    ents.sort_by_key(|e| e.file_name());
    for ent in ents {
        if out.len() >= MAX_SCAN {
            *scanned = true;
            return Ok(());
        }
        let Ok(name) = ent.file_name().into_string() else { continue };
        if name.starts_with('.') {
            continue;
        }
        let ft = ent.file_type()?;
        let rel = paths::join(rel_dir, &name);
        if ft.is_dir() {
            if visible_dir(token, &rel) {
                out.push(Node { rel: rel.clone(), dir: true, abs: ent.path() });
                scan(token, &rel, &ent.path(), out, scanned)?;
            }
        } else if ft.is_file() && name.ends_with(".md") && access_for(&token.grants, &rel).is_some() {
            out.push(Node { rel, dir: false, abs: ent.path() });
        }
    }
    Ok(())
}

impl Store {
    pub fn find(&self, token: &Token, q: &FindQuery) -> Result<Value> {
        let kind = Kind::parse(q.kind.as_deref())?;
        let folder = paths::normalize(&q.folder)?;
        for (name, p) in [("glob", &q.glob), ("prefix", &q.prefix)] {
            if p.as_ref().is_some_and(|p| p.chars().count() > MAX_PATTERN) {
                return Err(ShelfError::bad_request(format!("{name} is limited to {MAX_PATTERN} characters")));
            }
        }
        let limit = match q.limit {
            None => DEFAULT_LIMIT,
            Some(0) => return Err(ShelfError::bad_request(format!("limit must be 1 to {MAX_LIMIT}"))),
            Some(n) => n.min(MAX_LIMIT),
        };
        let after = match q.cursor.as_deref().filter(|c| !c.is_empty()) {
            None => None,
            Some(c) => Some(
                URL_SAFE_NO_PAD
                    .decode(c)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| ShelfError::bad_request("cursor is not one returned by find"))?,
            ),
        };
        let base = self.dir_target(token, &folder)?;
        if !base.is_dir() {
            return Err(ShelfError::not_found(format!("no folder '{folder}'")));
        }
        let mut nodes = Vec::new();
        let mut scan_truncated = false;
        scan(token, &folder, &base, &mut nodes, &mut scan_truncated)?;
        nodes.sort_by(|a, b| a.rel.cmp(&b.rel));

        let want_fm = !q.fm.is_empty();
        let show_fm = want_fm || q.with_frontmatter;
        let glob_name_only = q.glob.as_deref().is_some_and(|g| !g.contains('/'));
        let mut entries = Vec::new();
        let mut more = false;
        for n in nodes {
            if after.as_deref().is_some_and(|a| n.rel.as_str() <= a) {
                continue;
            }
            match (kind, n.dir) {
                (Kind::Note, true) | (Kind::Folder, false) => continue,
                _ => {}
            }
            if want_fm && n.dir {
                continue;
            }
            if q.prefix.as_deref().is_some_and(|p| !n.rel.starts_with(p)) {
                continue;
            }
            let name = n.rel.rsplit('/').next().unwrap_or(&n.rel);
            if let Some(g) = q.glob.as_deref() {
                let subject = if glob_name_only { name } else { n.rel.as_str() };
                if !glob_match(g, subject) {
                    continue;
                }
            }
            let mut fm = None;
            if !n.dir && show_fm {
                let m = frontmatter_of(&n.abs).unwrap_or_default();
                if want_fm && !fm_matches(&m, &q.fm) {
                    continue;
                }
                fm = Some(m);
            }
            if entries.len() == limit {
                more = true;
                break;
            }
            let mut e = json!({ "path": n.rel, "name": name, "type": if n.dir { "folder" } else { "note" } });
            if let Some(m) = fm {
                e["frontmatter"] = json!(m);
            }
            entries.push(e);
        }
        let next_cursor = if more {
            entries.last().and_then(|e| e["path"].as_str()).map(|p| URL_SAFE_NO_PAD.encode(p))
        } else {
            None
        };
        Ok(json!({
            "folder": folder,
            "count": entries.len(),
            "entries": entries,
            "next_cursor": next_cursor,
            "scan_truncated": scan_truncated,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_rules() {
        assert!(glob_match("*.md", "a.md"));
        assert!(!glob_match("*.md", "d/a.md"));
        assert!(glob_match("**/*.md", "d/e/a.md"));
        assert!(glob_match("**/*.md", "a.md"));
        assert!(glob_match("projects/**", "projects/x/y.md"));
        assert!(glob_match("projects/*/plan.md", "projects/x/plan.md"));
        assert!(!glob_match("projects/*/plan.md", "projects/x/y/plan.md"));
        assert!(glob_match("a?c", "abc") && !glob_match("a?c", "a/c"));
        assert!(glob_match("2026-*", "2026-12-01.md") && !glob_match("2026-*", "x2026-1"));
        assert!(glob_match("*", "") && glob_match("", "") && !glob_match("", "x"));
        // No blow-up on hostile patterns.
        let pat = "*a".repeat(60) + "b";
        assert!(!glob_match(&pat, &"a".repeat(4000)));
    }

    #[test]
    fn fm_list_membership() {
        let fm: BTreeMap<String, String> = [("tags".to_string(), "[x, \"y z\", w]".to_string()), ("s".to_string(), "open".to_string())].into();
        assert!(fm_matches(&fm, &[("tags".into(), Some("y z".into()))]));
        assert!(!fm_matches(&fm, &[("tags".into(), Some("q".into()))]));
        assert!(fm_matches(&fm, &[("s".into(), Some("open".into())), ("tags".into(), None)]));
        assert!(!fm_matches(&fm, &[("missing".into(), None)]));
    }
}
