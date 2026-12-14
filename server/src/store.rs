//! Notes on disk plus every operation. Each operation takes the calling token and checks
//! grants before touching anything.
//!
//! Grant rules:
//! - A path is readable if some grant covers it; writable if a readwrite grant covers it.
//! - Checks run on the normalized path first, so outside-grant calls are always `forbidden`,
//!   whether or not the file exists (no existence leak).
//! - Inside a grant, a missing file is `not_found`.
//! - Symlinks are followed only if the resolved path (inside the root) is also granted.
//!   Symlinks are never listed or searched.
//!
//! Deletes move notes to `<data>/.trash/`, which is outside the notes root and therefore
//! unreachable by any path.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use crate::{
    config::{sha256_hex, Access, Grant, Token},
    error::{Result, ShelfError},
    note, paths,
};

/// Largest note Shelf will write or serve (2 MiB). Larger files made outside Shelf are
/// reported as `too_large` by `read` and skipped by search and link resolution.
pub const MAX_NOTE_BYTES: usize = 2 * 1024 * 1024;
/// Message shared by every "this path cannot be used" case reached through a symlink, so a
/// caller cannot tell a missing target from an ungranted one (security review finding 3).
const NOT_ACCESSIBLE: &str = "path is not accessible";
const CACHE_LIMIT: usize = 100_000;
const MAX_HITS: usize = 200;
const MAX_SNIPPET_CHARS: usize = 300;

pub struct Store {
    data_dir: PathBuf,
    root: PathBuf,
    trash_dir: PathBuf,
    write_lock: Mutex<()>,
    /// Parsed link data per file, keyed by absolute path and validated by (mtime, ctime, size, inode).
    cache: Mutex<HashMap<PathBuf, Cached>>,
}

#[derive(Clone)]
struct Cached {
    key: (i64, i64, i64, i64, u64, u64),
    /// None when the file is unusable for linking (not UTF-8, or too large).
    parsed: Option<(Option<String>, Arc<Vec<note::WikiLink>>)>,
}

fn file_key(m: &fs::Metadata) -> (i64, i64, i64, i64, u64, u64) {
    (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(), m.size(), m.ino())
}

/// Read a note file, refusing anything over `MAX_NOTE_BYTES`.
fn read_capped(abs: &Path, rel: &str) -> Result<Vec<u8>> {
    let f = fs::File::open(abs)?;
    let mut buf = Vec::new();
    f.take(MAX_NOTE_BYTES as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > MAX_NOTE_BYTES {
        return Err(too_large(rel));
    }
    Ok(buf)
}

fn too_large(rel: &str) -> ShelfError {
    ShelfError::too_large(format!("note '{rel}' is larger than {} MiB", MAX_NOTE_BYTES / 1024 / 1024))
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub kind: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ListResult {
    pub folder: String,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
pub struct LinkInfo {
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading: Option<String>,
    /// resolved | ambiguous | unresolved (missing, or not readable by this token)
    pub status: &'static str,
    /// The matching note when resolved.
    pub path: Option<String>,
    /// All matching notes when ambiguous.
    pub candidates: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Backlink {
    pub path: String,
    pub target: String,
    /// True when the link name matches more than one readable note (this note is one candidate).
    pub ambiguous: bool,
}

#[derive(Debug, Serialize)]
pub struct BacklinksResult {
    pub path: String,
    pub backlinks: Vec<Backlink>,
}

/// A readable note as far as link resolution cares: path, lowercase title and its wikilinks.
pub struct IndexEntry {
    pub rel: String,
    pub title: Option<String>,
    pub links: Arc<Vec<note::WikiLink>>,
}

/// Lookup maps over the notes one caller can read, built once per request. A link target
/// matches a note whose filename stem, path (without .md), or frontmatter title equals it
/// (case-insensitive). Only entries in the caller's view are passed in, so nothing leaks.
pub struct LinkIndex {
    pub entries: Vec<IndexEntry>,
    by_stem: HashMap<String, Vec<usize>>,
    by_path: HashMap<String, Vec<usize>>,
    by_title: HashMap<String, Vec<usize>>,
}

/// Lowercased link target without a trailing `.md`. Safe on any UTF-8 text.
fn clean_target(target: &str) -> String {
    let mut t = target.trim();
    if t.len() >= 3 && t.get(t.len() - 3..).is_some_and(|s| s.eq_ignore_ascii_case(".md")) {
        t = &t[..t.len() - 3];
    }
    t.trim().to_lowercase()
}

impl LinkIndex {
    pub fn new(entries: Vec<IndexEntry>) -> LinkIndex {
        let mut by_stem: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_title: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            let noext = e.rel.strip_suffix(".md").unwrap_or(&e.rel).to_lowercase();
            let stem = noext.rsplit('/').next().unwrap_or("").to_string();
            by_stem.entry(stem).or_default().push(i);
            by_path.entry(noext).or_default().push(i);
            if let Some(t) = &e.title {
                by_title.entry(t.clone()).or_default().push(i);
            }
        }
        LinkIndex { entries, by_stem, by_path, by_title }
    }

    /// Paths of the notes `target` refers to, in index order.
    pub fn resolve(&self, target: &str) -> Vec<String> {
        let t = clean_target(target);
        if t.is_empty() {
            return vec![];
        }
        let mut idx: Vec<usize> = Vec::new();
        for m in [&self.by_stem, &self.by_path, &self.by_title] {
            if let Some(v) = m.get(&t) {
                idx.extend(v);
            }
        }
        idx.sort_unstable();
        idx.dedup();
        idx.into_iter().map(|i| self.entries[i].rel.clone()).collect()
    }
}

#[derive(Debug, Serialize)]
pub struct ReadResult {
    pub path: String,
    /// Full stored text, exactly as written.
    pub content: String,
    pub checksum: String,
    /// Best-effort key/value pairs from a leading `---` block.
    pub frontmatter: BTreeMap<String, String>,
    /// Content after the frontmatter block (equal to `content` when there is none).
    pub body: String,
    /// Wikilinks in the note, each resolved among notes this token can read.
    pub links: Vec<LinkInfo>,
}

#[derive(Debug, Serialize)]
pub struct Hit {
    pub path: String,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Serialize)]
pub struct SearchResult {
    pub query: String,
    pub hits: Vec<Hit>,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct WriteResult {
    pub path: String,
    pub checksum: String,
    pub created: bool,
    pub appended: bool,
}

#[derive(Debug, Serialize)]
pub struct EditResult {
    pub path: String,
    pub checksum: String,
    pub replacements: usize,
}

#[derive(Debug, Serialize)]
pub struct DeleteResult {
    pub path: String,
    pub deleted: bool,
}

#[derive(Debug, Serialize)]
pub struct MoveResult {
    pub from: String,
    pub to: String,
    pub overwritten: bool,
}

#[derive(Debug, Serialize)]
pub struct WhoAmI {
    pub user: String,
    pub token: String,
    pub grants: Vec<Grant>,
}

/// Highest access any grant gives to `rel`, if any covers it.
fn access_for(grants: &[Grant], rel: &str) -> Option<Access> {
    grants
        .iter()
        .filter(|g| paths::covers(&g.folder, rel))
        .map(|g| g.access)
        .max()
}

fn require(token: &Token, rel: &str, need: Access) -> Result<()> {
    match access_for(&token.grants, rel) {
        Some(have) if have >= need => Ok(()),
        Some(_) => Err(ShelfError::forbidden(format!(
            "token '{}' is read-only for '{rel}'",
            token.label
        ))),
        None => Err(ShelfError::forbidden(format!(
            "token '{}' has no grant covering '{rel}'",
            token.label
        ))),
    }
}

/// A folder is visible if it is inside a grant or is an ancestor of one.
fn visible_dir(token: &Token, rel: &str) -> bool {
    token.grants.iter().any(|g| paths::related(rel, &g.folder))
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomic replace: write a uniquely named temp file in the same folder, fsync it, rename it
/// over the target, then fsync the folder so the rename survives a crash.
fn write_atomic(abs: &Path, bytes: &[u8]) -> Result<()> {
    let parent = abs
        .parent()
        .ok_or_else(|| ShelfError::internal("note has no parent folder"))?;
    fs::create_dir_all(parent)?;
    let name = abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ShelfError::internal("note name is not UTF-8"))?;
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{n}.shelf-tmp", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, abs)?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

impl Store {
    /// Notes live in `<data_dir>/notes`; trash lives in `<data_dir>/.trash`.
    pub fn open(data_dir: &Path) -> Result<Store> {
        let root = data_dir.join("notes");
        fs::create_dir_all(&root)?;
        Ok(Store {
            data_dir: data_dir.to_path_buf(),
            root: fs::canonicalize(&root)?,
            trash_dir: data_dir.join(".trash"),
            write_lock: Mutex::new(()),
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.write_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_symlink(&self, rel: &str) -> bool {
        fs::symlink_metadata(self.root.join(rel))
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }

    /// Relative path (components joined by '/') of an absolute path under the root.
    fn rel_of(&self, abs: &Path) -> Result<String> {
        let rest = abs
            .strip_prefix(&self.root)
            .map_err(|_| ShelfError::forbidden(NOT_ACCESSIBLE))?;
        let mut parts: Vec<&str> = Vec::new();
        for c in rest.components() {
            match c {
                Component::Normal(s) => parts.push(
                    s.to_str().ok_or_else(|| ShelfError::forbidden(NOT_ACCESSIBLE))?,
                ),
                _ => return Err(ShelfError::internal("unexpected path component")),
            }
        }
        Ok(parts.join("/"))
    }

    /// Map a normalized relative path to (absolute target, canonical relative path).
    /// Resolves the deepest existing ancestor and requires it to stay inside the root.
    fn locate(&self, rel: &str) -> Result<(PathBuf, String)> {
        let lexical = if rel.is_empty() { self.root.clone() } else { self.root.join(rel) };
        let mut probe = lexical.clone();
        while fs::symlink_metadata(&probe).is_err() {
            if !probe.pop() || !probe.starts_with(&self.root) {
                return Err(ShelfError::internal("cannot resolve path under notes root"));
            }
        }
        let anchor = fs::canonicalize(&probe)
            .map_err(|_| ShelfError::forbidden(NOT_ACCESSIBLE))?;
        if !anchor.starts_with(&self.root) {
            return Err(ShelfError::forbidden(NOT_ACCESSIBLE));
        }
        let target = match lexical.strip_prefix(&probe) {
            Ok(rest) if !rest.as_os_str().is_empty() => anchor.join(rest),
            _ => anchor,
        };
        let canon = self.rel_of(&target)?;
        Ok((target, canon))
    }

    /// Checked target for a file operation.
    fn file_target(&self, token: &Token, rel: &str, need: Access) -> Result<PathBuf> {
        require(token, rel, need)?;
        let (abs, canon) = self.locate(rel)?;
        if canon != rel {
            require(token, &canon, need).map_err(|_| ShelfError::forbidden(NOT_ACCESSIBLE))?;
        }
        Ok(abs)
    }

    /// Checked target for a folder operation (list, search).
    fn dir_target(&self, token: &Token, rel: &str) -> Result<PathBuf> {
        if !visible_dir(token, rel) {
            return Err(ShelfError::forbidden(format!(
                "token '{}' has no grant covering folder '{rel}'",
                token.label
            )));
        }
        let (abs, canon) = self.locate(rel)?;
        if !visible_dir(token, &canon) {
            return Err(ShelfError::forbidden(NOT_ACCESSIBLE));
        }
        Ok(abs)
    }

    /// Move a file into `.trash/` under a timestamped name. Never deletes data outright.
    fn move_to_trash(&self, victim: &Path) -> Result<()> {
        let name = victim
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ShelfError::internal("note name is not UTF-8"))?;
        fs::create_dir_all(&self.trash_dir)?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let mut dest = self.trash_dir.join(format!("{stamp}-{name}"));
        let mut n = 1u32;
        while dest.exists() {
            dest = self.trash_dir.join(format!("{stamp}-{n}-{name}"));
            n += 1;
        }
        fs::rename(victim, &dest)?;
        Ok(())
    }

    /// Share target check: a note (`.md` path, readable by the token) or a folder the token
    /// fully covers (a grant covers the folder itself, not just some of its contents).
    /// Returns the normalized path and its kind. The root is not shareable.
    pub fn share_target(&self, token: &Token, path: &str) -> Result<(String, &'static str)> {
        let rel = paths::normalize(path)?;
        if rel.is_empty() {
            return Err(ShelfError::bad_request("a share target path is required"));
        }
        if rel.ends_with(".md") {
            let abs = self.file_target(token, &rel, Access::Read)?;
            if !abs.is_file() {
                return Err(ShelfError::not_found(format!("no note '{rel}'")));
            }
            return Ok((rel, "note"));
        }
        let abs = self.dir_target(token, &rel)?;
        if !abs.is_dir() {
            return Err(ShelfError::not_found(format!("no folder '{rel}'")));
        }
        if !token.grants.iter().any(|g| paths::covers(&g.folder, &rel)) {
            return Err(ShelfError::forbidden(format!(
                "folder '{rel}' is not fully inside your grants; share a note or a smaller folder"
            )));
        }
        Ok((rel, "folder"))
    }

    pub fn whoami(&self, token: &Token) -> WhoAmI {
        WhoAmI {
            user: token.user.clone(),
            token: token.label.clone(),
            grants: token.grants.clone(),
        }
    }

    pub fn list(&self, token: &Token, folder: &str) -> Result<ListResult> {
        let folder = paths::normalize(folder)?;
        let dir = self.dir_target(token, &folder)?;
        if !dir.is_dir() {
            return Err(ShelfError::not_found(format!("no folder '{folder}'")));
        }
        let mut entries = Vec::new();
        for ent in fs::read_dir(&dir)? {
            let ent = ent?;
            let Ok(name) = ent.file_name().into_string() else { continue }; // non-UTF-8: skipped everywhere
            if name.starts_with('.') {
                continue;
            }
            let ft = ent.file_type()?; // does not follow symlinks: they are skipped
            let rel = paths::join(&folder, &name);
            if ft.is_dir() {
                if visible_dir(token, &rel) {
                    entries.push(Entry { name, path: rel, kind: "dir" });
                }
            } else if ft.is_file()
                && name.ends_with(".md")
                && access_for(&token.grants, &rel).is_some()
            {
                entries.push(Entry { name, path: rel, kind: "file" });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(ListResult { folder, entries })
    }

    pub fn read(&self, token: &Token, path: &str) -> Result<ReadResult> {
        let rel = paths::note_path(path)?;
        let abs = self.file_target(token, &rel, Access::Read)?;
        if !abs.is_file() {
            return Err(ShelfError::not_found(format!("no note '{rel}'")));
        }
        let bytes = read_capped(&abs, &rel)?;
        let checksum = sha256_hex(&bytes);
        let content = String::from_utf8(bytes)
            .map_err(|_| ShelfError::bad_request(format!("note '{rel}' is not valid UTF-8")))?;
        let (frontmatter, body) = note::split_frontmatter(&content);
        let body = body.to_string();
        let links = self.resolve_links(token, &content)?;
        Ok(ReadResult { path: rel, content, checksum, frontmatter, body, links })
    }

    /// Readable notes, parsed for link resolution (maps built once per call). Notes that are
    /// not UTF-8 or are over the size cap cannot be linked. Parsed data is cached per file
    /// and revalidated by (mtime, ctime, size, inode), so only changed files are re-read.
    pub fn visible_index(&self, token: &Token) -> Result<LinkIndex> {
        let mut files = Vec::new();
        self.walk(token, "", &self.root, &mut files)?;
        let mut out = Vec::new();
        for (rel, abs) in files {
            let Ok(meta) = fs::metadata(&abs) else { continue };
            let key = file_key(&meta);
            let hit = self
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&abs)
                .filter(|c| c.key == key)
                .cloned();
            let cached = match hit {
                Some(c) => c,
                None => {
                    let parsed = if meta.len() as usize > MAX_NOTE_BYTES {
                        None
                    } else {
                        fs::read(&abs).ok().and_then(|b| String::from_utf8(b).ok()).map(|content| {
                            let title = note::split_frontmatter(&content)
                                .0
                                .get("title")
                                .map(|t| t.trim().to_lowercase());
                            (title, Arc::new(note::wikilinks(&content)))
                        })
                    };
                    let c = Cached { key, parsed };
                    let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                    if cache.len() >= CACHE_LIMIT {
                        cache.clear();
                    }
                    cache.insert(abs.clone(), c.clone());
                    c
                }
            };
            if let Some((title, links)) = cached.parsed {
                out.push(IndexEntry { rel, title, links });
            }
        }
        Ok(LinkIndex::new(out))
    }

    fn resolve_links(&self, token: &Token, content: &str) -> Result<Vec<LinkInfo>> {
        let links = note::wikilinks(content);
        if links.is_empty() {
            return Ok(vec![]);
        }
        let index = self.visible_index(token)?;
        Ok(links
            .into_iter()
            .map(|l| {
                let cands = index.resolve(&l.target);
                let (status, path, candidates) = match cands.len() {
                    0 => ("unresolved", None, vec![]),
                    1 => ("resolved", Some(cands[0].clone()), vec![]),
                    _ => ("ambiguous", None, cands),
                };
                LinkInfo {
                    target: l.target,
                    alias: l.alias,
                    heading: l.heading,
                    status,
                    path,
                    candidates,
                }
            })
            .collect())
    }

    /// Readable notes that link to `path` (by any wikilink that resolves to it). For a
    /// symlinked note the links to its real target are reported.
    pub fn backlinks(&self, token: &Token, path: &str) -> Result<BacklinksResult> {
        let rel = paths::note_path(path)?;
        let abs = self.file_target(token, &rel, Access::Read)?;
        if !abs.is_file() {
            return Err(ShelfError::not_found(format!("no note '{rel}'")));
        }
        let bytes = read_capped(&abs, &rel)?;
        if std::str::from_utf8(&bytes).is_err() {
            return Err(ShelfError::bad_request(format!("note '{rel}' is not valid UTF-8")));
        }
        let (_, canon) = self.locate(&rel)?;
        let index = self.visible_index(token)?;
        let mut backlinks = Vec::new();
        for entry in &index.entries {
            if entry.rel == canon {
                continue;
            }
            for link in entry.links.iter() {
                let cands = index.resolve(&link.target);
                if cands.iter().any(|c| *c == canon) {
                    backlinks.push(Backlink {
                        path: entry.rel.clone(),
                        target: link.target.clone(),
                        ambiguous: cands.len() > 1,
                    });
                    break; // one row per source note
                }
            }
        }
        Ok(BacklinksResult { path: rel, backlinks })
    }

    /// Collect readable, non-symlink `.md` files under `abs_dir` (pruned to visible folders).
    fn walk(
        &self,
        token: &Token,
        rel_dir: &str,
        abs_dir: &Path,
        out: &mut Vec<(String, PathBuf)>,
    ) -> Result<()> {
        let mut ents: Vec<fs::DirEntry> = fs::read_dir(abs_dir)?.collect::<std::io::Result<_>>()?;
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let Ok(name) = ent.file_name().into_string() else { continue };
            if name.starts_with('.') {
                continue;
            }
            let ft = ent.file_type()?;
            let rel = paths::join(rel_dir, &name);
            if ft.is_dir() {
                if visible_dir(token, &rel) {
                    self.walk(token, &rel, &ent.path(), out)?;
                }
            } else if ft.is_file() && name.ends_with(".md") && access_for(&token.grants, &rel).is_some()
            {
                out.push((rel, ent.path()));
            }
        }
        Ok(())
    }

    pub fn search(&self, token: &Token, query: &str, folder: Option<&str>) -> Result<SearchResult> {
        let q = query.trim();
        if q.is_empty() {
            return Err(ShelfError::bad_request("query is required"));
        }
        let folder = paths::normalize(folder.unwrap_or(""))?;
        let base = self.dir_target(token, &folder)?;
        if !base.is_dir() {
            return Err(ShelfError::not_found(format!("no folder '{folder}'")));
        }
        let mut files = Vec::new();
        self.walk(token, &folder, &base, &mut files)?;

        let needle = q.to_lowercase();
        let mut hits = Vec::new();
        let mut truncated = false;
        'files: for (rel, abs) in files {
            let Ok(bytes) = read_capped(&abs, &rel) else { continue };
            // Non-UTF-8 and oversized notes are skipped by search (read reports them).
            let Ok(text) = String::from_utf8(bytes) else { continue };
            for (i, line) in text.lines().enumerate() {
                if line.to_lowercase().contains(&needle) {
                    if hits.len() == MAX_HITS {
                        truncated = true;
                        break 'files;
                    }
                    hits.push(Hit {
                        path: rel.clone(),
                        line: i + 1,
                        text: line.chars().take(MAX_SNIPPET_CHARS).collect(),
                    });
                }
            }
        }
        Ok(SearchResult { query: q.to_string(), hits, truncated })
    }

    pub fn write(
        &self,
        token: &Token,
        path: &str,
        content: &str,
        append: bool,
        expected: Option<&str>,
    ) -> Result<WriteResult> {
        let rel = paths::note_path(path)?;
        if content.len() > MAX_NOTE_BYTES {
            return Err(too_large(&rel));
        }
        let _guard = self.lock();
        let abs = self.file_target(token, &rel, Access::ReadWrite)?;
        if abs.is_dir() {
            return Err(ShelfError::bad_request(format!("'{rel}' is a folder")));
        }
        let exists = abs.is_file();
        // The old content is only needed to append or to check a checksum.
        let existing = if exists && (append || expected.is_some()) {
            Some(read_capped(&abs, &rel)?)
        } else {
            None
        };
        if let Some(exp) = expected {
            match &existing {
                Some(b) if sha256_hex(b) == exp => {}
                Some(b) => {
                    return Err(ShelfError::conflict(format!(
                        "checksum mismatch for '{rel}': current is {}",
                        sha256_hex(b)
                    )))
                }
                None => {
                    return Err(ShelfError::conflict(format!(
                        "expected a checksum for '{rel}', but the note does not exist"
                    )))
                }
            }
        }
        let created = !exists;
        let mut bytes = if append { existing.unwrap_or_default() } else { Vec::new() };
        bytes.extend_from_slice(content.as_bytes());
        if bytes.len() > MAX_NOTE_BYTES {
            return Err(too_large(&rel));
        }
        write_atomic(&abs, &bytes)?;
        Ok(WriteResult { path: rel, checksum: sha256_hex(&bytes), created, appended: append })
    }

    pub fn edit(
        &self,
        token: &Token,
        path: &str,
        old: &str,
        new: &str,
        expected: Option<&str>,
    ) -> Result<EditResult> {
        let rel = paths::note_path(path)?;
        let _guard = self.lock();
        let abs = self.file_target(token, &rel, Access::ReadWrite)?;
        if !abs.is_file() {
            return Err(ShelfError::not_found(format!("no note '{rel}'")));
        }
        let bytes = read_capped(&abs, &rel)?;
        if let Some(exp) = expected {
            let current = sha256_hex(&bytes);
            if current != exp {
                return Err(ShelfError::conflict(format!(
                    "checksum mismatch for '{rel}': current is {current}"
                )));
            }
        }
        if old.is_empty() {
            return Err(ShelfError::bad_request("old must not be empty"));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| ShelfError::bad_request(format!("note '{rel}' is not valid UTF-8")))?;
        let count = text.matches(old).count();
        if count == 0 {
            return Err(ShelfError::bad_request("old text not found in note"));
        }
        if count > 1 {
            return Err(ShelfError::bad_request(format!(
                "old text matches {count} places; include more surrounding context"
            )));
        }
        let updated = text.replacen(old, new, 1);
        if updated.len() > MAX_NOTE_BYTES {
            return Err(too_large(&rel));
        }
        write_atomic(&abs, updated.as_bytes())?;
        Ok(EditResult {
            path: rel,
            checksum: sha256_hex(updated.as_bytes()),
            replacements: 1,
        })
    }

    /// Soft delete: the note moves to `.trash/`. Needs a readwrite grant on the note.
    pub fn delete(&self, token: &Token, path: &str) -> Result<DeleteResult> {
        let rel = paths::note_path(path)?;
        let _guard = self.lock();
        let abs = self.file_target(token, &rel, Access::ReadWrite)?;
        if !abs.is_file() {
            return Err(ShelfError::not_found(format!("no note '{rel}'")));
        }
        // A symlinked note: trash the link itself, not its (granted) target.
        let victim = if self.is_symlink(&rel) { self.root.join(&rel) } else { abs };
        self.move_to_trash(&victim)?;
        Ok(DeleteResult { path: rel, deleted: true })
    }

    /// Move (rename) a note. Needs readwrite on source and destination. Content is kept as-is.
    /// An existing destination is refused unless `overwrite`; the old destination goes to trash.
    pub fn move_note(&self, token: &Token, from: &str, to: &str, overwrite: bool) -> Result<MoveResult> {
        let from_rel = paths::note_path(from)?;
        let to_rel = paths::note_path(to)?;
        if from_rel == to_rel {
            return Err(ShelfError::bad_request("source and destination are the same note"));
        }
        let _guard = self.lock();
        let src = self.file_target(token, &from_rel, Access::ReadWrite)?;
        if !src.is_file() {
            return Err(ShelfError::not_found(format!("no note '{from_rel}'")));
        }
        if self.is_symlink(&from_rel) {
            return Err(ShelfError::bad_request("cannot move a symlink"));
        }
        let dst = self.file_target(token, &to_rel, Access::ReadWrite)?;
        if dst.is_dir() {
            return Err(ShelfError::bad_request(format!("destination '{to_rel}' is a folder")));
        }
        if self.is_symlink(&to_rel) {
            return Err(ShelfError::bad_request("destination is a symlink"));
        }
        let overwritten = dst.is_file();
        if overwritten {
            if !overwrite {
                return Err(ShelfError::conflict(format!(
                    "destination '{to_rel}' exists; pass overwrite=true to replace it (the old note goes to trash)"
                )));
            }
            self.move_to_trash(&dst)?;
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&src, &dst)?;
        Ok(MoveResult { from: from_rel, to: to_rel, overwritten })
    }
}
