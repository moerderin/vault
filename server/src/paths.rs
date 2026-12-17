//! Path normalization. Client paths are relative, '/'-separated, and never leave the
//! notes root. Symlink handling lives in `store.rs` (it needs the filesystem).

use crate::error::{Result, VaultError};

/// Normalize a relative path. "" means the root. Rejects NUL, backslashes, absolute
/// paths, `..`, and dot-prefixed names (hidden files and our temp files).
pub fn normalize(input: &str) -> Result<String> {
    if input.contains('\0') {
        return Err(VaultError::bad_request("path contains NUL"));
    }
    if input.contains('\\') {
        return Err(VaultError::bad_request("backslashes are not allowed in paths"));
    }
    if input.starts_with('/') {
        return Err(VaultError::bad_request("absolute paths are not allowed"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in input.split('/') {
        match seg {
            "" | "." => {}
            ".." => return Err(VaultError::bad_request("'..' is not allowed in paths")),
            s if s.starts_with('.') => {
                return Err(VaultError::bad_request("names starting with '.' are not allowed"))
            }
            s => parts.push(s),
        }
    }
    Ok(parts.join("/"))
}

/// Folder of a grant (CLI and peer grants). The whole notes tree may be written as `""`, `.` or
/// `/` (also `./`); everything else goes through `normalize`.
pub fn grant_folder(input: &str) -> Result<String> {
    let t = input.trim();
    if matches!(t, "" | "." | "/" | "./") {
        return Ok(String::new());
    }
    normalize(t)
}

/// How a grant folder is shown to people: the whole tree reads `/ (the whole tree)`.
pub fn show_folder(folder: &str) -> String {
    if folder.is_empty() { "/ (the whole tree)".to_string() } else { folder.to_string() }
}

/// Longest note file name (with `.md`) in bytes; leaves room for our temp and trash suffixes.
pub const MAX_BASENAME_BYTES: usize = 200;

/// Normalize a note path. A missing `.md` extension is added (forgiving args).
pub fn note_path(input: &str) -> Result<String> {
    let mut p = normalize(input)?;
    if p.is_empty() {
        return Err(VaultError::bad_request("a note path is required"));
    }
    if !p.ends_with(".md") {
        p.push_str(".md");
    }
    let base = p.rsplit('/').next().unwrap_or("");
    if base.len() > MAX_BASENAME_BYTES {
        return Err(VaultError::bad_request(format!(
            "note file names are limited to {MAX_BASENAME_BYTES} bytes"
        )));
    }
    Ok(p)
}

/// True when `path` is `prefix` itself or lies below it, on a component boundary.
/// An empty prefix covers everything.
pub fn covers(prefix: &str, path: &str) -> bool {
    prefix.is_empty()
        || path == prefix
        || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

/// True when one path covers the other (used for folders that are ancestors of a grant).
pub fn related(a: &str, b: &str) -> bool {
    covers(a, b) || covers(b, a)
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}
