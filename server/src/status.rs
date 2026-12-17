//! Note-format check for configured folders (the inbox by default). Schema-driven (Q4): the
//! rules come from `[[inbox_schema]]` entries in `vault.toml`; nothing about field names or
//! values is hardcoded here except the built-in default used when the config has no entries.
//!
//! Behaviour for a write to `path`:
//! - The schema with the longest `folder` prefix covering `path` applies. No schema, a path that
//!   is not a `.md` note, content that is not a note with frontmatter rules, or `enforce = false`:
//!   the write is untouched (`Ok(None)`).
//! - `stamp_author` field: missing is added with the authenticated author; present with another
//!   value is rejected (the sender cannot forge it).
//! - Every other field: present values are validated by `kind` (`text`, `date`, `bool`,
//!   `choice`); missing ones are filled from `default` or, if `required`, rejected.
//! - Errors are `bad_request` with `details.reason` (and `details.field`); choice errors list
//!   the valid options.
//! Only missing fields are appended to the frontmatter block (or a block is created); existing
//! lines are never rewritten.

use serde_json::json;

use crate::{
    config::{Config, FieldKind, InboxSchema, SchemaField},
    error::{Result, VaultError},
    note, paths, util,
};
use std::path::Path;

/// The built-in default, matching the vault's existing convention: notes under `inbox/` carry
/// `from` (stamped by the server), `date` (today if missing), `type` (`status|question|todo|fyi`,
/// default `fyi`) and `urgent` (default false).
pub fn default_schema() -> InboxSchema {
    InboxSchema {
        folder: "inbox".to_string(),
        enforce: true,
        stamp_author: Some("from".to_string()),
        fields: vec![
            SchemaField { name: "date".into(), kind: FieldKind::Date, required: false, values: vec![], default: Some("today".into()) },
            SchemaField {
                name: "type".into(),
                kind: FieldKind::Choice,
                required: false,
                values: ["status", "question", "todo", "fyi"].map(String::from).to_vec(),
                default: Some("fyi".into()),
            },
            SchemaField { name: "urgent".into(), kind: FieldKind::Bool, required: false, values: vec![], default: Some("false".into()) },
        ],
    }
}

/// Validate one value against a field's kind.
pub fn check_value(f: &SchemaField, v: &str) -> std::result::Result<(), String> {
    match f.kind {
        FieldKind::Text => Ok(()),
        FieldKind::Bool => match v {
            "true" | "false" => Ok(()),
            _ => Err(format!("'{v}' is not a boolean; valid options: true, false")),
        },
        FieldKind::Choice => {
            if f.values.iter().any(|x| x == v) {
                Ok(())
            } else {
                Err(format!("'{v}' is not allowed; valid options: {}", f.values.join(", ")))
            }
        }
        FieldKind::Date => {
            let b = v.as_bytes();
            let ok = b.len() >= 10
                && b[..10].iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
                && (b.len() == 10 || b[10] == b'T' || b[10] == b' ')
                && (1..=12).contains(&v[5..7].parse::<u32>().unwrap_or(0))
                && (1..=31).contains(&v[8..10].parse::<u32>().unwrap_or(0));
            if ok {
                Ok(())
            } else {
                Err(format!("'{v}' is not an ISO date (YYYY-MM-DD)"))
            }
        }
    }
}

/// Validate a configured default (a date default may also be the word `today`).
pub fn check_default(f: &SchemaField, v: &str) -> std::result::Result<(), String> {
    if f.kind == FieldKind::Date && v == "today" {
        return Ok(());
    }
    check_value(f, v)
}

/// The schema that applies to `path` (longest folder prefix). `schemas` empty means the built-in
/// default.
fn pick(schemas: &[InboxSchema], path: &str) -> Option<InboxSchema> {
    if schemas.is_empty() {
        let d = default_schema();
        return paths::covers(&d.folder, path).then_some(d);
    }
    schemas.iter().filter(|s| paths::covers(&s.folder, path)).max_by_key(|s| s.folder.len()).cloned()
}

fn invalid(folder: &str, field: &str, reason: String) -> VaultError {
    VaultError::bad_request(format!("note in '{folder}' is not valid: {reason}"))
        .with_details(json!({ "status": "invalid", "reason": reason, "field": field }))
}

/// Pure check with an injected `today` (YYYY-MM-DD). See the module docs.
pub fn check_with(schemas: &[InboxSchema], path: &str, content: &str, author: &str, today: &str) -> Result<Option<String>> {
    if !path.ends_with(".md") {
        return Ok(None);
    }
    let Some(schema) = pick(schemas, path) else { return Ok(None) };
    if !schema.enforce {
        return Ok(None);
    }
    let folder = schema.folder.as_str();
    // Frontmatter block: `---\n` ... `---\n`. Opened but never closed is malformed.
    let nl = if content.starts_with("---\r\n") { "\r\n" } else { "\n" };
    let opened = content.starts_with("---\n") || content.starts_with("---\r\n");
    let (fields, has_block) = if opened {
        let (f, body) = note::split_frontmatter(content);
        if body.len() == content.len() {
            return Err(invalid(folder, "", "the frontmatter block opened with --- is never closed".to_string()));
        }
        (f, true)
    } else {
        (Default::default(), false)
    };
    let mut adds: Vec<(String, String)> = Vec::new();
    if let Some(name) = &schema.stamp_author {
        match fields.get(name) {
            Some(v) if v == author => {}
            Some(v) => {
                return Err(invalid(folder, name, format!("'{name}' is '{v}' but the authenticated author is '{author}'; the server stamps it, leave it out")));
            }
            None => adds.push((name.clone(), author.to_string())),
        }
    }
    for f in &schema.fields {
        match fields.get(&f.name) {
            Some(v) => check_value(f, v).map_err(|e| invalid(folder, &f.name, format!("field '{}': {e}", f.name)))?,
            None => match &f.default {
                Some(d) => adds.push((f.name.clone(), if f.kind == FieldKind::Date && d == "today" { today.to_string() } else { d.clone() })),
                None if f.required => return Err(invalid(folder, &f.name, format!("field '{}' is required", f.name))),
                None => {}
            },
        }
    }
    if adds.is_empty() {
        return Ok(None);
    }
    let lines: String = adds.iter().map(|(k, v)| format!("{k}: {v}{nl}")).collect();
    if has_block {
        let head = if nl == "\r\n" { "---\r\n" } else { "---\n" };
        let rest = &content[head.len()..];
        // Insert before the closing `---` line.
        let mut offset = 0;
        for line in rest.split_inclusive('\n') {
            if line.trim_end_matches(['\r', '\n']) == "---" {
                let mut out = String::with_capacity(content.len() + lines.len());
                out.push_str(&content[..head.len() + offset]);
                if offset > 0 && !rest[..offset].ends_with('\n') {
                    out.push_str(nl);
                }
                out.push_str(&lines);
                out.push_str(&rest[offset..]);
                return Ok(Some(out));
            }
            offset += line.len();
        }
        unreachable!("closed block verified above");
    }
    Ok(Some(format!("---{nl}{lines}---{nl}{content}")))
}

/// Built-in default schema, today's date. Kept for callers without a data dir.
pub fn check_write(path: &str, content: &str, author: &str) -> Result<Option<String>> {
    check_with(&[], path, content, author, &today())
}

/// Called by the store before a note is written (`write`, `edit`): reads the schemas from
/// `<data_dir>/vault.toml` on every call (the config is already reloaded per request, so a
/// change applies at once). An unreadable config falls back to the built-in default; the rest
/// of the server denies access in that case anyway.
pub fn check_write_in(data_dir: &Path, path: &str, content: &str, author: &str) -> Result<Option<String>> {
    let cfg = Config::load(&data_dir.join("vault.toml")).unwrap_or_default();
    check_with(&cfg.inbox_schema, path, content, author, &today())
}

fn today() -> String {
    util::rfc3339(util::now_secs())[..10].to_string()
}
