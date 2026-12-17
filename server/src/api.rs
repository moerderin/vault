//! Operation layer shared by the HTTP API (`/api/<op>`) and the MCP facade (`/mcp`).
//! Grant checks live in `store`; this module only parses arguments and routes.

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::{
    audit,
    config::{AuditReads, Token},
    error::{Result, VaultError},
    peer, share,
    store::Store,
};

/// Forgiving argument set. `path` also accepts `identifier`; a few aliases are accepted.
/// `project` is accepted and ignored (single default project in v1).
#[allow(dead_code)]
#[derive(Deserialize, Default)]
pub struct Args {
    #[serde(alias = "identifier")]
    pub path: Option<String>,
    pub project: Option<String>,
    pub folder: Option<String>,
    #[serde(alias = "query")]
    pub q: Option<String>,
    #[serde(alias = "text")]
    pub content: Option<String>,
    pub append: Option<bool>,
    #[serde(alias = "checksum")]
    pub expected_checksum: Option<String>,
    #[serde(alias = "old_str")]
    pub old: Option<String>,
    #[serde(alias = "new_str")]
    pub new: Option<String>,
    /// Destination for `move`.
    #[serde(alias = "destination", alias = "target")]
    pub to: Option<String>,
    pub overwrite: Option<bool>,
    /// Share links: lifetime in days (1 or more, default 14).
    pub expires_in_days: Option<u64>,
    /// Share links: `true` creates a link that never expires (do not combine with `expires_in_days`).
    pub never: Option<bool>,
    /// Share links: id of the link to revoke.
    pub id: Option<String>,
    /// `share` only: create (default), revoke or list.
    pub action: Option<String>,
    /// `search` with peers (PROTOCOL 10): page size (default 20, max 100).
    pub limit: Option<usize>,
    /// `search` with peers: the opaque `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// `find`: `note`, `folder` or `all`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// `find`: path pattern (`*`, `**`, `?`).
    pub glob: Option<String>,
    /// `find`: path starts with this text.
    pub prefix: Option<String>,
    /// `find`: frontmatter filters, `{"key": "value"}` or `["key=value"]`.
    pub fm: Option<Value>,
    /// `find`: include each note's frontmatter.
    pub with_frontmatter: Option<bool>,
}

/// Parse an HTTP body. An empty body means no arguments.
pub fn parse_body(body: &[u8]) -> Result<Args> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Args::default());
    }
    serde_json::from_slice(body).map_err(|e| VaultError::bad_request(format!("invalid JSON body: {e}")))
}

/// Parse MCP tool arguments. Missing or null arguments mean none.
pub fn parse_value(v: Value) -> Result<Args> {
    if v.is_null() {
        return Ok(Args::default());
    }
    serde_json::from_value(v).map_err(|e| VaultError::bad_request(format!("invalid arguments: {e}")))
}

fn need_path(a: &Args) -> Result<&str> {
    a.path
        .as_deref()
        .ok_or_else(|| VaultError::bad_request("path (or identifier) is required"))
}

/// Run one operation for an authenticated token. Operation names match tool names.
pub fn dispatch(store: &Store, token: &Token, op: &str, a: &Args) -> Result<Value> {
    if matches!(op, "share" | "share_create" | "share_revoke" | "share_list") {
        return share_op(store, token, op, a);
    }
    // Federation hook (F10b): `search` fans out to the active peers (local first), or goes to one
    // peer when the folder is a mount path. `None`: no peer is involved, search stays local.
    if op == "search" {
        if let Some(v) = peer::fanout::search(store, token, a)? {
            return Ok(v);
        }
    }
    // Federation hook: a path or folder under a peer mount is served by the peer layer. A
    // `move` whose destination is a mount counts too (it is refused as cross-server there).
    let mounted = a.path.as_deref().or(a.folder.as_deref()).and_then(peer::mounts::resolve).or_else(|| {
        if op == "move" {
            a.to.as_deref().and_then(peer::mounts::resolve)
        } else {
            None
        }
    });
    if let Some(mount) = mounted {
        return peer::mounts::handle(store, token, op, a, &mount);
    }
    let out = match op {
        "whoami" => serde_json::to_value(store.whoami(token)),
        "list" => {
            let mut v = serde_json::to_value(store.list(token, a.folder.as_deref().unwrap_or(""))?)
                .map_err(|e| VaultError::internal(format!("serialize: {e}")))?;
            // The root listing also shows the caller's mounts with their status.
            peer::mounts::decorate_root_list(store, token, a, &mut v);
            Ok(v)
        }
        "find" => Ok(store.find(
            token,
            &crate::find::FindQuery {
                folder: a.folder.clone().unwrap_or_default(),
                kind: a.kind.clone(),
                prefix: a.prefix.clone(),
                glob: a.glob.clone(),
                fm: crate::find::parse_fm(a.fm.as_ref())?,
                limit: a.limit,
                cursor: a.cursor.clone(),
                with_frontmatter: a.with_frontmatter.unwrap_or(false),
            },
        )?),
        "read" => {
            let mut v = serde_json::to_value(store.read(token, need_path(a)?)?)
                .map_err(|e| VaultError::internal(format!("serialize: {e}")))?;
            // `[[alias:note]]` links are resolved now, never stored (PROTOCOL 14).
            peer::links::decorate_read(store, token, a, &mut v);
            Ok(v)
        }
        "search" => {
            let q = a
                .q
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("q (query) is required"))?;
            serde_json::to_value(store.search(token, q, a.folder.as_deref())?)
        }
        "write" => {
            let content = a
                .content
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("content is required"))?;
            serde_json::to_value(store.write(
                token,
                need_path(a)?,
                content,
                a.append.unwrap_or(false),
                a.expected_checksum.as_deref(),
            )?)
        }
        "edit" => {
            let old = a
                .old
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("old is required"))?;
            let new = a.new.as_deref().unwrap_or("");
            serde_json::to_value(store.edit(
                token,
                need_path(a)?,
                old,
                new,
                a.expected_checksum.as_deref(),
            )?)
        }
        "delete" => serde_json::to_value(store.delete(token, need_path(a)?)?),
        "backlinks" => serde_json::to_value(store.backlinks(token, need_path(a)?)?),
        "move" => {
            let to = a
                .to
                .as_deref()
                .ok_or_else(|| VaultError::bad_request("to (destination) is required"))?;
            serde_json::to_value(store.move_note(
                token,
                need_path(a)?,
                to,
                a.overwrite.unwrap_or(false),
            )?)
        }
        other => return Err(VaultError::bad_request(format!("unknown operation '{other}'"))),
    };
    out.map_err(|e| VaultError::internal(format!("serialize: {e}")))
}

fn share_op(store: &Store, token: &Token, op: &str, a: &Args) -> Result<Value> {
    let action = match op {
        "share_create" => "create",
        "share_revoke" => "revoke",
        "share_list" => "list",
        _ => a.action.as_deref().unwrap_or("create"),
    };
    match action {
        "create" => {
            let path = need_path(a)?;
            // F13: a link on a mounted path is made by the owner, which returns its own URL.
            if peer::mounts::resolve(path).is_some() {
                return peer::viewer::share_create_on_mount(store, token, a);
            }
            share::create(store, token, path, a.expires_in_days, a.never.unwrap_or(false))
        }
        "revoke" => {
            let id = a.id.as_deref().ok_or_else(|| VaultError::bad_request("id is required"))?;
            // F13: `{id, path: "@alias/..."}` revokes a link that lives on the owner.
            if a.path.as_deref().and_then(peer::mounts::resolve).is_some() {
                return peer::viewer::share_revoke_on_mount(store, token, a);
            }
            share::revoke(store, token, id)
        }
        "list" => share::list(store, token),
        other => Err(VaultError::bad_request(format!("unknown share action '{other}'"))),
    }
}

/// Tool names exposed over MCP. Each is also a valid `/api/<op>` name.
pub const OPS: [&str; 13] = [
    "list",
    "find",
    "read",
    "search",
    "write",
    "edit",
    "delete",
    "move",
    "backlinks",
    "whoami",
    "share_create",
    "share_revoke",
    "share_list",
];

/// Operations that change data or links, plus every share operation. They go to the audit log,
/// with their result (also on failure).
pub fn is_audited(op: &str) -> bool {
    matches!(
        op,
        "write" | "edit" | "delete" | "move" | "share" | "share_create" | "share_revoke"
    )
}

/// Record one operation in the audit log if it is audited. `via` is `token:<label>`. Reads
/// are logged according to `reads` (`audit_reads` in the config): not at all, aggregated per
/// token and address and minute, or one line each.
#[allow(clippy::too_many_arguments)]
pub fn audit(
    data_dir: &Path,
    token: &Token,
    via: &str,
    op: &str,
    a: &Args,
    result: &Result<Value>,
    ip: &str,
    reads: AuditReads,
) {
    let read_op = audit::READ_ACTIONS.contains(&op);
    if !is_audited(op) && !(read_op && reads != AuditReads::Off) {
        return;
    }
    let code = match result {
        Ok(_) => "ok",
        Err(e) => e.code(),
    };
    // Private homes: a path inside any user's home is logged as `<user>/(private)`.
    let red = |p: &String| token.private.redact(p);
    let path = match (&a.path, &a.to) {
        (Some(from), Some(to)) if op == "move" => format!("{} -> {}", red(from), red(to)),
        (Some(p), _) if a.never == Some(true) && matches!(op, "share" | "share_create") => {
            format!("{} [never expires]", red(p))
        }
        (Some(p), _) => red(p),
        _ => a.id.as_ref().map(red).unwrap_or_default(),
    };
    let ev = audit::Event { action: op, actor: &token.user, via, path: Some(&path), result: code, ip };
    if read_op && reads == AuditReads::All {
        audit::record_full(data_dir, &ev);
    } else {
        audit::record(data_dir, &ev);
    }
}
