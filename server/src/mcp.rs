//! MCP facade over streamable HTTP, JSON responses only (no SSE).
//! Methods: initialize, notifications/*, ping, tools/list, tools/call.
//! Tool calls go through the same `api::dispatch` as `/api/<op>`, so grants are enforced once.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::{
    api,
    config::Token,
    error::{Result, ShelfError},
    http::AppState,
    store::Store,
};

const SUPPORTED_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_VERSION: &str = "2025-03-26";
/// Most messages in one JSON-RPC batch (SR6 #6).
pub const MAX_BATCH: usize = 20;
/// Time one POST may spend running tools; messages after it are answered with an error.
pub const BATCH_BUDGET: Duration = Duration::from_secs(20);

/// Handle one POST body, authenticating `bearer` first. `Ok(None)` means only notifications
/// were sent: reply 202, no body.
pub fn handle(state: &AppState, bearer: &str, body: &[u8], ip: &str) -> Result<Option<Value>> {
    let cfg = state.config();
    let Some(token) = cfg.authenticate(bearer) else {
        crate::http::auth_failed(state, ip);
        return Err(ShelfError::unauthorized("invalid bearer token"));
    };
    handle_authed(state, &token, body, ip, BATCH_BUDGET)
}

/// Handle one POST body for an already authenticated token (the HTTP layer checks the token
/// before it reads the body). `budget` bounds the time spent on tool calls.
pub fn handle_authed(state: &AppState, token: &Token, body: &[u8], ip: &str, budget: Duration) -> Result<Option<Value>> {
    let reads = state.config().audit_reads;
    let ctx = Ctx { store: &state.store, token, ip, gate: &state.token_gate, reads, deadline: Instant::now() + budget };
    let msg: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return Ok(Some(rpc_error(Value::Null, -32700, &format!("parse error: {e}")))),
    };
    match msg {
        Value::Array(items) => {
            if items.is_empty() {
                return Ok(Some(rpc_error(Value::Null, -32600, "empty batch")));
            }
            if items.len() > MAX_BATCH {
                return Ok(Some(rpc_error(
                    Value::Null,
                    -32600,
                    &format!("batch too large: {} messages, at most {MAX_BATCH} are accepted", items.len()),
                )));
            }
            let replies: Vec<Value> = items.iter().filter_map(|m| process(&ctx, m)).collect();
            Ok(if replies.is_empty() { None } else { Some(Value::Array(replies)) })
        }
        other => Ok(process(&ctx, &other)),
    }
}

/// Per-request context for JSON-RPC processing.
struct Ctx<'a> {
    store: &'a Store,
    token: &'a Token,
    ip: &'a str,
    gate: &'a crate::peer::limits::IpGate,
    reads: crate::config::AuditReads,
    deadline: Instant,
}

/// One JSON-RPC message. `None` when no reply is due (notifications).
fn process(ctx: &Ctx<'_>, msg: &Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(rpc_error(Value::Null, -32600, "request must be a JSON object"));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(id.unwrap_or(Value::Null), -32600, "missing method"));
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    let result: std::result::Result<Value, (i64, String)> = match method {
        "initialize" => Ok(initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_defs() })),
        "tools/call" => tools_call(ctx, &params),
        m if m.starts_with("notifications/") => {
            if id.is_none() {
                return None;
            }
            Err((-32600, "notifications must not carry an id".to_string()))
        }
        other => Err((-32601, format!("method not found: {other}"))),
    };
    // A message without an id is a notification: it gets no reply.
    let id = id?;
    Some(match result {
        Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
        Err((code, message)) => rpc_error(id, code, &message),
    })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_VERSION);
    let version = if SUPPORTED_VERSIONS.contains(&requested) { requested } else { DEFAULT_VERSION };
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "shelf", "version": env!("CARGO_PKG_VERSION") }
    })
}

/// Protocol-level errors (unknown tool, bad params) are JSON-RPC errors. Operation errors
/// (forbidden, not_found, conflict, ...) are tool results with `isError: true`.
fn tools_call(ctx: &Ctx<'_>, params: &Value) -> std::result::Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "tools/call needs a tool name".to_string()))?;
    if !api::OPS.contains(&name) {
        return Err((-32602, format!("unknown tool '{name}'")));
    }
    if Instant::now() >= ctx.deadline {
        return Err((-32000, "time budget for this request is used up; send the remaining calls in a new request".to_string()));
    }
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let outcome = match ctx.gate.admit(&format!("{}/{}", ctx.token.user, ctx.token.label)) {
        Err(e) => Err(e),
        Ok(()) => match api::parse_value(args) {
            Ok(a) => {
                let r = api::dispatch(ctx.store, ctx.token, name, &a);
                let via = format!("token:{}", ctx.token.label);
                api::audit(ctx.store.data_dir(), ctx.token, &via, name, &a, &r, ctx.ip, ctx.reads);
                r
            }
            Err(e) => Err(e),
        },
    };
    Ok(match outcome {
        Ok(v) => json!({
            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default() }],
            "isError": false
        }),
        Err(e) => json!({
            "content": [{ "type": "text", "text": e.to_json().to_string() }],
            "isError": true
        }),
    })
}

fn prop(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    let mut props = properties;
    props["project"] = json!({ "type": "string", "description": "Accepted and ignored (single project in v1)." });
    json!({
        "name": name,
        "description": description,
        "inputSchema": { "type": "object", "properties": props, "required": required }
    })
}

pub fn tool_defs() -> Value {
    let path = "Note path relative to the notes root, e.g. projects/plan.md. '.md' is added if missing. 'identifier' is accepted as an alias.";
    json!([
        tool(
            "list",
            "List notes and subfolders in a folder you can read. Only folders covered by your grants appear. Omit folder for the root.",
            json!({ "folder": prop("Folder path, e.g. projects/2026. Optional.") }),
            &[]
        ),
        tool(
            "find",
            "Recursive listing of notes and folders you can read, by name pattern and frontmatter (the whole tree below folder, not just one level). Combine any of: type (note, folder or all), prefix (path starts with it), glob (* any characters except /, ** any characters including /, ? one character; a glob without / matches the name at any depth, e.g. *.md or 2026-*), fm (frontmatter filters: an object {\"status\": \"open\"} or a list [\"status=open\"]; a [a, b] list value matches when one item equals; {\"key\": null} only needs the key; folders have no frontmatter so fm leaves them out). Results are sorted by path; pass next_cursor as cursor for the next page. Only grant-covered notes appear.",
            json!({
                "folder": prop("Folder to search in (default: the root)."),
                "type": { "type": "string", "enum": ["note", "folder", "all"], "description": "What to return. Default all." },
                "prefix": prop("Paths (with .md, from the root) starting with this text, e.g. projects/2026-."),
                "glob": prop("Path pattern, e.g. projects/**/*.md or *-plan.md."),
                "fm": { "type": "object", "description": "Frontmatter filters, e.g. {\"status\": \"open\", \"type\": \"todo\"}. Values compare exactly; null means the key only has to exist." },
                "with_frontmatter": { "type": "boolean", "description": "Include each note's frontmatter (always on when fm is given)." },
                "limit": { "type": "integer", "description": "Page size, 1 to 500. Default 100." },
                "cursor": prop("next_cursor of the previous page.")
            }),
            &[]
        ),
        tool(
            "read",
            "Read one note. Returns content, checksum (sha256 hex: pass it as expected_checksum to edit or write), frontmatter (best-effort key/values), body (content without the frontmatter block) and links. Each link is resolved among notes you can read: status resolved, ambiguous (candidates listed) or unresolved (missing or not visible to you).",
            json!({ "path": prop(path) }),
            &["path"]
        ),
        tool(
            "search",
            "Keyword search over the lines of notes you can read (case-insensitive substring; not a natural-language question, so use one to three distinctive words). The whole query is first matched as one phrase on a line; if a multi-word query finds nothing, it falls back to lines with any of the words (match_mode says which: phrase, all_words, any_word). Empty hits come with a hint. Optional folder narrows it. At most 200 hits; truncated=true when there are more. Notes over the size limit (or not UTF-8) are not searched: they are counted in skipped_count and the first 20 are listed in skipped (path, reason). Only grant-covered notes are searched.",
            json!({ "q": prop("Text to find."), "folder": prop("Optional folder to search in.") }),
            &["q"]
        ),
        tool(
            "write",
            "Write a whole note. Without append, content REPLACES the note (no merge). With append=true, content is added to the end and the note is created if it is missing. Pass expected_checksum (from read) to refuse the write if the note changed (conflict). Needs a readwrite grant; read-only tokens get forbidden. Content is stored exactly as given.",
            json!({
                "path": prop(path),
                "content": prop("Text to write or append."),
                "append": { "type": "boolean", "description": "Append instead of replacing; creates the note if missing." },
                "expected_checksum": prop("sha256 hex from a read of this note. Optional, but recommended.")
            }),
            &["path", "content"]
        ),
        tool(
            "edit",
            "Replace exactly one occurrence of old with new in an existing note. old must match exactly once (otherwise bad_request asks for more context). Needs expected_checksum from a read of the same note; a stale checksum returns conflict. Does not create notes.",
            json!({
                "path": prop(path),
                "old": prop("Exact text to replace; must occur once."),
                "new": prop("Replacement text (may be empty to delete)."),
                "expected_checksum": prop("sha256 hex from a read of this note. Required in practice: read first.")
            }),
            &["path", "old"]
        ),
        tool(
            "delete",
            "Move a note to the trash. It disappears from list, search and read for everyone and cannot be reached by path. Needs a readwrite grant.",
            json!({ "path": prop(path) }),
            &["path"]
        ),
        tool(
            "move",
            "Move a note from path to to (rename or relocate). Needs readwrite on both the source and the destination folder. Refuses to overwrite an existing destination unless overwrite=true (the old destination note then goes to trash). Content is kept exactly; links in other notes are not rewritten.",
            json!({
                "path": prop(path),
                "to": prop("Destination note path, same format as path."),
                "overwrite": { "type": "boolean", "description": "Replace an existing destination (old one goes to trash)." }
            }),
            &["path", "to"]
        ),
        tool(
            "backlinks",
            "List notes you can read that link to this note with [[wikilinks]] (by filename, path or frontmatter title). Only readable notes are scanned, so links from notes you cannot read are not shown. ambiguous=true means the link name also matches other notes.",
            json!({ "path": prop(path) }),
            &["path"]
        ),
        tool(
            "whoami",
            "Show the user, token label and grants of the token used for this call.",
            json!({}),
            &[]
        ),
        tool(
            "share_create",
            "Create a read-only share link for one note (path ending in .md) or one folder you fully cover. Returns a relative url (/view/<path>?share=...) once; the secret is not shown again. Lifetime: expires_in_days (1 or more, default 14) or never=true for no expiry; revoke with share_revoke at any time. Needs a readwrite grant; read-only tokens are refused.",
            json!({
                "path": prop("Note path (.md) or folder path to share."),
                "expires_in_days": { "type": "integer", "description": "1 or more days (no maximum). Default 14 when you say nothing." },
                "never": { "type": "boolean", "description": "true makes a link with NO expiry (it stays valid until revoked). Do not combine with expires_in_days." }
            }),
            &["path"]
        ),
        tool(
            "share_revoke",
            "Revoke one of your share links by id. Takes effect on the next use.",
            json!({ "id": prop("Share id, shl_...") }),
            &["id"]
        ),
        tool(
            "share_list",
            "List your share links (id, target, state active|expired|revoked, expiry). Secrets are never listed.",
            json!({}),
            &[]
        ),
    ])
}
