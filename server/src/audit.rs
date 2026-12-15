//! Append-only audit log: one JSON object per line in `<data>/audit.log`.
//!
//! Fields: `ts` (RFC 3339 UTC), `action`, `actor` (user name, or "-" when unknown), `via`
//! (`token:<label>`, `session:<user>`, `share:<id>`, `login`, or `anonymous`), `path`,
//! `result` (`ok` or an error code), `ip`. Note bodies, passwords, hashes, tokens and session or
//! share secrets are never written. Writes are best effort: a failed append is reported on
//! stderr and the request still completes (ASSUMPTIONS.md, Phase 2).
//!
//! Hardening (X2a):
//! - Every attacker-controlled field is cut to a fixed length and stripped of control
//!   characters before it is logged, so one line is at most about 1 KiB.
//! - Repeated non-`ok` login, token-auth and share-use events from one source are aggregated: the first event of a kind per
//!   source per minute is written in full, later ones only count, and one summary line with
//!   `count` follows when the minute is over (on the next event or `flush`).
//! - Share-link views (`share.use` / `ok`) and token reads (`list`, `find`, `read`, `search`,
//!   `backlinks`, when `audit_reads = "aggregate"`) are aggregated the same way, keyed by the
//!   link or token as well, so a valid link or token cannot flood the log (SR6 #5).
//! - Security records (logins, auth failures, anything not `ok`, share and password changes)
//!   are also written to `security.log`, which has its own size budget and rotation, so noisy
//!   `ok` traffic in `audit.log` can never rotate them out.
//! - Size-based rotation: at 10 MiB `audit.log` becomes `audit.log.1`, older files shift up,
//!   and only 5 rotated files are kept. The log files are created with mode 0600.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde_json::json;

use crate::util::{clean_field, now_secs, rfc3339};

pub const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
pub const KEEP_FILES: usize = 5;
/// Length of the aggregation window for repeated failures.
pub const AGG_WINDOW_SECS: u64 = 60;
const AGG_CAP: usize = 10_000;
/// Operations that only read. Aggregated per token and address unless `audit_reads = "all"`.
pub const READ_ACTIONS: &[&str] = &["list", "find", "read", "search", "backlinks"];

/// True for events that must survive: they are copied to `security.log`.
pub fn is_security(action: &str, result: &str) -> bool {
    result != "ok" || matches!(action, "login" | "auth" | "share" | "share_create" | "share_revoke" | "password.change" | "token.create" | "token.revoke")
}

pub struct Event<'a> {
    pub action: &'a str,
    pub actor: &'a str,
    pub via: &'a str,
    pub path: Option<&'a str>,
    pub result: &'a str,
    pub ip: &'a str,
}

struct Agg {
    window_start: u64,
    /// Events after the first one, not written individually.
    suppressed: u64,
    actor: String,
    via: String,
}

/// Serializes appends and holds the aggregation windows, keyed by (data dir, action, result, ip).
struct State {
    windows: HashMap<Key, Agg>,
}

/// (data dir, action, result, ip, via)
type Key = (PathBuf, String, String, String, String);

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// Write one event with the default size limit and rotation.
pub fn record(data_dir: &Path, ev: &Event<'_>) {
    record_with(data_dir, ev, MAX_LOG_BYTES, KEEP_FILES);
}

/// Like `record`, with explicit rotation settings (tests use small ones).
pub fn record_with(data_dir: &Path, ev: &Event<'_>, max_bytes: u64, keep: usize) {
    record_inner(data_dir, ev, max_bytes, keep, true);
}

/// Write one event as its own line even if it is a read or a share view (`audit_reads = "all"`).
pub fn record_full(data_dir: &Path, ev: &Event<'_>) {
    record_inner(data_dir, ev, MAX_LOG_BYTES, KEEP_FILES, false);
}

fn record_inner(data_dir: &Path, ev: &Event<'_>, max_bytes: u64, keep: usize, aggregate_reads: bool) {
    let action = clean_field(ev.action, 32);
    let result = clean_field(ev.result, 32);
    let ip = clean_field(ev.ip, 64);
    let actor = clean_field(ev.actor, 64);
    let via = clean_field(ev.via, 64);
    let now = now_secs();
    let mut guard = STATE.lock().unwrap_or_else(|p| p.into_inner());
    let st = guard.get_or_insert_with(|| State { windows: HashMap::new() });
    let mut lines = flush_expired(st, data_dir, now);
    // Only events an anonymous caller can trigger are aggregated; failures of authenticated
    // operations stay one line each (still truncated and rotated).
    let noisy = (result != "ok" && matches!(action.as_str(), "login" | "auth" | "share.use"))
        || (aggregate_reads && (action == "share.use" || READ_ACTIONS.contains(&action.as_str())));
    let first = if !noisy {
        true
    } else {
        let key: Key = (data_dir.to_path_buf(), action.clone(), result.clone(), ip.clone(), via.clone());
        if st.windows.len() >= AGG_CAP && !st.windows.contains_key(&key) {
            // Full: emit and drop every window of this data dir, then start over.
            lines.extend(drain_dir(st, data_dir, now));
        }
        match st.windows.get_mut(&key) {
            Some(a) if now.saturating_sub(a.window_start) < AGG_WINDOW_SECS => {
                a.suppressed += 1;
                false
            }
            _ => {
                st.windows.insert(
                    key,
                    Agg { window_start: now, suppressed: 0, actor: actor.clone(), via: via.clone() },
                );
                true
            }
        }
    };
    if first {
        let path = ev.path.map(|p| clean_field(p, 256));
        lines.push(
            json!({
                "ts": rfc3339(now),
                "action": action,
                "actor": actor,
                "via": via,
                "path": path,
                "result": result,
                "ip": ip,
            })
            .to_string(),
        );
    }
    append(data_dir, &lines, max_bytes, keep);
}

/// Write the summary lines of every aggregation window that is over, for all data dirs.
/// Called on every `record`; tests and shutdown paths can call it directly.
pub fn flush(data_dir: &Path) {
    let now = now_secs();
    let mut guard = STATE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(st) = guard.as_mut() {
        let lines = drain_dir(st, data_dir, now.saturating_add(AGG_WINDOW_SECS));
        append(data_dir, &lines, MAX_LOG_BYTES, KEEP_FILES);
    }
}

fn summary(key: &Key, a: &Agg, now: u64) -> String {
    json!({
        "ts": rfc3339(now),
        "action": key.1,
        "actor": a.actor,
        "via": a.via,
        "path": null,
        "result": key.2,
        "ip": key.3,
        "count": a.suppressed,
        "note": format!("{} more in the minute from {}", a.suppressed, rfc3339(a.window_start)),
    })
    .to_string()
}

/// Summary lines for finished windows of ANY data dir are written to their own dir's log, so
/// this returns only the lines for `data_dir` and keeps other dirs' windows for their next call.
fn flush_expired(st: &mut State, data_dir: &Path, now: u64) -> Vec<String> {
    let mut lines = Vec::new();
    let mut gone = Vec::new();
    for (k, a) in &st.windows {
        if now.saturating_sub(a.window_start) >= AGG_WINDOW_SECS && k.0 == data_dir {
            if a.suppressed > 0 {
                lines.push(summary(k, a, now));
            }
            gone.push(k.clone());
        }
    }
    for k in gone {
        st.windows.remove(&k);
    }
    lines
}

/// All windows of one data dir with an end at or before `until`.
fn drain_dir(st: &mut State, data_dir: &Path, until: u64) -> Vec<String> {
    let mut lines = Vec::new();
    let mut gone = Vec::new();
    for (k, a) in &st.windows {
        if k.0 == data_dir && until.saturating_sub(a.window_start) >= AGG_WINDOW_SECS {
            if a.suppressed > 0 {
                lines.push(summary(k, a, now_secs()));
            }
            gone.push(k.clone());
        }
    }
    for k in gone {
        st.windows.remove(&k);
    }
    lines
}

fn rotated(base: &Path, n: usize) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// Shift `audit.log` to `.1`, `.1` to `.2` and so on; the file past `keep` is deleted.
fn rotate(base: &Path, keep: usize) {
    let _ = fs::remove_file(rotated(base, keep));
    for n in (1..keep).rev() {
        let _ = fs::rename(rotated(base, n), rotated(base, n + 1));
    }
    let _ = fs::rename(base, rotated(base, 1));
}

/// Write lines to `audit.log`, and the security ones also to `security.log`.
fn append(data_dir: &Path, lines: &[String], max_bytes: u64, keep: usize) {
    append_to(data_dir, "audit.log", lines, max_bytes, keep);
    let sec: Vec<String> = lines
        .iter()
        .filter(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .map(|v| is_security(v["action"].as_str().unwrap_or(""), v["result"].as_str().unwrap_or("")))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    append_to(data_dir, "security.log", &sec, max_bytes, keep);
}

fn append_to(data_dir: &Path, file: &str, lines: &[String], max_bytes: u64, keep: usize) {
    if lines.is_empty() {
        return;
    }
    let path = data_dir.join(file);
    let mut text = String::new();
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if size > 0 && size + text.len() as u64 > max_bytes {
        rotate(&path, keep);
    }
    let res = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = res {
        eprintln!("shelf: audit write failed: {e}");
    }
}
