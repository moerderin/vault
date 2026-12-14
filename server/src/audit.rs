//! Append-only audit log: one JSON object per line in `<data>/audit.log`.
//!
//! Fields: `ts` (RFC 3339 UTC), `action`, `actor` (user name, or "-" when unknown), `via`
//! (`token:<label>`, `session:<user>`, `share:<id>`, `login`, or `anonymous`), `path`,
//! `result` (`ok` or an error code), `ip`. Note bodies, passwords, tokens and session or share
//! secrets are never written. Writes are best effort: a failed append is reported on stderr
//! and the request still completes (ASSUMPTIONS.md, Phase 2).

use std::{fs, io::Write, path::Path, sync::Mutex};

use serde_json::json;

use crate::util::{now_secs, rfc3339};

static APPEND_LOCK: Mutex<()> = Mutex::new(());

pub struct Event<'a> {
    pub action: &'a str,
    pub actor: &'a str,
    pub via: &'a str,
    pub path: Option<&'a str>,
    pub result: &'a str,
    pub ip: &'a str,
}

pub fn record(data_dir: &Path, ev: &Event<'_>) {
    let line = json!({
        "ts": rfc3339(now_secs()),
        "action": ev.action,
        "actor": ev.actor,
        "via": ev.via,
        "path": ev.path,
        "result": ev.result,
        "ip": ev.ip,
    })
    .to_string()
        + "\n";
    let _guard = APPEND_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let res = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(data_dir.join("audit.log"))
        .and_then(|mut f| f.write_all(line.as_bytes()));
    if let Err(e) = res {
        eprintln!("shelf: audit write failed: {e}");
    }
}
