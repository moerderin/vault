//! Note text helpers. Parsing is read-only: stored content is never rewritten.

use std::collections::BTreeMap;

/// Split a leading `---` block into key/value pairs (best effort, not full YAML).
/// Returns (fields, body). Without a closed block, nothing is parsed and body is everything.
/// Indented lines and `- list` items are skipped.
pub fn split_frontmatter(content: &str) -> (BTreeMap<String, String>, &str) {
    let rest = match content
        .strip_prefix("---\n")
        .or_else(|| content.strip_prefix("---\r\n"))
    {
        Some(r) => r,
        None => return (BTreeMap::new(), content),
    };
    let mut fields = BTreeMap::new();
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        let t = line.trim_end_matches(['\r', '\n']);
        if t == "---" {
            return (fields, &rest[offset + line.len()..]);
        }
        let top_level = !t.starts_with([' ', '\t', '-']);
        if top_level {
            if let Some((k, v)) = t.split_once(':') {
                let k = k.trim();
                if !k.is_empty() {
                    let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
                    fields.insert(k.to_string(), v.to_string());
                }
            }
        }
        offset += line.len();
    }
    (BTreeMap::new(), content)
}

/// One `[[...]]` link as written: `[[target#heading|alias]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WikiLink {
    pub target: String,
    pub alias: Option<String>,
    pub heading: Option<String>,
}

/// Extract wikilinks in document order. Links that span lines, or contain an unclosed `[[`,
/// are skipped. Embeds (`![[x]]`) are treated as links.
pub fn wikilinks(text: &str) -> Vec<WikiLink> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("[[") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("]]") else { break };
        let inner = &after[..end];
        if inner.contains('\n') || inner.contains("[[") {
            rest = after;
            continue;
        }
        rest = &after[end + 2..];
        let (left, alias) = match inner.split_once('|') {
            Some((l, a)) => (l, Some(a.trim().to_string()).filter(|a| !a.is_empty())),
            None => (inner, None),
        };
        let (target, heading) = match left.split_once('#') {
            Some((t, h)) => (t.trim(), Some(h.trim().to_string()).filter(|h| !h.is_empty())),
            None => (left.trim(), None),
        };
        if target.is_empty() {
            continue;
        }
        out.push(WikiLink { target: target.to_string(), alias, heading });
    }
    out
}
