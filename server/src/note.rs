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

/// Most wikilinks taken from one text (SR6 #7). A 2 MiB note of `[[a]]` would otherwise give
/// about 350,000 links, in the link cache and in every `read` answer. Later links are ignored.
pub const MAX_LINKS_PER_NOTE: usize = 2000;

/// One `[[...]]` link as written: `[[target#heading|alias]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WikiLink {
    pub target: String,
    pub alias: Option<String>,
    pub heading: Option<String>,
}

/// Extract wikilinks in document order. Links that span lines, or contain an unclosed `[[`,
/// are skipped. Embeds (`![[x]]`) are treated as links.
///
/// One pass, linear in the text: from each `[[` the scan moves right to the first of `]]`
/// (a link), a newline (not a link) or another `[[` (restart there), and never moves back, so
/// hostile input such as `[[a [[a [[a ...` costs one scan, not one scan per `[[`.
pub fn wikilinks(text: &str) -> Vec<WikiLink> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    // Find the first `[[` at or after `from`.
    let next_open = |from: usize| -> Option<usize> {
        let mut k = from;
        while k + 1 < b.len() {
            if b[k] == b'[' && b[k + 1] == b'[' {
                return Some(k);
            }
            k += 1;
        }
        None
    };
    while let Some(start) = next_open(i) {
        if out.len() >= MAX_LINKS_PER_NOTE {
            break;
        }
        let inner_start = start + 2;
        let mut p = inner_start;
        let mut close = None;
        let mut restart = None;
        while p < b.len() {
            match b[p] {
                b']' if p + 1 < b.len() && b[p + 1] == b']' => {
                    close = Some(p);
                    break;
                }
                b'\n' => {
                    restart = Some(p);
                    break;
                }
                b'[' if p + 1 < b.len() && b[p + 1] == b'[' => {
                    restart = Some(p);
                    break;
                }
                _ => p += 1,
            }
        }
        let Some(end) = close else {
            match restart {
                Some(r) => {
                    i = r;
                    continue;
                }
                // No `]]` anywhere after this `[[`, so no later link can exist either.
                None => break,
            }
        };
        i = end + 2;
        let inner = &text[inner_start..end];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wikilinks_match_the_old_behaviour() {
        let l = wikilinks("a [[x]] b [[y|Why]] [[z#H]] ![[e]] [[ ]] [[n\nm]] [[p [[q]] [[[r]] [[unclosed");
        let t: Vec<&str> = l.iter().map(|w| w.target.as_str()).collect();
        assert_eq!(t, ["x", "y", "z", "e", "q", "[r"]);
        assert_eq!(l[1].alias.as_deref(), Some("Why"));
        assert_eq!(l[2].heading.as_deref(), Some("H"));
    }

    #[test]
    fn pathological_input_is_linear() {
        let mut text = "[[a ".repeat(250_000); // 1 MB, 250k openers
        text.push_str("]]");
        let t = std::time::Instant::now();
        let l = wikilinks(&text);
        assert_eq!(l.len(), 1);
        assert!(t.elapsed().as_secs_f32() < 1.0, "took {:?}", t.elapsed());
        let newlines = "[[a\n".repeat(250_000);
        assert!(wikilinks(&newlines).is_empty());
    }
}
