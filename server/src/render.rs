//! Markdown to HTML for the viewer (pulldown-cmark, pure Rust).
//!
//! Policy:
//! - Raw HTML in the note (block or inline) is emitted as escaped text, never as markup.
//! - Link and image destinations must be relative, `#`-anchors, http(s) or mailto. Anything
//!   else (`javascript:`, `data:`, ...) becomes `#`. Images must be relative (CSP img-src self).
//! - Wikilinks `[[target|alias]]` outside fenced code blocks are rewritten to internal links
//!   when the resolver finds exactly one readable note, and to a plain styled span otherwise.
//! - Fenced code is escaped and gets `class="language-<lang>"`. There is no syntax highlighting
//!   and no Mermaid rendering in Phase 2 (ASSUMPTIONS.md): the code is shown as code.

use pulldown_cmark::{
    html, CodeBlockKind, CowStr, Event, LinkType, Options, Parser, Tag, TagEnd,
};

use crate::note;

/// What a wikilink resolved to, decided by the caller (who knows the viewer's grants).
pub enum WikiTarget {
    /// Exactly one readable note: its relative path.
    Found(String),
    /// Missing, ambiguous, or not readable by the viewer. Never distinguished on the page.
    Missing,
}

/// Percent-encode a relative note path for use in a URL (keeps `/`).
pub fn encode_path(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn safe_dest(dest: &str, allow_web: bool) -> String {
    let d = dest.trim();
    let lower = d.to_ascii_lowercase();
    if d.starts_with('#') {
        return d.to_string();
    }
    let has_scheme = d.split(['/', '?', '#']).next().is_some_and(|head| head.contains(':'));
    if !has_scheme {
        // Relative reference: no scheme, no backslashes, no control characters.
        // A leading `//` is a protocol-relative URL (another host), not a relative path.
        if d.starts_with("//") || d.chars().any(|c| c.is_control() || c == '\\') {
            return "#".to_string();
        }
        return d.to_string();
    }
    if allow_web && (lower.starts_with("http://") || lower.starts_with("https://")) {
        return d.to_string();
    }
    if lower.starts_with("mailto:") {
        return d.to_string();
    }
    "#".to_string()
}

/// Rewrite `[[...]]` on non-fence lines to `[label](vault-wiki:N)` and collect the targets.
fn rewrite_wikilinks(body: &str, resolve: &dyn Fn(&str) -> WikiTarget) -> (String, Vec<(String, WikiTarget)>) {
    let mut out = String::new();
    let mut found: Vec<(String, WikiTarget)> = Vec::new();
    let mut in_fence = false;
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            out.push_str(line);
            continue;
        }
        if in_fence || !line.contains("[[") {
            out.push_str(line);
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("[[") {
            let Some(end_rel) = rest[start..].find("]]") else { break };
            let end = start + end_rel + 2;
            let raw = &rest[start..end];
            let links = note::wikilinks(raw);
            if links.len() != 1 {
                out.push_str(&rest[..end]);
                rest = &rest[end..];
                continue;
            }
            let link = &links[0];
            let label = link
                .alias
                .clone()
                .unwrap_or_else(|| match &link.heading {
                    Some(h) => format!("{} > {}", link.target, h),
                    None => link.target.clone(),
                })
                .replace(['[', ']'], " ");
            let target = resolve(&link.target);
            out.push_str(&rest[..start]);
            out.push_str(&format!("[{label}](vault-wiki:{})", found.len()));
            found.push((label, target));
            rest = &rest[end..];
        }
        out.push_str(rest);
    }
    (out, found)
}

/// Render one note body. `link_suffix` is appended to every internal href (used for share
/// links so that `?share=` carries over).
pub fn markdown(body: &str, resolve: &dyn Fn(&str) -> WikiTarget, link_suffix: &str) -> String {
    let (text, wikis) = rewrite_wikilinks(body, resolve);
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_FOOTNOTES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);

    let mut events: Vec<Event<'_>> = Vec::new();
    // Stack of open links, so the matching End can be rewritten the same way as its Start.
    let mut link_stack: Vec<bool> = Vec::new(); // true = wikilink rendered as span
    for ev in Parser::new_ext(&text, opts) {
        match ev {
            // Raw HTML becomes escaped text.
            Event::Html(t) | Event::InlineHtml(t) => events.push(Event::Text(t)),
            Event::Start(Tag::HtmlBlock) | Event::End(TagEnd::HtmlBlock) => {}
            Event::Start(Tag::Link { link_type: _, dest_url, title, id }) => {
                if let Some(idx) = dest_url.strip_prefix("vault-wiki:").and_then(|n| n.parse::<usize>().ok()) {
                    match wikis.get(idx) {
                        Some((_, WikiTarget::Found(path))) => {
                            let href = format!("/view/{}{}", encode_path(path), link_suffix);
                            link_stack.push(false);
                            events.push(Event::Start(Tag::Link {
                                link_type: LinkType::Inline,
                                dest_url: CowStr::from(href),
                                title: CowStr::from(""),
                                id: CowStr::from(""),
                            }));
                        }
                        _ => {
                            link_stack.push(true);
                            events.push(Event::Html(CowStr::from(
                                "<span class=\"wiki-missing\" title=\"Not found\">",
                            )));
                        }
                    }
                } else {
                    link_stack.push(false);
                    let dest = safe_dest(&dest_url, true);
                    events.push(Event::Start(Tag::Link {
                        link_type: LinkType::Inline,
                        dest_url: CowStr::from(dest),
                        title,
                        id,
                    }));
                }
            }
            Event::End(TagEnd::Link) => {
                if link_stack.pop().unwrap_or(false) {
                    events.push(Event::Html(CowStr::from("</span>")));
                } else {
                    events.push(Event::End(TagEnd::Link));
                }
            }
            Event::Start(Tag::Image { link_type, dest_url, title, id }) => {
                let dest = safe_dest(&dest_url, false);
                let dest = if dest.starts_with('#') { String::new() } else { dest };
                events.push(Event::Start(Tag::Image { link_type, dest_url: CowStr::from(dest), title, id }));
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(lang))) => {
                let lang = lang.split_whitespace().next().unwrap_or("").to_string();
                let safe: String = lang
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '+')
                    .collect();
                if safe.is_empty() {
                    events.push(Event::Start(Tag::CodeBlock(CodeBlockKind::Indented)));
                } else {
                    events.push(Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(CowStr::from(safe)))));
                }
            }
            other => events.push(other),
        }
    }
    let mut out = String::new();
    html::push_html(&mut out, events.into_iter());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_wiki(_: &str) -> WikiTarget {
        WikiTarget::Missing
    }

    #[test]
    fn raw_html_is_escaped() {
        let out = markdown("<script>alert(1)</script>\n\n<b onclick=x>hi</b> <img src=x onerror=y>", &no_wiki, "");
        assert!(!out.contains("<script"), "{out}");
        assert!(!out.contains("<b "), "{out}");
        assert!(!out.contains("<img"), "{out}");
        assert!(out.contains("&lt;script&gt;"), "{out}");
    }

    #[test]
    fn javascript_links_are_neutralized() {
        let out = markdown("[x](javascript:alert(1)) and [y](https://example.org/a)", &no_wiki, "");
        assert!(!out.contains("javascript:"), "{out}");
        assert!(out.contains("href=\"#\""), "{out}");
        assert!(out.contains("https://example.org/a"), "{out}");
    }

    #[test]
    fn protocol_relative_destinations_are_neutralized() {
        let out = markdown("[x](//evil.example/a) ![i](//evil.example/x.png) [ok](/local/a.md)", &no_wiki, "");
        assert!(!out.contains("evil.example"), "{out}");
        assert!(out.contains("/local/a.md"), "{out}");
    }

    #[test]
    fn gfm_features_render() {
        let md = "| a | b |\n|---|---|\n| 1 | 2 |\n\n- [x] done\n- [ ] todo\n\nText[^1]\n\n[^1]: note\n\n~~gone~~";
        let out = markdown(md, &no_wiki, "");
        assert!(out.contains("<table>"), "{out}");
        assert!(out.contains("type=\"checkbox\""), "{out}");
        assert!(out.contains("footnote"), "{out}");
        assert!(out.contains("<del>"), "{out}");
    }

    #[test]
    fn wikilinks_resolve_or_render_as_missing() {
        let resolve = |t: &str| {
            if t == "plan" {
                WikiTarget::Found("projects/plan.md".to_string())
            } else {
                WikiTarget::Missing
            }
        };
        let out = markdown("see [[plan|the plan]] and [[secret]]", &resolve, "?share=shl_x");
        assert!(out.contains("href=\"/view/projects/plan.md?share=shl_x\""), "{out}");
        assert!(out.contains("the plan"), "{out}");
        assert!(out.contains("class=\"wiki-missing\""), "{out}");
        assert!(!out.contains("[[secret]]"), "{out}");
    }

    #[test]
    fn wikilinks_inside_code_are_left_alone() {
        let out = markdown("```\n[[plan]]\n```", &|_| WikiTarget::Found("x.md".into()), "");
        assert!(out.contains("[[plan]]"), "{out}");
        assert!(!out.contains("href"), "{out}");
    }
}
