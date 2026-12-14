//! Public agent docs: `GET /llms.txt`, `GET /skill.md` and `GET /agents.md`. All three are generated from the same
//! tool definitions MCP serves (`mcp::tool_defs`), so they cannot drift from the real API.
//! No authentication, no user data, no secrets.

use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::Value;

use crate::mcp;

/// How an agent that holds only a note URL (no token) reads the note. Shared by all three docs.
const RAW_ACCESS: &str = "## Raw access (you only have a note URL)\n\n\
- A note link looks like `https://<host>/view/<path>.md` or `https://<host>/view/<path>.md?share=shl_...`.\n\
- Fetch the raw markdown by adding `?raw=1`: `https://<host>/view/<path>.md?raw=1`, or with a share link `https://<host>/view/<path>.md?share=shl_...&raw=1`. The reply is `text/plain; charset=utf-8`.\n\
- Every rendered note page also has `<link rel=\"alternate\" type=\"text/markdown\" href=\"...?raw=1\">` in its head and a line `Agents: raw markdown at <url>`.\n\
- A share link opens exactly one note or folder, read-only, no login. Without a share link or a login session, `/view` redirects to `/login`; `?raw=1` does not bypass that.\n\
- Do not guess other paths: anything outside the link's target answers 404.\n\n";

/// Markdown describing the API, the MCP endpoint, the viewer and share links.
pub fn render(heading: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {heading}\n\n"));
    out.push_str(
        "Shelf is a markdown notes server. Notes are files under one root. Each user sees only the \
folders granted to them, and each agent token sees at most the grants of its user.\n\n",
    );
    out.push_str(RAW_ACCESS);
    out.push_str("## Authentication\n\n");
    out.push_str("- Agents: `Authorization: Bearer <token>` on every call. Tokens are created by the server operator.\n");
    out.push_str("- Humans: log in at `/login` (session cookie). Share links need no login.\n");
    out.push_str("- Errors are JSON: `{\"error\": <code>, \"message\": <text>}`. Codes include `unauthorized`, `forbidden`, `not_found`, `conflict`, `bad_request`.\n\n");
    out.push_str("## Agent API\n\n");
    out.push_str("- `POST /api/<tool>` with a JSON body of the arguments below (bearer auth).\n");
    out.push_str("- `POST /mcp` is MCP over streamable HTTP (JSON responses). Methods: `initialize`, `ping`, `tools/list`, `tools/call`.\n");
    out.push_str("- `read` returns `checksum` (sha256 hex). Pass it as `expected_checksum` to `write` or `edit`.\n");
    out.push_str("- Failed operations are tool results with `isError: true` over MCP.\n\n");
    out.push_str("## Tools\n\n");
    let tools: Value = mcp::tool_defs();
    for t in tools.as_array().into_iter().flatten() {
        let name = t["name"].as_str().unwrap_or("");
        let desc = t["description"].as_str().unwrap_or("");
        out.push_str(&format!("### `{name}`\n\n{desc}\n\n"));
        let schema = &t["inputSchema"];
        let required: Vec<&str> = schema["required"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if let Some(props) = schema["properties"].as_object() {
            for (k, v) in props {
                if k == "project" {
                    continue;
                }
                let ty = v["type"].as_str().unwrap_or("string");
                let req = if required.contains(&k.as_str()) { "required" } else { "optional" };
                let d = v["description"].as_str().unwrap_or("");
                out.push_str(&format!("- `{k}` ({ty}, {req}): {d}\n"));
            }
            out.push('\n');
        }
    }
    out.push_str("## Viewer (humans)\n\n");
    out.push_str("- `/view/` lists granted top-level folders. `/view/<path>` shows a note or folder. Append `?raw=1` for the raw markdown as text/plain.\n");
    out.push_str("- `/search?q=<text>` searches the notes you can read.\n");
    out.push_str("- Wikilinks `[[name]]` link to notes you can read; other targets appear as plain text.\n\n");
    out.push_str("## Share links\n\n");
    out.push_str("- `share_create` returns a link `/view/<path>?share=shl_...` for one note or one folder. It is read-only, expires after `expires_in_days` (1 or more, no maximum; default 14 when you say nothing), or never when you pass `never: true` (no expiry; it stays valid until revoked). It can be revoked at once with `share_revoke`.\n");
    out.push_str("- A share link opens only its target, through `/view` and `?raw=1`. It has no API, search or backlinks.\n");
    out
}

pub async fn llms_txt() -> Response {
    text_response(render("Shelf for agents (llms.txt)"))
}

/// `GET /agents.md`: what an agent does with only a note URL, or with a token. Built from the
/// same text as `/llms.txt`, so the tool list cannot drift.
pub fn agents_render() -> String {
    let mut out = String::from(
        "# Shelf: agents start here\n\n\
**If you only have a note URL** (no token): append `?raw=1` to it (keep any `share=` parameter) and fetch it with a plain GET. You get the markdown as text. Details below.\n\n\
**If you have a token**: send `Authorization: Bearer <token>` to `POST /mcp` (MCP over streamable HTTP) or `POST /api/<tool>` (JSON body). The tools and their arguments are listed below.\n\n\
Shelf is a public server: it asks for credentials, limits request sizes (notes up to 2 MiB, other bodies up to 64 KiB), and answers 404 for anything you may not see.\n\n",
    );
    out.push_str(&render("Shelf reference"));
    out
}

pub async fn agents_md() -> Response {
    text_response(agents_render())
}

pub async fn skill_md() -> Response {
    text_response(render("Shelf skill"))
}

fn text_response(body: String) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, "text/plain; charset=utf-8".parse().unwrap());
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agents_md_shares_the_source_of_llms_txt() {
        let a = agents_render();
        assert!(a.contains("?raw=1") && a.contains("Authorization: Bearer"));
        assert!(a.contains(&render("Shelf reference")));
        assert!(render("x").contains("?raw=1"));
    }

    #[test]
    fn every_tool_is_documented() {
        let text = render("x");
        for t in mcp::tool_defs().as_array().unwrap() {
            let name = t["name"].as_str().unwrap();
            assert!(text.contains(&format!("`{name}`")), "missing {name}");
        }
    }
}
