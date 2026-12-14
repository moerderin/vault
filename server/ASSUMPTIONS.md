# Assumptions

Decisions taken without asking, so the user can check them. Each is also marked in the code where it applies.

## Phase 2 (2026-12-13)

Scope: users and login, viewer, share links, `/llms.txt` and `/skill.md`, audit log.

### Users, tokens, grants
- Users live in `<data>/shelf.toml` as `[[users]]` with `name`, `role` (`admin` or `user`, default `user`), `password_hash` (argon2id PHC) and `grants`. The CLI rewrites this file, so comments in it are lost. Atomic write.
- A token's effective grants are its own grants intersected with its user's grants (pairwise, deeper folder, lower access), computed on every call. Creation with `shelf add-token` refuses a grant the user does not have. Phase 1 fixtures were updated to give their users the grants their tokens already had.
- `role` is stored only. It has no effect in Phase 2 (no admin endpoints).
- Added CLI commands not named in the brief: `grant` (set a user's grants), `add-token` (creation point for tokens, so the "never wider" rule is enforced there too).
- `add-user` and `set-password` read the password from one stdin line, or from a prompt with terminal echo off. If echo cannot be turned off (no `stty`), they refuse and ask for stdin. Minimum length 8. Passwords are never logged.

### Login and sessions
- Sessions are kept in server memory, keyed by sha256 of the session id. A server restart logs everyone out. Session ids are 256 random bits.
- Login creates a new session id every time and drops any cookie the request carried (no fixation).
- Cookie `shelf_session`: HttpOnly, SameSite=Lax, Max-Age 14 days. `Secure` is added when `X-Forwarded-Proto: https` is present, whatever `trust_proxy` says.
- CSRF uses a double-submit cookie `shelf_csrf` (SameSite=Strict, 1 day) matched against a hidden form field. Form posts to `/login` and `/logout` need it. JSON login skips it, since a cross-site page cannot send JSON without a CORS preflight.
- Rate limit, in memory, sliding 15 minutes: 5 failed attempts per user name and 20 per client IP. A blocked attempt returns 429 with `Retry-After: 900` and is not checked against the password. A success clears the user's counter.
- Unknown user names still run an argon2 verify (against a dummy hash), so response time does not reveal them.
- `trust_proxy = true` (top level in shelf.toml) makes the first `X-Forwarded-For` hop the client IP. Otherwise the socket peer is used.

### Viewer
- Anyone without a session or valid share is redirected to `/login?next=...`. Paths outside a visitor's grants return 404, the same as missing notes.
- `/view/` root lists granted top-level folders only (ancestors of grants, filtered to granted content).
- Markdown: pulldown-cmark 0.12 with tables, footnotes, strikethrough and task lists.
- Raw HTML in notes is escaped as text. Link destinations other than relative, `#`, http(s) and mailto become `#`. Images must be relative.
- NOT DONE: server-side syntax highlighting. The pure-Rust options considered need extra grammar data. Code blocks are escaped and get `class="language-<lang>"`.
- NOT DONE: Mermaid. No local copy exists and there is no network fetch here, so it cannot be vendored. Mermaid blocks render as plain code (`language-mermaid`).
- Wikilinks use the Phase 1 resolver on the viewer's grants. Missing, ambiguous and not-visible targets are all shown as a styled span with no link, so existence is not revealed.
- Backlinks are shown to logged-in users only, never through a share link.
- Strict CSP on every viewer page: `default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'`, plus `frame-ancestors 'none'` and `form-action 'self'`. There are no scripts, and CSS is served from `/static/shelf.css`.
- Headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- `?raw=1` returns `text/plain; charset=utf-8`, nosniff, with the same auth.
- Search (`/search?q=`) is for logged-in sessions only. Share links have no search.

### Share links
- Created with `share_create` (MCP), `POST /api/share_create` or `POST /api/share`. Listed with `share_list`, revoked with `share_revoke`. Only the creator (same user name) can list or revoke.
- Target: a note (path ending in `.md`) or a folder. The folder must be fully covered by one of the creator's grants, so a folder that only partly overlaps a grant is refused. The root cannot be shared.
- Read-only principals cannot create links. This covers read-only tokens and share links themselves. This is my reading of "creator's role is not read-only-only token".
- Lifetime 1 to 90 days, default 14.
- Secret `shl_` plus 32 random bytes in base64url. The id is `shl_` plus 8 random bytes. Only sha256 of the secret is stored, in `<data>/shares.toml`.
- The returned URL is relative (`/view/<path>?share=<secret>`) because the server does not know its public host.
- A share opens `/view` and `?raw=1` for exactly its target. Nothing else. Wikilinks outside the target render as plain text. Relative markdown links inside a shared note do not carry `?share=`, so they will 404. This is a known limit, not fixed.
- Each share page view writes an audit entry (`share.use`). Invalid or expired secrets are audited with result `invalid`. Share creation and revocation go to the audit log through the same path as the API.
- Revocation and expiry are checked on every request. The creator must still exist as a user.

### Audit log
- `<data>/audit.log`: one JSON object per line, append only. Fields: `ts`, `action`, `actor`, `via`, `path`, `result`, `ip`.
- Recorded: login success, failure, rate-limited and CSRF failures; logout; token auth failures (`auth`, no token value); every write, edit, delete, move and share operation, with its result (also on failure); share use.
- Writes are best effort: a failed append goes to stderr and the request still completes. Retention is not enforced.
- `GET /v1/admin/audit` from PROTOCOL section 13 is not implemented in Phase 2.

### Agent docs
- `/llms.txt` and `/skill.md` are public and generated from `mcp::tool_defs()`, so they list the real tools with their arguments. A test checks that every tool is named.

### Phase 1 fixes made in passing
- `store::resolve_in` no longer panics on a multi-byte wikilink target. Covered by `odd_multibyte_wikilink_targets_do_not_panic`.
