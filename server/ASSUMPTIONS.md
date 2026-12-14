# Assumptions

Decisions taken without asking, so the user can check them. Each is also marked in the code where it applies.

## Phase 2 (2026-12-13)

Scope: users and login, viewer, share links, `/llms.txt` and `/skill.md`, audit log.

### Users, tokens, grants
- Users live in `<data>/shelf.toml` as `[[users]]` with `name`, `role` (`admin` or `user`, default `user`), `password_hash` (argon2id PHC) and `grants`. The CLI rewrites this file, so comments in it are lost. Atomic write.
- A token's effective grants are its own grants intersected with its user's grants (pairwise, deeper folder, lower access), computed on every call. Creation with `shelf add-token` refuses a grant the user does not have. Phase 1 fixtures were updated to give their users the grants their tokens already had.
- `role`: see the X1a section (CLI gate only, no web admin).
- Added CLI commands not named in the brief: `grant` (set a user's grants), `add-token` (creation point for tokens, so the "never wider" rule is enforced there too).
- `add-user` and `set-password` read the password from one stdin line, or from a prompt with terminal echo off. If echo cannot be turned off (no `stty`), they refuse and ask for stdin. Minimum length 8. Passwords are never logged.

### Login and sessions
- Sessions are kept in memory keyed by sha256 of the session id, and (since X1a) saved to `<data>/sessions.json`. Session ids are 256 random bits.
- Login creates a new session id every time and drops any cookie the request carried (no fixation).
- Cookie `shelf_session`: HttpOnly, SameSite=Lax, Max-Age 14 days. `Secure` is added when `X-Forwarded-Proto: https` is present, whatever `trust_proxy` says.
- CSRF uses a double-submit cookie `shelf_csrf` (SameSite=Strict, 1 day) matched against a hidden form field. Form posts to `/login` and `/logout` need it. JSON login skips it, since a cross-site page cannot send JSON without a CORS preflight.
- Rate limit, in memory, sliding 15 minutes: 5 failed attempts per user name and 20 per client IP. A blocked attempt returns 429 with `Retry-After: 900` and is not checked against the password. A success clears the user's counter.
- Unknown user names still run an argon2 verify (against a dummy hash), so response time does not reveal them.
- `trust_proxy = true` (top level in shelf.toml) makes the first `X-Forwarded-For` hop the client IP. Otherwise the socket peer is used. (Superseded by X2a: `trust_proxy` is now a list of proxy addresses, see the X2a section.)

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
- Lifetime: see X1a (default 14 days, any length, or never).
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
- Superseded by X1a: a deleted or invalid `shelf.toml` now denies everything.

## X1a (2026-12-13): Phase 1 review fixes and public hardening

Shelf is going on the public internet without a reverse proxy's access layer, so its own auth and limits must hold.

- **Fail closed (finding 1).** The config is read on every request. Missing, unreadable or invalid `shelf.toml` means an empty config: all tokens, logins, sessions and share links are denied; `/healthz`, `/llms.txt`, `/skill.md`, `/agents.md`, `/login` (page) and the stylesheet still answer. The error is logged once, and "valid again" is logged on recovery. The last good config is never reused. Consequence: a typo while editing `shelf.toml` takes the server offline until fixed (chosen over keeping a revoked token alive).
- **Links.** One lookup map per request (`LinkIndex`), plus a per-file cache of parsed titles and wikilinks keyed by (mtime, ctime, size, inode). The tree is still walked once per request (readdir and stat), but unchanged files are not re-read. Cache is capped at 100,000 files and cleared when full.
- **Symlinks.** Every symlink access failure (missing target, ungranted target, target outside the root, non-UTF-8 name) returns the same `forbidden: path is not accessible`. Backlinks on a symlinked note report links to the real target.
- **Size limits.** A note is at most 2 MiB (`too_large`, HTTP 413). Files over that made outside Shelf: `read` says `too_large`, search and links skip them. Note file names are at most 200 bytes including `.md` (`bad_request`). Request bodies: `/api/write`, `/api/edit` and `/mcp` accept up to 4 MiB on the wire (2 MiB of text plus JSON escaping); every other API operation, `/login` and `/logout` accept 64 KiB. Anything larger is 413.
- **Timeouts.** 10 s to receive request headers (own accept loop with hyper, HTTP/1.1 only), 30 s for a whole request including the body (408), at most 4096 open connections.
- **Non-UTF-8 file names** are skipped in list, search and links. **io errors** go to the server log; clients see `internal: storage error`. MCP messages with an id and a `notifications/` method get a JSON-RPC error.
- **Tokens.** `shelf new-token` and `add-token` make 256-bit random tokens; `hash-token` refuses input under 32 characters. Unsalted SHA-256 is acceptable for such tokens (high entropy, so no dictionary or brute-force attack); passwords use argon2id. A token already in `shelf.toml` is not length-checked at login (existing short test tokens keep working); only creation is gated.
- **Raw access.** `?raw=1` works on `/view/...` for sessions and share links (`text/plain; charset=utf-8`, nosniff). Every rendered note page has `<link rel="alternate" type="text/markdown" href=...?raw=1>` (with `share=` when present) and a line "Agents: raw markdown at <url>". The URL is absolute when the request has a plausible `Host` header (https when `X-Forwarded-Proto: https`), else relative. `GET /agents.md` is public and built from the same text and tool definitions as `/llms.txt`.
- **Public routes.** `http::PUBLIC_ROUTES` and `PROTECTED_ROUTES` list every route; a test compares them with the `.route(` calls and checks behaviour without credentials. Public: `/healthz`, `/llms.txt`, `/skill.md`, `/agents.md`, GET and POST `/login`, `/.well-known/shelf` (stub, 404). Two additions beyond the brief: `/static/shelf.css` (the login page needs it; it holds no data) and `POST /logout` (CSRF-gated, harmless without a session).
- **HSTS** `max-age=31536000; includeSubDomains` only when `X-Forwarded-Proto: https` and `trust_proxy = true`.
- **Bounded memory.** Sessions and failed-login maps hold at most 10,000 entries (expired first, then oldest). Failed-login keys no longer get created by mere lookups. Sessions survive restarts: hashed ids only in `<data>/sessions.json` (mode 0600, atomic write). Expiry is 14 days as before.
- **Admin role.** `add-user --admin` marks an admin. Once any admin exists, the CLI commands `add-user`, `set-password`, `grant`, `add-token` need `--as <admin>`. This is a policy marker, not a security boundary: whoever can run the CLI on the host can edit `shelf.toml`. There is no web or API admin.
- **Share links can last forever** (user decision, 2026-12-13). `share_create` takes `never: true` for a link with no expiry; do not combine with `expires_in_days`. `expires_in_days` is 1 or more with no maximum. Saying nothing still gives 14 days. Revocation is checked on every use, so it still works at once. The audit entry for such a create reads `<path> [never expires]`. `share_list` shows `expires_at: null` and `never_expires: true`. Stored as `never_expires = true` in `shares.toml`; records from before this change load unchanged.
- **Tests** now use `$TMPDIR/shelf-tests` (default: the system temp dir), not `server/testdata`.

## X2a + PH1 (2026-12-13): Phase 2 review fixes and auth hardening

- **trust_proxy is a list** of addresses or CIDR ranges (`trust_proxy = ["192.0.2.5/32"]`). Default empty: trust nothing. `trust_proxy = true` is now a config error (it used to trust everyone). Forwarded headers count only when the TCP peer is in the list. `CF-Connecting-IP` wins; otherwise `X-Forwarded-For` is read from the RIGHT and the first hop that is not itself a trusted proxy is the client. This deviates from the brief ("first X-Forwarded-For hop"), on purpose: proxies append, so the first hop is client-controlled and would let a client dodge the per-IP limit. With one trusted proxy and a single-entry header both rules give the same answer. IPv4-mapped IPv6 is unmapped; the rate limit uses one bucket per IPv6 /64. HSTS and "https" from `X-Forwarded-Proto` are believed only from a trusted peer. Behind a tunnel the proxy's address MUST be listed, or all visitors share one IP bucket (20 attempts per minute for everyone).
- **New config keys:** `public_https = true` (every cookie `Secure`, HSTS always), `session_idle_secs` (default 8 h), `session_max_secs` (default 14 days). Minimum 1 second.
- **Share links** are checked at use time: the principal is `intersect(read on target, creator's current grants)`, clamped by the creating token's grants when the record names one (`created_via_token`; older records fall back to user grants). A missing token, a token now owned by someone else, a removed user, or no read access to the target means 404, expiry or not. Residual: delete user `bob` and re-add a new `bob` with grants over the same target, and bob's old links live again (users have no stable id). Not fixed.
- **Share creation** needs a readwrite grant, in the creating token's own scope, that covers the whole target (stricter than "read on the target": review finding 8 asked for it). A user with readwrite on `inbox` and read on `private` cannot share `private/x.md`.
- **Login throttling:** a slot is reserved under one lock before any argon2 work, so a burst cannot exceed a limit. Per IP: 20 attempts per minute (successes count too). Per account name (known or not): 5 failures in 15 min are free, then each failure sets a delay of 1 s doubling to 15 min; a refused attempt (including a correct password) gets 429 with `Retry-After` and does not extend the delay, so the owner is never locked out for good; an attacker who keeps failing right after each delay expires can hold the owner at up to 15 min per wait. At most 4 password hashes run at once; extra logins get 429 at once and give their slot back. Every refusal uses the same text; audit results are `rate_limited` (IP), `locked` (account delay), `busy` (workers full).
- **Argon2id** pinned to m=19456 KiB, t=2, p=1 (what `Argon2::default()` already was). Parameters are inside each PHC hash; other hashes verify. A hash weaker than the pin (or not argon2id) is rewritten after a successful login by loading `shelf.toml`, replacing only that user's hash if it is unchanged, and saving (mode 0600; comments in the file are lost, as with every CLI edit). Stronger hashes are kept.
- **Sessions:** idle 8 h and absolute 14 days; `last_seen` is refreshed at most every 5 min (less when idle is short). Each session carries a fingerprint of the user's password hash: `set-password` or removing the user ends it without restarting the server (the rehash updates the fingerprint of the user's other sessions). Sessions saved before X2a have no fingerprint and no `last_seen`, so everyone logs in once more after the upgrade. Logout deletes the session server-side (already true; now tested).
- **Audit:** username 64 chars, path 256, ip 64, action/result 32, control characters removed. Repeated `login`, `auth` and `share.use` failures from one source: first line in full, then one summary line with `count` per minute (written on the next event or `audit::flush`). Failures of authenticated operations are not aggregated. Rotation at 10 MiB, 5 rotated files kept (`audit.log.1` to `.5`), files mode 0600. `/login` body cap 8 KiB (413, no audit line).
- **Other fixes:** one process-wide mutex plus unique temp files around `shares.toml` updates; `wikilinks` is a single linear pass; `//host` links and images are neutralized; `shelf.toml` parse errors log only the message and line, never the source line; `/api` and `/mcp` answers carry `Cache-Control: no-store` and `nosniff`; `shelf.toml`, `shares.toml`, `audit.log`, `sessions.json` are mode 0600.
- **Not done** (see security review status table): `__Host-` cookie names and signed CSRF (finding 9), config/share file caching (13, kept per-request reads for instant revocation), request timeouts (14, done in X1a), per-view index reuse beyond X1a's LinkIndex (7, remainder), share secret to cookie exchange, CLI to list or revoke a user's shares.
