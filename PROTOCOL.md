# Shelf peer protocol (2026-12-13)

Status: implemented in `server/src` (per-section status below, checked 2026-12-14; where the code differs, the code wins). Lines starting with `ASSUMPTION:` are choices made by the drafter, not settled decisions. Review them before implementation. Statements without that tag are the current design.

Terms: **owner server** holds the files and enforces grants. **grantee server** is where the grantee's user logs in; it forwards calls. **peer** = the other server in a relationship. Protocol version string: `shelf/1`.

## 1. Identity

**Status (2026-12-14):** Implemented (`peer/identity.rs`, `GET /.well-known/shelf`; tests `peer_identity.rs`).

- Each server has one Ed25519 keypair, created on first start. The private key never leaves the server and is stored outside the notes tree, e.g. `/var/lib/shelf/keys/server.ed25519` (mode 0600).
- Server name = its public DNS host, e.g. `host-b.example`. Public base URL `https://<host>`.
- Users are `name@host`. `name` = `[a-z0-9-]{2,32}`, unique per server.
- Key ID (`kid`) = first 16 hex chars of SHA-256 over the raw 32-byte public key.
- Fingerprint = SHA-256 over the raw 32-byte public key, lowercase hex, shown in 4-character groups (64 hex chars, 16 groups). This is what humans compare.
- `GET https://<host>/.well-known/shelf` (unauthenticated) returns `{"protocol":"shelf/1","server":"<host>","key":{"alg":"Ed25519","kid":"...","public":"<base64url raw key>","fingerprint":"..."}}`. This is for discovery only. It is never trusted on its own, because anyone can serve it.
- ASSUMPTION: peer endpoints (`/v1/peer/*`) are reachable from the peer's network without a human login. They are authenticated only by the signature in section 3.

## 2. Peering: handshake and key exchange

**Status (2026-12-14):** Implemented (`peer/handshake.rs`, `peer/registry.rs`, `peer/cli.rs`; invite TTL 24 h; admin endpoints `/v1/admin/peers/*`). Differs: pairing authority is bound to `[peer] host` in config (D3 fix). Tests `peer_cli.rs`, `federation.rs`.

Peering needs an out-of-band fingerprint check on both sides. No shared password is used. A pairing nonce binds one handshake to one invite.

1. **Invite (owner's admin, on server A).** `POST /v1/admin/peers/invites` returns a one-line invite string containing: A's server name, A's public key, A's fingerprint, a random 128-bit `nonce`, and `expires` (created + 24 h). The nonce is single-use.
2. **Accept (grantee's admin, on server B).** B's admin pastes the invite. B shows A's fingerprint and the admin must confirm it against the fingerprint A's admin read out over another channel (phone, Signal). A mismatch aborts.
3. **Handshake (B to A).** `POST https://A/v1/peer/handshake` with `{"protocol":"shelf/1","server":"B-host","public":"<base64url>","fingerprint":"...","invite_nonce":"..."}`. The request is signed with B's key (section 3). A checks: the nonce matches an unused, unexpired invite; the signature verifies against the key in the body; the key's fingerprint equals the one B's admin confirmed. A stores B as `pending` and marks the nonce used.
4. **Approve (A's admin).** A shows B's name and fingerprint. A's admin compares it to the value B's admin confirmed and approves. A then calls `POST https://B/v1/peer/established` signed with A's key. B accepts only if the signing key equals the key from the invite. Both peers are now `active`.
5. Any mismatch (fingerprint, key, nonce, expiry) fails with a typed error and leaves no `active` record.

**Stored on each side**

- Own: private key (0600), public key, own fingerprint.
- Peer record: `name`, raw public key, fingerprint, `status` (`pending` | `active` | `revoked`), `alias` (local mount name, section 5), `created_at`, `approved_at`, `approved_by`, `last_seen`, and `key_history` (previous keys with their validity windows).
- Invite records: hash of nonce, expiry, used flag. Deleted after use or expiry.
- Nothing else. No peer passwords, no agent tokens, no note content in the peer table.

**Pinning.** Once `active`, a changed key for that peer name is refused with `key_mismatch` (section 3, 401). Re-pairing needs a new invite and a new fingerprint check. A key changes only through a signed rotation (section 9).

ASSUMPTION: invite strings are secrets while valid. They are sent only by the admin, and pending requests are visible only in the admin UI.

## 3. Signed requests (RFC 9421)

**Status (2026-12-14):** Implemented (`peer/sig.rs`, `peer/verify.rs`, `peer/replay.rs`; caps 5,000 per peer, 50,000 total). Differs: the replay key is `(keyid, authority, nonce)`; the timing check is `created >= boot_time` with no 30 s slack (SR5 #3); a full per-peer cache gives `rate_limited` and a full total cache `overloaded`.

Every server-to-server call is an HTTPS request with an HTTP Message Signature (RFC 9421), algorithm `ed25519`, tag `shelf/1`.

**Covered components** (in this order):

- `"@method"`, `"@authority"`, `"@path"`, `"@query"`
- `"content-digest"` (RFC 9530, `sha-256`, present on every request, including GET with an empty body)
- `"shelf-acting-user"` (required on folder operations; the handshake and established calls omit it)

**Signature parameters:**

- `created`: unix seconds when the grantee's server signed the request.
- `expires`: `created + 60`.
- `nonce`: 128-bit random, base64url.
- `keyid`: `<signer host>:<kid>`.
- `alg`: `ed25519`.
- `tag`: `shelf/1`.

**Example** (illustrative):

```
POST /v1/peer/op/write HTTP/1.1
Host: host-b.example
Content-Digest: sha-256=:...:
Shelf-Acting-User: bob@example.net
Signature-Input: shelf=("@method" "@authority" "@path" "@query" "content-digest" "shelf-acting-user");created=1765600000;expires=1765600060;nonce="...";keyid="host-a.example:3f9a...";alg="ed25519";tag="shelf/1"
Signature: shelf=:...:
```

**Callee verification, in order.** Any failure stops the request with the typed error shown.

1. `keyid` host part names an `active` peer. Otherwise `forbidden` (`peer_unknown` or `peer_revoked`).
2. `kid` matches the peer's current key or a key in its overlap window. Otherwise `key_mismatch`.
3. Signature verifies over the exact covered components. Otherwise `bad_signature`.
4. `content-digest` matches the body. Otherwise `bad_signature`.
5. Timing: `now <= expires` and `created <= now + 30`. Otherwise `expired`. Also reject if `created < boot_time - 30` (see below).
6. Replay: `(keyid, nonce)` is not in the replay cache. Otherwise `replayed`.
7. `shelf-acting-user` host equals the peer's name. A peer may only assert identities of its own users. Otherwise `forbidden` (`acting_user_foreign_host`).
8. Grants (section 4) are applied to the acting user.

**Replay cache policy.**

- Keyed by `(keyid, nonce)`. Entry lives until `expires + 30`, which covers clock skew.
- Capacity: 5,000 entries per peer and 50,000 in total. ASSUMPTION: about 5 MB at the total cap.
- Per-peer cap reached: `rate_limited` (429). Total cap reached: fail closed with `overloaded` (503). Shelf never accepts a request it cannot check for replay.
- The cache is in memory. After a restart, `boot_time` is recorded and any request with `created < boot_time - 30` is rejected as `expired`. The window that could hold replays is closed by the timestamp check.

ASSUMPTION: 60 s validity is enough for the grantee's server to forward a call. Requests are not retried with the same signature. A retry is a new signature, and idempotency is handled separately (section 6).

## 4. Grants (stored on the owner's server)

**Status (2026-12-14):** Implemented (`peer/ops.rs`, most specific grant wins). Differs: grants live in a `peer-grants.toml` file managed by `shelf peer grant add|list|rm` and `/v1/admin/peer-grants`, not a table.

Table row (stored on the owner's server only):

```
{ id, grantee: "bob@example.net", folder: "projects/demo/", access: "read" | "readwrite",
  created_by, created_at, expires_at (optional), revoked_at (optional) }
```

- Folder paths are normalized: relative to the owner's root, no leading slash, trailing slash, no `.` or `..` segments, no symlink escape (resolved on disk, must stay under the root). Case-sensitive comparison of the normalized form.
- Grants are recursive. Default deny: a path with no grant covering it is denied.
- `readwrite` implies `read`. There are no deny entries.
- ASSUMPTION: when several grants cover a path, the most specific folder wins. Access is the higher of the matching grants for that folder.
- ASSUMPTION: a grantee cannot re-share a folder to a third server. Grants are only issued by the owner's own users. A grantee's share link (section 8) is the only way a grantee creates access for someone else.
- Revocation is immediate: the owner checks `revoked_at` and `expires_at` on every call. No owner-side cache.
- Denial codes (see section 7): a path outside every grant returns `not_found`, so existence is not leaked. A path inside a `read` grant, for a write op, returns `forbidden` with `"required":"readwrite"`.

## 5. Grantee's local tree and mounts

**Status (2026-12-14):** Implemented (`peer/mounts.rs`; `@alias/` paths, token scope checked before forwarding, 60 s grants cache for listings).

- A peer's granted folder appears on the grantee's server under a mount prefix: `@<alias>/<remote path>`. Example: `@bob/projects/demo/`.
- `alias` defaults to the peer user's `name`. It is set locally by the grantee's admin, is never sent on the wire, and must be unique across peers and must not equal a local user's name.
- ASSUMPTION: collisions are resolved by asking the admin for an alias at accept time. The prefix form `@alice/` from the requirements is kept.
- Mount point listing: the grantee's server calls `grants` on each active peer (cached 60 s, UI only) and shows each granted folder as a virtual directory. Contents are never cached for writes. Listing a mounted folder is a live `list` call to the owner.
- A local path `@bob/x.md` maps to remote path `x.md` under the grant's folder. Only the mount prefix is rewritten. No content is copied.
- The grantee's server also checks the agent token scope (section 8) before forwarding. The owner checks again. Both checks must pass.

## 6. Operations

**Status (2026-12-14):** Implemented for peers: `/v1/peer/op/{whoami,grants,list,read,search,write,edit,append,move,delete,share.create,share.revoke}` (`peer/ops.rs`, `idempotency_key` kept 24 h). Differs: local agents use `POST /api/{op}` and `POST /mcp`, not `/v1/op/<name>`; local ops are list, find, read, search, write, edit, delete, move, backlinks, whoami, share_create, share_revoke, share_list (no local `append`). Deletes go to `<data>/.trash` (default 30 days, 512 MB), not `.shelf/trash/`, and the reply's `trashed_to` is `.trash/<file>`.

All operations are `POST /v1/peer/op/<name>` with `Content-Type: application/json` on peer calls. Agents use the same operation names on their own server (`POST /v1/op/<name>`, bearer token), and the grantee's server rewrites the mount prefix before forwarding.

Common rules:

- Paths on the wire are canonical: `path` (relative to the owner's root). Agent-side `identifier` (a stable note id or title, if the agent sent one) is resolved by the owner, never by the grantee.
- Every response includes `checksum` for the touched file. Checksum = `sha256:` + lowercase hex of the exact bytes on the owner's disk.
- Every write-type operation may carry `idempotency_key` (UUID, stored with the result for 24 h). A retry with the same key returns the stored result instead of writing twice.
- `author` is stamped by the owner from the acting user (or from the agent token's owner for local calls), never from the request body.

**Operations and shapes** (request, then response):

- `whoami` `{}` to `{"user":"bob@example.net","server":"host-a","protocol":"shelf/1"}`. The `user` is the acting user as the owner sees it.
- `grants` `{}` to `{"grants":[{"folder":"projects/demo/","access":"read","id":"..."}]}`. Returns only the acting user's own grants.
- `list` `{"path":"projects/demo/","depth":1,"cursor":null,"limit":100}` to `{"entries":[{"path":"...","kind":"file"|"dir","size":123,"mtime":"2026-12-13T10:00:00Z","checksum":"sha256:..."}],"next_cursor":null}`. `checksum` is null for dirs.
- `read` `{"path":"projects/demo/a.md"}` to `{"path":"...","content":"...","checksum":"sha256:...","mtime":"...","size":123,"author":"bob@example.net"}`. Content is raw file text including frontmatter.
- `search` `{"query":"...","scope":"projects/demo/" | null,"limit":20,"cursor":null}` to `{"results":[{"path":"...","line":12,"snippet":"...","score":0.82,"checksum":"sha256:...","mtime":"..."}],"next_cursor":null}`. Owner searches only its granted folders. `limit` max 100. Section 10 covers fan-out. Notes the owner could not search (over the size limit `max_note_kb`, default 2048 KiB, or not valid UTF-8) are reported in the same reply as `"skipped_count": N` and `"skipped": [{"path":"...","reason":"too_large"|"not_utf8"}]` (first 20 only; both fields absent when nothing was skipped). The local `search` tool, the MCP `search` tool and the viewer's `/search` page report the same two fields.
- `write` `{"path":"...","content":"...","if_checksum":"sha256:..." | "absent" | null,"idempotency_key":"..."}` to `{"path":"...","checksum":"sha256:...","mtime":"...","author":"..."}`. Creates or overwrites. `if_checksum: null` means unconditional overwrite and is allowed only where the admin allows it. ASSUMPTION: the default for agents is `absent` for new notes and an explicit checksum for existing notes.
- `edit` `{"path":"...","checksum":"sha256:...","old_text":"...","new_text":"...","replace_all":false,"idempotency_key":"..."}` to the same shape as `write`. `old_text` must occur exactly once unless `replace_all` is true. Errors: `conflict` on a stale checksum, `invalid` with `"reason":"old_text_not_found"` or `"old_text_ambiguous"`.
- `append` `{"path":"...","content":"...","create":false,"idempotency_key":"..."}` to the same shape as `write`. With `create:false` a missing note returns `not_found`. With `create:true` the note is created. ASSUMPTION: `append` is listed here because requirement 5 asks for it. It was missing from the earlier sketch.
- `move` `{"from":"...","to":"...","if_checksum":"sha256:..."}` to `{"from":"...","to":"...","checksum":"sha256:..."}`. Needs `readwrite` on both source and destination folders. Cross-server moves are not supported. ASSUMPTION: a move across mount boundaries is refused with `invalid` (`"reason":"cross_server"`), and the agent copies by read plus write.
- `delete` `{"path":"...","if_checksum":"sha256:..."}` to `{"path":"...","deleted":true,"trashed_to":".shelf/trash/<ts>/<path>"}`. ASSUMPTION: deletes move the file to `.shelf/trash/` on the owner's server, kept 30 days. The trash is not searchable.
- `share.create` and `share.revoke`: section 8.

Note on scope: the grantee gets the full file operation set inside granted folders, as decided. `whoami`, `grants` and `share.*` are the only operations outside a folder. Every other call needs a grant.

## 7. Errors

**Status (2026-12-14):** Differs: codes are `unauthorized` 401, `forbidden` 403, `not_found` 404, `conflict` 409, `bad_request` 400 (not `invalid` 422), `too_large` 413, `quota_exceeded` 507, `internal` 500, plus `bad_signature`, `key_mismatch`, `expired`, `replayed` (401), `rate_limited` 429, `overloaded` 503, `peer_unreachable` 502 (`error.rs`). `outcome` and `peer` are implemented; a timed-out peer write is `unknown`.

All error responses:

```json
{"error":{"code":"conflict","message":"checksum mismatch","retryable":false,"peer":"host-b.example","outcome":"not_applied","details":{"current_checksum":"sha256:..."}}}
```

- `outcome` is `not_applied`, `applied`, or `unknown`. `unknown` is returned when a write may or may not have reached the owner (timeout after send). The agent must re-read before retrying. Only `not_applied` is safe to retry blindly.
- `peer` is set when the error came from a peer, so the caller can tell which server refused.

Typed codes and HTTP status:

| code | HTTP | meaning |
|---|---|---|
| `forbidden` | 403 | Path is granted but the access level is too low, or the peer or user is not allowed (`peer_unknown`, `peer_revoked`, `acting_user_foreign_host`). |
| `not_found` | 404 | Missing, or outside every grant (no existence leak). |
| `conflict` | 409 | Checksum mismatch, or `absent` violated. Carries `current_checksum`. |
| `invalid` | 422 | Bad request shape or edit rule (`reason` says which). |
| `bad_signature` | 401 | Signature, digest or component mismatch. |
| `key_mismatch` | 401 | Signing key is not the pinned or overlap key. |
| `expired` | 401 | Timestamp outside the window. |
| `replayed` | 401 | Nonce already seen. Added to the earlier list. |
| `rate_limited` | 429 | Includes `retry_after` seconds. |
| `overloaded` | 503 | Replay cache full, fail closed. |
| `peer_unreachable` | 502 | Grantee's server could not reach the owner. Includes `peer` and `cause` (`timeout`, `dns`, `tls`, `refused`). |

ASSUMPTION: `replayed`, `key_mismatch`, `invalid`, `rate_limited` and `overloaded` are added to the typed list. The earlier sketch had six codes.

Agents see the owner's error code and `peer`, unchanged. The grantee's server never turns a peer error into success, and never silently drops a peer.

## 8. Agent tokens and share links

**Status (2026-12-14):** Implemented (`config.rs`, `auth.rs`, `share.rs`). Differs: tokens are created with `shelf new-token --user --root --access --label [--expires-days N]`; no 90-day default was verified. Share ops are named `share_create`, `share_revoke`, `share_list` locally and the URL is relative, `/view/<path>?share=shl_...`. Default 14 days, `never: true` allowed.

**Agent tokens (local only).** An agent logs in to its own server with a bearer token. Format `shelf_at_<32 random bytes, base64url>`. Stored as a SHA-256 hash.

- Scope: `{"roots":["projects/","@bob/projects/demo/"],"access":"read"|"readwrite"}`. Enforced by the grantee's server first, then by the owner for remote paths. A token scope can narrow a grant, never widen it.
- ASSUMPTION: default lifetime 90 days, renewable only by the user. Revocation takes effect on the next call.
- Tokens are never forwarded to a peer. The grantee's server signs with its own key and sends only `shelf-acting-user`.

**Share links (viewer).** Humans log in to the viewer with a session (passkey or password, cookie `HttpOnly; Secure; SameSite=Lax`, CSRF token on writes). Share links are the other way into a note or folder without a login.

- A share link targets one note or one folder. It is read-only, has `expires_at` (default 14 days, any number of days of 1 or more, no maximum; `never` is allowed and then `expires_at` is null) and can be revoked.
- Creator must have `read` or `readwrite` on the target. A grantee can create a link inside their grant. The owner records the creator.
- Create call: `share.create` `{"path":"...","expires_in_days":14}` to `{"id":"shl_...","url":"https://<owner-host>/view/<path>?share=shl_...","expires_at":"...","target":"..."}`. Revoke: `share.revoke` `{"id":"..."}`.
- The secret is 256 random bits, stored hashed. It is shown once. It is part of the URL, after the id.
- Share links are created and revoked on the owner's server. They never leave it, so a peer holds no copy.
- ASSUMPTION: a share link grants read on exactly its target. It cannot list, search or follow wikilinks to other notes.

## 9. Key rotation and revocation

**Status (2026-12-14):** Implemented (`peer/rotate.rs`: `/v1/peer/rotate`, `/v1/peer/revoke`, `shelf peer rotate-key`, 24 h overlap; test `peer_rotate`). Peer revoke is best effort as designed.

**Planned rotation.** The owner generates a new keypair and signs a rotation statement with the old key:

```json
{"type":"key-rotation","server":"host-a.example","old_kid":"...","new_public":"<base64url>","seq":3,"valid_from":"2026-12-20T00:00:00Z"}
```

- `POST /v1/peer/rotate` is sent to each active peer, signed with the old key. A peer accepts only if the old signature verifies against its pinned key and `seq` is greater than the last one seen. The new key is then pinned.
- ASSUMPTION: for 24 h after `valid_from`, the old key is still accepted for in-flight requests (`key_history`). After that only the new key works.
- A key with no rotation statement (compromise, lost disk) is not recoverable through the protocol. Each peer's admin removes the pin and re-pairs with a new invite and a new fingerprint check.

**Peer revocation.**

- The owner revokes a peer: all grants to users on that host get `revoked_at`, and the peer record becomes `revoked`. From that moment every call from that host returns `forbidden` (`peer_revoked`).
- The owner sends `POST /v1/peer/revoke` signed with its key, best effort. The grantee's server then shows the peer's mounts as `revoked` and stops forwarding.
- A grantee's server that cannot reach the owner shows `peer_unreachable` on every call. It does not hide the mount.

**Grant revocation.** Immediate on the owner's next call. The grantee's grant list cache (60 s) affects only what the UI shows. It never permits an action.

**Agent token revocation.** Immediate on the grantee's server (the first check).

## 10. Search fan-out, ranking and pagination

**Status (2026-12-14):** Implemented (`peer/fanout.rs`, RRF k=60, 1,000 cap, `sources[]`, `partial`; timeouts 3 s per peer and 5 s total in `peer/client.rs`). Tests `peer_fanout.rs`, `peer_fanout_live.rs`.

**Fan-out.** For a search from a user or agent on the grantee's server:

1. Local index is searched first (it is derived from files, requirement 2).
2. One `search` call goes to each `active` peer that has at least one grant for the acting user. Calls run in parallel.
3. Per-peer timeout 3 s. Whole-request budget 5 s. ASSUMPTION: these numbers are starting points.

**Ranking.** Scores from different servers are not comparable, so scores are not merged.

- Each source returns its own ordered list. The grantee merges them with Reciprocal Rank Fusion (`k = 60`): `rrf = sum over sources of 1 / (60 + rank)`.
- Ties break on `(source, path)` so the order is stable.
- ASSUMPTION: RRF is used because it needs only ranks. The merged order is approximate across servers. Within one source it is exact.

**Pagination.** The cursor is opaque (base64url of JSON). It holds one per-source cursor plus the merged offset.

- A page asks each source for `offset + limit` results. The merge keeps the window `[offset, offset + limit)`.
- ASSUMPTION: `limit` default 20, max 100. Deeper pages cost more because each source must return more results. A cap of 1,000 merged results is enforced.

**Partial failure.** A down or slow peer never causes a silent skip. The response says so:

```json
{"results":[...],"next_cursor":"...","partial":true,"sources":[
  {"source":"local","status":"ok","count":12},
  {"source":"bob@example.net","mount":"@bob/","status":"peer_unreachable","cause":"timeout"}
]}
```

- `status` is `ok`, `peer_unreachable`, `forbidden`, `rate_limited` or `invalid`.
- The failed source's cursor is kept, so the next page retries it.
- ASSUMPTION: a failed source is not retried inside the same request.

**Scope.** Search over a mount prefix (`scope: "@bob/projects/"`) goes to that peer only. Search with no scope fans out to all sources.

## 11. Provenance on results

**Status (2026-12-14):** Implemented (`peer/fanout.rs` sets `source`, `server`, `remote_path`, `untrusted`).

Every result carries where it came from:

```json
{"path":"@bob/projects/demo/a.md","remote_path":"projects/demo/a.md",
 "source":"bob@example.net","server":"host-b.example","untrusted":true,
 "author":"bob@example.net","checksum":"sha256:...","mtime":"..."}
```

- Local results: `"source":"local"`, `"untrusted":false`, no `remote_path`.
- `source` is `user@server` for peer results, as required. `server` is the owner's host, so the owner is clear even when the user name is shared.
- `untrusted:true` marks peer content as data. The viewer and agent tool surface must not treat it as instructions.
- ASSUMPTION: `untrusted` is a field name I chose. The requirement is only that provenance is visible.

## 12. Rate limits

**Status (2026-12-14):** Implemented (`peer/limits.rs`, values as written; buckets per instance, in memory). Extra, not in this section: per-IP limits on pre-auth routes.

Token buckets, applied in this order:

1. Per peer (all acting users together): 120 requests/min, burst 40.
2. Per acting user at the owner (keyed by `(peer, acting-user)`): reads (`list`, `read`, `whoami`, `grants`) 120/min; writes (`write`, `edit`, `append`, `move`, `delete`) 30/min; `search` 20/min; `share.*` 5/min.
3. Per agent token on the grantee's server: 120 requests/min, burst 30.

ASSUMPTION: these are starting values. They are per instance, not shared across replicas.

A throttled call returns `rate_limited` with `retry_after`. Clients back off and do not retry writes without an idempotency key.

## 13. Audit log (owner's server)

**Status (2026-12-14):** Partly implemented. `GET /v1/admin/audit` exists (`peer/ops.rs`, `audit.rs`), with peer calls logged. Differs: the log is a rotated file `audit.log` (size based, 5 files kept; security events in a separate `security.log`), not a 365-day table; not every listed field was checked.

Append-only table, owner-readable at `GET /v1/admin/audit`. Note bodies are never stored in the log.

Fields:

- `id` (ULID), `ts` (RFC 3339, UTC)
- `op` (operation name), `path` (normalized, owner-side), `path_to` (for `move`)
- `actor` (acting user `name@host`, or the local user for local calls)
- `via`: `peer:<host>` for forwarded calls, or `local` for the owner's own users
- `token_id` (local agent token, if any), `share_id` (if the call came through a share link)
- `grant_id` (the grant that allowed the call; null on denial)
- `result` (`ok` or the error code), `outcome` (`applied` | `not_applied` | `unknown`)
- `checksum_before`, `checksum_after`, `bytes`
- `request_nonce`, `idempotency_key`, `keyid` (signature key used)
- `peer_addr` (source IP of a peer call, as seen by the owner)

ASSUMPTION: retention is 365 days. Entries are never edited. Revoked grants and peers stay in the log.

## 14. Cross-server wikilinks

**Status (2026-12-14):** Implemented (`peer/links.rs`, `[[alias:note]]`, four render states, resolved at read time).

Syntax: `[[peer:note]]`, where `peer` is a local mount alias (section 5, without `@`) and `note` is a path or identifier inside that mount. Examples: `[[bob:projects/demo/plan]]`, `[[bob:plan|the plan]]`.

- Resolution: `[[bob:x]]` maps to mount `@bob/`. The grantee's server asks the owner to resolve `x` (path, then identifier) with a `read` call. Nothing is copied into the local tree.
- Storage: the link text stays in the file exactly as written. Resolution happens at render time, so files remain portable and vault-compatible.
- Plain `[[note]]` resolves only in the local tree. It never fans out to peers.
- Render states: resolved (link to the viewer's `/view/@bob/...` path), `forbidden` or `not_found` (shown as a broken link with the reason on hover), `peer_unreachable` (shown as unresolved with cause, never as a plain dead link).
- ASSUMPTION: a `[[peer:note]]` link does not reveal whether the note exists to users without a grant. Both cases show the same `forbidden`/`not_found` text the owner returns.

## 15. Open

**Status (2026-12-14):** Resolved by section 16; nothing open here.

Still undecided (not covered above):

- How the viewer's `/view/<path>` routes map to mounts. The rule that every request is checked against the caller's grants is decided. Whether the `?raw=1` switch is needed is an open question.
- Whether an agent can see peer mounts that are `revoked` or `unreachable` in listings, or only in errors. ASSUMPTION: listings show them with their status.
- Mail as a shared folder needs no protocol change, but the write-grant mailbox conventions (folder names, read receipts) are not specified.
- Peer-to-peer deployment: whether peer endpoints need a separate public hostname. Hostnames must follow the owner's reverse-proxy and access policy, and that is not decided here.

Resolved in section 16.

## 16. Decisions on open items

**Status (2026-12-14):** Implemented: 16.1 viewer `/view/@alias/` (`peer/viewer.rs`), 16.2 mount status, 16.3 inbox (`inbox.rs`, `status.rs`), 16.5 `allow_http_loopback`, 16.6 share on mounts, 16.7 new tool names only. 16.4 is a a reverse proxy setting, not code (a proxy-side setting). The `bm_*` aliases were dropped (M6).

Each item of section 15 is answered below, in order. All are ASSUMPTIONs and can be overridden later; the table at the end summarizes them.

**16.1 Viewer routing for mounts.** ASSUMPTION: the viewer serves local notes at `/view/<path>` and mounted notes at `/view/@<alias>/<path>`, where `@<alias>` is the mount name from section 5. The grantee's server renders the page itself: it fetches the note with a signed `read` call (section 6) and checks the caller's session and token scope first, then the owner checks the grant. A browser is never redirected to the owner's host. `?raw=1` is supported: it returns the stored markdown with `Content-Type: text/markdown` and applies the same checks. An unknown alias returns 404. A mount with status `revoked` or `unreachable` renders an error page with the status and cause, not a blank page.

**16.2 Revoked and unreachable mounts in listings.** ASSUMPTION: listings (`list`, the tree, `@` root listing, MCP tools) include every mount of the caller, with a `status` field on the mount entry: `active` | `revoked` | `unreachable`, plus `status_reason` and `status_since` (timestamp). A `revoked` or `unreachable` mount has no children listed and no cached content. Reads below it fail with `grant_revoked` or `peer_unreachable` (section 7). Search fan-out (section 10) skips such mounts and reports them in its per-peer status. Mounts the caller never had are not shown.

**16.3 Mail and inbox conventions.** ASSUMPTION: mail is ordinary notes in a shared folder; the protocol is unchanged.

- The recipient owns `inbox/to-<name>/` on their server, where `<name>` is the sender's peer or user name. The sender holds a `write` grant (create and append only, no read of other mail) on that folder.
- File name: `<YYYY-MM-DD>-<HHMM>-<slug>.md`.
- Frontmatter: `from`, `date`, `type`, `urgent`. `type` is one of `status` | `question` | `todo` | `fyi`. `urgent` is a boolean, default false. Any sender-supplied `from` is ignored: the server stamps `from` (and `date`) from the authenticated author of the write (the signed peer plus `shelf-acting-user`), so it cannot be forged.
- Handling: the recipient files what the mail says into the right place, then moves the mail to `<you>/mail-archive/`. Mail is never deleted.
- No read receipts. The archive move is the signal; the sender can see a message is gone from `inbox/to-<name>/` only if their grant allows listing, which it does not by default.

**16.4 Peer-endpoint exposure.** ASSUMPTION: a peer's server needs exactly two kinds of path reachable without the owner's SSO or access-proxy login: `/.well-known/shelf` and `/v1/peer/*`. Both are protected by signed requests (section 3), not by the access layer. Everything else (viewer, admin, `/mcp`, `/v1/*` other than peer, share links) stays behind login or scoped tokens. Share links need an exposure decision of their own, since the link is served by the owner's server. Exposure is the owner's decision and is never automatic: Shelf does not edit tunnel or proxy config. Whether to use a separate public hostname or a path bypass on the existing one is left to the owner, within the owner's reverse-proxy and access policy. Shelf must work with either.

**16.5 Loopback HTTP for tests.** ASSUMPTION: peer calls require HTTPS. A config flag `peer.allow_http_loopback` (default `false`) permits `http://` for peer URLs only when the host resolves to a loopback address (`127.0.0.0/8`, `::1`, `localhost`). For any other address the server refuses to start or refuses the peer record with `invalid_peer_url`, even if the flag is true. The flag is for two-server tests on one machine and logs a warning at startup when set.

**16.6 Share links for mounted paths.** ASSUMPTION: a share link on a mounted path is created on, and served by, the owner's server (section 8). The grantee calls `share.create` for a path like `@bob/projects/demo/plan`; their server forwards it as a signed request, the owner checks the grantee's grant, records the creator, and returns a URL on the owner's host. The link is read-only and targets exactly that note or folder (no listing beyond a folder target, no search, no wikilink following). The grantee's server stores nothing about it. Revoking the grant or peer does not by itself delete links; the owner can list and revoke them, and links created by a revoked grantee are revoked together with the grant. Expiry rules are unchanged.

**16.7 Tool names.** ASSUMPTION: the MCP tools carry only the Shelf names (`list`, `read`, `write`, `find`, ...); there are no `bm_*` aliases. Tools operate on the local tree only. To reach a mount, an agent addresses `@alias/...` paths through the same tools, which take the peer path of section 6; they never accept a bare peer name or fan out on their own. `find` is not forwarded to peers. Search fan-out is a separate, explicit option (section 10).

**Summary of assumptions**

| ID | Assumption | Confidence |
|---|---|---|
| A16.1 | Viewer routes mounts as `/view/@alias/...`, rendered by the grantee's server; `?raw=1` supported | medium |
| A16.2 | Listings show revoked/unreachable mounts with `status`, `status_reason`, `status_since`, no children | high |
| A16.3 | Mail: `inbox/to-<name>/`, frontmatter from/date/type/urgent, `from` server-stamped, archived to `<you>/mail-archive/`, never deleted | medium |
| A16.4 | Only `/.well-known/shelf` and `/v1/peer/*` bypass Access; exposure is the owner's choice, never automatic | high |
| A16.5 | `peer.allow_http_loopback` default false; refused for non-loopback hosts | high |
| A16.6 | Share links on mounts are created and served by the owner's server, read-only, exact target | high |
| A16.7 | Tools are local only, no `bm_*` aliases; `find` is not forwarded | high |

## 17. Access requests (`shelf-access/1`)

**Status (2026-12-14): implemented** (steps Z0, B1 to B6; B7 end-to-end tests). The design is `docs/ACCESS-REQUESTS.md`. A server with `[access] enabled = false` answers `403 access_disabled`. Review fixes: the security review.

Decisions of the user (2026-12-14) that shape this section: introductions from unpaired servers are on; across unpaired servers only `read` can be requested and granted; `readwrite` only for paired (`active`) peers; the admin of a server sees request metadata only, never the text; a request lives 14 days; a password invite lives 72 hours; no push to phones or email (the viewer banner and the inbox note are the only notices); an agent may grant only with the confirmation code that the human reads in the viewer. Everything else is an ASSUMPTION (`docs/ACCESS-REQUESTS.md` section 17).

Terms: **S1, U1** request; **S2, U2** answer (`u2@s2.example`). A request is not a pairing and not a grant. An **introduced** peer is a server known only through an access request (peer status `introduced`, new next to `pending|active|revoked`).

### 17.1 Common rules

- Version: signed messages keep `tag="shelf/1"`; every body carries `"v": 1`. A server without these routes answers 404 and the requester shows "that server does not support access requests". The messages are additive: `shelf/1` peers are unaffected.
- All six messages are `POST`, JSON, signed as section 3. `shelf-acting-user` is required on `request`, `status`, `withdraw` and `release`. It is omitted on `answer` and `revoked`; the signer is the server.
- Body cap 8 KiB, strict schema (unknown fields are `bad_request`), no control characters except `\n` in text.
- Responses carry ids, statuses and typed errors only. They never echo request contents and never name a folder of the target user.
- Rate limit class `access` (section 12): 10 per minute per `(peer, acting user)`, 30 per minute per peer, plus the introduction limits of 17.4.
- Access across an `introduced` peer is limited to `read`. A `readwrite` request to a server that is not an `active` peer is refused at S1 with `forbidden` (`readwrite_needs_pairing`) and refused again at S2.

### 17.2 Messages

**`POST /v1/peer/access/request`** (S1 to S2).

```json
{"v":1,"request_id":"ar_01J...","to":"u2","from":"u1@s1.example",
 "paths":["projects/demo/"],"ask_available":false,"level":"read",
 "reason":"For the design review","duration_days":30,"expires_in_days":14,
 "intro":{"public":"<base64url ed25519>","fingerprint":"..."}}
```

- `to` follows the user-name rule. `paths`: at most 5, each at most 200 bytes, normalized, no `..`, not absolute, no `@` prefix (mounts cannot be requested). `ask_available` true or empty `paths` means "tell me what I may have". `level` is `read` or `readwrite`. `reason` at most 500 bytes UTF-8. `duration_days` 1 to 365 or null. `expires_in_days` 1 to 30, default 14, capped by S2. `from` must equal the signed `shelf-acting-user`; S2 takes the sender from the header, never from the body. `intro` is read only when S2 has no peer record, and ignored (not an error) otherwise.
- Reply `202 {"v":1,"request_id":"...","status":"pending"}`. The reply and its timing are the same whether `to` exists, accepts requests, blocks the sender or is full (17.4 step 7). A repeated `request_id` from the same key returns the stored reply and does nothing else.

**`POST /v1/peer/access/status`** (S1 to S2, polling).
`{"v":1,"request_id":"ar_..."}`. Reply `{"v":1,"request_id":"...","status":"pending|granted|denied|expired|withdrawn|revoked","answered_at":...,"grants":[{"grant_id","folder","access","expires_at"}],"message":"..."}`. Only the signing server and acting user that created the request get a reply; any other id is `404 not_found`. A silently dropped request (17.4 step 7) answers `pending`, then `expired`. S1 polls with backoff (1 min, 5 min, 30 min, then every 6 h) until the answer arrives or the request expires.

**`POST /v1/peer/access/answer`** (S2 to S1).
Signed by S2, no acting user. `{"v":1,"request_id","status":"granted|denied|expired|revoked","grants":[...],"message","answered_at"}`. S1 accepts it only if the signer is a known peer (`active` or `introduced`) whose host is the request's target host, the request exists and is `pending` or `granted`, and the signature is fresh. `grants` is informational: the authority for access stays S2's `grants` operation (section 6). Reply `200 {"ok":true}`, idempotent by `(request_id, status)`. S2 retries a failed delivery after 1 min, 10 min, 1 h, 6 h and 24 h, then stops; polling still works. A different answer after a final one is `409 already_answered`.

**`POST /v1/peer/access/withdraw`** (S1 to S2).
`{"v":1,"request_id"}`. A `pending` request becomes `withdrawn`. A granted request is not undone by it.

**`POST /v1/peer/access/release`** (S1 to S2).
`{"v":1,"request_id"}`. The requester gives the access up. S2 revokes the grants created by that request and sets it `withdrawn`.

**`POST /v1/peer/access/revoked`** (S2 to S1).
`{"v":1,"request_id","grant_id","folder","reason":"revoked|expired","at"}`. Sent when U2, the admin or the sweeper ends a delegated grant. Informational: S1 refreshes its mount cache, marks the request `revoked` and tells U1. Access stopped at S2 at the moment of revoke (section 9).

### 17.3 Introduction

There is no separate message: it is `request` with `intro`. S1 first fetches `https://<s2>/.well-known/shelf`, shows U1 the key fingerprint in 4-character groups, and records S2 as `introduced` (pinned key, `introduced_for = u1`, mount alias scoped to u1). S2 fetches `https://<s1>/.well-known/shelf` and requires the served key to equal `intro.public` and the host to equal the key id host (SSRF rules: https only, no redirects, 5 s, 8 KiB, `ip_allowed`, negative cache 1 h). This proves the host serves that key under valid TLS. It does not prove the person. U2 sees the fingerprint and may confirm it out of band (`key_confirmed_by_user`, advisory). An `introduced` peer can only send `access/*` messages, receive pushes, and call operations as an acting user who holds a delegated grant. It may be upgraded to `active` by the two admins with the pairing flow of section 2. A request signed by another key for a known host is `key_mismatch`. The 24 h block of that host is deliberately not implemented (accepted risk, the security review); the per-IP gate and rate limits bound the abuse. The target confirms a requester's key with `POST /access/{id}/confirm-key` (the user types the fingerprint).

### 17.4 Order of checks on S2 (`request`)

Steps 1 to 6 run before the target user is looked up.

1. `[access] enabled` and `introductions` (kill switches). Off: `403 access_disabled`, uniform.
2. Per-IP gate, global new-host budget, host blocklist.
3. Body cap, content type, strict schema, field caps.
4. Signature (section 3); unknown host: the introduction fetch of 17.3. The peer record is created only at step 10.
5. Replay (nonce, section 3) and `request_id` idempotency.
6. Acting-user host equals signer host; `from` equals it.
7. Target: user exists, active, accepts requests, sender not blocked or outside the allow list. Any failure stores nothing visible and replies exactly as for success (`202 pending`).
8. Limits: per sender user 5 pending to one target and 20 requests per day; per sender host 10 pending per target and 50 in total; per target user 20 pending; global 500. A sender over the sender-wide budget gets `429 rate_limited` (says nothing about users). A duplicate pending request returns the existing id.
9. Paths validated syntactically; `readwrite` refused unless the sender is an `active` peer (and `[access] allow_readwrite`); duration capped by U2's `max_duration_days`.
10. Persist, create the `introduced` record if needed, write the notification note, audit `access.request.in`, reply `202`.

S2 reads no folder of U2 before U2 answers.

### 17.5 Answering and delegation (S2, local)

- Only U2 answers: in the viewer, or through MCP tools with a token. Not the admin, not another user. An inbox note is never an answer channel.
- `grant` through a token needs the token flag `answer_access` AND the one-time confirmation code the viewer shows U2 (HTML only; stored as SHA-256; never in notes, MCP output or the audit log; three wrong codes close the agent path for that request). `deny`, `snooze` and revoke need no code, but every MCP access tool (list, answer, snooze, revoke) needs the flag `answer_access` and is limited to requests inside the token's scope. A viewer session needs no code.
- U2 may narrow the request (fewer folders, lower level, shorter duration) but not widen it. For `ask_available` U2 picks the folders.
- U2 may hand out only folders covered by one of U2's own grants with `delegate = true`, at most the same level, never `""`, `@` mounts or server folders. All or nothing; failure is `forbidden` with reason `not_delegable`, and the push never carries it.
- Each result is a peer grant with `granted_by = u2`, `request_id`, `delegated = true`. On every peer call the effective access is that grant intersected with the granter's current delegable grants, so removing or disabling the granter stops it on the next call (extends section 4).
- Requests expire after 14 days by default (cap 30). State changes are compare-and-set on `status` under one lock.

### 17.6 Errors added

`access_disabled` (403), `blocked` (reason of `forbidden`), `readwrite_needs_pairing` (reason of `forbidden`), `already_answered` (409), `not_delegable` (reason of `forbidden`, shown to U2 only). An unknown target user is never an error. Others reuse section 7.

### 17.7 Changes to other sections

Section 2: peer status `introduced`. Section 4: `granted_by`, `delegated` and the effective-access rule. Section 12: class `access`. Section 13: audit actions `access.request.in|out`, `access.answer`, `access.revoke`, `invite.*`. Section 16.2: introduced mounts are per user and hidden from other users of S1. 
