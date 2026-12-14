# Shelf

Shelf is a self-hostable, multi-user markdown notes server. Notes are plain files on disk. Each
user sees only the folders granted to them, agents reach the notes through an MCP and HTTP API with
scoped tokens, and humans use a built-in viewer with login and share links. Federation between
servers (granting a folder to a user on another Shelf server) is built but young; see the federation notes in [PROTOCOL.md](PROTOCOL.md).

**Status: ALPHA. Not security-audited.** The single-server features and the first federation phases are implemented
(federation is described in [PROTOCOL.md](PROTOCOL.md)). Do not expose it to the internet without reading
[docs/PUBLIC-HARDENING.md](docs/PUBLIC-HARDENING.md), and expect breaking changes.

## Features

- Notes are `.md` files in a folder tree; no database. Wikilinks (`[[note]]`), frontmatter and backlinks.
- Multiple users with argon2id password hashes, roles (`admin`, `user`) and per-folder grants
  (`read` or `readwrite`).
- Agent tokens (`shelf_at_...`, only the SHA-256 is stored). A token never exceeds its user's grants.
- MCP endpoint (`POST /mcp`, streamable HTTP with JSON responses) and an HTTP API (`POST /api/<tool>`)
  with the tools `list`, `read`, `find`, `search`, `write`, `edit`, `delete`, `move`, `backlinks`, `whoami`,
  `share_create`, `share_revoke`, `share_list`. Writes use checksums for optimistic concurrency.
- Human viewer at `/view/` with login, CSRF protection, server-side sessions, markdown rendering
  (raw HTML is escaped), search and backlinks.
- Share links for a note or folder: unguessable secret, default 14 day expiry (any number of days, or `never`), revocable, read-only.
- `find`: recursive search by glob or prefix, type (`note`, `folder`, `all`) and `fm.key=value` frontmatter filters, limited to the folders you may read.
- Users change their own password at `/account` (current password required; their other sessions end).
- `/llms.txt` and `/skill.md` are generated from the real tool definitions, so agents can discover the API.
- Login rate limits, strict CSP and security headers, append-only JSON audit log.
- Path hardening: normalized paths, no symlink escapes, and "not found" is indistinguishable from "forbidden".

## Quickstart

Requires a recent stable Rust toolchain (see [server/BUILDING.md](server/BUILDING.md)).

```bash
cd server
cargo build --release
cargo test

export SHELF_DATA=./data            # or pass --data DIR to each command
./target/release/shelf init            # creates the data folder, shelf.toml and the server key; never overwrites
./target/release/shelf add-user alice --admin     # prompts for a password
./target/release/shelf grant alice projects/ readwrite
./target/release/shelf add-token alice my-agent --grant projects/:readwrite   # prints the token once
./target/release/shelf serve --bind 127.0.0.1:8787
```

Then open `http://127.0.0.1:8787/login`. `shelf new-token` and `shelf hash-token` generate or hash a
token without touching the config. Run `shelf` with no arguments for the full usage.

Call the API with a token:

```bash
curl -s -X POST http://127.0.0.1:8787/api/list \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"folder":"projects"}'
```

Point an MCP client at `http://127.0.0.1:8787/mcp` with the same bearer token. The server describes
itself at `/llms.txt`.

## Security notes

- Alpha software, no external audit. Review the code before trusting it with private notes.
- Run behind a TLS reverse proxy; list the proxy's address in `shelf.toml`, for example `trust_proxy = ["192.0.2.5/32"]`. A plain
  `trust_proxy = true` is refused. Set it only when the proxy is the sole way to reach Shelf.
- The listen address comes from `--bind`, then `SHELF_BIND`, then `bind` in `shelf.toml`, else `127.0.0.1:8787`.
- Keep the data folder, `shelf.toml`, `shares.toml`, `audit.log` and any backups private. See
  [docs/BACKUP.md](docs/BACKUP.md) and [docs/DEPLOY.md](docs/DEPLOY.md).
- Share links are bearer secrets in the URL; treat proxy logs accordingly.
- Known gaps and design decisions are listed in [server/ASSUMPTIONS.md](server/ASSUMPTIONS.md).

## Documentation

- [PROTOCOL.md](PROTOCOL.md): federation protocol design (not implemented)
- [docs/DEPLOY.md](docs/DEPLOY.md), [docs/BACKUP.md](docs/BACKUP.md), [docs/PUBLIC-HARDENING.md](docs/PUBLIC-HARDENING.md)

## License

MIT, see [LICENSE](LICENSE).
