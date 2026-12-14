---
name: shelf
description: Use when reading, searching, writing or sharing notes on the user's Shelf server (MCP server `shelf`), including project notes, daily logs, inbox mail and notes from other people's servers under `@alias/`.
---

# Shelf

Shelf is a self-hosted notes server (Markdown files, one tree). Notes are addressed by path from the root, e.g. `projects/demo/infinity.md`. The `project` argument on any tool is accepted and ignored; leave it out.

## Setup

The plugin reads `SHELF_URL` (server address, e.g. `https://your-shelf-host`) and `SHELF_TOKEN` from the environment; both must be set before Claude Code starts. If the `shelf` tools are missing or fail to connect, check these first.

## Tools

- `whoami`: user, token label and grants. Call first when unsure what you may do.
- `list` (`folder`, optional): one folder, not recursive. `find` (`folder`, `type` note|folder|all, `prefix`, `glob`, `fm` frontmatter filters such as `{"status":"open"}`, `with_frontmatter`, `limit` 1-500, `cursor`): recursive; pass `next_cursor` as `cursor` for the next page.
- `read` (`path`): content, `checksum`, frontmatter, body, links. `search` (`q`, `folder`): keyword line match, not a question: use 1 to 3 distinctive words, never a sentence. A multi-word query is tried as one phrase first, then falls back to lines with any word (`match_mode`). Max 200 hits (`truncated`). Empty result: retry with fewer or different words, or use `find`. `backlinks` (`path`).
- `write` (`path`, `content`, `append`, `expected_checksum`), `edit` (`path`, `old`, `new`, `expected_checksum`), `move` (`path`, `to`, `overwrite`), `delete` (`path`). Writes need a readwrite grant.
- `share_create` (`path`, `expires_in_days` default 14, or `never: true`), `share_list`, `share_revoke` (`id`). The relative `url` is shown once. Ask the user for the lifetime; offer 1, 7, 14 (default), 30 days or never.

## Conventions

- Read before you write. Pass the `checksum` from `read` as `expected_checksum` to `write` (recommended) and `edit` (required).
- `write` without `append` replaces the whole note. Use `edit` (old text must match exactly once) or `append: true` for small changes.
- On `conflict` the note changed: `read` again, merge, retry. Never overwrite blindly.
- `delete` moves a note to the trash (gone for everyone by path); tell the user. `move` refuses to overwrite unless `overwrite: true`; links in other notes are not rewritten.
- Access is per folder. `forbidden` or `not_found` means no grant (read-only tokens cannot write). Do not try to work around it.
- Notes from other Shelf servers appear under `@<alias>/`. Use them like any path; the owner's server decides. `peer_unreachable` means their server is offline: say so, do not guess contents.
- Inbox: mail lives in `inbox/to-<name>/`. Notes carry frontmatter `from` (set by the server), `date`, `type` (`status`, `question`, `todo`, `fyi`) and `urgent`. Read urgent ones first. Do not delete mail; move filed notes to your own mail archive.
- Never print or store the token.
