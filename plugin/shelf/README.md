# Shelf plugin

Connects Claude to a Shelf notes server (MCP at `${SHELF_URL}/mcp`) and adds the `shelf` skill (tool names, checksum and conflict rules, trash, grants, `@alias/` paths, inbox, access requests).

## Contents

- `.claude-plugin/plugin.json`: manifest (name `shelf`, 0.2.0, MIT)
- `.mcp.json`: HTTP MCP server `shelf`, url `${SHELF_URL}/mcp`, header `Authorization: Bearer ${SHELF_TOKEN}`
- `skills/shelf/SKILL.md`

## Install (Claude Code)

1. Get a token from the Shelf admin. It is shown once. Never commit it.
2. Set the server address and the token where Claude Code starts, before launching it: `export SHELF_URL=https://your-shelf-host` and `export SHELF_TOKEN=...` (shell profile or settings `env`).
3. Add the plugin: `claude plugin marketplace add selbereth/claude-plugins` then `claude plugin install shelf@selbereth`, or locally `claude --plugin-dir ./shelf`.
4. Run `/mcp` and check `shelf` is connected; ask Claude to call `whoami`.

## claude.ai web

The custom connector UI takes the URL (`https://your-shelf-host/mcp`) and the bearer token directly; `${SHELF_URL}`/`${SHELF_TOKEN}` expansion is for Claude Code.

## Upload to the account marketplace

Not done: it could not be uploaded from the build environment. Add `shelf-plugin.zip` (or this folder) to the `claude-plugins` marketplace through the claude.ai plugin/marketplace settings. The exact menu path and whether a zip is required are unconfirmed; the existing plugins (`vault-tools`, `orchestrator`) use the same layout (`.claude-plugin/plugin.json` plus `skills/`).

Need a token for this plugin? Sign in to the Shelf web page, open `/account`, and create one under Tokens (pick the folders and read or read and write; it is shown once). No command line needed.
