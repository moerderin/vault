# Shelf plugin

Connects Claude to a Shelf notes server (`https://shelf.example.com`, MCP at `/mcp`) and adds the `shelf` skill (tool names, checksum and conflict rules, trash, grants, `@alias/` paths, inbox).

## Contents

- `.claude-plugin/plugin.json`: manifest (name `shelf`, 0.1.0, MIT)
- `.mcp.json`: HTTP MCP server `shelf`, header `Authorization: Bearer ${SHELF_TOKEN}`
- `skills/shelf/SKILL.md`

## Install (Claude Code)

1. Get a token from the Shelf admin. It is shown once. Never commit it.
2. Set it where Claude Code starts: `export SHELF_TOKEN=...` (shell profile or settings `env`).
3. Add the plugin from your marketplace: `/plugin install shelf@claude-plugins`, or locally `claude --plugin-dir ./shelf`.
4. Run `/mcp` and check `shelf` is connected; ask Claude to call `whoami`.

## claude.ai web

The custom connector UI takes the URL (`https://shelf.example.com/mcp`) and the bearer token directly; `${SHELF_TOKEN}` expansion is for Claude Code.

## Upload to the account marketplace

Not done: it could not be uploaded from the build environment. Add `shelf-plugin.zip` (or this folder) to the `claude-plugins` marketplace through the claude.ai plugin/marketplace settings. The exact menu path and whether a zip is required are unconfirmed; the existing plugins (`vault-tools`, `orchestrator`) use the same layout (`.claude-plugin/plugin.json` plus `skills/`).
