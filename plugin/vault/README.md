# Vault plugin

Connects Claude to a Vault notes server (MCP at `${VAULT_URL}/mcp`) and adds the `vault` skill (tool names, checksum and conflict rules, trash, grants, `@alias/` paths, inbox, access requests).

## Contents

- `.claude-plugin/plugin.json`: manifest (name `vault`, 0.2.0, MIT)
- `.mcp.json`: HTTP MCP server `vault`, url `${VAULT_URL}/mcp`, header `Authorization: Bearer ${VAULT_TOKEN}`
- `skills/vault/SKILL.md`

## Install (Claude Code)

1. Get a token from the Vault admin. It is shown once. Never commit it.
2. Set the server address and the token where Claude Code starts, before launching it: `export VAULT_URL=https://your-vault-host` and `export VAULT_TOKEN=...` (shell profile or settings `env`).
3. Add the plugin: `claude plugin marketplace add selbereth/claude-plugins` then `claude plugin install vault@selbereth`, or locally `claude --plugin-dir ./vault`.
4. Run `/mcp` and check `vault` is connected; ask Claude to call `whoami`.

## claude.ai web

The custom connector UI takes the URL (`https://your-vault-host/mcp`) and the bearer token directly; `${VAULT_URL}`/`${VAULT_TOKEN}` expansion is for Claude Code.

## Upload to the account marketplace

Not done: it could not be uploaded from the build environment. Add `vault-plugin.zip` (or this folder) to the `claude-plugins` marketplace through the claude.ai plugin/marketplace settings. The exact menu path and whether a zip is required are unconfirmed; the existing plugins (`vault-tools`, `orchestrator`) use the same layout (`.claude-plugin/plugin.json` plus `skills/`).

Need a token for this plugin? Sign in to the Vault web page, open `/account`, and create one under Tokens (pick the folders and read or read and write; it is shown once). No command line needed.
