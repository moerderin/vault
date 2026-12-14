# Deploying Shelf

Status: example only, not a hardened production guide. Shelf is alpha software.

## What you need

- A release binary (`cargo build --release`, see `server/BUILDING.md`) for the host's architecture.
  The example `deploy/docker-compose.yaml` runs it in the stock `debian:12-slim` image, so no Rust
  toolchain is needed on the server.
- A TLS reverse proxy in front of Shelf if it is reachable from the internet (see `docs/PUBLIC-HARDENING.md`).

## 1. Install the binary

```bash
mkdir -p shelf-data/bin shelf-data/state
cp target/release/shelf shelf-data/bin/shelf
chmod 755 shelf-data/bin/shelf
chown -R 1000:1000 shelf-data
```

## 2. Create the first user and token

The subcommands are `serve`, `add-user`, `set-password`, `grant`, `add-token`, `hash-token` and
`new-token`. Run `shelf` with no arguments for the usage text.

```bash
shelf add-user alice --admin --data shelf-data/state
shelf grant alice projects/ readwrite --data shelf-data/state
shelf add-token alice my-agent --grant projects/:readwrite --data shelf-data/state
```

The token is printed once; only its hash is stored.

## 3. Start

```bash
docker compose -f deploy/docker-compose.yaml up -d
curl -s http://127.0.0.1:8040/healthz
```

## Upgrade

Copy the new binary next to the old one, `mv` it into place, restart the container. State is kept.
Take a backup first (`docs/BACKUP.md`).

## What is secret

- `shelf.toml` (user password hashes, token hashes) and any signing keys.
- `audit.log` (who accessed what).
- Every token printed by `new-token` or `add-token`.
- All backups of the data folder.

`read_only: true` in the compose file means any write outside `/data` and `/tmp` fails. This is intended.
