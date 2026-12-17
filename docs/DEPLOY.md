# Deploying Vault

Status: example only, not a hardened production guide. Vault is alpha software.

## What you need

- A release binary (`cargo build --release`, see `server/BUILDING.md`) for the host's architecture.
  The example `deploy/docker-compose.yaml` runs it in the stock `debian:12-slim` image, so no Rust
  toolchain is needed on the server.
- A TLS reverse proxy in front of Vault if it is reachable from the internet (see `docs/PUBLIC-HARDENING.md`).

## 1. Install the binary

```bash
mkdir -p vault-data/bin vault-data/state
cp target/release/vault vault-data/bin/vault
chmod 755 vault-data/bin/vault
chown -R 1000:1000 vault-data
```

## 2. Create the first user and token

The subcommands are `serve`, `add-user`, `set-password`, `grant`, `add-token`, `hash-token` and
`new-token`. Run `vault` with no arguments for the usage text.

```bash
vault add-user alice --admin --data vault-data/state
vault grant alice projects/ readwrite --data vault-data/state
vault add-token alice my-agent --grant projects/:readwrite --data vault-data/state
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

- `vault.toml` (user password hashes, token hashes) and any signing keys.
- `audit.log` (who accessed what).
- Every token printed by `new-token` or `add-token`.
- All backups of the data folder.

`read_only: true` in the compose file means any write outside `/data` and `/tmp` fails. This is intended.

## Container image (alternative to the binary)

The repository builds a container image, `ghcr.io/selbereth/vault`, with `.github/workflows/image.yml`
(tests, then a container smoke test, then push). Status: **untested until the first CI run**.

```bash
cp docker-compose.example.yml compose.yaml        # edit VAULT_HOST (and VAULT_TRUST_PROXY) first
docker compose up -d
docker compose exec vault vault add-user alice --admin
docker compose exec vault vault grant alice / readwrite --as alice
docker compose exec vault vault add-token alice my-agent --grant projects/:readwrite --as alice
```

- First start: if `/data/vault.toml` does not exist and `VAULT_HOST` is set, the entrypoint runs
  `vault init --data /data --host "$VAULT_HOST" --public` (`VAULT_PUBLIC=0` omits `--public`).
- `VAULT_TRUST_PROXY` (comma-separated addresses or CIDRs) is written into `vault.toml` at that first
  init only. Later, edit `trust_proxy` in `vault.toml` by hand (copy it out with `docker compose cp`).
- The image runs as uid 10001 with state in `/data` (a volume); for a bind mount, `chown -R 10001:10001` it.
- Upgrade: `docker compose pull && docker compose up -d`.
