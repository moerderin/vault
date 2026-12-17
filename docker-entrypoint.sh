#!/bin/sh
# Vault container entrypoint.
#
# First start: if /data/vault.toml does not exist and VAULT_HOST is set, run `vault init` once
#   VAULT_HOST          public DNS name of this server, for example vault.example.org
#   VAULT_PUBLIC        1 (default) = https site (--public); 0 = plain http (LAN or testing)
#   VAULT_TRUST_PROXY   optional, only read at init: comma-separated proxy addresses or CIDRs as
#                       Vault sees them, for example 172.18.0.1/32. Written into vault.toml.
# Later starts never touch the config. Secrets are never printed (init prints only the public
# key fingerprint). Any other command (docker run IMAGE vault add-user ...) is executed as given.
set -eu

if [ "${1:-}" = "vault" ] && [ "${2:-}" = "serve" ] && [ ! -e /data/vault.toml ]; then
  if [ -n "${VAULT_HOST:-}" ]; then
    if [ "${VAULT_PUBLIC:-1}" = "0" ]; then
      vault init --data /data --host "$VAULT_HOST" || { echo "entrypoint: vault init failed (exit $?); data dir: $(ls -ld /data 2>&1), uid $(id -u)" >&2; exit 1; }
    else
      vault init --data /data --host "$VAULT_HOST" --public || { echo "entrypoint: vault init failed (exit $?); data dir: $(ls -ld /data 2>&1), uid $(id -u)" >&2; exit 1; }
    fi
    if [ ! -s /data/vault.toml ]; then
      echo "entrypoint: vault init exited 0 but /data/vault.toml is missing (is $(command -v vault) the real vault binary? $(vault --version 2>&1 | head -n 1)); /data: $(ls -la /data 2>&1)" >&2
      exit 1
    fi
    if [ -n "${VAULT_TRUST_PROXY:-}" ]; then
      # Accept only digits, hex, dots, colons, slashes and commas (IPv4/IPv6 CIDR lists).
      case "$VAULT_TRUST_PROXY" in
        *[!0-9a-fA-F.:/,]*) echo "entrypoint: VAULT_TRUST_PROXY has invalid characters; edit /data/vault.toml by hand" >&2; exit 1 ;;
      esac
      list=$(printf '%s' "$VAULT_TRUST_PROXY" | sed 's/[^,][^,]*/"&"/g; s/,/, /g')
      # `vault init` writes a commented-out or empty `trust_proxy = []` line above [peer]; replace it.
      sed "s|^#* *trust_proxy = \[\]\$|trust_proxy = [$list]|" /data/vault.toml > /data/vault.toml.new
      if grep -q '^trust_proxy = \["' /data/vault.toml.new; then
        chmod 600 /data/vault.toml.new && mv /data/vault.toml.new /data/vault.toml
        echo "entrypoint: trust_proxy set from VAULT_TRUST_PROXY"
      else
        rm -f /data/vault.toml.new
        echo "entrypoint: could not set trust_proxy automatically; edit /data/vault.toml by hand (see docs/BROTHER-SETUP.md)" >&2
        exit 1
      fi
    fi
  else
    echo "entrypoint: /data/vault.toml missing and VAULT_HOST not set; starting with built-in defaults. Set VAULT_HOST=<public name> for a proper first run." >&2
  fi
fi

exec "$@"
