#!/bin/sh
# Shelf container entrypoint.
#
# First start: if /data/shelf.toml does not exist and SHELF_HOST is set, run `shelf init` once
#   SHELF_HOST          public DNS name of this server, for example shelf.example.org
#   SHELF_PUBLIC        1 (default) = https site (--public); 0 = plain http (LAN or testing)
#   SHELF_TRUST_PROXY   optional, only read at init: comma-separated proxy addresses or CIDRs as
#                       Shelf sees them, for example 172.18.0.1/32. Written into shelf.toml.
# Later starts never touch the config. Secrets are never printed (init prints only the public
# key fingerprint). Any other command (docker run IMAGE shelf add-user ...) is executed as given.
set -eu

if [ "${1:-}" = "shelf" ] && [ "${2:-}" = "serve" ] && [ ! -e /data/shelf.toml ]; then
  if [ -n "${SHELF_HOST:-}" ]; then
    if [ "${SHELF_PUBLIC:-1}" = "0" ]; then
      shelf init --data /data --host "$SHELF_HOST" || { echo "entrypoint: shelf init failed (exit $?); data dir: $(ls -ld /data 2>&1), uid $(id -u)" >&2; exit 1; }
    else
      shelf init --data /data --host "$SHELF_HOST" --public || { echo "entrypoint: shelf init failed (exit $?); data dir: $(ls -ld /data 2>&1), uid $(id -u)" >&2; exit 1; }
    fi
    if [ ! -s /data/shelf.toml ]; then
      echo "entrypoint: shelf init exited 0 but /data/shelf.toml is missing (is $(command -v shelf) the real shelf binary? $(shelf --version 2>&1 | head -n 1)); /data: $(ls -la /data 2>&1)" >&2
      exit 1
    fi
    if [ -n "${SHELF_TRUST_PROXY:-}" ]; then
      # Accept only digits, hex, dots, colons, slashes and commas (IPv4/IPv6 CIDR lists).
      case "$SHELF_TRUST_PROXY" in
        *[!0-9a-fA-F.:/,]*) echo "entrypoint: SHELF_TRUST_PROXY has invalid characters; edit /data/shelf.toml by hand" >&2; exit 1 ;;
      esac
      list=$(printf '%s' "$SHELF_TRUST_PROXY" | sed 's/[^,][^,]*/"&"/g; s/,/, /g')
      # `shelf init` writes a commented-out or empty `trust_proxy = []` line above [peer]; replace it.
      sed "s|^#* *trust_proxy = \[\]\$|trust_proxy = [$list]|" /data/shelf.toml > /data/shelf.toml.new
      if grep -q '^trust_proxy = \["' /data/shelf.toml.new; then
        chmod 600 /data/shelf.toml.new && mv /data/shelf.toml.new /data/shelf.toml
        echo "entrypoint: trust_proxy set from SHELF_TRUST_PROXY"
      else
        rm -f /data/shelf.toml.new
        echo "entrypoint: could not set trust_proxy automatically; edit /data/shelf.toml by hand (see docs/BROTHER-SETUP.md)" >&2
        exit 1
      fi
    fi
  else
    echo "entrypoint: /data/shelf.toml missing and SHELF_HOST not set; starting with built-in defaults. Set SHELF_HOST=<public name> for a proper first run." >&2
  fi
fi

exec "$@"
