# Backing up Shelf

Shelf keeps everything in one folder (`--data DIR`, for example `shelf-data/state/`). Back up the
whole folder, including any key material, or a restored server cannot sign as itself and federation
pairings (once implemented) break.

## What is in the data folder

- `shelf.toml` (SECRET): config with user and token hashes.
- `audit.log` (SECRET): access log.
- `shares.toml` (SECRET): hashes of share-link secrets.
- the notes and per-folder data (private).

## Backup (server keeps running)

```bash
mkdir -p backups && \
tar -C shelf-data -czf "backups/state-$(date +%F).tar.gz" state
```

Keep the archives private. Delete old ones with a pattern you have checked first, for example:

```bash
find backups -name 'state-*.tar.gz' -mtime +14 -delete
```

## Restore drill

Do this once before relying on the backups.

1. Extract into a scratch folder, never over the live data: `tar -C /tmp/restore-test -xzf backups/state-<date>.tar.gz`
2. Compare with the live copy: `diff -rq shelf-data/state /tmp/restore-test/state` (expect differences only in files written after the backup).
3. Start a second instance with `--data /tmp/restore-test/state` on another port, check `/healthz` and one login.
4. Remove the scratch folder (it holds copies of secrets).

For a real restore, stop Shelf, move the damaged folder aside (do not delete it), extract, start.

## Keep backups private

- Do not attach a backup to a share link, a chat or a git repository.
- Print nothing from `shelf.toml` into logs or terminal scrollback.
- Encrypt backups that leave the machine (for example `gpg -c`), with the passphrase stored separately.
