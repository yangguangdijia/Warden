#!/usr/bin/env bash
set -euo pipefail
umask 077
usage() { echo 'Usage: WARDEN_DATABASE_URL=... backup.sh --output DIRECTORY' >&2; exit 2; }
output=
while (($#)); do case "$1" in --output) (($# >= 2)) || usage; output=$2; shift 2;; *) usage;; esac; done
[[ -n "${WARDEN_DATABASE_URL:-}" && -n "$output" && -d "$output" ]] || usage
command -v pg_dump >/dev/null; command -v sha256sum >/dev/null
stamp=$(date -u +%Y%m%dT%H%M%SZ)
bundle="$output/warden-$stamp"
mkdir -m 700 -- "$bundle" || { echo 'Timestamped backup directory already exists or cannot be created' >&2; exit 1; }
# Publish the manifest only after pg_dump succeeds.
if ! pg_dump --no-password --format=custom --no-owner --no-privileges --dbname="$WARDEN_DATABASE_URL" --file="$bundle/backup.dump" 2>/dev/null; then
  echo 'pg_dump failed; incomplete directory has no manifest' >&2; exit 1
fi
(cd -- "$bundle" && sha256sum backup.dump > SHA256SUMS)
echo 'Backup and checksum created in the timestamped output directory'
