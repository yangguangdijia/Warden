#!/usr/bin/env bash
set -euo pipefail
usage() { echo 'Usage: restore.sh --backup DIRECTORY --verify-only | TARGET_DATABASE_URL=... restore.sh --backup DIRECTORY --confirm DATABASE_NAME' >&2; exit 2; }
backup= confirm= verify=0
while (($#)); do case "$1" in --backup) (($# >= 2)) || usage; backup=$2; shift 2;; --confirm) (($# >= 2)) || usage; confirm=$2; shift 2;; --verify-only) verify=1; shift;; *) usage;; esac; done
[[ -n "$backup" ]] || usage
if ((verify)); then [[ -z "$confirm" ]] || usage; else [[ -n "${TARGET_DATABASE_URL:-}" && -n "$confirm" ]] || usage; fi
command -v sha256sum >/dev/null; command -v pg_restore >/dev/null
[[ -f "$backup/backup.dump" && -f "$backup/SHA256SUMS" ]] || { echo 'Backup or manifest missing' >&2; exit 1; }
[[ $(wc -l < "$backup/SHA256SUMS") -eq 1 ]] && LC_ALL=C grep -Eq '^[0-9a-f]{64}  backup\.dump$' "$backup/SHA256SUMS" || { echo 'Invalid manifest' >&2; exit 1; }
(cd -- "$backup" && sha256sum -c SHA256SUMS)
pg_restore --list "$backup/backup.dump" >/dev/null
if ((verify)); then echo 'Checksum and archive structure verified; no database changed'; exit 0; fi
command -v psql >/dev/null
# The operator must isolate the target: the preflight and restore use separate connections.
if ! identity=$(psql --no-password --dbname="$TARGET_DATABASE_URL" -XAt -v ON_ERROR_STOP=1 -c "SELECT current_database()" 2>/dev/null); then echo 'Target connection failed' >&2; exit 1; fi
[[ "$identity" == "$confirm" && "$identity" != postgres && "$identity" != template0 && "$identity" != template1 ]] || { echo 'Target confirmation mismatch or protected database' >&2; exit 1; }
if ! objects=$(psql --no-password --dbname="$TARGET_DATABASE_URL" -XAt -v ON_ERROR_STOP=1 -c "SELECT (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema') + (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema') + (SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname !~ '^pg_' AND nspname NOT IN ('information_schema','public')) + (SELECT count(*) FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND t.typtype IN ('e','d','c','r','m') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=t.typrelid)) + (SELECT count(*) FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql');" 2>/dev/null); then echo 'Target inspection failed' >&2; exit 1; fi
[[ "$objects" == 0 ]] || { echo 'Target is not empty; use a dedicated empty database' >&2; exit 1; }
echo 'Restoring to explicitly confirmed isolated database' >&2
if ! pg_restore --no-password --exit-on-error --single-transaction --clean --if-exists --no-owner --no-privileges --dbname="$TARGET_DATABASE_URL" "$backup/backup.dump" 2>/dev/null; then echo 'Restore failed; transaction rolled back when supported' >&2; exit 1; fi
echo 'Restore completed; validate migrations and audit chain before cutover.'
