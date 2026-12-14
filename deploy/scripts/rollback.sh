#!/usr/bin/env bash
set -euo pipefail
usage() { echo 'Usage: rollback.sh [--dry-run | --execute --confirm TARGET] --mode systemd UNIT | --mode compose FILE ENV_FILE SERVICE IMAGE | --mode helm NAMESPACE RELEASE REVISION' >&2; exit 2; }
execute=0; confirm=; mode=; dry=0
while (($#)); do case "$1" in --execute) execute=1; shift;; --dry-run) dry=1; shift;; --confirm) (($# >= 2)) || usage; confirm=$2; shift 2;; --mode) (($# >= 2)) || usage; [[ -z "$mode" ]] || usage; mode=$2; shift 2;; systemd|compose|helm) [[ -z "$mode" ]] || usage; mode=$1; shift; break;; *) break;; esac; done
[[ -n "$mode" ]] || usage
(( !(execute && dry) )) || usage
case "$mode" in
 systemd)
  (($# == 1)) || usage; unit=$1
  [[ "$unit" =~ ^warden-(core|gateway|broker|sandboxd)(\.service)?$ ]] || usage
  target=$unit; cmd=(systemctl restart "$unit")
  echo 'Systemd: first manually install and verify the approved previous binary at the unit ExecStart path; this only restarts one unit.' ;;
 compose)
  (($# == 4)) || usage; file=$1; envfile=$2; service=$3; image=$4
  [[ -f "$file" && -f "$envfile" && "$service" =~ ^(core|gateway|broker|sandboxd)$ && "$image" == *@sha256:* ]] || usage
  target=$service; cmd=(docker compose --env-file "$envfile" -f "$file" up -d --no-deps --no-build "$service")
  echo "Compose uses the image in the supplied file, not an image argument. Before executing, verify its rendered service image equals $image."
  if ((execute)); then
    actual=$(docker compose --env-file "$envfile" -f "$file" config --images "$service")
    [[ "$actual" == "$image" ]] || { echo 'Rendered image does not match approved digest' >&2; exit 1; }
  fi ;;
 helm)
  (($# == 3)) || usage; namespace=$1; release=$2; revision=$3
  [[ "$namespace" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && "$release" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && "$revision" =~ ^[1-9][0-9]*$ ]] || usage
  target=$release; cmd=(helm rollback "$release" "$revision" --namespace "$namespace" --wait) ;;
 *) usage;;
esac
echo 'CAUTION: application rollback does not undo database migrations; verify schema compatibility and a tested backup before proceeding.' >&2
printf 'Command:'; printf ' %q' "${cmd[@]}"; printf '\n'
if ((execute)); then [[ "$confirm" == "$target" ]] || { echo "Confirmation must equal target: $target" >&2; exit 2; }; "${cmd[@]}"; else echo 'Dry run only; no changes made.'; fi
