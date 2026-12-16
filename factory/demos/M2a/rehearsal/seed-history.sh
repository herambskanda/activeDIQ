#!/usr/bin/env bash
# Scene 4 seed (M2a-F4): disable, move and rename ONE lab user so the History tab has rows to show.
#
#   seed-history.sh demo-USERNAME [--go]
#
# Dry run by default: prints what will change and what History should show, touches nothing.
# --go runs samba-tool inside the lab DC container with docker exec. This script takes NO Docker lock:
# the caller holds it (flock -o /home/khushi/AD/workflow/.docker.lock bash seed-history.sh ... --go).
# Refuses any account whose name does not start with "demo-".
# Env: ADIQ_REHEARSAL_TARGET_OU  relative DN to move the user to (default OU=Rehearsal-Moved,OU=Managed)
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
die() { echo "seed-history: $*" >&2; exit 1; }
user="" go=0
for a in "$@"; do
  case "$a" in
    --go) go=1 ;;
    -*) die "unknown option $a (usage: seed-history.sh demo-USERNAME [--go])" ;;
    *) [ -z "$user" ] || die "give exactly one account"; user="$a" ;;
  esac
done
[ -n "$user" ] || die "usage: seed-history.sh demo-USERNAME [--go]"
case "$user" in demo-*) ;; *) die "refusing '$user': only accounts starting with demo- may be changed" ;; esac
printf '%s' "$user" | grep -Eq '^demo-[A-Za-z0-9._-]{1,40}$' || die "refusing '$user': use letters, digits, dot, dash, underscore only"
new="${user}-renamed"
target="${ADIQ_REHEARSAL_TARGET_OU:-OU=Rehearsal-Moved,OU=Managed}"
printf '%s' "$target" | grep -Eq '^OU=[A-Za-z0-9 _-]+(,OU=[A-Za-z0-9 _-]+)*$' || die "bad ADIQ_REHEARSAL_TARGET_OU '$target'"
[ -f "$root/lab/.lab.env" ] || die "no lab/.lab.env: run lab-up first"
# shellcheck disable=SC1091
set -a; . "$root/lab/.lab.env"; set +a
: "${LAB_CONTAINER:?LAB_CONTAINER missing from lab/.lab.env}"
sam() { docker exec "$LAB_CONTAINER" samba-tool "$@"; }

cat <<PLAN
seed-history: what will change in the lab ($LAB_CONTAINER)
  1. disable account            $user
  2. move it to                 $target (created first if it does not exist)
  3. rename it (sAMAccountName and name)  $user -> $new
After the next sync, History on the user's page should show:
  - Edited (account disabled)
  - Moved to $target
  - Renamed $user -> $new
  - "who: not recorded" on each row; no delete rows
PLAN
[ "$go" -eq 1 ] || { echo "seed-history: dry run, nothing changed. Add --go to execute."; exit 0; }

sam user show "$user" >/dev/null 2>&1 || die "no such user $user in the lab"
if ! sam ou list 2>/dev/null | grep -Fxq "$target"; then
  sam ou create "$target" >/dev/null
fi
sam user disable "$user"
sam user move "$user" "$target"
sam user rename "$user" --samaccountname="$new" --force-new-cn="$new"
echo "seed-history: done. Wait for the next sync, then refresh the History tab of $new."
