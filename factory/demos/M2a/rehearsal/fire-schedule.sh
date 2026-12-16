#!/usr/bin/env bash
# Scene 5 helper (M2a-F5): fire a report e-mail schedule now, through the API. The console has no Run now button.
# Same call as web/e2e/mail-schedule.spec.ts and lab/e2e/mail-e2e.sh:
#   POST /api/v1/reports/schedules/{id}/runs  with the session cookie and an X-CSRF-Token from GET /api/v1/auth/csrf.
#
#   fire-schedule.sh [SCHEDULE_ID] [--go]
#
# Dry run by default; --go fires it. Without SCHEDULE_ID the caller's only schedule is used (refuses if there
# are several). Takes no Docker lock and runs no Docker command.
# Env (source the env file printed by boot-lab-server.sh / prepare.sh boot-lab first):
#   ADIQ_BASE_URL  console origin     ADIQ_E2E_CA  CA pem for the lab TLS (optional)
#   ADIQ_SESSION   the session cookie VALUE (prepare.sh mint saves it in its state dir, mode 0600). Never printed.
#   ADIQ_MAIL_API  mail sink (only used to say where the mail should land)
set -euo pipefail
die() { echo "fire-schedule: $*" >&2; exit 1; }
id="" go=0
for a in "$@"; do
  case "$a" in
    --go) go=1 ;;
    -*) die "unknown option $a (usage: fire-schedule.sh [SCHEDULE_ID] [--go])" ;;
    *) [ -z "$id" ] || die "give at most one schedule id"; id="$a" ;;
  esac
done
[ -z "$id" ] || printf '%s' "$id" | grep -Eq '^[A-Za-z0-9-]{1,64}$' || die "schedule id has odd characters"
base="${ADIQ_BASE_URL:?ADIQ_BASE_URL is not set: source the boot env file}"
: "${ADIQ_SESSION:?ADIQ_SESSION is not set (the session cookie value; it is never printed)}"

cat <<PLAN
fire-schedule: what will happen
  1. read a CSRF token from  $base/api/v1/auth/csrf
  2. ${id:+fire schedule $id}${id:-find your schedule (GET /api/v1/reports/schedules), then fire it}
     POST $base/api/v1/reports/schedules/<id>/runs   (expect 202)
  3. the report e-mail should reach the sink (${ADIQ_MAIL_API:-ADIQ_MAIL_API not set}) within about 2 minutes, with the file attached
PLAN
[ "$go" -eq 1 ] || { echo "fire-schedule: dry run, nothing sent. Add --go to execute."; exit 0; }

# The cookie goes to curl through stdin config, so it never shows in argv or output.
call() { # METHOD PATH [extra curl args...]
  local method=$1 path=$2; shift 2
  local ca=()
  [ -z "${ADIQ_E2E_CA:-}" ] || ca=(--cacert "$ADIQ_E2E_CA")
  curl -sS --max-time 30 "${ca[@]}" -X "$method" "$@" --config - "$base$path" <<CFG
header = "Cookie: __Host-adiq_session=$ADIQ_SESSION"
CFG
}
csrf=$(call GET /api/v1/auth/csrf | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["value"])') || die "no CSRF token: is the session valid?"
if [ -z "$id" ]; then
  id=$(call GET /api/v1/reports/schedules | python3 -I -c '
import json,sys
items=json.load(sys.stdin).get("items",[])
if len(items)!=1: sys.exit("%d schedules found; pass the id" % len(items))
print(items[0]["id"])') || die "could not pick a schedule (create one in /reports/usr-03 first)"
fi
code=$(call POST "/api/v1/reports/schedules/$id/runs" -o /dev/null -w '%{http_code}' -H "X-CSRF-Token: $csrf")
[ "$code" = 202 ] || die "run answered HTTP $code (expected 202)"
echo "fire-schedule: schedule $id fired (202). Watch the mail sink for the report."
