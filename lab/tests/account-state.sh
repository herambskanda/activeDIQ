#!/bin/bash
# Account-state lab rows on Samba (T-1135): LAB-LK, LAB-PS, LAB-PW, LAB-AX. Run: make lab-test-account-state
# Runs lab/tests/account_state_live.py inside the DC container, copies the snapshot and raw observations out
# (lab/.account-state/, gitignored) for the Go engine comparison and the run log, then restores the lab.
set -uo pipefail
cd "$(dirname "$0")/../.."
. lab/.lab.env
COMPOSE="docker compose -p $COMPOSE_PROJECT_NAME -f lab/docker-compose.yml"
OUT=lab/.account-state
mkdir -p "$OUT"
$COMPOSE exec -T -e LAB_SVC_PASSWORD="$LAB_SVC_PASSWORD" -e LAB_USER_PASSWORD="$LAB_USER_PASSWORD" \
  -e SNAPSHOT=/tmp/account-state-snapshot.json dc python3 - < lab/tests/account_state_live.py | tee "$OUT/run.log"
rc=${PIPESTATUS[0]}
for f in account-state-snapshot.json account-state-snapshot.json.obs.json; do
  $COMPOSE exec -T dc cat "/tmp/$f" > "$OUT/$f" 2>/dev/null || true
done
exit "$rc"
