#!/usr/bin/env bash
# Walking-skeleton proof (T-0671): boot the REAL lab-built server on a lab, sign in through the console, type a
# name, and assert the real user is found. One lab per run.
#
#   lab/e2e/run-skeleton-proof.sh windows   VM 119 (dc1, WS2025, LDAP signing + channel binding enforced)
#   lab/e2e/run-skeleton-proof.sh samba     the Samba lab of this worktree (make lab-up)
#
# windows needs, from the MAIN checkout (gitignored, absolute): WIN_LAB_ENV, WIN_LAB_CA; WIN_LAB_DC_ADDR,
# WIN_LAB_TLS_NAME default to 192.168.1.250 / dc1.win.activediq.test. The server binds with the svc-activediq keytab
# (T-1267, as lab/e2e/live-user-search.sh does): WIN_LAB_SVC_KEYTAB defaults to .win-lab-svc.keytab beside WIN_LAB_ENV
# (made by lab/windows/bin/gssapi-lab keytab); no service password reaches the server. The run holds with-dc1-lock for its whole
# length (runbook windows-lab.md section 10) and also writes the read-only dc1 proof. Its first step under the lock is
# lab/windows/bin/dc1-policy check (T-1273): dc1 not at LDAPServerIntegrity=2 / CBT=2 stops the run before the server boots.
# Evidence lands in factory/demos/evidence/T-0671/ (override: ADIQ_E2E_EVIDENCE_DIR). The server log is saved only
# after a scan proves none of the lab passwords, and none of the keytab's contents (lab/e2e/keytab-log-scan.py), is in it.
set -euo pipefail
mode="${1:-}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
die() { echo "run-skeleton-proof: $*" >&2; exit 1; }

case "$mode" in
windows)
  : "${WIN_LAB_ENV:?set WIN_LAB_ENV to the main checkout lab/windows/.win-lab.env}"
  : "${WIN_LAB_CA:?set WIN_LAB_CA to the main checkout lab/windows/.win-lab-ca.pem}"
  # Re-run under the dc1 lock (re-entrant: the marker is set once we hold it).
  if [ -z "${DIQ_DC1_LOCK_HELD:-}" ]; then
    exec "$root/lab/windows/bin/with-dc1-lock" -- "$0" "$@"
  fi
  # First step under the lock (T-1265 AC3, runbook windows-lab.md section 18): the proof claims "signing and channel binding
  # enforced", so stop, before the server boots or Playwright starts, unless dc1 reads LDAPServerIntegrity=2 and
  # LdapEnforceChannelBindingTokens=2 and refuses a cleartext bind with 8. set -e makes a non-zero exit (3) end this
  # script; dc1-policy names each value it read on stderr. No `|| true`, no continue-on-error.
  WIN_LAB_DC_ADDR="${WIN_LAB_DC_ADDR:-192.168.1.250}" "$root/lab/windows/bin/dc1-policy" check
  export WIN_LAB_DC_ADDR="${WIN_LAB_DC_ADDR:-192.168.1.250}" WIN_LAB_TLS_NAME="${WIN_LAB_TLS_NAME:-dc1.win.activediq.test}"
  svcpw="$(sed -n 's/^WIN_LAB_SVC_PASSWORD=//p' "$WIN_LAB_ENV" | head -1 | tr -d '"')"
  adminpw="$(sed -n 's/^WIN_LAB_ADMIN_PASSWORD=//p' "$WIN_LAB_ENV" | head -1 | tr -d '"')"
  # The service password is only read to scan the log for it; the server gets the keytab instead (T-1267).
  unset WIN_LAB_SVC_PASSWORD
  export WIN_LAB_SVC_KEYTAB="${WIN_LAB_SVC_KEYTAB:-$(dirname "$WIN_LAB_ENV")/.win-lab-svc.keytab}"
  [ -s "$WIN_LAB_SVC_KEYTAB" ] || die "no keytab at $WIN_LAB_SVC_KEYTAB: run lab/windows/bin/gssapi-lab keytab"
  keytab="$WIN_LAB_SVC_KEYTAB"
  ;;
samba)
  [ -f "$root/lab/.lab.env" ] || die "no lab/.lab.env: run make lab-up"
  # shellcheck disable=SC1091
  set -a; . "$root/lab/.lab.env"; set +a
  export LAB_CA="$root/lab/.lab-ca.pem"
  svcpw="$LAB_SVC_PASSWORD"; adminpw="$LAB_ADMIN_PASSWORD"; keytab=""
  # The Samba seed has no lab-user-01 (the Windows lab's name); create it, idempotently, in the managed OU.
  if ! docker exec "$LAB_CONTAINER" samba-tool user show lab-user-01 >/dev/null 2>&1; then
    docker exec "$LAB_CONTAINER" samba-tool user create lab-user-01 --random-password --userou=OU=Managed >/dev/null
  fi
  ;;
*) die "usage: $0 windows|samba" ;;
esac

export ADIQ_E2E_LAB="$mode" ADIQ_E2E_USER_SAM="${ADIQ_E2E_USER_SAM:-lab-user-01}"
export ADIQ_E2E_EVIDENCE_DIR="${ADIQ_E2E_EVIDENCE_DIR:-$root/factory/demos/evidence/T-0671}"
mkdir -p "$ADIQ_E2E_EVIDENCE_DIR"

if [ "$mode" = windows ]; then
  # D-0020: the DC policy before the run (registry must read signing=2 / CBT=2) ...
  python3 "$root/lab/windows/bin/skeleton-proof-evidence" > "$ADIQ_E2E_EVIDENCE_DIR/windows-dc1-before.txt"
  export ADIQ_E2E_RUN_START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  export ADIQ_E2E_VIDEO=1
fi
dir="$(mktemp -d)"
trap '"$root/lab/e2e/boot-lab-server.sh" down "$dir" >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
"$root/lab/e2e/boot-lab-server.sh" up "$dir" >/dev/null
# shellcheck disable=SC1091
. "$dir/env"

rc=0
(cd "$root/web" && npx playwright test walking-skeleton --retries=0 --reporter=list) || rc=$?

# Evidence: the server log, only if no lab secret is in it.
for s in "$svcpw" "$adminpw"; do
  if [ -n "$s" ] && grep -qF -- "$s" "$dir/server.log"; then die "a lab password is in the server log: not saving it"; fi
done
# A fixed-string grep cannot find key bytes: the scan looks for the keytab's contents, raw, hex and base64 (python3 -I).
if [ -n "$keytab" ]; then
  python3 -I "$root/lab/e2e/keytab-log-scan.py" "$keytab" "$dir/server.log" || die "keytab contents are in the server log (or the scan could not run): not saving it"
fi
grep -v '^$' "$dir/server.log" > "$ADIQ_E2E_EVIDENCE_DIR/$mode-server.log.txt"
if [ "$mode" = windows ]; then
  python3 "$root/lab/windows/bin/skeleton-proof-evidence" > "$ADIQ_E2E_EVIDENCE_DIR/windows-dc1-proof.txt" || rc=1
fi
echo "evidence: $ADIQ_E2E_EVIDENCE_DIR" >&2
exit "$rc"
