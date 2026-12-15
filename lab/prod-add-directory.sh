#!/usr/bin/env bash
# The production-profile proof (M2a-F3 S7, A11): server and connector built WITHOUT lab tags (labbootstrap_off.go),
# no seeded connection, no manual SQL. An admin creates a connection on the screen, issues a token, enrols a real
# connector with it over the fleet listener, verifies, activates, finds a Samba user and runs a report
# (web/e2e/prod-add-directory.spec.ts). Run it with `make lab-test-prod-add-directory` under the Docker lock.
#
# Needs this worktree's Samba lab up, plus go, node, docker, curl, openssl, python3 and iproute2.
# Evidence: factory/demos/evidence/M2a-F3/ (override: ADIQ_E2E_EVIDENCE_DIR). No Playwright trace is kept: it would
# hold the connector token and the console passwords. The API transcript redacts the token.
# Windows dc1 is not used.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
die() { echo "prod-add-directory: $*" >&2; exit 1; }

[ -f "$root/lab/.lab.env" ] || die "no lab/.lab.env: run make lab-up"
# Sourced without `set -a`: no LAB_* variable reaches the server or the connector.
# shellcheck disable=SC1091
. "$root/lab/.lab.env"
unset WIN_LAB_DC_ADDR
export -n LAB_LDAPS_PORT LAB_SVC_PASSWORD LAB_ADMIN_PASSWORD LAB_USER_PASSWORD

# The fleet server certificate refuses loopback names (ADR-0008), so components dial the host's address on the
# Docker bridge: not loopback, and not reachable from outside the host.
fleet_host="${ADIQ_PROD_FLEET_HOST:-$(ip -4 -o addr show docker0 | awk '{sub(/\/.*/, "", $4); print $4; exit}')}"
[ -n "$fleet_host" ] || die "no docker0 address: set ADIQ_PROD_FLEET_HOST to a non-loopback address of this host"
fleet_port="$(node -e 'const s=require("net").createServer().listen(0,process.argv[1],()=>{console.log(s.address().port);s.close()})' "$fleet_host")"

work="$(mktemp -d)"; chmod 700 "$work"
dir="$(mktemp -d "$work/srv.XXXXXXXX")" # its name is the mail compose project: unique per run
trap '"$root/lab/e2e/boot-lab-server.sh" down "$dir" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
conn="$work/connector"; mkdir -m 700 "$conn"

# The user the proof searches for, and the connector's keytab: the lab's delegated, non-admin service account.
sam=lab-user-01
if ! docker exec "$LAB_CONTAINER" samba-tool user show "$sam" >/dev/null 2>&1; then
  docker exec "$LAB_CONTAINER" samba-tool user create "$sam" --random-password --userou=OU=Managed >/dev/null
fi
# Static text only: AES encryption types for the account, then export its keys inside the container.
docker exec -i "$LAB_CONTAINER" sh -eu <<'SH'
ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null <<LDIF
dn: $(ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=svc-activediq)' dn | sed -n 's/^dn: //p')
changetype: modify
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 24
LDIF
rm -f /tmp/prod-add.keytab
samba-tool domain exportkeytab /tmp/prod-add.keytab --principal=svc-activediq@LAB.ACTIVEDIQ.TEST >/dev/null 2>&1
SH
docker cp "$LAB_CONTAINER:/tmp/prod-add.keytab" "$conn/svc.keytab" >/dev/null
docker exec "$LAB_CONTAINER" rm -f /tmp/prod-add.keytab
cp "$root/lab/.lab-ca.pem" "$conn/dc-ca.pem"
chmod 600 "$conn/svc.keytab" "$conn/dc-ca.pem"

# Always rebuild the embedded console: a stale one would prove an old screen.
(cd "$root" && make web-embed) >&2
(cd "$root" && go build -p=2 -o "$work/connector-bin" ./cmd/connector)

export ACTIVEDIQ_FLEET_ADDR="$fleet_host:$fleet_port" ACTIVEDIQ_FLEET_ENDPOINTS="$fleet_host:$fleet_port"
ADIQ_E2E_BUILD_TAGS="" "$root/lab/e2e/boot-lab-server.sh" up "$dir" >/dev/null
# shellcheck disable=SC1091
. "$dir/env"
for bin in "$dir/server" "$work/connector-bin"; do
  info="$(go version -m "$bin")" || die "cannot inspect $bin"
  if grep -qE -- '-tags=.*lab' <<<"$info"; then die "$bin was built with the lab tag"; fi
done
# The pin is public (ADR-0008 item 3); the operator reads it from the start-up log.
pin="$(grep -oE 'sha256:[0-9a-f]{64}' <(grep -F 'fleet listening' "$dir/server.log") | head -1)"
[ -n "$pin" ] || die "the server logged no fleet pin: is the fleet listener on?"

export ADIQ_PROD_CONNECTOR_BIN="$work/connector-bin" ADIQ_PROD_CONNECTOR_DIR="$conn"
export ADIQ_PROD_FLEET="$fleet_host:$fleet_port" ADIQ_PROD_PIN="$pin"
export ADIQ_PROD_DC="localhost:$LAB_LDAPS_PORT" ADIQ_PROD_KDC="localhost:$LAB_KRB_PORT"
export ADIQ_PROD_SERVER_LOG="$dir/server.log" ADIQ_PROD_USER_SAM="$sam"
export ADIQ_E2E_EVIDENCE_DIR="${ADIQ_E2E_EVIDENCE_DIR:-$root/factory/demos/evidence/M2a-F3}"
mkdir -p "$ADIQ_E2E_EVIDENCE_DIR"

rc=0
(cd "$root/web" && npx playwright test prod-add-directory --retries=0 --reporter=list --output="$work/results") || rc=$?

# The logs are saved only when no lab password and no keytab content is in them.
for log in "$dir/server.log" "$conn/connector.log"; do
  [ -f "$log" ] || continue
  for s in "$LAB_SVC_PASSWORD" "$LAB_ADMIN_PASSWORD" "$LAB_USER_PASSWORD"; do
    if grep -qF -- "$s" "$log"; then die "a lab password is in $(basename "$log"): not saving it"; fi
  done
  python3 -I "$root/lab/e2e/keytab-log-scan.py" "$conn/svc.keytab" "$log" || die "keytab contents are in $(basename "$log") (or the scan could not run): not saving it"
  if grep -qE 'enr1\.[0-9a-fA-F-]+\.[A-Za-z0-9_-]{20,}' "$log"; then die "an enrolment token is in $(basename "$log"): not saving it"; fi
  cp "$log" "$ADIQ_E2E_EVIDENCE_DIR/$(basename "$log").txt"
done
echo "evidence: $ADIQ_E2E_EVIDENCE_DIR" >&2
exit "$rc"
