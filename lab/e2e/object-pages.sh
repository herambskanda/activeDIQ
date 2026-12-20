#!/usr/bin/env bash
# The object pages on a real lab server: boots the lab-built server on the Samba lab, signs in through the
# product's API and runs web/e2e/object-history-live.spec.ts (find and open a seeded group, computer and
# contact; a user's History tab).
#
#   lab/e2e/object-pages.sh [EVIDENCE_DIR]     needs `make lab-up` (current seed) and `npm ci` in web/
#
# Screenshots hold directory rows, so by default they go to a new temporary directory (printed at the end),
# never into the repository. Docker rule on the shared host: run under `flock /home/khushi/AD/workflow/.docker.lock`.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
die() { echo "object-pages: $*" >&2; exit 1; }
[ -f "$root/lab/.lab.env" ] || die "no lab/.lab.env: run make lab-up"
# shellcheck disable=SC1091
set -a; . "$root/lab/.lab.env"; set +a
export LAB_CA="$root/lab/.lab-ca.pem"
out="${1:-$(mktemp -d "${TMPDIR:-/tmp}/object-pages.XXXXXX")}"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
dir="$(mktemp -d)"; chmod 700 "$dir"
trap '"$root/lab/e2e/boot-lab-server.sh" down "$dir" >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
"$root/lab/e2e/boot-lab-server.sh" up "$dir" >/dev/null
# shellcheck disable=SC1091
. "$dir/env"
python3 -I "$root/lab/e2e/mint_session.py" "$dir/server" "$ADIQ_BASE_URL" "$ADIQ_E2E_CA" "e2e-$(openssl rand -hex 3)" "$dir/session"
rc=0
(cd "$root/web" && ADIQ_E2E_SESSION="$(cat "$dir/session")" ADIQ_E2E_REQUIRE_LIVE=1 ADIQ_E2E_EVIDENCE_DIR="$out" \
  ADIQ_E2E_SYNC_MS="${ADIQ_E2E_SYNC_MS:-900000}" npx playwright test object-history-live --retries=0 --reporter=list) || rc=$?
[ "$rc" -eq 0 ] || die "the Playwright run failed (exit $rc)"
echo "object-pages: ok, screenshots in $out" >&2
