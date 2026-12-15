#!/usr/bin/env bash
# M2a rehearsal helper: wraps the EXISTING lab scripts only (no product code, no new tooling).
#
#   prepare.sh <action> [--go]
#
# Actions:
#   lab-up      make lab-up                      Samba lab up (first run 3-4 min; keeps seeded state)
#   lab-reset   make lab-reset                   restore the lab to its seeded snapshot (between rehearsals)
#   boot-lab    lab/e2e/boot-lab-server.sh up    lab-built server + PostgreSQL + mail sink, seeded connection
#                                                (scenes 3, 4, 5); prints the env file to source
#   boot-prod   same with ADIQ_E2E_BUILD_TAGS="" production build, no connection (scene 2 by hand)
#   mint        lab/e2e/mint_session.py          create the console account and a session for the booted server
#   proof-add   make lab-test-prod-add-directory automated scene-2 proof (about 1 min plus the build)
#   proof-mail  lab/e2e/mail-e2e.sh              automated scene-5 proof (about 15 min)
#   down        boot-lab-server.sh down + make lab-down   stop what THIS script booted (by saved PID only)
#
# Default is a DRY RUN: it prints what it would do and exits. --go executes.
# Run from the demo tree (a detached worktree of main). Never touches /home/khushi/AD/live-product, never uses
# port 35007 (the boot script picks free loopback ports per boot; this script refuses if one comes out as 35007),
# never kills by pattern. Docker lane: takes `flock -o /home/khushi/AD/workflow/.docker.lock`, and refuses to run
# if the DOCKER_LOCK_FREE check fails (the lock is already held, so another session is using Docker).
# Night lane rule: only 23:00-08:00 IST for runs over 15 min (proof-mail, first lab-up) per m2-sessions.md.
set -euo pipefail

LOCK=/home/khushi/AD/workflow/.docker.lock
FORBIDDEN_PORT=35007
action="${1:-}"; go=0
[ "${2:-}" = "--go" ] && go=1
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
sha="$(git -C "$root" rev-parse --short=9 HEAD 2>/dev/null || echo nogit)"
state="${REHEARSAL_STATE:-/home/khushi/AD/workflow/logs/m2a-rehearsal/$sha}"
die() { echo "prepare: $*" >&2; exit 1; }

case "$root" in /home/khushi/AD/live-product*) die "refusing to run inside live-product" ;; esac
case "$action" in lab-up|lab-reset|boot-lab|boot-prod|mint|proof-add|proof-mail|down) ;;
  *) sed -n '2,22p' "${BASH_SOURCE[0]}" >&2; exit 2 ;; esac

describe() {
  echo "prepare: action=$action tree=$root ($sha) state-dir=$state"
  echo "prepare: lock: flock -o $LOCK (refuses if DOCKER_LOCK_FREE check fails: lock already held)"
  case "$action" in
    lab-up)     echo "  would run: make -C $root lab-up" ;;
    lab-reset)  echo "  would run: make -C $root lab-reset" ;;
    boot-lab)   echo "  would run: ADIQ_E2E_BUILD_TAGS=lab $root/lab/e2e/boot-lab-server.sh up $state/server  (web-embed, go build, PG16 container, mail sink)" ;;
    boot-prod)  echo "  would run: ADIQ_E2E_BUILD_TAGS= $root/lab/e2e/boot-lab-server.sh up $state/server  (production profile)" ;;
    mint)       echo "  would run: python3 -I $root/lab/e2e/mint_session.py <server> <base-url> <ca> e2e-<rand> $state/session" ;;
    proof-add)  echo "  would run: make -C $root lab-test-prod-add-directory  (evidence: $state/evidence-add)" ;;
    proof-mail) echo "  would run: $root/lab/e2e/mail-e2e.sh $state/evidence-mail" ;;
    down)       echo "  would run: $root/lab/e2e/boot-lab-server.sh down $state/server (uses its saved server.pid and pg.cid), then make -C $root lab-down" ;;
  esac
}

# The DOCKER_LOCK_FREE check: a non-blocking probe of the lock. Only the dry run and the first entry do it.
lock_free() { ( flock -n 9 ) 9>"$LOCK" 2>/dev/null; }

if [ "$go" -ne 1 ]; then
  describe
  echo "prepare: DRY RUN. Add --go to execute."
  lock_free && echo "prepare: DOCKER_LOCK_FREE check: free now" || echo "prepare: DOCKER_LOCK_FREE check: HELD now (--go would refuse)"
  exit 0
fi

if [ -z "${PREPARE_LOCKED:-}" ]; then
  describe
  lock_free || die "DOCKER_LOCK_FREE check failed: $LOCK is held by another run. Wait for it; do not bypass the Docker guard."
  [ -x "$root/lab/e2e/boot-lab-server.sh" ] || die "not a demo tree: no lab/e2e/boot-lab-server.sh"
  echo "prepare: taking the lock (waits up to 20 min)"
  # -o: servers this script starts never inherit the lock (14 Dec lesson).
  PREPARE_LOCKED=1 exec flock -o -w 1200 "$LOCK" "${BASH_SOURCE[0]}" "$action" --go
fi

mkdir -p "$state"; chmod 700 "$state"
not_forbidden_port() {
  [ -f "$1/env" ] || return 0
  if grep -qE "[:=]$FORBIDDEN_PORT([^0-9]|$)" "$1/env"; then
    "$root/lab/e2e/boot-lab-server.sh" down "$1" || true
    die "the boot picked port $FORBIDDEN_PORT; torn down. Boot again."
  fi
}

case "$action" in
  lab-up)    make -C "$root" lab-up ;;
  lab-reset) make -C "$root" lab-reset ;;
  boot-lab|boot-prod)
    [ ! -f "$state/server/server.pid" ] || die "a server is already recorded in $state/server: run 'down --go' first"
    tags=lab; [ "$action" = boot-prod ] && tags=""
    [ -f "$root/lab/.lab.env" ] || die "no lab/.lab.env: run lab-up first"
    ADIQ_E2E_BUILD_TAGS="$tags" "$root/lab/e2e/boot-lab-server.sh" up "$state/server" >/dev/null
    not_forbidden_port "$state/server"
    echo "prepare: booted. Next: source $state/server/env   (base URL is in ADIQ_BASE_URL; mail sink UI port in ADIQ_MAIL_API)"
    ;;
  mint)
    [ -f "$state/server/env" ] || die "boot first"
    # shellcheck disable=SC1091
    . "$state/server/env"
    python3 -I "$root/lab/e2e/mint_session.py" "$state/server/server" "$ADIQ_BASE_URL" "$ADIQ_E2E_CA" "e2e-$(openssl rand -hex 3)" "$state/session"
    echo "prepare: session cookie value saved in $state/session (mode 0600). The console password and TOTP key were NOT printed by this script; read mint_session.py output above."
    ;;
  proof-add) ADIQ_E2E_EVIDENCE_DIR="$state/evidence-add" make -C "$root" lab-test-prod-add-directory ;;
  proof-mail) "$root/lab/e2e/mail-e2e.sh" "$state/evidence-mail" ;;
  down)
    if [ -d "$state/server" ]; then "$root/lab/e2e/boot-lab-server.sh" down "$state/server"; else echo "prepare: no server recorded in $state"; fi
    make -C "$root" lab-down
    ;;
esac
echo "prepare: $action done"
