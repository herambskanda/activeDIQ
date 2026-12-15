#!/usr/bin/env bash
# Boots a REAL, lab-built activeDIQ server for the console end-to-end suites (T-0855).
#
#   lab/e2e/boot-lab-server.sh up   [DIR]   build, start PostgreSQL + the server, write DIR/env
#   lab/e2e/boot-lab-server.sh down [DIR]   stop the server and remove the PostgreSQL container
#
# DIR defaults to a fresh mktemp directory (printed). `up` writes DIR/env: source it, then run
#   ADIQ_BASE_URL=... npm --prefix web run e2e -- webauthn-sign-in
# Nothing here is a secret worth keeping: the database and the KEK passphrase are random per boot,
# live under DIR (mode 0700) and in the container, and die with `down`.
# Needs: go, node/npm (web/node_modules installed), docker, openssl, curl.
set -euo pipefail

cmd="${1:-}"; dir="${2:-}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PG_IMAGE="${ADIQ_E2E_PG_IMAGE:-postgres:16-alpine}"

die() { echo "boot-lab-server: $*" >&2; exit 1; }

case "$cmd" in
up)
  [ -n "$dir" ] || dir="$(mktemp -d)"
  mkdir -p "$dir"; chmod 700 "$dir"; dir="$(cd "$dir" && pwd)"
  # 1. The console is embedded in the server binary (ADR-0001 tier W): build it unless the caller already did.
  if [ -z "$(find "$root/internal/webui/dist" -mindepth 1 ! -name .gitkeep -print -quit)" ]; then
    (cd "$root" && make web-embed) >&2   # build noise to stderr: stdout is only the directory (DIR=$(… up))
  fi
  # 2. The lab build: the only build that has `account add-passkey` (labpasskey_lab.go). ADIQ_E2E_BUILD_TAGS set
  # to the empty string builds the production profile instead (lab/prod-add-directory.sh).
  tags="${ADIQ_E2E_BUILD_TAGS-lab}"
  # shellcheck disable=SC2086 # no tags must add no argument
  (cd "$root" && go build -p=2 ${tags:+-tags "$tags"} -o "$dir/server" ./cmd/server)
  # 3. PostgreSQL with the install's roles; migrations applied as the owner role, like the installer.
  pgpass="$(openssl rand -hex 16)"; apppass="$(openssl rand -hex 16)"; ownpass="$(openssl rand -hex 16)"
  cid="$(docker run -d --rm -e POSTGRES_PASSWORD="$pgpass" -p 127.0.0.1::5432 "$PG_IMAGE")"
  echo "$cid" > "$dir/pg.cid"
  # The official postgres image starts a throwaway server to run initdb scripts, stops it, then
  # starts the real one. pg_isready can pass against that throwaway server, so a client connecting
  # right after can get "terminating connection due to administrator command" when it shuts down.
  # Wait for "ready to accept connections" to appear twice in the log (init server, then real one)
  # before trusting pg_isready.
  pg_ready_count() { docker logs "$cid" 2>&1 | grep -c 'ready to accept connections' || true; }
  for _ in $(seq 1 60); do
    [ "$(pg_ready_count)" -ge 2 ] && docker exec "$cid" pg_isready -U postgres -q 2>/dev/null && break
    sleep 1
  done
  [ "$(pg_ready_count)" -ge 2 ] || die "PostgreSQL did not come up"
  psql_() { docker exec -i "$cid" psql -v ON_ERROR_STOP=1 -q -U postgres "$@"; }
  psql_ -d postgres <<SQL
CREATE ROLE activediq_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$ownpass';
CREATE ROLE activediq_app   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$apppass';
CREATE ROLE activediq_catrust NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT activediq_catrust TO activediq_owner;
CREATE DATABASE activediq OWNER activediq_owner;
SQL
  # lo_create and the other large-object functions are executable by PUBLIC and only the superuser may revoke
  # that; the runtime role must not reach them (T-1352, store.Open refuses it).
  psql_ -d activediq <<'SQL'
DO $lo$
DECLARE f record;
BEGIN
  FOR f IN SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args FROM pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname LIKE 'lo\_%' OR p.proname IN ('loread', 'lowrite'))
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION pg_catalog.%I(%s) FROM PUBLIC', f.proname, f.args);
  END LOOP;
END
$lo$;
SQL
  # pg_notify, pg_logical_emit_message and the session-level advisory locks are open to PUBLIC too and are channels
  # shared by every tenant (T-2558); the migration runner keeps pg_advisory_lock(bigint).
  psql_ -d activediq <<'SQL'
DO $ch$
DECLARE f record;
BEGIN
  FOR f IN SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args FROM pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname IN ('pg_notify', 'pg_logical_emit_message')
      OR p.proname ~ '^pg_(try_)?advisory_lock(_shared)?$')
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION pg_catalog.%I(%s) FROM PUBLIC', f.proname, f.args);
  END LOOP;
END
$ch$;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO activediq_owner;
SQL
  for f in $(ls "$root"/migrations/*.sql | sort); do
    docker exec -i "$cid" psql -v ON_ERROR_STOP=1 -q -U activediq_owner -d activediq < "$f" >/dev/null || die "migration $(basename "$f") failed"
  done
  port="$(docker port "$cid" 5432/tcp | head -1 | sed 's/.*://')"
  # 4. The installation KEK (passphrase provider) and the server settings.
  # The export blob directory (M2a-F5 S2): exports work in the lab with no extra setup, as they do in the packaged
  # compose file (compose.tls.yaml mounts a volume at the same default).
  mkdir -p "$dir/kek" "$dir/tls" "$dir/blobs"; chmod 700 "$dir/kek" "$dir/tls" "$dir/blobs"
  # The lab chooses its custody model explicitly in the env file below (FF-KEY-3: shipped config never defaults it).
  openssl rand -hex 24 > "$dir/kek.pass"; chmod 600 "$dir/kek.pass"
  apiport="$(node -e 'const s=require("net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')"
  # 3b. The lab mail sink (M2a-F5 S4): Mailpit from lab/docker-compose.yml (digest-pinned), loopback ports free per boot,
  # STARTTLS certificate from a per-run CA. The server may call 127.0.0.1 only because the allow-list below says so,
  # and trusts the sink through ACTIVEDIQ_EGRESS_CA_FILE (in addition to its system roots).
  mailsmtp="$(node -e 'const s=require("net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')"
  mailapi="$(node -e 'const s=require("net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')"
  sh "$root/lab/bin/mail-sink-tls.sh" "$dir/mail-tls" >&2
  mailproj="adiq-mail-$(basename "$dir" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n' '-')"
  echo "$mailproj" > "$dir/mail.project"
  LAB_MAIL_SMTP_PORT=$mailsmtp LAB_MAIL_API_PORT=$mailapi LAB_MAIL_TLS_DIR="$dir/mail-tls" \
    docker compose -p "$mailproj" -f "$root/lab/docker-compose.yml" up -d --wait --wait-timeout 90 mail-sink >&2 \
    || die "the mail sink did not become healthy"
  # The lab harness provisions a passphrase keystore (kek.pass above), so it names that provider itself, per boot.
  # It is a harness choice, not a default of the product (keys-custody-design: no default custody model).
  kek_provider=passphrase
  cat > "$dir/env" <<ENV
export ACTIVEDIQ_DATABASE_DSN='postgres://activediq_app:$apppass@127.0.0.1:$port/activediq?sslmode=disable'
export ACTIVEDIQ_KEK_PROVIDER=$kek_provider
export ACTIVEDIQ_KEK_DIR='$dir/kek'
export ACTIVEDIQ_KEK_PASSPHRASE_FILE='$dir/kek.pass'
export ACTIVEDIQ_API_ADDR=127.0.0.1:$apiport
export ACTIVEDIQ_API_TLS_DIR='$dir/tls'
export ACTIVEDIQ_BLOB_DIR='$dir/blobs'
export ACTIVEDIQ_PUBLIC_URL=https://localhost:$apiport
export ACTIVEDIQ_EGRESS_ALLOW=127.0.0.1/32
export ACTIVEDIQ_EGRESS_CA_FILE='$dir/mail-tls/ca.pem'
export ADIQ_MAIL_SMTP_HOST=127.0.0.1
export ADIQ_MAIL_SMTP_PORT=$mailsmtp
export ADIQ_MAIL_API=http://127.0.0.1:$mailapi
export ADIQ_BASE_URL=https://localhost:$apiport
export ADIQ_E2E_SERVER_BIN='$dir/server'
export ADIQ_E2E_CA='$dir/tls/api-cert.pem'
export NODE_EXTRA_CA_CERTS='$dir/tls/api-cert.pem'
ENV
  chmod 600 "$dir/env"
  # shellcheck disable=SC1090,SC1091
  . "$dir/env"
  "$dir/server" kek init >&2
  # 5. Start it; wait for the readiness probe (this is process start-up, not test synchronisation).
  "$dir/server" > "$dir/server.log" 2>&1 &
  echo $! > "$dir/server.pid"
  for _ in $(seq 1 60); do
    ls "$dir"/tls/*.pem >/dev/null 2>&1 && curl -sf --cacert "$(ls "$dir"/tls/*.pem | head -1)" "https://localhost:$apiport/health/ready" >/dev/null 2>&1 && break
    kill -0 "$(cat "$dir/server.pid")" 2>/dev/null || { cat "$dir/server.log" >&2; die "the server exited"; }
    sleep 1
  done
  ls "$dir"/tls/ >&2
  echo "up: source $dir/env" >&2
  echo "$dir"
  ;;
down)
  [ -n "$dir" ] || die "usage: down DIR"
  [ ! -f "$dir/server.pid" ] || kill "$(cat "$dir/server.pid")" 2>/dev/null || true
  [ ! -f "$dir/mail.project" ] || docker compose -p "$(cat "$dir/mail.project")" -f "$root/lab/docker-compose.yml" down -v >/dev/null 2>&1 || true
  [ ! -f "$dir/pg.cid" ] || docker stop "$(cat "$dir/pg.cid")" >/dev/null 2>&1 || true
  ;;
*) die "usage: $0 up [DIR] | down DIR" ;;
esac
