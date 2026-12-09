#!/bin/sh
# Renders packaging/linux-oci/compose.tls.yaml with `docker compose config` and checks that exports work out of the
# box (M2a-F5 S2): a named volume for the blob directory is mounted where ACTIVEDIQ_BLOB_DIR points, and the root
# filesystem stays read-only with the non-root user. Needs docker compose (no daemon needed to render).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/base.yaml" <<'Y'
services:
  server:
    image: activediq-server:test
Y
out=$(ACTIVEDIQ_TLS_HOST_DIR="$tmp/tls" docker compose -f "$tmp/base.yaml" -f "$here/compose.tls.yaml" config --format json)
fail() { echo "compose_test: $*" >&2; exit 1; }
j() { printf '%s' "$out" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
[ "$(j 'd["services"]["server"]["environment"]["ACTIVEDIQ_BLOB_DIR"]')" = "/var/lib/activediq/blobs" ] || fail "ACTIVEDIQ_BLOB_DIR is not /var/lib/activediq/blobs"
[ "$(j 'any(v["type"]=="volume" and v["target"]=="/var/lib/activediq/blobs" and v["source"]=="blobs" for v in d["services"]["server"]["volumes"])')" = "True" ] || fail "no named volume blobs at /var/lib/activediq/blobs"
[ "$(j '"blobs" in d.get("volumes", {})')" = "True" ] || fail "the volume blobs is not declared"
[ "$(j 'd["services"]["server"]["read_only"]')" = "True" ] || fail "the root filesystem is not read-only"
[ "$(j 'd["services"]["server"]["user"]')" = "10001:10001" ] || fail "the user is not 10001:10001"
echo "compose_test: ok"
