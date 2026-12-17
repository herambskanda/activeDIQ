#!/bin/sh
# The packaged server image can verify a public mail relay (M2a-F5 S4). FROM scratch has no root certificates, so the
# Dockerfile copies the pinned Mozilla bundle to /etc/ssl/certs/ca-certificates.crt, where Go looks. This test:
#   1. checks the bundle against its pin file (a tampered bundle or a wrong pin must FAIL: proven below);
#   2. builds the Dockerfile over the same layout the release build uses (placeholder `server` and `migration-parser` files: nothing is run)
#      and requires the image's copy to be byte-identical to the pinned bundle, root-owned and not writable;
#   3. requires the Dockerfile to set no relaxed mail or egress default (no ENV for the egress settings).
# Needs docker (a daemon, to build and to copy a file out of a created container) and python3. Run from anywhere.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
cid=""
tag="activediq-mailimg-test:$$"
cleanup() {
  [ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1 || true
  docker rmi -f "$tag" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() { echo "mail_image_test: $*" >&2; exit 1; }

# check_pin BUNDLE PIN: 0 when the bundle's SHA-256 is the pinned one.
check_pin() {
  want=$(awk '$1 == "sha256" && NF == 2 { print $2 }' "$2")
  [ "${#want}" -eq 64 ] || return 2
  got=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$got" = "$want" ]
}

check_pin "$here/cacert.pem" "$here/cacert.pem.pin" || fail "cacert.pem does not match cacert.pem.pin"
grep -q '^## Certificate data from Mozilla as of:' "$here/cacert.pem" || fail "cacert.pem is not the Mozilla bundle"
grep -q 'https://curl.se/ca/cacert.pem' "$here/cacert.pem.pin" || fail "the pin file names no source URL"

# The check must fail when it should: a changed bundle, and a pin with another hash.
cp "$here/cacert.pem" "$tmp/tampered.pem"
echo "# tampered" >> "$tmp/tampered.pem"
if check_pin "$tmp/tampered.pem" "$here/cacert.pem.pin"; then fail "a tampered bundle passed the pin check"; fi
printf 'sha256 %064d\n' 0 > "$tmp/badpin"
if check_pin "$here/cacert.pem" "$tmp/badpin"; then fail "a wrong pin passed the pin check"; fi

grep -q 'cacert.pem /etc/ssl/certs/ca-certificates.crt' "$here/Dockerfile.server" || fail "Dockerfile.server does not copy the bundle to /etc/ssl/certs/ca-certificates.crt"
if grep -E '^[[:space:]]*ENV[[:space:]]+ACTIVEDIQ_EGRESS' "$here/Dockerfile.server" >/dev/null; then fail "the image sets an egress default"; fi

ctx="$tmp/ctx"
mkdir -p "$ctx/tls" "$ctx/blobs"
cp "$here/Dockerfile.server" "$ctx/Dockerfile"
cp "$here/cacert.pem" "$ctx/cacert.pem"
printf '#!/placeholder\n' > "$ctx/server"
printf '#!/placeholder\n' > "$ctx/migration-parser"
docker build -q -t "$tag" "$ctx" >/dev/null || fail "docker build failed"
cid=$(docker create "$tag") || fail "docker create failed"
docker cp "$cid:/etc/ssl/certs/ca-certificates.crt" "$tmp/image-roots.pem" || fail "the image has no /etc/ssl/certs/ca-certificates.crt"
cmp -s "$tmp/image-roots.pem" "$here/cacert.pem" || fail "the image's root bundle differs from the pinned cacert.pem"
mode=$(docker cp "$cid:/etc/ssl/certs/ca-certificates.crt" - | tar -tvf - | awk '{print $1, $2}' | head -1)
[ "$mode" = "-rw-r--r-- 0/0" ] || fail "the image's root bundle is '$mode', want -rw-r--r-- 0/0 (root-owned, not writable by the service)"
# The service user (not root) must be able to open every directory on the way to the bundle.
listing=$(docker cp "$cid:/etc" - | tar -tvf -)
for d in etc/ etc/ssl/ etc/ssl/certs/; do
  got=$(printf '%s\n' "$listing" | awk -v d="$d" '$NF == d { print $1 }')
  [ "$got" = "drwxr-xr-x" ] || fail "the image directory /$d is '$got', want drwxr-xr-x (the service user cannot reach the root bundle)"
done
echo "mail_image_test: ok"
