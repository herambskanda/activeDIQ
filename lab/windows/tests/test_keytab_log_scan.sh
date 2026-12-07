#!/usr/bin/env bash
# Offline proof (M1-F4 S1) of lab/e2e/keytab-log-scan.py: the server log is refused when it holds the lab keytab's
# CONTENTS (not its path): the whole file in base64, or any 16-byte window of it that is not all printable text,
# raw or as hex. A fixed-string grep for a password cannot catch that, so the proof script runs this scan as well.
# The keytab here is random bytes made for the test; no lab file is read.
#   SCAN=<path> runs the cases against another scanner (a sabotaged copy must make the leak cases FAIL).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
SCAN="${SCAN:-$REPO/lab/e2e/keytab-log-scan.py}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fails=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails+1)); }

# A keytab-shaped file: printable text (realm, principal) around 64 random key bytes.
python3 -I - "$T" <<'PY'
import os, sys
t = sys.argv[1]
kt = b"\x05\x02WIN.ACTIVEDIQ.TEST" + b"svc-activediq" + os.urandom(64) + b"\x00\x12more-printable-text"
open(t + "/svc.keytab", "wb").write(kt)
open(t + "/key16.raw", "wb").write(kt[30:46])        # 16 bytes inside the random part
open(t + "/key15.raw", "wb").write(kt[30:45])        # one byte short
open(t + "/other.raw", "wb").write(os.urandom(16))   # unrelated random bytes
PY
KT="$T/svc.keytab"
base='2026-12-07T10:00:00Z server listening; connected to dc1.win.activediq.test as svc-activediq (kerberos, keytab)'
scan() { python3 -I "$SCAN" "$KT" "$1" >"$T/out" 2>&1; rc=$?; }

printf '%s\n' "$base" > "$T/clean.log"
scan "$T/clean.log"; [ "$rc" = 0 ] && ok "a clean log passes" || bad "clean log refused (rc=$rc): $(cat "$T/out")"

{ cat "$T/clean.log"; printf 'realm WIN.ACTIVEDIQ.TEST principal svc-activediq\n'; } > "$T/text.log"
scan "$T/text.log"; [ "$rc" = 0 ] && ok "printable keytab text (realm, principal) alone is not a leak" || bad "printable text refused (rc=$rc)"

{ cat "$T/clean.log"; cat "$T/other.raw"; echo; python3 -I -c 'import os,sys;sys.stdout.write(os.urandom(16).hex())'; echo; } > "$T/unrelated.log"
scan "$T/unrelated.log"; [ "$rc" = 0 ] && ok "unrelated random bytes and hex pass" || bad "unrelated bytes refused (rc=$rc)"

{ cat "$T/clean.log"; cat "$T/key15.raw"; echo; python3 -I -c 'import sys;sys.stdout.write(open(sys.argv[1],"rb").read().hex())' "$T/key15.raw"; echo; } > "$T/short.log"
scan "$T/short.log"; [ "$rc" = 0 ] && ok "15 key bytes (one short of a window), raw and hex, pass" || bad "15-byte fragment refused (rc=$rc)"

{ cat "$T/clean.log"; cat "$T/key16.raw"; echo; } > "$T/raw.log"
scan "$T/raw.log"; [ "$rc" = 1 ] && ok "16 raw key bytes: refused (exit 1)" || bad "raw 16-byte window not refused (rc=$rc)"

{ cat "$T/clean.log"; python3 -I -c 'import sys;sys.stdout.write(open(sys.argv[1],"rb").read().hex())' "$T/key16.raw"; echo; } > "$T/hex.log"
scan "$T/hex.log"; [ "$rc" = 1 ] && ok "16 key bytes as lowercase hex: refused" || bad "hex window not refused (rc=$rc)"

{ cat "$T/clean.log"; python3 -I -c 'import sys;sys.stdout.write(open(sys.argv[1],"rb").read().hex().upper())' "$T/key16.raw"; echo; } > "$T/HEX.log"
scan "$T/HEX.log"; [ "$rc" = 1 ] && ok "16 key bytes as uppercase hex: refused" || bad "uppercase hex window not refused (rc=$rc)"

{ cat "$T/clean.log"; base64 -w0 "$KT"; echo; } > "$T/b64.log"
scan "$T/b64.log"; [ "$rc" = 1 ] && ok "the whole keytab in base64: refused" || bad "base64 keytab not refused (rc=$rc)"

{ cat "$T/clean.log"; printf 'keytab path %s\n' "$KT"; } > "$T/path.log"
scan "$T/path.log"; [ "$rc" = 0 ] && ok "the keytab PATH alone is not a leak (contents only)" || bad "path alone refused (rc=$rc)"

# the message must not repeat the secret
scan "$T/raw.log"
grep -qF "$(python3 -I -c 'import sys;sys.stdout.write(open(sys.argv[1],"rb").read().hex())' "$T/key16.raw")" "$T/out" 2>/dev/null && bad "the refusal printed key bytes" || ok "the refusal does not print key bytes"
grep -q 'keytab' "$T/out" && ok "the refusal names the keytab" || bad "refusal message does not name the keytab"

# fail closed: empty or missing keytab, missing log
: > "$T/empty.keytab"; python3 -I "$SCAN" "$T/empty.keytab" "$T/clean.log" >/dev/null 2>&1; [ "$?" = 2 ] && ok "an empty keytab is an error (exit 2), not a pass" || bad "empty keytab did not fail closed"
python3 -I "$SCAN" "$T/none.keytab" "$T/clean.log" >/dev/null 2>&1; [ "$?" = 2 ] && ok "a missing keytab is an error (exit 2)" || bad "missing keytab did not fail closed"
python3 -I "$SCAN" "$KT" "$T/none.log" >/dev/null 2>&1; [ "$?" = 2 ] && ok "a missing log is an error (exit 2)" || bad "missing log did not fail closed"

echo
[ "$fails" = 0 ] && echo "all keytab log scan cases passed" || echo "$fails case(s) FAILED"
exit "$fails"
