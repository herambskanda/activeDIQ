#!/usr/bin/env bash
# Offline proof (T-1273, from T-1265 AC3) that `lab/e2e/run-skeleton-proof.sh windows` checks dc1's LDAP policy
# FIRST and stops when dc1 is not at LDAPServerIntegrity=2 / LdapEnforceChannelBindingTokens=2.
#
# No lab, no WinRM, no browser. The script under test is copied into a throwaway tree whose lab/windows/bin/dc1-policy,
# lab/e2e/boot-lab-server.sh and `npx` are stubs that log that they ran. The real with-dc1-lock is used (throwaway lock file).
#
#   1. dc1 reads LDAPServerIntegrity=1  -> non-zero, the message names the value, the server was not booted, Playwright did not run
#   2. dc1 reads CBT=1                  -> same
#   3. dc1 at 2/2                       -> the script goes on: boots the server, runs Playwright, exits 0
#   4. order: the first thing run under the lock is `dc1-policy check`, before the lab env is read or anything is booted
#   5. no `|| true` / continue-on-error on the call (static read of the script)
#   6. the Samba run does not need dc1 and does not call dc1-policy
#   7. (M1-F4 S1) the server gets the keytab (WIN_LAB_SVC_KEYTAB, default beside the env file) and no service password
#   8. (M1-F4 S1) a server log holding keytab bytes is refused and not saved; a missing keytab stops the run before boot
# Sabotage: SCRIPT=<path to a copy without the guard> must make cases 1, 2 and 4 FAIL (see the advance note).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
SCRIPT="${SCRIPT:-$REPO/lab/e2e/run-skeleton-proof.sh}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fails=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails+1)); }

# DIQ_DC1_PREFLIGHT_DONE=1 below: the real with-dc1-lock would run dc1-preflight (not copied into the tree; it needs the network).
# A throwaway repo tree: <T>/tree/lab/{e2e,windows/bin} + web/, stubs record into $T/calls.
TREE="$T/tree"; mkdir -p "$TREE/lab/e2e" "$TREE/lab/windows/bin" "$TREE/web" "$T/stubs"
cp "$SCRIPT" "$TREE/lab/e2e/run-skeleton-proof.sh"
cp "$REPO/lab/e2e/keytab-log-scan.py" "$TREE/lab/e2e/keytab-log-scan.py"
cp "$REPO/lab/windows/bin/with-dc1-lock" "$TREE/lab/windows/bin/with-dc1-lock"
cat > "$TREE/lab/windows/bin/dc1-policy" <<'EOF'
#!/usr/bin/env bash
echo "dc1-policy $*" >> "$STUB_CALLS"
if [ "${STUB_DC1:-2/2}" = "2/2" ]; then echo "dc1-policy: enforced"; exit 0; fi
case "$STUB_DC1" in
  integrity1) echo "LDAPServerIntegrity = 1" >&2; echo "dc1-policy: NOT ENFORCED: LDAPServerIntegrity is 1, need 2" >&2 ;;
  cbt1)       echo "LdapEnforceChannelBindingTokens = 1" >&2; echo "dc1-policy: NOT ENFORCED: LdapEnforceChannelBindingTokens is 1, need 2" >&2 ;;
esac
exit 3
EOF
cat > "$TREE/lab/e2e/boot-lab-server.sh" <<'EOF'
#!/usr/bin/env bash
echo "boot-lab-server $1" >> "$STUB_CALLS"
if [ "$1" = up ]; then mkdir -p "$2"; echo "server started" > "$2/server.log"; [ -z "${STUB_LOG_EXTRA:-}" ] || cat "$STUB_LOG_EXTRA" >> "$2/server.log"; : > "$2/env"; fi
exit 0
EOF
cat > "$TREE/lab/windows/bin/skeleton-proof-evidence" <<'EOF'
#!/usr/bin/env python3
print("stub dc1 proof")
EOF
cat > "$T/stubs/npx" <<'EOF'
#!/usr/bin/env bash
echo "npx $*" >> "$STUB_CALLS"
echo "env keytab=${WIN_LAB_SVC_KEYTAB:-} svcpw=${WIN_LAB_SVC_PASSWORD:+set}" >> "$STUB_CALLS"
exit 0
EOF
chmod +x "$TREE"/lab/windows/bin/* "$TREE/lab/e2e/"*.sh "$T/stubs/npx"
# A lab env file whose reading is observable: the guard must run before the script touches it.
LABENV="$T/win-lab.env"; printf 'WIN_LAB_SVC_PASSWORD="svc-secret-for-test"\nWIN_LAB_ADMIN_PASSWORD="adm-secret-for-test"\n' > "$LABENV"
: > "$T/ca.pem"
# The lab keytab beside the env file (what `gssapi-lab keytab` writes): random bytes, 0600.
python3 -I -c 'import os,sys;open(sys.argv[1],"wb").write(b"\x05\x02WIN.TEST"+os.urandom(64))' "$T/.win-lab-svc.keytab"; chmod 600 "$T/.win-lab-svc.keytab"

run_windows() {  # $1 = STUB_DC1; sets rc, out (stdout+stderr), $T/calls
  : > "$T/calls"
  out="$(env -u DIQ_DC1_LOCK_HELD DIQ_DC1_PREFLIGHT_DONE=1 STUB_CALLS="$T/calls" STUB_DC1="$1" DIQ_DC1_LOCK="$T/dc1.lock" DIQ_DC1_LOCK_WAIT=30 \
         PATH="$T/stubs:$PATH" WIN_LAB_ENV="$LABENV" WIN_LAB_CA="$T/ca.pem" \
         ADIQ_E2E_EVIDENCE_DIR="$T/evidence" \
         bash "$TREE/lab/e2e/run-skeleton-proof.sh" windows 2>&1)"
  rc=$?
}

# 1. integrity 1
run_windows integrity1
[ "$rc" != 0 ] && ok "dc1 LDAPServerIntegrity=1: exit $rc (non-zero)" || bad "dc1 at LDAPServerIntegrity=1 but the script exited 0"
grep -q "LDAPServerIntegrity is 1" <<<"$out" && ok "message names the value read (LDAPServerIntegrity is 1)" || bad "message does not name the value: $out"
grep -q '^boot-lab-server' "$T/calls" && bad "server was booted although dc1 is not at 2/2" || ok "server not booted"
grep -q '^npx' "$T/calls" && bad "Playwright ran although dc1 is not at 2/2" || ok "Playwright did not run"

# 2. CBT 1
run_windows cbt1
[ "$rc" != 0 ] && ok "dc1 CBT=1: exit $rc (non-zero)" || bad "dc1 at CBT=1 but the script exited 0"
grep -q "LdapEnforceChannelBindingTokens is 1" <<<"$out" && ok "message names the CBT value" || bad "message does not name the CBT value: $out"
grep -qE '^(boot-lab-server|npx)' "$T/calls" && bad "server/Playwright started with CBT=1" || ok "nothing started with CBT=1"

# 3. 2/2 passes
run_windows 2/2
[ "$rc" = 0 ] && ok "dc1 at 2/2: the script passes (exit 0)" || bad "dc1 at 2/2 but exit $rc: $out"
grep -q '^boot-lab-server up' "$T/calls" && grep -q '^npx .*walking-skeleton' "$T/calls" && ok "at 2/2 it boots the server and runs Playwright" || bad "at 2/2 it did not go on: $(tr '\n' ';' < "$T/calls")"

# 4. order: dc1-policy check is the first recorded call, and it runs under the lock
[ "$(head -1 "$T/calls")" = "dc1-policy check" ] && ok "first call is 'dc1-policy check'" || bad "first call was: $(head -1 "$T/calls")"
n_check="$(grep -c '^dc1-policy check$' "$T/calls")"
[ "$n_check" = 1 ] && ok "dc1-policy check ran exactly once" || bad "dc1-policy check ran $n_check times"

# 5. static: the call has no escape hatch, and it is the first command after the lock re-exec
line="$(grep -n 'dc1-policy' "$SCRIPT" | grep -v '^[0-9]*:\s*#' | head -1)"
[ -n "$line" ] && ok "script calls dc1-policy" || bad "script has no dc1-policy call"
grep -E 'dc1-policy' "$SCRIPT" | grep -v '^\s*#' | grep -qE '\|\||continue-on-error|set \+e|if !|;\s*true' \
  && bad "dc1-policy call can be ignored: $line" || ok "dc1-policy call has no || / set +e / continue-on-error"
lock_ln="$(grep -n 'with-dc1-lock" --' "$SCRIPT" | head -1 | cut -d: -f1)"
pol_ln="$(grep -n 'dc1-policy' "$SCRIPT" | grep -v '^[0-9]*:\s*#' | head -1 | cut -d: -f1)"
env_ln="$(grep -n 'sed -n .s/^WIN_LAB_SVC_PASSWORD' "$SCRIPT" | head -1 | cut -d: -f1)"
[ -n "$lock_ln" ] && [ -n "$pol_ln" ] && [ "$pol_ln" -gt "$lock_ln" ] && [ "$pol_ln" -lt "${env_ln:-9999}" ] \
  && ok "dc1-policy (line $pol_ln) comes after the lock (line $lock_ln) and before the env is read (line ${env_ln:-?})" \
  || bad "dc1-policy line $pol_ln is not between lock $lock_ln and env read ${env_ln:-?}"

# 6. samba: no dc1 involvement (it has its own lab; a stub that fails would otherwise break it)
if grep -q 'samba)' "$SCRIPT"; then
  sed -n '/^samba)/,/^  ;;/p' "$SCRIPT" | grep -q 'dc1-policy' && bad "the samba branch calls dc1-policy" || ok "the samba branch does not call dc1-policy"
fi

# 7. keytab, not password
run_windows 2/2
grep -q "^env keytab=$T/.win-lab-svc.keytab svcpw=$" "$T/calls" \
  && ok "the server env has WIN_LAB_SVC_KEYTAB (default beside the env file) and no WIN_LAB_SVC_PASSWORD" \
  || bad "server env wrong: $(grep '^env ' "$T/calls")"
OTHER="$T/other.keytab"; cp "$T/.win-lab-svc.keytab" "$OTHER"
: > "$T/calls"
out="$(env -u DIQ_DC1_LOCK_HELD DIQ_DC1_PREFLIGHT_DONE=1 STUB_CALLS="$T/calls" STUB_DC1=2/2 DIQ_DC1_LOCK="$T/dc1.lock" DIQ_DC1_LOCK_WAIT=30 PATH="$T/stubs:$PATH" \
       WIN_LAB_ENV="$LABENV" WIN_LAB_CA="$T/ca.pem" WIN_LAB_SVC_KEYTAB="$OTHER" WIN_LAB_SVC_PASSWORD=ambient-secret ADIQ_E2E_EVIDENCE_DIR="$T/evidence" \
       bash "$TREE/lab/e2e/run-skeleton-proof.sh" windows 2>&1)"; rc=$?
grep -q "^env keytab=$OTHER svcpw=$" "$T/calls" && ok "WIN_LAB_SVC_KEYTAB set by the caller is kept; an ambient service password is dropped" || bad "override/unset wrong: $(grep '^env ' "$T/calls") rc=$rc"

# 8. the log scan and the missing keytab
head -c 16 "$T/.win-lab-svc.keytab" >/dev/null
python3 -I -c 'import sys;d=open(sys.argv[1],"rb").read();sys.stdout.buffer.write(d[20:36]+b"\n")' "$T/.win-lab-svc.keytab" > "$T/leak.txt"
rm -rf "$T/evidence"; : > "$T/calls"
out="$(env -u DIQ_DC1_LOCK_HELD DIQ_DC1_PREFLIGHT_DONE=1 STUB_CALLS="$T/calls" STUB_DC1=2/2 STUB_LOG_EXTRA="$T/leak.txt" DIQ_DC1_LOCK="$T/dc1.lock" DIQ_DC1_LOCK_WAIT=30 PATH="$T/stubs:$PATH" \
       WIN_LAB_ENV="$LABENV" WIN_LAB_CA="$T/ca.pem" ADIQ_E2E_EVIDENCE_DIR="$T/evidence" bash "$TREE/lab/e2e/run-skeleton-proof.sh" windows 2>&1)"; rc=$?
[ "$rc" != 0 ] && ok "keytab bytes in the server log: exit $rc" || bad "keytab bytes in the log but the script exited 0"
[ ! -e "$T/evidence/windows-server.log.txt" ] && ok "the leaking log was not saved" || bad "the leaking log was saved"
mv "$T/.win-lab-svc.keytab" "$T/kt.moved"; : > "$T/calls"
out="$(env -u DIQ_DC1_LOCK_HELD DIQ_DC1_PREFLIGHT_DONE=1 STUB_CALLS="$T/calls" STUB_DC1=2/2 DIQ_DC1_LOCK="$T/dc1.lock" DIQ_DC1_LOCK_WAIT=30 PATH="$T/stubs:$PATH" \
       WIN_LAB_ENV="$LABENV" WIN_LAB_CA="$T/ca.pem" ADIQ_E2E_EVIDENCE_DIR="$T/evidence2" bash "$TREE/lab/e2e/run-skeleton-proof.sh" windows 2>&1)"; rc=$?
[ "$rc" != 0 ] && grep -q 'gssapi-lab keytab' <<<"$out" && ok "no keytab: stops with the remedy named" || bad "no-keytab case wrong (rc=$rc): $out"
grep -q '^boot-lab-server' "$T/calls" && bad "the server booted without a keytab" || ok "nothing booted without a keytab"

echo
[ "$fails" = 0 ] && echo "all skeleton-proof guard cases passed" || echo "$fails case(s) FAILED"
exit "$fails"
