#!/usr/bin/env bash
# CI proof for T-1309: the release agent-MSI build fails on a warning that is not suppressed on purpose, and
# passes on the real Agent.wxs. Needs docker only. Exit 0 only when ALL three hold.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
head -c 8192 /dev/zero | tr "\0" "A" >"$w/agent.exe"; head -c 4096 /dev/zero | tr "\0" "B" >"$w/setup.exe"   # fake payloads; WiX only needs bytes to cabinet
fail=0
ok() { echo "PASS $*"; }; bad() { echo "FAIL $*"; fail=1; }

# 1. real Agent.wxs, release flags: builds, no warning text
out=$("$here/build-agent-msi.sh" 0.0.1 "$w/agent.exe" "$w/setup.exe" "$w/ok/agent.msi" 2>&1); rc=$?
if [ $rc = 0 ] && [ -s "$w/ok/agent.msi" ] && ! grep -q "warning WIX" <<<"$out"; then ok "real Agent.wxs builds with -wx -sw1149"; else bad "real Agent.wxs build (rc=$rc)"; echo "$out"; fi

# 2. fixture with an unsuppressed warning (WIX0004): must fail, no MSI
out=$(AGENT_WXS_SRC="$here/testdata/agent-warns.wxs" "$here/build-agent-msi.sh" 0.0.1 "$w/agent.exe" "$w/setup.exe" "$w/f1/agent.msi" 2>&1); rc=$?
if [ $rc != 0 ] && [ ! -e "$w/f1/agent.msi" ] && grep -q "WIX0004" <<<"$out"; then ok "unsuppressed warning (WIX0004) fails the build"; else bad "WIX0004 fixture did not fail (rc=$rc)"; echo "$out"; fi

# 3. the one suppression is deliberate: without -sw1149 the real file fails on WIX1149 (-wx is live)
out=$(timeout 300 docker run --rm -v "$here/../../packaging/windows/agent":/src:ro -v "$w":/in:ro -v "$w/f2":/out -w /src activediq-wix:5.0.2 \
  bash -c 'xvfb-run -a wine /opt/dotnet/dotnet.exe /opt/wix/tools/net6.0/any/wix.dll build -arch x64 -wx -ext Z:/opt/wix/wixext5/WixToolset.Util.wixext.dll -d Version=0.0.1 -d AgentExe=/in/agent.exe -d SetupExe=/in/setup.exe Agent.wxs -o /out/x.msi; rc=$?; wineserver -k 2>/dev/null; exit $rc' 2>&1); rc=$?
if [ $rc != 0 ] && grep -q "WIX1149" <<<"$out"; then ok "without -sw1149 the build fails on WIX1149"; else bad "WIX1149 fixture did not fail (rc=$rc)"; echo "$out"; fi
exit $fail
