#!/usr/bin/env bash
# CI proof for T-1309: the release agent-MSI build fails on a WiX *warning* that is not suppressed on purpose,
# and passes on the real Agent.wxs. Needs docker only. Exit 0 only when ALL checks hold.
# The negative controls run mutated copies of OUR scripts (-wx removed, -sw1149 removed), so dropping either
# from build-msi.sh / build-agent-msi.sh makes a check here fail.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); real=$here/../../packaging/windows/agent/Agent.wxs
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
head -c 8192 /dev/zero | tr "\0" "A" >"$w/agent.exe"; head -c 4096 /dev/zero | tr "\0" "B" >"$w/setup.exe"   # fake payloads
fail=0; ok() { echo "PASS $*"; }; bad() { echo "FAIL $*"; fail=1; }
build() { # build <scriptsdir> <wxs> <out.msi>
  AGENT_WXS_SRC="$2" "$1/build-agent-msi.sh" 0.0.1 "$w/agent.exe" "$w/setup.exe" "$3" 2>&1; }

# mutated copies of the release scripts
mkdir "$w/nowx" "$w/nosw"; cp "$here/Dockerfile" "$w/nowx/"; cp "$here/Dockerfile" "$w/nosw/"
cp "$here"/build-*.sh "$w/nowx/"; cp "$here"/build-*.sh "$w/nosw/"
sed -i 's/ -wx / /' "$w/nowx/build-msi.sh"
sed -i 's/^SUPPRESSED=(.*)/SUPPRESSED=()/' "$w/nosw/build-agent-msi.sh"
cmp -s "$here/build-msi.sh" "$w/nowx/build-msi.sh" && bad "mutation did not remove -wx (script layout changed?)"
cmp -s "$here/build-agent-msi.sh" "$w/nosw/build-agent-msi.sh" && bad "mutation did not clear SUPPRESSED (script layout changed?)"

# fixture: the real Agent.wxs with UpgradeCode and MajorUpgrade removed -> WIX1075, a WARNING, not suppressed on purpose
sed -e 's/ UpgradeCode="[^"]*"//' -e '/<MajorUpgrade /d' "$real" >"$w/Agent-warns.wxs"
cmp -s "$real" "$w/Agent-warns.wxs" && bad "fixture identical to Agent.wxs (UpgradeCode attribute not found)"

# 1. real Agent.wxs, release scripts: builds, no warning text
out=$(build "$here" "$real" "$w/ok/agent.msi"); rc=$?
if [ $rc = 0 ] && [ -s "$w/ok/agent.msi" ] && ! grep -q "warning WIX" <<<"$out"; then ok "real Agent.wxs builds with -wx -sw1149, no warnings"; else bad "real Agent.wxs build (rc=$rc)"; echo "$out"; fi

# 2. fixture through the release scripts: -wx turns the unsuppressed warning into a failure, no MSI
out=$(build "$here" "$w/Agent-warns.wxs" "$w/f1/agent.msi"); rc=$?
if [ $rc != 0 ] && [ ! -e "$w/f1/agent.msi" ] && grep -q "WIX1075" <<<"$out"; then ok "unsuppressed warning WIX1075 fails the release build, no MSI"; else bad "WIX1075 fixture did not fail (rc=$rc)"; echo "$out"; fi

# 3. negative control: same fixture with -wx removed from build-msi.sh must BUILD and print 'warning WIX1075'
#    (proves the fixture is a warning, and that check 2 depends on -wx)
out=$(build "$w/nowx" "$w/Agent-warns.wxs" "$w/f2/agent.msi"); rc=$?
if [ $rc = 0 ] && [ -s "$w/f2/agent.msi" ] && grep -q "warning WIX1075" <<<"$out"; then ok "without -wx the fixture builds and only warns (WIX1075) - so -wx is what fails check 2"; else bad "no-wx control (rc=$rc)"; echo "$out"; fi

# 4. the one suppression is deliberate: with SUPPRESSED cleared the real file fails on WIX1149
out=$(build "$w/nosw" "$real" "$w/f3/agent.msi"); rc=$?
if [ $rc != 0 ] && [ ! -e "$w/f3/agent.msi" ] && grep -q "WIX1149" <<<"$out"; then ok "without -sw1149 the real file fails on WIX1149"; else bad "WIX1149 control (rc=$rc)"; echo "$out"; fi

# 5. the shipped Windows-runner script (tools/release/build-agent-msi.sh) must keep -wx and carry exactly one -sw (1149)
rel=$here/../release/build-agent-msi.sh
sws=$(grep -o -E '(^|[[:space:]])-sw[0-9]*' "$rel" | tr -d '[:space:]' | sort | tr '\n' ' ')
if grep -qE '^wix build .* -wx( |$)' "$rel" && [ "$sws" = "-sw1149 " ]; then ok "release script builds with -wx and only -sw1149"; else bad "tools/release/build-agent-msi.sh flags (-wx missing or suppressions: '$sws')"; fi
exit $fail
