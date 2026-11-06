#!/usr/bin/env bash
# Release build of the agent MSI (T-1309, as T-1249 requires).
#   tools/wix/build-agent-msi.sh <version> <activediq-agent.exe> <agentsetup.exe> <out.msi>
# wix is called with -wx (in build-msi.sh) and ONE suppression, -sw1149, justified in Agent.wxs and in
# knowledge/development/runbooks/dc-agent-operations.md ("Building the MSI"): the core ServiceConfig is the only
# element that can set ServiceSid="restricted" and RequiredPrivilege. Adding another -sw needs the same
# justification in both places. Same flags as lab/windows/bin/agent-unenrolled-verify.
set -euo pipefail
ver=${1:?usage: build-agent-msi.sh <version> <agent.exe> <agentsetup.exe> <out.msi>}; agent=${2:?}; setup=${3:?}; out=${4:?}
here=$(cd "$(dirname "$0")" && pwd)
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
cp "${AGENT_WXS_SRC:-$here/../../packaging/windows/agent/Agent.wxs}" "$stage/Agent.wxs"   # AGENT_WXS_SRC: only for test-agent-msi-gates.sh
cp "$agent" "$stage/activediq-agent.exe"; cp "$setup" "$stage/agentsetup.exe"
SUPPRESSED=(-sw1149)
"$here/build-msi.sh" "$stage/Agent.wxs" "$out" -ext Z:/opt/wix/wixext5/WixToolset.Util.wixext.dll \
  -d "Version=$ver" -d AgentExe=/src/activediq-agent.exe -d SetupExe=/src/agentsetup.exe "${SUPPRESSED[@]}"
