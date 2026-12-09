#!/usr/bin/env bash
# O8.compat.single-action (ADR-0005, amendment 2026-12-09, A9): the tests that guard single-Action
# behaviour must not be edited to make the composite plan pass. Their sha256 is pinned in
# internal/platform/operation/o8_compat_files.sha256, taken at the merge base of the composite work
# (594af79d4). The check fails on any file that differs, is missing, or is no longer listed.
# A test file of a later feature (M2b-F5's approve-panel tests) is added to the list in the commit that
# lands it, never changed afterwards. Usage: compat-files.sh [repository root]
set -euo pipefail
root=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
list=internal/platform/operation/o8_compat_files.sha256
cd "$root"
[ -s "$list" ] || { echo "compat-files: $list is missing or empty" >&2; exit 1; }
grep -q ' internal/modules/helpdesk/grant_test.go$' "$list" || { echo "compat-files: $list does not pin internal/modules/helpdesk/grant_test.go" >&2; exit 1; }
sha256sum --check --strict --quiet "$list"
