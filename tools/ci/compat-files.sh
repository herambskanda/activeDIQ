#!/usr/bin/env bash
# O8.compat.single-action (ADR-0005, amendment 2026-12-09, A9): the tests that guard single-Action
# behaviour must not be edited to make the composite plan pass. Their sha256 is pinned in
# internal/platform/operation/o8_compat_files.sha256, taken at the merge base of the composite work
# (594af79d4). The check fails on any file that differs, is missing, or is no longer listed.
# A test file of a later feature (M2b-F5's approve-panel tests) is added to the list in the commit that
# lands it, never changed afterwards. Usage: compat-files.sh [repository root]
# With a .git present the pinned files and the pin list are also compared with the merge base
# (git merge-base HEAD main, else main): a pinned file must equal its content there, and the list may
# only gain entries, so one commit cannot edit a file and its pin line together. Without .git (tarball
# CI) the sha256 check above is the whole check.
set -euo pipefail
root=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
list=internal/platform/operation/o8_compat_files.sha256
cd "$root"
[ -s "$list" ] || { echo "compat-files: $list is missing or empty" >&2; exit 1; }
grep -q ' internal/modules/helpdesk/grant_test.go$' "$list" || { echo "compat-files: $list does not pin internal/modules/helpdesk/grant_test.go" >&2; exit 1; }
sha256sum --check --strict --quiet "$list"

[ -e .git ] || exit 0
base=$(git merge-base HEAD main 2>/dev/null || git rev-parse --verify -q main || true)
[ -n "$base" ] || { echo "compat-files: .git present but no merge base with main; only the sha256 check ran" >&2; exit 0; }
if git cat-file -e "$base:$list" 2>/dev/null; then
	while IFS= read -r line; do
		grep -qxF -- "$line" "$list" || { echo "compat-files: pin removed or changed since the merge base: $line" >&2; exit 1; }
	done < <(git show "$base:$list")
fi
while read -r hash path; do
	if git cat-file -e "$base:$path" 2>/dev/null; then
		want=$(git show "$base:$path" | sha256sum | cut -d' ' -f1)
		[ "$want" = "$hash" ] || { echo "compat-files: $path: pinned hash differs from the merge base" >&2; exit 1; }
	fi
done <"$list"
