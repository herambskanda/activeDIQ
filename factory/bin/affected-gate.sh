#!/usr/bin/env bash
# The affected-only gate on the commit checked out here (ADR-0012 amendment A1): run in a merge-result tree whose first
# parent is `main`. It runs the jobs of `make ci` and the Go tests that the change can affect, or all of `make ci` when
# it cannot tell. Usage: factory/bin/affected-gate.sh [base, default HEAD^1]
# The dispatcher does the same through lib/premerge.mjs, which adds the comparison with `main`; this command judges
# nothing against `main`.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
base=${1:-HEAD^1}
git rev-parse -q --verify "$base^{commit}" >/dev/null || { echo "affected-gate: no commit $base to compare with" >&2; exit 2; }
"$HERE/affected-plan" --base "$base"
mapfile -d '' -t argv < <("$HERE/affected-plan" --base "$base" --argv0)
[ "${#argv[@]}" -gt 0 ] || { echo "affected-gate: no plan" >&2; exit 2; }
exec "${argv[@]}"
