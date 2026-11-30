#!/usr/bin/env bash
# All-refs secret sweep (T-1610). Scheduled job / report — NEVER a merge gate.
# Scans every commit reachable from ANY ref. For each finding it works out which factory/T-NNNN branch(es)
# carry the commit and files a P0 security-sensitive bug against the owning ticket (once per fingerprint).
# Findings on main itself are reported and filed against no ticket owner (security-architect triages).
# Exit 0 always when the sweep ran (findings are reported through tickets); non-zero only if it could not run.
# Usage: tools/secrets/sweep.sh [--dry-run]     env: FACTORY_BIN (default factory/bin/factory)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(git rev-parse --show-toplevel)
cd "$root"
dry=0; [ "${1:-}" = "--dry-run" ] && dry=1
fbin=${FACTORY_BIN:-$root/factory/bin/factory}
rep=$(mktemp); trap 'rm -f "$rep"' EXIT

echo ">> all-refs sweep"
set +e
"$here/gitleaks.sh" git "$root" --log-opts="--all" --config "$root/.gitleaks.toml" --redact --no-banner \
  --report-format json --report-path "$rep" --exit-code 0
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "sweep could not run (gitleaks exit $rc)" >&2; exit "$rc"; }

n=$(jq 'length' "$rep")
echo "sweep: $n finding(s)"
[ "$n" -gt 0 ] || exit 0

existing=$("$fbin" ticket list --json 2>/dev/null || echo '[]')
jq -c '.[] | {fp: .Fingerprint, rule: .RuleID, file: .File, line: .StartLine, commit: .Commit}' "$rep" |
while IFS= read -r f; do
  fp=$(jq -r .fp <<<"$f"); rule=$(jq -r .rule <<<"$f"); file=$(jq -r .file <<<"$f")
  line=$(jq -r .line <<<"$f"); commit=$(jq -r .commit <<<"$f")
  short=$(printf '%s' "$fp" | sha256sum | cut -c1-10)
  tickets=$(git for-each-ref --contains "$commit" --format='%(refname:short)' refs/heads refs/remotes 2>/dev/null |
            sed -n 's#^\(origin/\)\{0,1\}factory/\(T-[0-9]\{4,\}\)$#\2#p' | sort -u | tr '\n' ' ')
  on_main=$(git for-each-ref --contains "$commit" --format='%(refname:short)' refs/heads/main refs/remotes/origin/main | head -1)
  owner_ref=${tickets:-none}; [ -n "$on_main" ] && owner_ref="main $owner_ref"
  if jq -e --arg s "[sweep:$short]" 'any(.[]; .title | contains($s))' <<<"$existing" >/dev/null 2>&1; then
    echo "already filed: $short ($rule $file:$line)"; continue
  fi
  title="Secret finding ($rule) in $file:$line [sweep:$short] — owning: ${owner_ref% }"
  echo "FINDING $rule $file:$line commit ${commit:0:12} refs: $owner_ref"
  if [ "$dry" -eq 1 ]; then echo "(dry-run) would file P0 bug: $title"; continue; fi
  "$fbin" ticket new --title "$title" --type bug --owner devops-engineer --priority P0 \
    --tags security-sensitive,secret-scan --status ready \
    --summary "Rotate/revoke first; then remove from the branch. Owning ticket(s): ${owner_ref% }. Fingerprint hash $short." \
    --ac "Given the finding $rule at $file:$line (commit ${commit:0:12}) When the credential is rotated and the branch cleaned Then tools/secrets/sweep.sh no longer reports it"
done
exit 0
