#!/usr/bin/env bash
# The light filter (merge plan 5.4): what the gate runs on a ticket BEFORE its full `make ci`, side by side with another ticket's
# gate run. The 5-minute prescreen, the cheap fitness checks, and the Go tests of the packages the merge result changes plus
# everything that imports them. It prints only problems `main` does not already have: a Go test that fails here is re-run on
# main's commit, and counts only if it passes there. Run in a merge-result tree (HEAD^1 = main) that is not on main yet.
# On a commit main already has it runs only the prescreen and the fitness checks, which is what the gate's baseline for this
# command is. (main's tip is usually a merge commit, so a second parent alone does not make HEAD a merge result.)
# The quick checks are `make prescreen` and the website checks `make lint-web` (types, ESLint, Prettier). Both always run,
# so a result of `main` and of a merge result are comparable.
#
# `light-filter.sh group` is the check of a whole train before its full gate run (merge plan 5.12): the quick checks and the
# cheap fitness checks, no Go tests, and no early stop, so every failing ticket can be named at once. (In a train HEAD^1 is
# not `main`, so the early stop's comparison would be wrong there.)
set -u
mode="${1:-full}"
case "$mode" in full|group) ;; *) echo "usage: light-filter.sh [group]" >&2; exit 2;; esac
quick_checks() { local r=0; make prescreen || r=1; make lint-web || r=1; return $r; }
HERE=$(cd "$(dirname "$0")" && pwd)
# A merge result under test: a merge commit that main does not contain. If that cannot be told (no such branch), it counts
# as a merge result, so the tests run.
merge_result() { git rev-parse -q --verify HEAD^2 >/dev/null && ! git merge-base --is-ancestor HEAD "refs/heads/${LIGHT_MAIN:-main}" 2>/dev/null; }
# lab-test-windows-unit is the gate's offline check of the Windows lab tooling (about 30 s, no lab or Docker). Without it a
# ticket that broke that tooling passed here and refused whole trains (T-0845, 2026-11-28). It is in this list, not only
# run for lab changes, so that main and the merge result always run the same checks and compare.
# The last six are short checks the full run has and this list lacked: agent-host (A4) and group-member (GM2) findings
# refused full runs on 2026-11-29. fitness-stack (ADR-0001, about 2.5 min) is the seventh: it refused T-0851 (2026-11-30) and T-0847's
# lab-tagged non-test file (2026-12-01) only after a full run. fitness-search is left out: on its own it ran longer than 5 minutes.
LIGHT_FITNESS="${LIGHT_FITNESS:-fitness-modules fitness-tenancy fitness-domain-keys fitness-profiles fitness-api fitness-operation fitness-audit fitness-reports fitness-keys lab-test-windows-unit fitness-agent-host fitness-group-member fitness-platform-scope fitness-connector-repl fitness-oracles fitness-packaging fitness-stack}"
rc=0
# main itself may fail some checks (known findings); the gate's ratchet judges, so keep going. The one exception is a quick
# check that fails on the merge result in a way main does not: the verdict is then already "refused", so stop here instead
# of spending the other checks and the Go tests (up to hours) first. The marker line is a finding `main` can never have,
# so a run stopped early can never be read as a pass, and tells the gate that this run was not complete.
quick=$(mktemp)
quick_checks 2>&1 | tee "$quick"
if [ "${PIPESTATUS[0]}" -ne 0 ]; then
  rc=1
  if [ "$mode" = full ] && merge_result; then
    qt=$(mktemp -d)
    if git worktree add -q --detach "$qt" HEAD^1; then
      qm=$(mktemp)   # main's output goes to a file only: the gate must not read it as the merge result's
      (cd "$qt" && quick_checks) > "$qm" 2>&1
      if added=$(node "$HERE/light-new-findings.mjs" "$quick" "$PWD" "$qm" "$qt") && [ -n "$added" ]; then
        git worktree remove --force "$qt"; rm -f "$quick" "$qm"
        echo "light-filter/early-stop: the quick checks fail in a way main does not; the other checks and the Go tests were not run"
        exit 1
      fi
      git worktree remove --force "$qt"; rm -f "$qm"
    fi
  fi
fi
rm -f "$quick"
make -k -j2 -O $LIGHT_FITNESS || rc=1
[ "$mode" = group ] && exit $rc
if merge_result; then
  base=$(git rev-parse HEAD^1)
  pk=$(python3 "$HERE/affected-packages.py" "$base")
  echo "light: affected packages: $(echo "$pk" | wc -w)"
  python3 "$HERE/affected-packages.py" --depends "$base"   # what this run's pass depends on (lib/passcheck.mjs)
  [ "$pk" = ALL ] && pk="./..."
  if [ -n "$pk" ]; then
    python3 "$HERE/split-go-test.py" $pk > light-tests.log 2>&1; trc=$?   # the slow packages in side-by-side parts
    if [ $trc -ne 0 ]; then
      mt=$(mktemp -d); git worktree add -q --detach "$mt" "$base"
      # Only the failed tests run again on main, not their whole packages (some take 25 minutes).
      if words=$(node "$HERE/light-main-argv.mjs" light-tests.log); then
        mapfile -t again <<< "$words"
      else
        read -r -a again <<< "go test -count=1 -p 3 -timeout 45m $(grep -E '^FAIL\s+\S+' light-tests.log | awk '{print $2}' | sort -u | tr '\n' ' ')"
      fi
      echo "light: re-running on main: ${#again[@]}-word command for the failed tests"
      (cd "$mt" && "${again[@]}" > "$mt/main-tests.log" 2>&1)
      # Compared by test name: the running time after it differs on every run.
      fails() { grep -E '^--- FAIL: ' "$1" | sed 's/ (.*//' | sort -u; }
      fails light-tests.log > cand.fails; fails "$mt/main-tests.log" > main.fails
      grep -E '^FAIL\s+\S+.*(build failed|setup failed)' light-tests.log | sort -u > cand.build; grep -E '^FAIL\s+\S+.*(build failed|setup failed)' "$mt/main-tests.log" | sort -u > main.build
      # A package that failed without naming a test (a crash or a timeout) is new when main's run of it did not fail.
      nameless=$(node "$HERE/light-main-argv.mjs" --nameless light-tests.log "$mt/main-tests.log") || nameless="FAIL light-filter could not compare the failed packages"
      new=$(comm -23 cand.fails main.fails; comm -23 cand.build main.build; [ -z "$nameless" ] || echo "$nameless")
      git worktree remove --force "$mt"
      if [ -n "$new" ]; then echo "$new" | sed 's/ (.*//'; rc=1; else echo "light: Go test failures all exist on main too"; fi
    fi
  fi
fi
exit $rc
