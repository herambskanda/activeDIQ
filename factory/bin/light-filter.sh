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
# Time limits (minutes, unset or 0 = none): LIGHT_MINUTES_QUICK (each quick check), LIGHT_MINUTES_FITNESS,
# LIGHT_MINUTES_GO and LIGHT_MINUTES_MAIN (the re-run of failed tests on main). A phase that runs out is cut off, the
# other phases still run, and a line `light-incomplete <phase> …` names what was not checked; the gate never reads such a
# run as a pass. With LIGHT_STATE (a directory) a quick or fitness phase that passed on this very tree in the last 24 h is
# not run again; with LIGHT_GO_CACHE=1 Go's test cache does the same per package.
#
# `light-filter.sh group` is the check of a whole train before its full gate run (merge plan 5.12): the quick checks and the
# cheap fitness checks, no Go tests, and no early stop, so every failing ticket can be named at once. (In a train HEAD^1 is
# not `main`, so the early stop's comparison would be wrong there.)
set -u
mode="${1:-full}"
case "$mode" in full|group) ;; *) echo "usage: light-filter.sh [group]" >&2; exit 2;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
# Read once and taken out of the environment: the checks themselves (which test this script) must not inherit them.
min_quick=${LIGHT_MINUTES_QUICK:-0} min_fitness=${LIGHT_MINUTES_FITNESS:-0} min_go=${LIGHT_MINUTES_GO:-0}
min_main=${LIGHT_MINUTES_MAIN:-0} state=${LIGHT_STATE:-} go_cache=${LIGHT_GO_CACHE:-}
unset LIGHT_MINUTES_QUICK LIGHT_MINUTES_FITNESS LIGHT_MINUTES_GO LIGHT_MINUTES_MAIN LIGHT_STATE LIGHT_GO_CACHE
limited() { # <minutes> <command…>: exit 124 when the limit ended it
  local m=$1; shift
  if [ "$m" = 0 ]; then "$@"; else node "$HERE/light-phase.mjs" "$m" --completed-only -- "$@"; fi
}
# <name> <minutes> <phase word> <command…>: a phase that is skipped when it passed on this tree, and noted when cut off.
phase() {
  local name=$1 m=$2 word=$3 mark= rc; shift 3
  if [ -n "$state" ]; then
    mark="$state/$(git rev-parse 'HEAD^{tree}').$name"
    if [ -n "$(find "$mark" -mmin -1440 2>/dev/null)" ]; then echo "light: $name already passed on this tree; not run again"; return 0; fi
  fi
  limited "$m" "$@"; rc=$?
  if [ $rc -eq 124 ] && [ "$m" != 0 ]; then
    echo "light-incomplete $word did not finish within $m minutes, so it is not fully checked ($name)"
    return 124
  fi
  [ $rc -eq 0 ] && [ -n "$mark" ] && mkdir -p "$state" && touch "$mark"
  return $rc
}
quick_checks() {
  local r=0 rc
  phase prescreen "$min_quick" quick make prescreen; rc=$?; [ $rc -eq 0 ] || [ $rc -eq 124 ] || r=1
  phase lint-web "$min_quick" quick make lint-web; rc=$?; [ $rc -eq 0 ] || [ $rc -eq 124 ] || r=1
  return $r
}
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
partial=0
# main itself may fail some checks (known findings); the gate's ratchet judges, so keep going. The one exception is a quick
# check that fails on the merge result in a way main does not: the verdict is then already "refused", so stop here instead
# of spending the other checks and the Go tests (up to hours) first. The marker line is a finding `main` can never have,
# so a run stopped early can never be read as a pass, and tells the gate that this run was not complete.
quick=$(mktemp)
quick_checks 2>&1 | tee "$quick"
quick_rc=${PIPESTATUS[0]}
grep -q '^light-incomplete ' "$quick" && partial=1
if [ "$quick_rc" -ne 0 ]; then
  rc=1
  if [ "$mode" = full ] && merge_result; then
    qt=$(mktemp -d)
    if git worktree add -q --detach "$qt" HEAD^1; then
      qm=$(mktemp)   # main's output goes to a file only: the gate must not read it as the merge result's
      (cd "$qt" && state= && quick_checks) > "$qm" 2>&1
      # A check of main that was cut off shows too little: nothing can be called new against it.
      if ! grep -q '^light-incomplete ' "$qm" && added=$(node "$HERE/light-new-findings.mjs" "$quick" "$PWD" "$qm" "$qt") && [ -n "$added" ]; then
        git worktree remove --force "$qt"; rm -f "$quick" "$qm"
        echo "light-filter/early-stop: the quick checks fail in a way main does not; the other checks and the Go tests were not run"
        exit 1
      fi
      git worktree remove --force "$qt"; rm -f "$qm"
    fi
  fi
fi
rm -f "$quick"
phase fitness "$min_fitness" fitness make -k -j2 -O $LIGHT_FITNESS; frc=$?
if [ $frc -eq 124 ] && [ "$min_fitness" != 0 ]; then partial=1; elif [ $frc -ne 0 ]; then rc=1; fi
finish() { [ $partial -eq 1 ] && exit 1; exit $rc; }
[ "$mode" = group ] && finish
if merge_result; then
  base=$(git rev-parse HEAD^1)
  pk=$(python3 "$HERE/affected-packages.py" "$base")
  echo "light: affected packages: $(echo "$pk" | wc -w)"
  python3 "$HERE/affected-packages.py" --depends "$base"   # what this run's pass depends on (lib/passcheck.mjs)
  [ "$pk" = ALL ] && pk="./..."
  if [ -n "$pk" ]; then
    LIGHT_MINUTES_GO=$min_go LIGHT_GO_CACHE=$go_cache python3 "$HERE/split-go-test.py" $pk > light-tests.log 2>&1; trc=$?   # the slow packages in side-by-side parts
    if grep '^light-incomplete go ' light-tests.log; then partial=1; fi
    if [ $trc -ne 0 ] && { [ $trc -ne 124 ] || [ "$min_go" = 0 ]; }; then
      mt=$(mktemp -d); git worktree add -q --detach "$mt" "$base"
      # Only the failed tests run again on main, not their whole packages (some take 25 minutes).
      if words=$(node "$HERE/light-main-argv.mjs" light-tests.log); then
        mapfile -t again <<< "$words"
      else
        read -r -a again <<< "go test -count=1 -p 3 -timeout 45m $(grep -E '^FAIL\s+\S+' light-tests.log | awk '{print $2}' | sort -u | tr '\n' ' ')"
      fi
      echo "light: re-running on main: ${#again[@]}-word command for the failed tests"
      (cd "$mt" && limited "$min_main" "${again[@]}" > "$mt/main-tests.log" 2>&1); mrc=$?
      if [ $mrc -eq 124 ] && [ "$min_main" != 0 ]; then
        # Without main's result nothing can be called new or old: the failed tests are not judged.
        git worktree remove --force "$mt"
        echo "light-incomplete go-on-main did not finish within $min_main minutes, so these failures are not judged: $(grep -E '^(--- FAIL:|FAIL\s)' light-tests.log | sed 's/ (.*//' | sort -u | tr '\n\t' '  ')"
        exit 1
      fi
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
finish
