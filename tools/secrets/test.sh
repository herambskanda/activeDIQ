#!/usr/bin/env bash
# Proves the secret-scanning gates fail when they should and pass when they should (T-0013).
# Works in a throwaway git repo that carries copies of the real hook, config and scripts, so it never
# touches this repo's history. Fake secrets are assembled at runtime from fragments, so this file
# itself stays clean under the scan it tests. Usage: tools/secrets/test.sh   (or: make secrets-test)
set -u
src=$(cd "$(dirname "$0")/../.." && pwd)
"$src/tools/secrets/gitleaks.sh" version >/dev/null 2>&1 || "$src/tools/secrets/install-gitleaks.sh" || exit 1

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

new_repo() { # $1 = dir
  mkdir -p "$1/tools" && cd "$1" || exit 1
  git init -q -b main .
  cp "$src/.gitleaks.toml" .; cp -R "$src/.githooks" .; mkdir -p tools/secrets
  cp "$src"/tools/secrets/*.sh "$src"/tools/secrets/gitleaks.version tools/secrets/
  : > .gitignore
  git config core.hooksPath .githooks
  git add -A && git -c core.hooksPath=/dev/null commit -q -m init
}

fake_aws() { printf '%s%s' 'AKIA' 'QYLPMN5HHHFPZAM2'; }           # shaped like an AWS access key id, not issued
fake_lab() { printf '%s%s' 'LAB_ADMIN_PASS' "WORD=Zk9fQ2xhdW5kZXI3NzEh"; }

pass=0; fail=0
check() { # $1 name, $2 expected (0|nonzero), then command
  local name=$1 want=$2; shift 2
  local out; out=$("$@" 2>&1); local rc=$?
  if { [ "$want" = 0 ] && [ $rc -eq 0 ]; } || { [ "$want" = nonzero ] && [ $rc -ne 0 ]; }; then
    echo "ok   - $name"; pass=$((pass+1))
  else
    echo "FAIL - $name (exit $rc, wanted $want)"; echo "$out" | sed 's/^/       /'; fail=$((fail+1))
  fi
}
commit_refused_naming() { # commit must fail AND mention the rule
  local out; out=$(git commit -q -m "add" 2>&1); local rc=$?
  [ $rc -ne 0 ] && echo "$out" | grep -q "$1"
}

new_repo "$work/r1"
# AC1: staged fake AWS key => commit refused
fake_aws | sed 's/^/aws_access_key_id = /' > config.ini; git add config.ini
check "staged fake AWS key: commit is refused, rule aws-access-token named" 0 commit_refused_naming aws-access-token
git rm -q --cached -f config.ini; rm config.ini
# the key must not be redacted away only in output: the finding is redacted, the commit did not happen
check "refused commit left no new commit" 0 test "$(git rev-list --count HEAD)" = 1

# clean change commits
echo "hello" > notes.txt; git add notes.txt
check "clean staged file: commit succeeds" 0 git commit -q -m notes

# activeDIQ lab-credential rule
fake_lab > labcfg.sh; git add labcfg.sh
check "staged literal lab credential: commit is refused, rule named" 0 commit_refused_naming activediq-lab-credential
git rm -q --cached -f labcfg.sh; rm labcfg.sh
echo 'LAB_ADMIN_PASSWORD="$(openssl rand -hex 16)"' > labgen.sh; git add labgen.sh
check "lab credential generated at runtime (not a literal): commit succeeds" 0 git commit -q -m gen

# vendor documentation example keys are the only allowlisted values
echo 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE' > doc.md; git add doc.md
check "vendor documentation example key is allowlisted" 0 git commit -q -m doc

# no gitleaks available => the hook refuses (fail closed) and says how to install it
new_repo "$work/r4"
echo "clean" > z.txt; git add z.txt
fails_closed() { local out; out=$(HOME=$work/nohome ACTIVEDIQ_TOOLS_DIR= PATH=/usr/bin:/bin git commit -q -m z 2>&1); [ $? -ne 0 ] && echo "$out" | grep -q 'make secrets-install'; }
check "no gitleaks on the machine: commit is refused with the install hint" 0 fails_closed
cd "$work/r1"

# scan target: tree mode
check "scan --tree-only passes on a clean tree" 0 tools/secrets/scan.sh --tree-only
fake_aws > untracked.key.txt
check "scan --tree-only fails on an untracked file holding a fake AWS key" nonzero tools/secrets/scan.sh --tree-only
rm untracked.key.txt

# scan target: history mode — a key forced past the hook (--no-verify) is still caught
check "scan --history-only passes before the leak" 0 tools/secrets/scan.sh --history-only
fake_aws > leaked.txt; git add leaked.txt; git commit -q --no-verify -m leak
check "scan --history-only fails after a key was committed with --no-verify" nonzero tools/secrets/scan.sh --history-only
git rm -q leaked.txt; git commit -q --no-verify -m "remove (secret still in history)"
check "scan (all) still fails after the file is deleted — history keeps it" nonzero tools/secrets/scan.sh

# T-1162: the scoped allowlist for the T-0577 evidence logs hides ONLY that exact line in those exact files
new_repo "$work/r5"
ev=factory/demos/evidence/T-0577; mkdir -p "$ev"
pd() { printf '%s%s' 'plan_' 'digest'; }   # fragment: this file must stay clean under the scan it tests
logline() { printf 'WARN connector write api_token_id="" %s="" tier0_revision=7 statements=1\n' "$(pd)"; }
logline > "$ev/qa3-linux-tests-0123abcd.txt"
check "T-1162: the known empty-digest log line in the T-0577 evidence file is allowlisted" 0 tools/secrets/scan.sh --tree-only
logline > elsewhere.txt
check "T-1162: the same line in any other path is still flagged" nonzero tools/secrets/scan.sh --tree-only
rm elsewhere.txt
fake_aws >> "$ev/qa3-linux-tests-0123abcd.txt"
check "T-1162: a planted key inside the allowlisted evidence file is still flagged" nonzero tools/secrets/scan.sh --tree-only
: > "$ev/qa3-linux-tests-0123abcd.txt"
fake_aws > planted-new-file.txt
check "T-1162: a planted key in a new file is flagged" nonzero tools/secrets/scan.sh --tree-only
rm planted-new-file.txt

# T-1374: the same entry also covers the T-0537 linux-tests-main evidence log — and nothing wider
ev2=factory/demos/evidence/T-0537; mkdir -p "$ev2"
logline > "$ev2/linux-tests-main-376c7eebc.txt"
check "T-1374: the known empty-digest log line in the T-0537 linux-tests-main log is allowlisted" 0 tools/secrets/scan.sh --tree-only
logline > "$ev2/dc1-other-evidence.txt"
check "T-1374: the same line in another T-0537 evidence file is still flagged" nonzero tools/secrets/scan.sh --tree-only
rm "$ev2/dc1-other-evidence.txt"
fake_aws >> "$ev2/linux-tests-main-376c7eebc.txt"
check "T-1374: a planted key inside the allowlisted T-0537 log is still flagged" nonzero tools/secrets/scan.sh --tree-only
logline > "$ev2/linux-tests-main-376c7eebc.txt"
printf 'WARN connector write api_token_id="" %s="Zk9fQ2xhdW5kZXI3NzEhQ2xh" tier0_revision=7\n' "$(pd)" >> "$ev2/linux-tests-main-376c7eebc.txt"
check "T-1374: a non-empty digest value in the allowlisted T-0537 log is still flagged" nonzero tools/secrets/scan.sh --tree-only

# T-1605: the T-1002 canary-password and T-0537 evidence-log allowlists (.gitleaks.toml, T-2239) hide ONLY those exact lines in
# those exact files, in both tree and history mode.
new_repo "$work/r6"
mkdir -p internal/platform/notify/mail internal/modules/notify factory/demos/evidence/T-0537
ap() { printf '\t%s = "%s%s"\n' 'authPass' 'p4ss-w0rd-' 'unique-7f3a'; }
rp() { printf 'const %s = "%s%s"\n' 'relayPassword' 'Sup3r-Secret-' 'relay-pw-91c4'; }
ap > internal/platform/notify/mail/auth_test.go
rp > internal/modules/notify/credentials_test.go
logline > factory/demos/evidence/T-0537/linux-tests-main-376c7eebc.txt
check "T-1605: the three known fixture lines in their exact files are allowlisted (tree)" 0 tools/secrets/scan.sh --tree-only
git add -A && git -c core.hooksPath=/dev/null commit -q -m fixtures
check "T-1605: the three known fixture lines in their exact files are allowlisted (history)" 0 tools/secrets/scan.sh --history-only
rp > internal/modules/notify/other_test.go
check "T-1605: the canary line in any other file is still flagged" nonzero tools/secrets/scan.sh --tree-only
rm internal/modules/notify/other_test.go
printf 'const %s = "%s%s"\n' 'relayPassword' 'Q7vX-relay-' 'pw-k2Lm9Zr4T8wB' > internal/modules/notify/credentials_test.go
check "T-1605: a different password value in the allowlisted file is still flagged" nonzero tools/secrets/scan.sh --tree-only
rp > internal/modules/notify/credentials_test.go
logline > factory/demos/evidence/T-0537/linux-tests-other.txt
check "T-1605: the evidence log line in a different T-0537 file is still flagged" nonzero tools/secrets/scan.sh --tree-only
rm factory/demos/evidence/T-0537/linux-tests-other.txt

# T-1912: the four scoped allowlists hide ONLY their exact line in their exact file
new_repo "$work/r6b"
mf=internal/platform/notify/mail/auth_test.go; mkdir -p "$(dirname "$mf")"
fix() { printf 'const %s = "%s"\n' "$1" "$2"; }   # fixture assembled from fragments, this file stays clean
fix authPass "p4ss-w0rd-""unique-7f3a" > "$mf"
check "T-1912: the known fixture password line in its exact file is allowlisted" 0 tools/secrets/scan.sh --tree-only
cp "$mf" elsewhere_test.go
check "T-1912: the same fixture line in another path is still flagged" nonzero tools/secrets/scan.sh --tree-only
rm elsewhere_test.go
fix authPass "Xk9vR2mQ7zLw""4Tn8Bf3Yc6" >> "$mf"
check "T-1912: a different password planted in the allowlisted file is still flagged" nonzero tools/secrets/scan.sh --tree-only

# T-1610: the history scan covers the merge result's ancestry (HEAD), not every local ref
new_repo "$work/r8"
git checkout -q -b factory/T-9001
fake_aws > other-branch-leak.txt; git add other-branch-leak.txt; git commit -q --no-verify -m "unmerged leak"
git checkout -q main
git checkout -q -b factory/T-9002
echo ok > clean.txt; git add clean.txt; git commit -q -m "clean candidate"
check "T-1610: an unmerged OTHER branch holding a key does not fail the gate for a clean candidate" 0 tools/secrets/scan.sh
fake_aws > cand-leak.txt; git add cand-leak.txt; git commit -q --no-verify -m "candidate leak"
check "T-1610: a key in the candidate's own commits fails the gate" nonzero tools/secrets/scan.sh --history-only
git reset -q --hard HEAD~1
git checkout -q main
fake_aws > main-leak.txt; git add main-leak.txt; git commit -q --no-verify -m "direct main leak"
git checkout -q factory/T-9002; git merge -q --no-edit main
check "T-1610: a key that ever landed on main fails the gate for the merged candidate" nonzero tools/secrets/scan.sh --history-only

# T-1610: the all-refs sweep files a P0 security-sensitive bug for the owning ticket and never blocks
new_repo "$work/r9"
git checkout -q -b factory/T-9001
fake_aws > leak.txt; git add leak.txt; git commit -q --no-verify -m "unmerged leak"
git checkout -q main
stub="$work/stub-factory"; calls="$work/calls.txt"; : > "$calls"
printf '#!/bin/sh\n[ "$2" = list ] && { echo "[]"; exit 0; }\necho "$@" >> "%s"\n' "$calls" > "$stub"; chmod +x "$stub"
export FACTORY_BIN="$stub"
check "T-1610: sweep exits 0 even when a ref has a finding (not a gate)" 0 tools/secrets/sweep.sh
check "T-1610: sweep filed a P0 security-sensitive bug naming the owning ticket" 0 sh -c "grep -q -- '--priority P0' '$calls' && grep -q -- '--type bug' '$calls' && grep -q 'security-sensitive' '$calls' && grep -q 'T-9001' '$calls'"
check "T-1610: the gate still passes on main while the sweep reports the branch" 0 tools/secrets/scan.sh --history-only
: > "$calls"; git branch -q -D factory/T-9001
check "T-1610: sweep files nothing when no ref has a finding" 0 sh -c "tools/secrets/sweep.sh && ! test -s '$calls'"
unset FACTORY_BIN

# T-1388: a .gitleaksignore fingerprint hides ONE finding (commit:file:rule:line) and nothing else
new_repo "$work/r7"
ev=factory/demos/evidence/T-9999; mkdir -p "$ev"
logline > "$ev/tests.txt"; git add -A; git commit -q --no-verify -m "evidence with the empty-digest log line"
check "T-1388: the empty-digest log line in history is flagged before a fingerprint exists" nonzero tools/secrets/scan.sh --history-only
fp=$("$src/tools/secrets/gitleaks.sh" git . --config .gitleaks.toml --redact --no-banner -v 2>&1 | sed -n 's/^Fingerprint: *//p' | head -n1)
printf '%s\n' "$fp" > .gitleaksignore
check "T-1388: the exact commit:file:rule:line fingerprint allowlists it" 0 tools/secrets/scan.sh --history-only
fake_aws >> "$ev/tests.txt"; git add -A; git commit -q --no-verify -m "plant a key in the same file"
check "T-1388: a key planted later in the same file is still flagged" nonzero tools/secrets/scan.sh --history-only
check "T-1388: the real .gitleaksignore holds only exact fingerprints (no globs, no bare paths)" 0 \
  sh -c "! grep -vE '^(#|[[:space:]]*$)' '$src/.gitleaksignore' | grep -qvE '^[0-9a-f]{40}:[^:*?]+:[a-z0-9-]+:[0-9]+$'"

# gitignored secrets stay out of scope
new_repo "$work/r2"
fake_aws > .env; printf '.env\n' >> .gitignore
check "scan ignores a gitignored .env (secrets may live there)" 0 tools/secrets/scan.sh --tree-only

# hook installer
new_repo "$work/r3"; git config --unset core.hooksPath
check "install-hooks.sh sets core.hooksPath" 0 sh -c 'tools/secrets/install-hooks.sh >/dev/null && test "$(git config core.hooksPath)" = .githooks'

echo; echo "$pass passed, $fail failed"; [ "$fail" -eq 0 ]
