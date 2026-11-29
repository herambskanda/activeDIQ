---
title: "Standard: secret scanning"
date: 2026-10-02
updated: 2026-11-05
status: draft
owner: devops-engineer
ticket: T-0013
---

# Standard: secret scanning

**Rule (CLAUDE.md #10): never commit secrets.** The PatchIQ postmortem's secrets lesson is enforced
by machine, not by good intentions: a pre-commit hook refuses the commit, and a scan target (the CI
gate, wired in by the CI ticket) fails the build if one ever lands anyway.

## What enforces it

| Layer | Where | Catches | Bypassable? |
| --- | --- | --- | --- |
| Pre-commit hook | `.githooks/pre-commit` → `gitleaks git --staged` | secrets in the staged diff, before they enter history | Yes (`--no-verify`), by design — hooks are advisory |
| Scan target | `make secrets-scan` → `tools/secrets/scan.sh` | every commit reachable from `HEAD` (the merge result: main's full history + the candidate's commits) **and** every tracked/untracked-not-ignored file on disk | No — CI runs it and a failure blocks the merge |
| All-refs sweep | `make secrets-sweep` → `tools/secrets/sweep.sh` | a secret on **any** ref, including other tickets' unmerged branches | Not a gate: scheduled; files a P0 `security-sensitive` bug for the owning `factory/T-NNNN` ticket, never blocks a merge |
| Proof | `make secrets-test` → `tools/secrets/test.sh` | the above actually fail on a fake AWS key and a literal lab credential, and pass on clean input; an unmerged other branch does not fail the gate; the sweep files the P0 bug | — |

`gitleaks` is pinned (`tools/secrets/gitleaks.version`) and downloaded checksum-verified
(`tools/secrets/gitleaks.sha256`) into a per-user cache (`~/.cache/activediq/gitleaks/<version>/`,
or `$ACTIVEDIQ_TOOLS_DIR`). The wrapper refuses any binary whose version differs from the pin, so a
local "clean" means what CI's "clean" means. If gitleaks is missing the hook **fails closed** and
prints `make secrets-install`.

### Why the gate scans `HEAD`, not all refs (T-1610)

The pre-merge gate runs in a throw-away worktree that shares the main repo's refs. Scanning every ref
meant one unmerged branch with a finding failed the secret-scan gate for *every other* ticket
(2026-11-04, until T-1605). `HEAD` of the merge result keeps the property that matters — a secret that
ever landed on main stays a finding forever (main also takes direct factory commits that never pass
the gate) — and a candidate's own commits are scanned. The branch that holds a finding is still
caught: by its own gate when it is the candidate, and by the sweep in the meantime. `--tree-only` is unchanged.

## Config: `.gitleaks.toml`

- Extends the upstream default ruleset (cloud keys, tokens, private keys, generic high-entropy
  assignments…).
- Adds `activediq-lab-credential`: a literal `LAB_*_PASSWORD/SECRET/TOKEN` value. Lab credentials
  are generated per run into the gitignored `lab/.lab.env`; reading one from the environment or
  generating it (`$(…)`, `${…}`) is fine, pasting a value is not.
- **Allowlist policy — provably fake values only.** Today: the two AWS documentation example values;
  one enum label (T-0450); the empty `plan_digest=` slog field in the T-0577 and T-0537 evidence logs
  (T-1162, T-2239); the two T-1002 SMTP AUTH test canary passwords, which live only in history and
  are used only against the in-process `mailtest` fake relay (T-2239, verified by T-1605); one
  package doc comment (T-2239); and the public demo TOTP seed (T-2351). Every non-vendor entry is
  scoped `condition = "AND"`: one rule + an exact file + the exact line, and `tools/secrets/test.sh`
  proves the same line elsewhere and a different value in the same file are still flagged. There
  are **no bare path allowlists** (a path with no rule and line condition): a path exemption hides a real secret
  pasted into it. Rules:
  1. Prefer building a fake secret at test runtime (as `tools/secrets/test.sh` does by splitting the
     literal across a `printf`) over allowlisting anything.
  2. A new allowlist entry is a *value* published as an example by its vendor (cite the URL in a
     comment) or a value in a fixture that is structurally invalid as a credential. Each entry
     carries a comment explaining why it is fake.
  3. Never allowlist a rule, a directory, or a real config file. Never use `gitleaks:allow` inline
     comments on anything that is not already an allowlisted fake.
  4. Allowlist changes need `security-architect` review (security-sensitive ticket tag).
- **Fingerprint allowlist — `.gitleaksignore` (T-1388).** A false positive that exists only in
  *history* (a file since removed, so no value regex or path can be scoped to the tree) is allowlisted
  by its exact gitleaks fingerprint `commit:file:rule:line`, copied from `gitleaks git -v` output. One
  finding per line, a comment above it saying why it is not a credential, no globs, no bare paths, no
  rule-wide entries. `make secrets-test` fails if a non-fingerprint line is added, and proves a key
  planted later in the same file is still caught. Same `security-architect` review as any allowlist change.
  Do not quote the offending line in the comment — it trips the rule in the worktree scan.
- Gitignored files (`.env*`, `lab/.lab.env`, `*.pem`, `*.key`) are out of scope for the scan: they
  are where secrets may live, and git never sees them.

## When a secret is found

1. **Rotate/revoke it first** — assume it is compromised the moment it was committed or pushed.
2. Remove it from the tree; if it reached history, rewrite history only with the CEO's/director's
   say-so (shared branches), then re-run `make secrets-scan`.
3. Do **not** paper over a true positive with an allowlist entry. File a ticket if the cause was a
   process gap.
4. A false positive on a real-looking value is fixed in `.gitleaks.toml` by the narrowest value
   regex, under the policy above.

## Operating it

Runbook: `knowledge/development/runbooks/secret-scanning.md`.
