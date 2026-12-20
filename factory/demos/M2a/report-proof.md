---
title: M2a report proof, command list
date: 2026-12-15
status: draft
owner: factory-director
---

# M2a report proof: command list (run plan 3.1, exit-checklist step 8)

Written from a read of the tree; **nothing here has been run**. Run in the demo tree (detached worktree of main), repo root unless stated. **NEEDS NIGHT LOCK** = Docker, so wrap in `flock /home/khushi/AD/workflow/.docker.lock`; never in the daytime. No item here needs dc1 (all use the Samba lab). The lab is brought up once for items 1 and 4, then reset.

Lab prerequisite (NEEDS NIGHT LOCK, about 5 min, first run 3-4 min per `lab/lab.mk`): `make lab-up` (standard tier, the default; `LAB_TIER=standard`). Afterwards `make lab-reset` and, at the end of the night, `make lab-down`.

## Summary

| # | Item | Runnable command exists? |
| --- | --- | --- |
| 1 | `reportsgt` lab ground truth | Yes, but **no make target**: a raw `go test -tags lab` line (below) |
| 2 | 16 reports in a real browser | **Partly.** Only one real-browser spec (`live-reports.spec.ts`, 1 report, `usr-03`). No spec walks all 16 |
| 3 | 91-preset count | **No.** No test, script or doc asserts 91 in total; per-report preset counts are asserted, the sum is not |
| 4 | Timing budget (reports-2a section 5) | Partly: Go scale tests exist (opt-in env vars). No test for T19 16 s, T20 22 s, or export 3 s |
| 5 | 501s recorded as 2b | Yes, two non-lab Go contract tests; the 2b row is already in `known-limitations.md` |

## 1. `reportsgt` lab ground-truth tests

- **Tests** (build tag `lab`, `internal/compose/server/`): `TestLabReportsMatchLDAPGroundTruth` (`reportsgt_lab_test.go`: USR-01, 02, 03, 05), `TestLabUserAttributeReportsMatchLDAPGroundTruth` (`reportsgt_userattrs_lab_test.go`), `TestLabGroupingReportsMatchLDAPGroundTruth` (`reportsgt_grouping_lab_test.go`: USR-12, USR-13, GRP-06, CMP-04). These cover batch 1, user attributes and grouping. They do not cover all 16 specified reports (USR-04 and PWD-03 per-DC, PWD-01/02, GRP-01..05, CMP-01 have no `reportsgt` test; GRP datasets are covered by `lab-test-groups`, account state by `lab-test-account-state`).
- **Command:** `make lab-up` then, from the repo root, `set -a; . lab/.lab.env; set +a; go test -count=1 -timeout 30m -tags lab -run '^(TestLabReportsMatchLDAPGroundTruth|TestLabUserAttributeReportsMatchLDAPGroundTruth|TestLabGroupingReportsMatchLDAPGroundTruth)$' -v ./internal/compose/server/ 2>&1 | tee logs/m2a-exit-reportsgt.log; echo EXIT=${PIPESTATUS[0]} >> logs/m2a-exit-reportsgt.log`. The `. lab/.lab.env` line is copied from the `lab-test-*` pattern; confirm the tests read their settings from it (not verified). Wrap with `flock /home/khushi/AD/workflow/.docker.lock`.
- **Related existing make targets** (same lock, same lab): `make lab-test-groups`, `make lab-test-account-state`, `make lab-test-fullcycle` (these include the report-engine comparison for account state).
- **Working directory:** demo tree root.
- **Needs:** Docker, Samba lab. **NEEDS NIGHT LOCK.** No dc1.
- **Pass criterion** (reports-2a AC-23): "Given a user report on the lab / When it runs / Then its rows equal an LDAP ground-truth query for the same preset"; test header: object GUIDs of each preset's rows equal the GUIDs of the LDAP search. Test exits `ok`, no `--- FAIL`, none skipped.
- **Evidence:** `logs/m2a-exit-reportsgt.log` (with `EXIT=` line); copy to `factory/demos/evidence/M2a/<date>/reportsgt.log`.
- **Estimate:** 15 to 25 min including `lab-up` (first run); the 30 min test timeout is the cap. Estimate only; no timing recorded.

## 2. Real-browser run of the 16 specified reports

- **What exists:** `web/e2e/live-reports.spec.ts`: one test, "an ME name opens a library report with real rows in 3 interactions (AC-04, live)", against a real lab-built server; default ME name "Recently Logged on Users", report `usr-03`; overridable by `ADIQ_E2E_ME_NAME` and `ADIQ_E2E_REPORT`. It skips unless `ADIQ_BASE_URL` and `ADIQ_E2E_SERVER_BIN` are set. `web/e2e/reports-coverage.spec.ts`, `reports.spec.ts` and `reports-export-schedule.spec.ts` run against fixtures (no real data), so they are not proof on the lab.
- **Gap:** **no spec or script opens each of the 16 reports in a real browser.** The 16 ids are in `internal/modules/reports/library/library_test.go` (`specRows`, comment "16 reports in the spec"; spec table reports-2a section 6.2). To close it, either run `live-reports.spec.ts` 16 times with `ADIQ_E2E_REPORT` and `ADIQ_E2E_ME_NAME` set per report (needs the 16 id and ME-name pairs read from `specRows`; do not guess them), or have a Sonnet QA agent walk the UI per `qa-verification` with screenshots. Both options need the same boot.
- **Commands (one report; repeat per id):**
  1. `make lab-up` (NEEDS NIGHT LOCK).
  2. `lab/e2e/boot-lab-server.sh up <dir>` (builds the server, starts PostgreSQL in Docker; writes `<dir>/env`), then `source <dir>/env` and the lab variables the spec header names (LAB_LDAPS_PORT, LAB_SVC_PASSWORD, LAB_CA; recipe in `playwright-tooling.md` section 6).
  3. From `web/`: `ADIQ_E2E_REPORT=usr-03 ADIQ_E2E_ME_NAME="Recently Logged on Users" ADIQ_E2E_EVIDENCE_DIR=<evidence dir> npx playwright test live-reports` (run by name, as the spec header says; otherwise the fixture suites hit the live server and fail).
  4. `lab/e2e/boot-lab-server.sh down <dir>`.
- **Working directory:** step 3 in `web/`; the others at the repo root.
- **Needs:** Docker (lab and PostgreSQL), Chromium for Playwright. **NEEDS NIGHT LOCK.** Do not touch live-product, port 35007 or `tools/playwright/*.mjs`.
- **Pass criterion** (spec AC-04 as quoted in the spec header): "`/`, type an ME name, Enter opens the report with real rows, in 3 interactions". The test also waits for a 2xx `/api/v1/reports/runs/<id>/rows` response. For a full walk: each of the 16 reports opens, shows rows or an honest empty state, with a freshness label and row count (section 5.2 flow, step 2).
- **Evidence:** screenshots and video under `factory/demos/evidence/M2a/<date>/reports/<id>/`; Playwright output log.
- **Estimate:** boot 5 to 8 min; one report about 1 min; 16 reports by spec loop about 20 to 30 min once written; a QA walk about 60 to 90 min. All are guesses.

## 3. The 91-preset count

- **Where 91 comes from:** the run plan, `exit-checklist.md` and `demo-script.md` only. The one 91 in the specs (`reports-entra-objects.md`) is the ME Microsoft 365 report set, unrelated. `reports-2a.md` contains no "91".
- **What exists:** `Test_reports_library_matches_spec` (`internal/modules/reports/library/library_test.go`) asserts, per report, `len(d.Presets) == len(row.presets)` and that the library lists exactly the `specRows` reports. It does not assert a total.
- **Gap:** **no command prints or asserts the total of 91.** Cheapest way to get it: run the test below (no Docker, but the daily rule bans running outside the harness, so the night runner or Haiku runs it), then sum `presets` over `specRows` or count presets from the real API (`GET /api/v1/reports` on the booted server of item 2) and write the sum into the evidence. If the sum is not 91, the "91" in the plan is stale and the director must say which number is right. Not verified here.
- **Command:** `go test -count=1 -run '^(Test_reports_library_matches_spec|Test_reports_library_default_filters)$' -v ./internal/modules/reports/library/` (repo root; part of `make ci` already; no Docker; not night-locked).
- **Pass criterion** (spec AC-01, test comment): "each batch-1 report has the ID, category, dataset, presets and default columns of the 6.2 row", plus a counted total equal to the number the run plan states (91), stated by the person who counts.
- **Evidence:** `logs/m2a-exit-presets.log` plus a one-line `presets-count.md` with the sum and how it was counted.
- **Estimate:** 2 min to run; 10 to 15 min to count and write down.

## 4. reports-2a section 5 timing budget

- **What section 5 states:** (a) the interaction and time table: T19 "**≤ 16 s**", T20 "**≤ 22 s**", Export "≤ 3 s of admin time", open a report "3 / 1 / 2"; (b) performance, `[PROPOSED]`: "inventory-backed reports show the first 50 rows within 2 s at p95 and the full count within 5 s on 100,000 users. Effective membership of a 6,000-member nested group shows its first page within 5 s." AC-21 and AC-22 refer to "the §5 budget". Note the spec marks (b) as `[PROPOSED]`, not confirmed; the Go harness uses 5 s for the first page.
- **Tests that exist (all opt-in by env var; skip without it):**
  - `TestRunJobAtScaleFirstPageAndCount` (`internal/modules/reports/run/scale_pg_test.go`): first page and count over `ACTIVEDIQ_REPORTS_SCALE_OBJECTS` objects (100000 for the benchmark); fails above 5 s for the page. It runs over a harness dataset, not the shipped Users definition on a synced lab (its own comment says so).
  - `TestSortP95OnLargeStoredResult` (same file): `ACTIVEDIQ_REPORTS_LARGE_ROWS=1000000`, fails over the 3 s ADR-0010 sort budget.
  - `Test_reports_library_batch2_at_scale` (`internal/modules/reports/library/reports_library_batch2_scale_test.go`): `ADIQ_SCALE_USERS`, `ADIQ_SCALE_TIMING`.
  - Command: `ACTIVEDIQ_REPORTS_SCALE_OBJECTS=100000 go test -count=1 -timeout 30m -run '^TestRunJobAtScaleFirstPageAndCount$' -v ./internal/modules/reports/run/` (repo root; needs the PostgreSQL test harness `storetest`, so Docker most likely: NEEDS NIGHT LOCK; not verified). Then the same with `ACTIVEDIQ_REPORTS_LARGE_ROWS=1000000 ... -run '^TestSortP95OnLargeStoredResult$'`.
- **Gaps:** **no test measures T19 (≤ 16 s), T20 (≤ 22 s), or export (≤ 3 s)**; no test for the 6,000-member nested group first page (AC-21) found by name (`TestLabGroupDatasetsMatchLDAPAndTokenGroupsSamba` is the nearest, a ground-truth test, not a timer); no 100,000-user Users run through the shipped definition (AC-22 "B13 benchmark output" has no command I could find). Either run a stopwatch walk by the QA agent (interaction count and seconds, screenshots) or record these as "not measured" in `known-limitations.md`; do not claim them.
- **Pass criterion:** the quoted section 5 numbers above; first page ≤ 5 s (harness) and, for the spec value, first 50 rows ≤ 2 s at p95.
- **Evidence:** `logs/m2a-exit-reports-scale.log` with EXIT line and the measured times printed by the test; the QA stopwatch table in `factory/demos/evidence/M2a/<date>/reports-timing.md`.
- **Estimate:** 100k run 10 to 20 min; 1M sort run 15 to 30 min; QA stopwatch for T19, T20, export 30 min. Guesses.

## 5. `listReportRunPolicyTargets` and replication-threshold 501s recorded as 2b

- **Already recorded:** `factory/demos/M2a/known-limitations.md` line 34: "listReportRunPolicyTargets and replication-threshold return 501 [run plan 3.1] | Those report parts missing | 2b".
- **Tests that prove the 501** (Go, no Docker, part of `make ci`): `TestPolicyTargetsAnswer501UntilTheDatasetLands` (`internal/modules/reports/policy_contract_test.go`) and the test in `internal/modules/reports/replication_contract_test.go` (name not read; find with `grep -n '^func Test' internal/modules/reports/replication_contract_test.go`).
- **Command:** `go test -count=1 -run '501' -v ./internal/modules/reports/` (repo root; not night-locked). If the `-run` pattern matches nothing, list the names first.
- **Pass criterion:** "Until the policy dataset (T-1114) lands the targets read answers 501, never an empty page a client would read" (test comment): test passes, status 501.
- **Evidence:** `logs/m2a-exit-501.log`; the existing row in `known-limitations.md` (fill its `?` milestone if still unset: 2b).
- **Estimate:** 3 min.

## Order for the night runner

1. Item 3 command and item 5 command (no Docker; before the lock).
2. Under the lock: `make lab-up`, item 1, item 4 Go scale runs, item 2 (boot, spec, down), then `make lab-reset`, `make lab-down`.
3. Daytime or next slot: QA walk for the 16 reports and the stopwatch table; count the presets.
