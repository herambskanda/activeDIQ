---
title: M2a exit checklist
date: 2026-12-16
status: draft
owner: factory-director
---

# M2a exit checklist

Runs in order. **NEEDS NIGHT LOCK** = needs Docker or dc1, so it takes `flock /home/khushi/AD/workflow/.docker.lock` (dc1 also `lab/windows/bin/with-dc1-lock`), in the controller's slot. Daytime Docker runs are banned. dc1 power-on needs the user's yes relayed by the controller. Never start containers or `go run ./tools/fitness/*` outside the lock. Run commands in the demo tree (detached worktree of main; record its `git rev-parse HEAD`).

State on 16 Dec: main `1decf9867` (plus roadmap docs); `make ci` passed during the landing (`logs/m2a-land8.log`); 31/34 pieces; candidate `.leads/m2a-land5` not landed. F1 dc1 (network cut not run) and F4 dc1 PASS. The 15 Dec report truth test and 50k speed test both **FAILED**. Exit not done; see "Acceptance evidence" below.

| # | Step | Who | Command / action | Docker or dc1? | Evidence to keep |
|---|---|---|---|---|---|
| 1 | Pin the demo SHA | director | `git -C <demo tree> rev-parse HEAD`; write it into `demo-script.md` | no | SHA in demo-script |
| 2 | Land F2 S5 and S3 (candidate tree `.leads/m2a-land5`); S3 profile is done, S4 is a follow-up, not built | director | prescreen and land with the next batch | no | `factory/demos/evidence/T-2627/first-sync-profile.md` |
| 3 | Each deferral names a milestone | director | fill the `?` rows in `known-limitations.md` | no | the file |
| 4 | `make ci` on main | night runner | `flock /home/khushi/AD/workflow/.docker.lock make ci` (landings use `ACTIVEDIQ_CI_HEADROOM=12`) | NEEDS NIGHT LOCK | `logs/m2a-exit-ci.log`, last line and EXIT |
| 4b | Fitness nightly on main | night runner | `flock .../.docker.lock make fitness-nightly` | NEEDS NIGHT LOCK | `logs/m2a-exit-fitness-nightly.log` |
| 5 | Search 50k latency (FAILED 15 Dec) | night runner, quiet host | one PostgreSQL version per run: `ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 go test -count=1 -timeout 100m -run '^TestSearchLatency50k$/^pg16$' ./internal/modules/directory/latency`, then `/^pg18$` | NEEDS NIGHT LOCK | one log each with EXIT line |
| 6 | F1 on dc1 (rehearsal copy, optional: it already passed 15 Dec 07:08) | night runner, after the user's yes | `DC_MAC=BC:24:11:6E:FD:32 WIN_LAB_ENV=/home/khushi/AD/activeDIQ/lab/windows/.win-lab.env lab/windows/bin/with-dc1-lock -- lab/windows/bin/connector-redial-lab --restart-dc1` (the noauto copy that never runs `dc1-policy restore`; keytab backup `.leads/m2a-f1-backup`) | NEEDS NIGHT LOCK (dc1) | `logs/m2a-dc1-f1/run.log` already holds PASS; tell the controller to restart the live app on 35007 afterwards (the run invalidates its keytab) |
| 7 | MOSTLY NOT NEEDED: add-a-directory, history and report e-mail S7 proofs each passed, on different trees: add-a-directory `2c267ab71` (lock12), history `7c6484462` (lock11, before the tunnel tenant fix), mail `e3a7f56ff` (lock7). Main differs from 2c267ab71 by test and moved-code commits only; history and mail are older than that. Re-run if wanted: | night runner | `lab/prod-add-directory.sh` (prod-add); history: `bin/m2a-lock11.sh` pieces (history Go pg16+18, history UI); mail: `make lab-up && lab/e2e/mail-e2e.sh <evidence dir>` | NEEDS NIGHT LOCK | each log with EXIT line and screenshots; passes are in `m2a-lock12`, `m2a-lock11`, `m2a-lock7` (the only mail log) |
| 8 | Report proof (FAILED 15 Dec) | night runner | `make lab-test-reportsgt` (timeout now 90m, af9940e8a), then the 16-report browser spec; preset count test; section 5 timing (see `report-proof.md`) | NEEDS NIGHT LOCK | NOT PROVEN: `logs/m2a-reports-browser/run.log` is a FAIL |
| 9 | Rehearsal on the CEO's build | director + Sonnet QA | walk `demo-script.md` scene by scene on the demo SHA with screenshots; same-screen mockup comparison where a route exists (`workflow/context/mockup-reference.md`) | NEEDS NIGHT LOCK (Samba lab; dc1 only for scene 1) | `factory/demos/evidence/M2a/<date>/` with a README listing what passed |
| 10 | `m2a-exit.js` | orchestrator | run the flow `flows/m2a-exit.js` (Sonnet inline); it reads the evidence above | no | its report |
| 11 | Housekeeping | director | doc reconcile (audit section E); DC_MAC permanent setting (dc1 task); P2-msi expiry 2027-01-30 noted; spend re-measured (`bin/m2a-cost.py`; stop $200, cap $250) | DC_MAC: dc1 | notes in tracker |
| 12 | CEO sitting and acceptance | director relays | live walk; record accepted or redirect | no | decision in `knowledge/memory/decisions-log.md` |

## Acceptance evidence (checked 16 Dec 2026, read-only; nothing was run for this table)

Main is `1decf9867` (plus roadmap docs); its code tree `aaa93f2` equals `5597b1914`. The candidate `.leads/m2a-land5` is not landed.
Logs are under `/home/khushi/AD/workflow/`. Keys:
- **CI**: `make ci: passed` on 5597b1914, `logs/land-20261214-223709-5597b1914.log` (non-lab Go tests with PostgreSQL, vitest, fitness, fitness-packaging; not Playwright, not lab-tagged tests). The log does not list each Go test, so a CI row means the test is in the tree the gate passed.
- **L4**: `logs/m2a-lock4/redial.log` (Samba, 14 Dec, proof tree m2a-land4; all five redial tests PASS; exact commit not recorded, before later M2a fixes).
- **L7**: `logs/m2a-lock7/mail.log` (tree e3a7f56ff). **L12**: `logs/m2a-lock12/prod-add.log`, status EXIT=0 (tree 2c267ab71; main differs from it by moved code and test files).

### Exit criteria (flows/m2a-exit.js; briefing "What M2a must show")

| # | Criterion | State | Evidence or command |
|---|---|---|---|
| E1 | Search any object: every kind found and opened in the real UI, production build | UNPROVEN | Users found on the production build (L12), but that spec never opens a page. Group, computer, contact pages only on fixtures (F4 17) |
| E2 | Across domains | DEFERRED to M3 (user, 10 Dec; F6). Not counted | trackers/M2a.md 10 Dec 15:0x |
| E3 | Object page shows change history | PROVEN for users, lab build | F4 20, 21. Production-build and other kinds not run |
| E4 | The 16 reports run on real data in a browser and numbers match | UNPROVEN, **last run FAILED** | logs/m2a-reports-browser/run.log (15 Dec): usr-03/never "known bug" mismatch, then 30 min timeout; 16-report Playwright spec never ran. Fixed in af9940e8a, not re-run. Cmd (candidate tree, night lock): `flock /home/khushi/AD/workflow/.docker.lock make lab-test-reportsgt`, then `web/e2e/live-reports-16.spec.ts` as `bin/m2a-reports-browser.sh` runs it |
| E5 | Export downloads and a scheduled e-mail arrives **with the shipped configuration** | UNPROVEN | Lab build only (L7). Built image never sent a mail or wrote an export (F5 25, 28) |
| E6 | 200 ms p95 at 50,000 objects | UNPROVEN, **last run FAILED** | F2 A2 |
| E7 | Local sign-in with mandatory TOTP | PROVEN | internal/compose/server/signin_pg_test.go:48 [CI]; real sign-in in L12 |
| G1 | Milestone goal: 60+ canned reports (54 presets for the 16, 91 in the library) | UNPROVEN | presetcount_test.go is on m2a-land5 only, no recorded run: `go test -count=1 -v ./internal/modules/reports/library/` |

### Plan criteria: 92 proven, 12 unproven (of 104; F2 A7 not built, S4 cut; F6 moved to M3, F8 to M2c)

| Plan | Criteria | State | Evidence, or what would prove it |
|---|---|---|---|
| F1 | A1 | PROVEN | internal/compose/connector/redial_lab_test.go:254 [L4] |
| F1 | A2 | PROVEN | internal/compose/connector/redial_lab_test.go:326; internal/compose/connector/redial_lab_test.go:349; internal/connector/ad/closeontimeout_test.go:34 [L4, CI]. Samba only |
| F1 | A3 | PROVEN | internal/compose/connector/redial_wiring_test.go:232; internal/compose/connector/redial_wiring_test.go:279 [CI]; internal/compose/connector/redial_lab_test.go:376 [L4]. The AS-REQ proxy count was not checked here |
| F1 | A4 | PROVEN | internal/connector/ad/kerberos_refusal_test.go:28; internal/compose/connector/redial_wiring_test.go:534; internal/compose/connector/redial_wiring_test.go:263 [CI] (planned names differ) |
| F1 | A5 | PROVEN | internal/compose/connector/redial_wiring_test.go:317; internal/compose/connector/redial_wiring_test.go:475 [CI]; internal/compose/connector/redial_lab_test.go:446 [L4] |
| F1 | A6 | PROVEN | internal/compose/connector/refusedmark_test.go:79; cmd/connector/main_test.go:13 [CI] |
| F1 | A7 | PROVEN | internal/connector/service/redial_test.go:391; internal/compose/connector/redial_wiring_test.go:435 [CI] |
| F1 | A8 | PROVEN | internal/compose/connector/redial_wiring_test.go:392 [CI] |
| F1 | A9 | PROVEN | fitness targets inside make ci [CI] |
| F2 | A1 | PROVEN | logs/m2a-f2-s2-profile.log; factory/demos/evidence/T-2627/search-profile-pg16.txt and pg18 (earlier tree; a measurement, not a gate) |
| F2 | A2 | UNPROVEN | **FAILED** 15 Dec, tree m2a-land5: logs/m2a-speed50k.log, pg16 admin exact p95 201.7, scoped exact 220.4 ms (budget 200); pg18 not measured (90 min timeout). Cmd (quiet host): `ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 go test -count=1 -timeout 100m -run '^TestSearchLatency50k$/^pg16$' ./internal/modules/directory/latency`, then `/^pg18$` |
| F2 | A3 | PROVEN | internal/compose/server/search_scope_pg_test.go and SE3 Test_search_scope_matches_read_oracle [CI] |
| F2 | A4 | PROVEN | fitness-tenancy, fitness-search [CI] |
| F2 | A5 | PROVEN | search_trigrams and SE tests [CI]; oracle comparison in logs/m2a-p95-night10.log:43-50 (tree land2b; search.go and scope.go changed since, so the oracle half is old evidence) |
| F2 | A6 | PROVEN | factory/demos/evidence/T-2627/first-sync-profile.md, run 15 Dec ~12:00 IST (on the candidate tree, not on main) |
| F2 | A8 | UNPROVEN | `TestSearchLatency50kFirstSync` was never written. No command exists until it is; then `ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 go test -count=1 -timeout 100m -run '^TestSearchLatency50kFirstSync$' ./internal/modules/directory/latency` |
| F2 | A9 | UNPROVEN | Fix and tests (internal/modules/directory/latency/latency_pg_test.go:90 harness; tools/fitness/search/timeout_test.go) are on m2a-land5, not on main, no recorded run. Cmd: `go test -count=1 ./tools/fitness/internal/boundtest ./tools/fitness/search` |
| F3 | A1 | PROVEN | internal/modules/connections/handlers_test.go:287; internal/modules/connections/handlers_test.go:304; internal/modules/connections/handlers_test.go:336; internal/modules/connections/handlers_test.go:351; internal/modules/connections/handlers_test.go:371 [CI] |
| F3 | A2 | PROVEN | internal/modules/connections/handlers_test.go:383 [CI] |
| F3 | A3 | PROVEN | internal/modules/connections/handlers_test.go:406 [CI] |
| F3 | A4 | PROVEN | internal/modules/connections/handlers_test.go:432 [CI]; web/e2e/prod-add-directory.spec.ts [L12] |
| F3 | A5 | PROVEN | internal/modules/connections/handlers_test.go:446; internal/modules/connections/handlers_test.go:461; internal/modules/connections/handlers_test.go:489 [CI] |
| F3 | A6 | PROVEN | internal/compose/server/activationgrant_pg_test.go:259; internal/compose/server/activationgrant_pg_test.go:303; internal/compose/server/activationgrant_pg_test.go:290; internal/compose/server/activationgrant_pg_test.go:241; internal/compose/server/activationgrant_pg_test.go:372 [CI]; second admin and first sync [L12] |
| F3 | A7 | UNPROVEN | Shown once and audit: internal/modules/connections/connectortoken_test.go:49 [CI]. The 'token never in logs' half has no test (`TestTokenNotLogged` not written). Write it, then `go test -count=1 -run '^TestTokenNotLogged$' ./internal/modules/connections` |
| F3 | A8 | PROVEN | internal/modules/connections/connectortoken_test.go:100; internal/modules/connections/connectortoken_test.go:116; internal/platform/fleet/fleetsql/enroll_test.go:208; internal/platform/fleet/fleetsql/enroll_test.go:336 [CI]; enrol, wrong and reused token [L12] |
| F3 | A9 | UNPROVEN | Off by default and bad settings: internal/compose/config/fleet_test.go:5 [CI]. 'address set without a cert dir fails closed' has no test found (`TestFleetListenerNeedsTLS` not written). Write it, then `go test -count=1 -run '^TestFleetListenerNeedsTLS$' ./internal/compose/server` |
| F3 | A10 | UNPROVEN | Empty, 403, token-once: web/src/modules/connections/connections.test.tsx:110, web/src/modules/connections/connections.test.tsx:157 [CI]; empty screen [L12]. No loading-skeleton or 5xx test found; the planned connections-* Playwright specs do not exist. Add them, then `npm --prefix web test -- connections` |
| F3 | A11 | PROVEN | web/e2e/prod-add-directory.spec.ts via lab/prod-add-directory.sh [L12] |
| F3 | A12 | PROVEN | make ci [CI] |
| F4 | 1-3, 5 | PROVEN | internal/directory/inventory/object_test.go:54; internal/directory/inventory/object_test.go:96 (tenant, kind cases inside) [CI] |
| F4 | 4 | PROVEN | internal/modules/directory/object_handler_test.go:69 [CI] |
| F4 | 6 | PROVEN | internal/directory/inventory/object_changes_test.go:99 [CI] |
| F4 | 7, 24 | PROVEN | internal/modules/directory/object_cursor_test.go:50; internal/modules/directory/object_history_handler_test.go:246; internal/modules/directory/object_cursor_test.go:83 [CI] |
| F4 | 8, 9 | PROVEN | internal/directory/inventory/object_changes_test.go:208; internal/directory/inventory/object_changes_test.go:313 [CI] |
| F4 | 10, 11, 23, 25 | PROVEN | internal/directory/inventory/object_changes_test.go:337; internal/directory/inventory/object_test.go:133; internal/modules/directory/object_history_handler_test.go:129 [CI] |
| F4 | 12 | PROVEN | gen-api-check, lint-api [CI] |
| F4 | 13, 16, 29, 36 | PROVEN | web/src/modules/directory/object-page.test.tsx [CI] (29: the Playwright screenshots half was not run on main) |
| F4 | 14, 15, 30, 31 | PROVEN | web/src/modules/directory/object-history.test.tsx [CI]; internal/directory/inventory/object_changes_test.go:369 [CI]. Planned object-history.spec.ts does not exist |
| F4 | 17 | UNPROVEN | web/e2e/object-page.spec.ts answers from fixtures, not a real server; no live run opens a group, computer or contact page. Needs a live spec step, then `make lab-up && lab/e2e/boot-lab-server.sh up <dir>` and run it with `npx playwright test <spec>` from web/ |
| F4 | 18, 19 | PROVEN | web/src/modules/directory/search-results-model.test.ts; web/src/app/palette-wiring.test.ts [CI] |
| F4 | 20 | PROVEN | compose/server `TestLabObjectHistoryShowsEditMoveRename` pg16+18: logs/m2a-lock11/history-go.log:88; web/e2e/object-history-live.spec.ts: history-ui.log (1 passed), tree 7c6484462. Later sync tenant fix; re-proven for edit+move by row 21 (rename not re-run) |
| F4 | 21 | PROVEN | logs/m2a-dc1-f4/20261215-013858/summary.txt RESULT: PASS, tree 5597b1914 (same tree as main). Edit and move |
| F4 | 22 | UNPROVEN | object-page.spec.ts axe (fixtures) has no recorded run on main's tree; tabs/breadcrumb walk not recorded. Cmd: `cd web && npx playwright test object-page --retries=0` |
| F4 | 26-28 | PROVEN | internal/modules/directory/object_contract_test.go:178 [CI]; knowledge/product/specs/directory-object-page.md (27, 28 are document checks, read by presence only) |
| F4 | 32 | PROVEN | internal/platform/store/reportsql/object_history_test.go:95; internal/platform/store/reportsql/object_history_test.go:161; internal/platform/store/reportsql/object_history_test.go:125; tools/fitness/objecthistory/scan_test.go:122; internal/directory/inventory/object_changes_test.go:407 [CI]. Grant-shape matrix (32a) has no test of that name; covered by shared scopePredicate golden |
| F4 | 33, 35 | PROVEN | web/src/modules/directory/object-page.test.tsx; internal/directory/inventory/group_members_test.go:31; internal/directory/inventory/object_changes_test.go:407 [CI] |
| F4 | 34 | PROVEN | internal/directory/inventory/object_test.go:159; internal/directory/inventory/object_changes_test.go:442 [CI] |
| F5 | 1 | PROVEN | internal/modules/reports/export_unavailable_test.go:15 [CI] |
| F5 | 2, 3, 20 | PROVEN | web/e2e/mail-schedule.spec.ts + lab/e2e/check-pdf.sh: logs/m2a-lock7/mail.log:26 `mail-e2e: ok`, tree e3a7f56ff (lab build; delivery and export code unchanged on main except reports/subjects.tsx; server wiring did change later). export-download.spec.ts itself never passed |
| F5 | 4 | PROVEN | packaging/linux-oci/compose_test.sh via fitness-packaging [CI] |
| F5 | 5, 6, 8, 9, 10 | PROVEN | internal/compose/server/notifymail_pg_test.go:270; internal/compose/server/notifymail_pg_test.go:412; internal/compose/server/notifymail_pg_test.go:478; internal/compose/server/notifymail_pg_test.go:515; internal/compose/server/notifymail_pg_test.go:459 [CI] |
| F5 | 7 | PROVEN | internal/compose/server/notifymail_pg_test.go:441 [CI] |
| F5 | 11, 12 | PROVEN | internal/compose/config/egress_test.go:16; internal/compose/server/egress_mail_test.go:83 [CI]; lab sink [L7] |
| F5 | 13, 14 | PROVEN | internal/modules/notify/credentials_test.go:325; internal/modules/notify/credentials_test.go:272; internal/modules/notify/handlers_test.go:250 [CI] |
| F5 | 15-17, 19, 19a | PROVEN | web/src/modules/settings/mail-settings.test.tsx; internal/modules/notify/handlers_test.go:194; internal/modules/notify/handlers_test.go:173 [CI] |
| F5 | 18 | PROVEN | web/src/modules/settings/mail-settings.test.tsx [CI]; web/e2e/mail-settings.spec.ts 5 pass on feb2b6a89 (tracker, fixtures; no log) |
| F5 | 21 | UNPROVEN | mail-settings.spec.ts axe: only a tracker note (feb2b6a89), no log on main; keyboard walk not recorded. Cmd: `cd web && npx playwright test mail-settings --retries=0` |
| F5 | 22-24 | PROVEN | make ci openapi checks, web/src/app/modules.test.ts, migrations upgrade test [CI] |
| F5 | 25 | UNPROVEN | mail_image_test.sh [CI] checks only that the root bundle is in the image; no mail was sent from the built image. No script does it yet (extend packaging/linux-oci/mail_image_test.sh to run the image against lab/e2e/mail-sink.sh) |
| F5 | 26, 27 | PROVEN | internal/compose/server/notifysettings_pg_test.go:42; internal/compose/server/notifysettings_pg_test.go:202; internal/compose/config/egress_test.go:46 [CI] |
| F5 | 28 | UNPROVEN | packaging/linux-oci/blob_volume_test.sh does not exist. Tracker 11 Dec 20:55 says 'acceptance 28 proven amd64' with no log. Write the script, then `flock /home/khushi/AD/workflow/.docker.lock sh packaging/linux-oci/blob_volume_test.sh` |
| F7 | 1-4 | PROVEN | web/src/prototype/Console.test.tsx:87; web/src/prototype/reports/Reports.test.tsx:34; web/src/ds/components/components.test.tsx:95 [CI] |
| F7 | 5 | PROVEN | tracker 14 Dec 01:54 IST: axe on 128 stories (no log file seen) |
| F7 | 6 | UNPROVEN | 20x run under load not recorded (sync lease x20 hit the 10 min timeout). `go test -race -count=20 -timeout 60m ./internal/platform/jobs` |
| F7 | 7, 8 | PROVEN | internal/platform/jobs worker_internal_test.go and the harnessdocker tests [CI] (the stress repeats were not run) |
| F7 | 9 | PROVEN | internal/directory/sync/job_test.go:255 [CI] |
| F7 | 10 | PROVEN | F7 review PASS (tracker); document check |

Date: the sitting is 22 Dec 2026 and shows the M2c import demo only; M2a's exit target is also 22 Dec.

## Evidence note: reports per-DC run (15 Dec 2026, queue 18, tree m2a-land5)
`go test -run '^TestPerDC' ./internal/modules/reports/run/` printed PASS, then hung removing its Postgres container
(host load 46) and the 12 min limit killed it, so go reported FAIL (792 s). The tests count as passed; the exit was NOT
clean. The full landing (`make ci`) runs these tests again; its result is the evidence of record.
Reports proof numbers: the spec's 54 presets for the 16 reports are the exit number; 91 is all 30 shipped reports.
(15 Dec: the full `lab-test-reportsgt` run FAILED, and it never reached the 16-report browser spec.) `lab-test-reportsgt` covers 4 of the 16 reports (usr-01, 02, 03, 05); the other 12 (usr-04, pwd-01..03, grp-01..04, cmp-01, cmp-02, ou-01, ctc-01) rest on web/e2e/live-reports-16.spec.ts, which has NOT run yet. The report proof is not done until it runs green.
