---
title: M2a exit checklist
date: 2026-12-15
status: draft
owner: factory-director
---

# M2a exit checklist

Runs in order. **NEEDS NIGHT LOCK** = needs Docker or dc1, so it takes `flock /home/khushi/AD/workflow/.docker.lock` (dc1 also `lab/windows/bin/with-dc1-lock`), in the controller's slot. Daytime Docker runs are banned. dc1 power-on needs the user's yes relayed by the controller. Never start containers or `go run ./tools/fitness/*` outside the lock. Run commands in the demo tree (detached worktree of main; record its `git rev-parse HEAD`).

State at writing (1decf9867, landed 15 Dec 05:38 IST; `make ci` passed during the landing, log `logs/m2a-land8.log`): 30/34 pieces merged; F1 dc1 (15 Dec 07:08 IST; network cut not run) and F4 dc1 (15 Dec 07:25 IST) PASS; F2 S3 profiled (S4 not built, no small fix; S5 built, not yet landed); exit not done.

| # | Step | Who | Command / action | Docker or dc1? | Evidence to keep |
|---|---|---|---|---|---|
| 1 | Pin the demo SHA | director | `git -C <demo tree> rev-parse HEAD`; write it into `demo-script.md` | no | SHA in demo-script |
| 2 | Land F2 S5 and S3 (candidate tree `.leads/m2a-land5`); S3 profile is done, S4 is a follow-up, not built | director | prescreen and land with the next batch | no | `factory/demos/evidence/T-2627/first-sync-profile.md` |
| 3 | Each deferral names a milestone | director | fill the `?` rows in `known-limitations.md` | no | the file |
| 4 | `make ci` on main | night runner | `flock /home/khushi/AD/workflow/.docker.lock make ci` (landings use `ACTIVEDIQ_CI_HEADROOM=12`) | NEEDS NIGHT LOCK | `logs/m2a-exit-ci.log`, last line and EXIT |
| 4b | Fitness nightly on main | night runner | `flock .../.docker.lock make fitness-nightly` | NEEDS NIGHT LOCK | `logs/m2a-exit-fitness-nightly.log` |
| 5 | Search 50k latency on main | night runner | `ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 go test -run '^TestSearchLatency50k$' -timeout 90m ./internal/modules/directory/latency` (the full profile test too, only if the timeout cause is fixed) | NEEDS NIGHT LOCK | log; replaces the m2a-land2b numbers in demo-script scene 3 |
| 6 | F1 on dc1 (rehearsal copy, optional: it already passed 15 Dec 07:08) | night runner, after the user's yes | `DC_MAC=BC:24:11:6E:FD:32 WIN_LAB_ENV=/home/khushi/AD/activeDIQ/lab/windows/.win-lab.env lab/windows/bin/with-dc1-lock -- lab/windows/bin/connector-redial-lab --restart-dc1` (the noauto copy that never runs `dc1-policy restore`; keytab backup `.leads/m2a-f1-backup`) | NEEDS NIGHT LOCK (dc1) | `logs/m2a-dc1-f1/run.log` already holds PASS; tell the controller to restart the live app on 35007 afterwards (the run invalidates its keytab) |
| 7 | MOSTLY NOT NEEDED: add-a-directory, history and report e-mail S7 proofs passed on tree `2c267ab71` (lock11, lock12; mail e2e passed earlier on lock7). Main's tree `aaa93f2bde3c` differs from it only by the later test-only and moved-code commits (4a5d835a6, 26fe4ef5e, 95bf83607, 5597b1914), reviewed and covered by the full `make ci` landing. Re-run only if main's product code changes: | night runner | `lab/prod-add-directory.sh` (prod-add); history: `bin/m2a-lock11.sh` pieces (history Go pg16+18, history UI); mail: `make lab-up && lab/e2e/mail-e2e.sh <evidence dir>` | NEEDS NIGHT LOCK | each log with EXIT line and screenshots; passes are in `m2a-lock12`, `m2a-lock11` (mail log path for that tree still to be confirmed; `m2a-lock7` is the earlier one) |
| 8 | Report proof (run plan 3.1): `reportsgt` lab ground-truth tests; real-browser run of the 16 specified reports; the 91-preset count; reports-2a section 5 timing budget; record `listReportRunPolicyTargets` and replication-threshold 501s as 2b | Haiku runs commands, Sonnet QA walks the UI | commands are not written in the run plan: the QA agent must find them (`web/e2e/reports-coverage.spec.ts`, `live-reports.spec.ts`) | NEEDS NIGHT LOCK for the lab parts | NOT YET PROVEN: no result exists |
| 9 | Rehearsal on the CEO's build | director + Sonnet QA | walk `demo-script.md` scene by scene on the demo SHA with screenshots; same-screen mockup comparison where a route exists (`workflow/context/mockup-reference.md`) | NEEDS NIGHT LOCK (Samba lab; dc1 only for scene 1) | `factory/demos/evidence/M2a/<date>/` with a README listing what passed |
| 10 | `m2a-exit.js` | orchestrator | run the flow `flows/m2a-exit.js` (Sonnet inline); it reads the evidence above | no | its report |
| 11 | Housekeeping | director | doc reconcile (audit section E); DC_MAC permanent setting (dc1 task); P2-msi expiry 2027-01-30 noted; spend re-measured (`bin/m2a-cost.py`; stop $200, cap $250) | DC_MAC: dc1 | notes in tracker |
| 12 | CEO sitting and acceptance | director relays | live walk; record accepted or redirect | no | decision in `knowledge/memory/decisions-log.md` |

Date: the sitting is 22 Dec 2026 and shows the M2c import demo only; M2a's exit target is also 22 Dec.

## Evidence note: reports per-DC run (15 Dec 2026, queue 18, tree m2a-land5)
`go test -run '^TestPerDC' ./internal/modules/reports/run/` printed PASS, then hung removing its Postgres container
(host load 46) and the 12 min limit killed it, so go reported FAIL (792 s). The tests count as passed; the exit was NOT
clean. The full landing (`make ci`) runs these tests again; its result is the evidence of record.
Reports proof numbers: the spec's 54 presets for the 16 reports are the exit number; 91 is all 30 shipped reports.
`lab-test-reportsgt` covers 4 of the 16 reports (usr-01, 02, 03, 05); the other 12 (usr-04, pwd-01..03, grp-01..04, cmp-01, cmp-02, ou-01, ctc-01) rest on web/e2e/live-reports-16.spec.ts, which has NOT run yet. The report proof is not done until it runs green.
