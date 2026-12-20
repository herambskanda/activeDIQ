---
title: M2a demo script, Find and report
date: 2026-12-20
status: draft
owner: factory-director
---

# M2a demo: Find and report (draft, written from the tracker and logs, not yet rehearsed)

**Build:** main `48de49892` (20 Dec; M2a batch 2 `c2c5b2d41`, M2b/M2c `4a2ca28b6` and M2d `57ef78dea` are all in it; the SHA is not final until the sitting day). The S7 lab proofs below ran on earlier proof trees: add-a-directory `2c267ab71`, history `7c6484462`, mail `e3a7f56ff`; see `exit-checklist.md`, "Acceptance evidence"). Set the final demo SHA to the exact `git rev-parse HEAD` of the demo tree before the sitting.
**Where:** the build host desktop, production build (CEO Q2), Samba lab for the directory; dc1 only for scene 1.
**Evidence paths** below are under `/home/khushi/AD/workflow/logs/` unless stated. "NOT YET PROVEN" means no passing log exists for that claim.
Nothing here was run by the writer; each line points at a log someone else produced.

## Scene 1: The connector reconnects by itself after a domain controller restart (F1)
- **Screen:** none needed for the story. Show the connector log and the console at `/settings/directories`.
- **Do:** tell it from the log; no live restart in the room. (A rehearsal copy needs the dc1 night lock: `exit-checklist.md` step 6.)
- **CEO should see:** the connector says "directory session reopened" on its own, about 1 s after the DC is back or the keytab is fixed. A wrong keytab is tried once, then it stops hammering the DC.
- **Backed by:** `m2a-dc1-f1/run.log`, PASSED 15 Dec 07:08 IST on the real Windows domain controller with two hard power cycles: `TestWindowsLabConnectorRedialBootRefusal` PASS (1.17 s) and `TestWindowsLabConnectorRedialPowerCycle` PASS (333 s). Cycle 1: back 500 ms after dc1 was ready. Cycle 2: "recovered 1.3s after the keytab was fixed"; "latched: 5 calls over 15 s, opens +0, AS-REQs +0". dc1 policy restored.
- **Also backed by:** the five Samba redial tests passed 14 Dec (`m2a-lock4/redial.log`), including the idle and in-flight network cut.
- **Not proven:** network cut on dc1: NOT RUN (say so aloud).

## Scene 2: Add a directory in the production build (F3)
- **Route:** `/settings/directories`. Test: `web/e2e/prod-add-directory.spec.ts`, run by `lab/prod-add-directory.sh`.
- **Click:** sign in. See "No directory is connected yet". **Add a directory**, type the name, **Create draft**. **Activate directory** is greyed out (nothing verified yet). **Issue connector token**, **Issue token**, copy it (shown once), **I have stored it**. Enrol the connector with the token on the host (a wrong token and a reused token are refused). Click **Verify connection** until it passes. Click **Activate directory**: the state shows Active.
- **CEO should see:** the first sync runs through the connector; **Users** search finds the lab user; the All Users report (`/reports/usr-01`) lists that user; a second administrator with no grant sees nothing.
- **Backed by:** `m2a-lock12/status` (prod-add EXIT=0, 59 s), screenshots `m2a-lock12/evidence-s7/1-empty.png` to `6-second-admin.png`, `api-transcript.txt` (token redacted). Tracker 15 Dec 00:26 IST. Passed on tree `2c267ab71`; main differs from it by test and moved-code commits only.
- **Not proven:** the same run on a Windows DC (Samba only). Keytab or Windows installer enrolment: NOT YET PROVEN.

## Scene 3: Search speed (F2)
- **Route:** `/directory/users` (type in the search box).
- **Say:** search at 50,000 objects is close to, but not reliably under, 200 ms. The last run (15 Dec) FAILED on PostgreSQL 16 (admin exact 201.7 ms, scoped exact 220.4 ms) and did not measure 18 (`m2a-speed50k.log`). Do not claim the target.
- **Older run, not the current claim:** `m2a-p95-night10.log` (tree m2a-land2b, 10 Dec 2026, 1000 queries per row): PostgreSQL 16 admin exact p95 184.7 ms, scoped exact 180.9 ms; PostgreSQL 18 admin exact 167.1 ms, scoped exact 178.7 ms; all 24 rows "ok" against the 200 ms ceiling; result-equality check against the brute-force oracle, no hidden object returned. Before: `m2a-f2-s2-proof.log` (admin exact 201.7, prefix 226.5, scoped exact 229.8 ms).
- **Caveat to say aloud:** that run was on tree `m2a-land2b`, not on 1decf9867. The log's final line is a timeout `FAIL` of the diagnostic profile test (`TestSearchPlanProfile50k`, 90 min limit), after the latency rows passed; the tracker records this as "only PlanProfile (diagnostic) hit the 90m limit". Re-run on main: see exit-checklist step 5.
- **First-sync speed:** profiled 15 Dec (`T-2627/first-sync-profile.md`, pg18, 5,000 objects). The database part of a 5k first sync takes about 2 min (114-126 s, about 40 objects/s). The Samba lab first sync took 6 min 15 s (about 13/s), so about two thirds is outside the database (directory read, per-user reads). No small fix was found: S4 not built, a follow-up. Say "first sync is slow and understood, not fixed". Do not quote "17 objects/s".

## Scene 4: Object page and history (F4)
- **Route:** `/directory/users` -> click a user -> `/directory/users/{guid}`. Tabs: Overview, Attributes, **History**. Groups, computers and contacts open the same way.
- **Do (live, Samba lab):** open a user's History tab. In the lab, disable the user, move it to `OU=Managed`, rename it. Rows appear: "Edited", "Moved to CN=...", "Renamed; now CN=...". The page says "who: not recorded" and "History is kept from the first sync".
- **Backed by:** `web/e2e/object-history-live.spec.ts`; `m2a-lock11/status`: history-go EXIT=0, history-ui EXIT=0, screenshot `m2a-lock11/evidence-history/history-live.png`. Real domain controller, PASSED 15 Dec 07:25 IST: `m2a-dc1-f4/20261215-013858/summary.txt` RESULT: PASS (runbook `plans/m2a-dc1-f4-runbook.md`). Edit and move shown, the move with its new DN, both "who: not recorded". The test user was then deleted on dc1, but **delete is not claimed on the timeline**: do not say history shows deletes. The Samba history rows passed on tree `7c6484462` (before the tunnel tenant fix); the dc1 run passed on main's tree.
- **Say honestly:** the actor ("who") is not recorded yet, and three kinds of change write no history row (see known-limitations).

## Scene 5: Export and report e-mail (F5)
- **Routes:** `/settings/mail` (Mail settings), `/reports/usr-03` (report; Export; Schedule).
- **Click:** **Set up mail**: relay host and port, from address, recipient domain `lab.test`, **Save**. Open the report, export as CSV, XLSX and PDF (three files download). **Schedule**, add a recipient, **Save schedule**. The mail arrives in the lab mail sink with the file attached.
- **Backed by:** `m2a-lock7/mail.log` ("mail-e2e: ok"), files in `m2a-lock7/evidence-mail/` (CSV, XLSX, PDF, mail-attachment.csv, mail-link.txt, mail-alert.txt, mail-settings-saved.png). Test `web/e2e/mail-schedule.spec.ts` plus `TestRealExportedPDF`. Tracker 14 Dec 15:29 IST.
- **Say honestly:** there is no **Run now** button, so the demo fires the schedule through the API; the link-mail variant is also created by API (the sheet cannot pick an account recipient). That run was on tree `e3a7f56ff`, the lab build; no mail or export from the built production image is proven.

## Scene 6: Small items (F7)
- **What:** two keyboard/screen-reader fixes (`aria-controls` only points at a list that exists; the table scroll area is focusable and named) and four flaky tests made deterministic.
- **Backed by:** tracker 14 Dec 01:54 IST (314 web tests, axe on 128 stories, built) and 14 Dec 06:35 IST (landed in main `5ab5998f9`, make ci EXIT=0). Review PASS. The stress runs of the rewritten tests: NOT YET PROVEN (tracker: "stress runs untested"; "sync lease x20 stress unproven").
- **Show:** nothing click-by-click; say it in one line. One leftover of the same defect: `web/src/modules/reports/search.tsx:152` aria-controls (tracker carry-in).

## After the walk
Report proof (16 specified reports, 91 presets, timing budget): NOT PROVEN, and the 15 Dec truth test FAILED (`m2a-reports-browser/run.log`); see exit-checklist step 8. The CEO accepts M2a or redirects; record it with the `ceo-decisions` skill.
