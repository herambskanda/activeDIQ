---
title: M1 known limitations
date: 2026-12-07
updated: 2026-12-08
status: draft
owner: factory-director
---

# M1: known limitations, cuts and deferrals

Read this before you accept M1. The demo itself is in [`script.md`](script.md). Every epic's state is in
[`epics.md`](epics.md). Both are not repeated here. "Tracker" means `workflow/trackers/M1.md`, the M1 orchestrator's
working log (sections are named below).

## Connector reconnect (M1-F3)

| What | Impact | Tracked or addressed |
|---|---|---|
| The lab connector re-dials after a DC restart (F3 Part A). It does **not** detect a silent network cut (no TCP close). | A cable pull or firewall drop is not noticed. Demo and customers: only a clean restart is covered. | Tracker, "Wave 1 approval pages", M1-F3. |
| It does not recognise a refused keytab. A refused keytab is retried on the 2 to 10 s backoff. | A stale keytab (key version changed) keeps retrying. Remake it per `script.md`. | Same. |
| After a refused password (LDAP 49) the lab connector stops binding until the server restarts (refused-credential latch). Kerberos refusals keep the 2 to 10 s backoff. | A lab server with a fixed password still needs a restart. | Tracker, "R1 progress review" entry, 2026-12-07. |
| The **production** connector has the same reconnect defect. After a DC outage the server does not reconnect by itself. | Real customers would need a restart after a DC outage. | CEO answer C1: first M2 item. Tracker, "CEO answers, 2026-12-07". |

## Speed

| What | Impact | Tracked or addressed |
|---|---|---|
| First sync runs at about 17 objects/s. The standard Samba tier (5,022 users) took about 6 min 15 s (S2 rehearsal). | Search results appear as objects are synced, so a big directory shows few or no results for minutes; the page shows the banner "The directory inventory has not synced yet." until the first sync ends (on dc1, `lab-user-01` was listed while the banner still showed: `evidence/M1/s3-2026-12-07-live-search/live-results.png`). | Tracker, M1-F4 S2 notes. M2 performance item. The rehearsal uses `LAB_TIER=small` (about 37 s). |

## Tests and fitness

| What | Impact | Tracked or addressed |
|---|---|---|
| Six tests are flaky under load: `internal/platform/jobs` `run_test.go:188`; `tools/fitness/audit` `audit_test.go:83` and `:148`; `internal/compose/server` `worker_internal_test.go:143`; `internal/testlab/harnessdocker` `harnessdocker_test.go:59`; `tools/fitness/keycustody` `check_test.go:393`; `internal/directory/sync` `job_test.go:264` (`TestSyncFullRenewsAndAbortsOnLoss/pg16`). | A green `make ci` is not proof of stability. No retries were added, on purpose. | Tracker, "Orchestrator handoff (activediq-d2)", item 4. Follow-up after M1. |
| The P2-msi fitness deferral expires **2027-01-30**. | After that date `fitness-profiles` fails unless the MSI profile exists or the deferral is renewed. | `tools/fitness/profiles/manifest.json`; `script.md` scene 1. |
| `fitness-profiles` `Tree.Consts` skips `_test.go` files. | A checker gap: a constant defined in a test file is not seen. | Tracker, "Orchestrator takeover #4", 14:50 entry. Follow-up. |
| `make fitness-keys` lists pending parts by design. They are **not a pass**: FF-KEY-6 audit and problem-body fields; FF-KEY-4 non-exportable provider; the transition property test. | Key custody is partly enforced. | Tracker, 18:05 entry (`make fitness-keys` on main). |

## Product behaviour

| What | Impact | Tracked or addressed |
|---|---|---|
| Fuzzy search shows close matches with no "similar" label. | Per ADR-0011 rule 8 (fuzzy class always runs). Typing `no-such-user-zz` can still return a near match. Not a defect. | Tracker, handoff item 3 answer. M2 UX note. |
| Universal search at 50,000 objects misses its 200 ms p95 budget (ADR-0011 SE6). Measured on main 30765fa07 on 2026-12-08 on a quiet host (load about 1.5): p95 232 to 412 ms for exact, prefix and fuzzy1, admin and scoped, on pg16 and pg18; also over budget: nomatch on pg16 (215 and 216 ms) and the admin ceiling (250 ms on pg16, 202 ms on pg18). | The nightly `fitness-search` and `search-latency` checks stay red until it is fixed. The M1 demo directory (dc1, about 12,500 objects) is below that size. | Bug T-2627 (P1), fixed first in M2a. The user accepted this as an M1 known limitation on 2026-12-08. Evidence: `factory/demos/evidence/T-1102/search-latency-pg16.txt` and `search-latency-pg18.txt`. |

## Demo criteria

| What | Impact | Tracked or addressed |
|---|---|---|
| Criterion 5, ManageEngine ADManager Plus baseline timings, moved to M2. | M2 budgets about 2 h of the CEO's time on a fresh trial. | CEO answer C2. [`epics.md`](epics.md) E1.8. |
| Criterion 6, partner discovery, deferred. | The questionnaire (`knowledge/business/partnerships/partner-discovery-questionnaire.md`) is ready and unsent because no partner exists yet (user, 2026-12-08). Criterion 6 stays deferred until the CEO names a partner. The CEO is asked to confirm this at the sitting. | CEO answer C3. `script.md` scene 6. |
| Criterion 3 fallbacks: 3b Graph + Exchange sign-in smoke test and 3c effective-permissions test were not run. 3d LAPS is `[UNVERIFIED]`. | Nothing is claimed about a Microsoft login from Linux or about computed rights. | Recorded in `script.md` scene 4 and `epics.md` E1.4. |
| Design prototype accessibility: UI checklist run 2026-12-08 on Storybook from main 30765fa07 (64 prototype stories x light/dark x 1440/1024/390 px, axe on 384 renders): no contrast or overflow failures. axe critical `aria-valid-attr-value` (search input `aria-controls` points to a missing id) on the Console "search no match" story. axe serious `scrollable-region-focusable` on the Reports schedule table at 390 px. Not tested: controls inside overlays and drawers, Esc and Ctrl+K. | Two accessibility defects in the prototype, fixed after M1 (M2a-F7 S1). The overlay and keyboard checks named here are still untested. | Fixed in M2a-F7 S1: `aria-controls` is set only while the list shows, and every table scroll region is focusable and named. Evidence of the defects: QA run 2026-12-08. |

## Follow-ups after M1

- `TestCounterWindowSliding` (`internal/platform/authn/adattempts_test.go`) is load-flaky on wall-clock time: it failed once in a landing on 2026-12-08 and passed 3 of 3 reruns. Move it to an injected clock.
- The search `-nightly` fitness runner gives SE6 the default 10 min `go test` limit, so it reports `[test-missing]` instead of the budget miss. Give it 90 m.
- `lab-expect` code 18 is allowed on any record. Restrict it to Approx records.
- DC_MAC is unset in the lab env.

## Not part of M1, noted for M2

These two facts come from the orchestrator's briefing, the m1-briefing, "Open items that are easy to lose" (internal record, 2026-12-08), which cites a code audit of 2026-12-07 (code read only; no ticket found). S3 did not re-verify them against the code.

- A scheduled report e-mail cannot send. No renderer is wired.
- A production build cannot add a domain.

## Windows rehearsal (dc1): filled by S3

- Build SHA: main `46e3b1f44d89bf50de9f9224da7c347c54dafdf9`; run from a worktree that adds only docs and a test fix (`63eb72bc4`).
- Scenes 2 and 3 on dc1, `--retries=0`, twice in a row: scene 2 (`run-skeleton-proof.sh windows`) passed twice in a row, keytab accepted, dc1 at signing 2 / CBT 2, no 2887/3039/3074, service account not an admin. Scene 3 was walked once, Playwright-driven: passed, with the differences listed below. A person then did the scene 3 hand walk on dc1 (2026-12-08 11:04 UTC, tree 30765fa07), through a browser view (noVNC), because the build host has no desktop: Users page, search "lab", "1 user found", `lab-user-01` with DN `CN=lab-user-01,OU=Managed,DC=win,...`, display name and Status empty, the note "The directory inventory has not synced yet." (both as documented). Not reported: closing the window, and a search after the sync ended. **`lab/e2e/live-user-search.sh` failed** (cause not proven; it passed on rerun with the first-sync wait added), then passed with the wait added (1 test in 15 s, user listed, DC checks clean). Criterion 2 rests on the two retries=0 Windows skeleton proofs on dc1 (S3, 2026-12-07). The scripted Playwright walk with screenshots (`factory/demos/evidence/M1/s3-2026-12-07/`) and live-search are supporting evidence only. DC_MAC was unset in the lab env; the MAC was checked by hand on 2026-12-07. Evidence: `factory/demos/evidence/M1/s3-2026-12-07/` (the failure; Playwright log `live-user-search/playwright-log.txt`) and `factory/demos/evidence/M1/s3-2026-12-07-live-search/` (the pass; `playwright-log.txt`). The wait's 600 s limit was never exercised on dc1, and `waitForFirstSync` returns when the user row first appears, not when the sync ends.
- Keytab log scan by hand (16 key bytes appended as hex): refused (exit 1, in lower and upper case); the unchanged log passed (exit 0). Nothing secret printed.
- F3 Windows regression check: **not tested.** Neither `script.md` nor the F4 and F3 plans define a dc1 procedure, and the F3 plan (section AD-lab proof) says the shared DC must not be restarted; the re-dial tests (`make lab-test-redial`) restart the Samba lab DC only. The 900 s idle disconnect on a Windows DC is also untested. The user accepted this gap on 2026-12-08, so there is no dc1 restart test in M1; re-dial is proven on Samba (`make lab-test-redial`, PASS on main 92882c5e5, 2026-12-07).
- Deviations and new limits found: (1) On dc1 the first sync took about 6 min (about 12,500 objects); until then the page says "The directory inventory has not synced yet." while the user row already shows. (2) The Users table shows no display name and an empty Status column for `lab-user-01`, even after the sync ended, so "Enabled" is not on screen (`script.md` corrected). (3) `no-such-user-zz` returns `lab-user-01` through the fuzzy class, so there is no empty-state to show (`script.md` corrected). (4) `lab/e2e/live-user-search.sh` failed on dc1 before it waited for the first sync; with the wait it passes (not part of the demo path). (5) `how-to-try.md` Samba path was run once (small tier, `lab-up` took 64 s, not 3 to 4 min, as the images were cached; proof passed; `make lab-down` ran).
