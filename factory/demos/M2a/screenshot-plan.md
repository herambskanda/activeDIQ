---
title: M2a demo screenshot plan
date: 2026-12-15
status: draft
owner: factory-director
---

# M2a demo screenshot plan

Companion to `demo-script.md`. Nothing here was run by the writer; "produced by" names the script that already takes the shot.
Capture size: 1440x900 (same as the mockup shots). Compare each product shot side by side with the mockup shot named in the table
(mockup wins for look and layout; features and behaviour follow specs). Mockup shots: `/home/khushi/AD/workflow/reports/ui-audit-2026-12-14/shots/mockup/<file>`,
source `/home/khushi/AD/activeDIQ-mockup/js/screens/`. Product evidence goes to `factory/demos/evidence/<ticket>/` (fixture specs) or the
run's evidence dir (live specs). Live shots hold directory rows: do not commit them.

Login for every live scene: a local account made by the script's own helper (`createLocalAccount` in `web/e2e/support/lab-server.ts`)
with password plus authenticator code, full access; the second administrator in scene 2 has no grant. Live specs need the Samba lab
under the Docker lock (`/home/khushi/AD/workflow/.docker.lock`); the writer ran none.

"Under development" (mockup rule): a menu entry for an unfinished M2 page, no made-up data, no active buttons. No M2a scene below is
such a page. The following mockup screens exist but the product has no finished page in M2a, so they are NOT screenshotted as features and,
if shown in the menu, must read "Under development": Settings > Notifications (`s3/settings/notifications.js`; M2a ships only
`/settings/mail`, a partial of it, per `ui-audit-2026-12-14/coverage.md` row `/settings/notifications`), Settings > Security, Integrations,
Migration, System, and Reports > Builder, Mine (`s3/reports/builder.js`). Scene 5 shows Mail settings under its own title and must not be
compared against the Notifications mockup except for shell, cards and drawer style.

| # | Scene | Route | State to reach | File name | Must be visible | Mockup compare | Produced by |
|---|---|---|---|---|---|---|---|
| 1a | F1 connector reconnect: console view | `/settings/directories` | Active directory with a running connector, after the DC came back (or keytab fixed) | `s1-connector-directory-active.png` | directory row Active, connector healthy, no error banner | `shots/mockup/settings--directories.png` (`s3/settings/directories.js`) | NEEDS NEW SCRIPT (dc1 proof `m2a-dc1-f1/run.log` is log only; needs the dc1 night lock, so run only if the lead allows) |
| 1b | F1 log line "directory session reopened" | none (terminal) | the dc1 F1 run log | `s1-connector-log.png` | line with the reopen about 1 s after recovery; "latched: 5 calls over 15 s" | none (not a screen) | NEEDS NEW SCRIPT (crop of `/home/khushi/AD/workflow/logs/m2a-dc1-f1/run.log`; no Playwright) |
| 2a | F3 empty state | `/settings/directories` | fresh server, signed in, no directory | `1-empty.png` | "No directory is connected yet", Add a directory | `settings--directories.png` | `web/e2e/prod-add-directory.spec.ts:185` via `lab/prod-add-directory.sh` (`make lab-test-prod-add-directory`) |
| 2b | F3 verified | `/settings/directories` | draft created, token issued and stored, connector enrolled, Verify connection passed, Activate not yet clicked | `2-verified.png` | verified state, Activate directory enabled, token NOT shown | `settings--directories.png` | `prod-add-directory.spec.ts:245` (same script) |
| 2c | F3 active | `/settings/directories` | after Activate directory | `3-active.png` | state Active | `settings--directories.png` | `prod-add-directory.spec.ts:249` |
| 2d | F3 search finds lab user | `/directory/users?q=<sam>` | first sync done (up to 6 min on the Samba lab) | `4-found.png` | the lab user row | `directory--users.png` | `prod-add-directory.spec.ts:255` |
| 2e | F3 All Users report | `/reports/usr-01` | report run done with rows | `5-report.png` | the lab user in the rows | `reports--locked-out.png` (nearest report page; no mockup usr-01) | `prod-add-directory.spec.ts:279` |
| 2f | F3 second admin sees nothing | `/reports` or `/directory/users` as a second local account with no grant | second account, same server | `6-second-admin.png` | no objects, no-access state | none (permission-aware state; shell only vs `directory--users.png`) | `prod-add-directory.spec.ts:291` |
| 2g | F3 wrong/reused token refused | `/settings/directories` | enrolment with bad token (API refusal) | `s2-token-refused.png` | not a screen: refusal is in `api-transcript.txt` | none | NEEDS NEW SCRIPT only if the CEO wants it on screen; otherwise show `api-transcript.txt` |
| 3a | F2 search results | `/directory/users?q=<term>` | fixture or live lab, results listed | `results.png` | search box, result rows, count | `directory--users.png`, `search---q-a.png` | `web/e2e/user-search.spec.ts:70` (fixtures), `live-user-search.spec.ts:65` (live, `lab/e2e/live-user-search.sh`) |
| 3b | F2 full results page | `/search?q=<term>` | results with type chips and counts | `search-results.png` | chips, counts, Show all | `search---q-a.png`, `search---q-a-type-users.png` | `web/e2e/search-results.spec.ts` (evidence `factory/demos/evidence/T-1100/`) |
| 3c | F2 latency at 50,000 objects | none | p95 table | `s3-p95-table.png` | PostgreSQL 16 and 18 rows, all 24 "ok" vs 200 ms | none | NEEDS NEW SCRIPT (a crop of `/home/khushi/AD/workflow/logs/m2a-p95-night10.log`; the figure is a number, not a screen, and the log is on tree m2a-land2b) |
| 4a | F4 object overview | `/directory/users/{guid}` (open from `/directory/users`) | a synced user | `overview.png` | identity card, tabs Overview, Attributes, History | `directory--users-u-0001.png` | `web/e2e/object-page.spec.ts:94` (fixtures, T-1100 family evidence dir); live overview: NEEDS NEW SCRIPT |
| 4b | F4 attributes tab | `/directory/users/{guid}?tab=attributes` | same | `attributes.png` | attribute list, unset vs ambiguous marks | `directory--users-u-0001-attributes.png` | `object-page.spec.ts:106` |
| 4c | F4 History tab live | `/directory/users/{guid}?tab=history` | Samba lab user created with `samba-tool`, then disabled, moved to `OU=Managed`, renamed | `history-live.png` | rows "Edited", "Moved to CN=...", "Renamed; now CN=..."; "who: not recorded"; "History is kept from the first sync"; no delete row | `directory--users-u-0001-history.png` | `web/e2e/object-history-live.spec.ts:80` (evidence `factory/demos/evidence/M2a-F4-S7/`) |
| 4d | F4 groups, computers, contacts | `/directory/groups/{guid}`, `/directory/computers/{guid}`, `/directory/contacts/{guid}` | one of each from the lab | `s4-other-types.png` | same tabs as users | `directory--groups-g-008-history.png`, `directory--computers-c-0020-history.png`, `directory--contacts-ct-001.png` | NEEDS NEW SCRIPT (no live spec opens non-user objects) |
| 5a | F5 mail settings empty | `/settings/mail` | no relay set | `empty.png` | Set up mail | `settings--notifications.png` (shell only) | `web/e2e/mail-settings.spec.ts:75` (`factory/demos/evidence/M2a-F5/`) |
| 5b | F5 step-up and default | `/settings/mail` | dialog, then saved state | `step-up.png`, `default.png` | step-up prompt; "Saved (version N)." | same | `mail-settings.spec.ts:91`, `:120` |
| 5c | F5 live relay saved | `/settings/mail` | lab server, sink as relay, domain `lab.test` | `mail-settings-saved.png` | saved banner | same | `web/e2e/mail-schedule.spec.ts:109` (`shot("mail-settings-saved")`), run by `lab/e2e/mail-e2e.sh` |
| 5d | F5 report and export menu | `/reports/usr-03?preset=recent` | report with rows | `export-menu.png`, `export-ready.png` | CSV, XLSX, PDF choices; ready state | `reports--locked-out.png` | `web/e2e/reports-export-schedule.spec.ts:292`, `:301` (fixtures) |
| 5e | F5 schedule sheet | `/reports/usr-03?preset=recent`, Schedule | recipient added | `schedule-sheet-preview.png`, `schedule-external-confirm.png` | recipient, Save schedule, external-domain confirm | `reports--schedules.png` | `reports-export-schedule.spec.ts:329`, `:358` |
| 5f | F5 schedules list and detail | `/reports/schedules`, `/reports/schedules/{id}` | at least one schedule | `schedule-detail-delivery.png`, `schedules-empty.png` | delivery rows; empty state | `reports--schedules.png` (mockup also has real-address caution) | `reports-export-schedule.spec.ts:379`, `:398` |
| 5g | F5 mail arrives with file | none (lab mail sink) | schedule fired through the API (no Run now button) | `s5-mail-arrives.png` | message with CSV attached; link variant; owner alert | none | NEEDS NEW SCRIPT (only files exist: `m2a-lock7/evidence-mail/mail-attachment.csv`, `mail-link.txt`, `mail-alert.txt`; no picture of the sink) |
| 6 | F7 small items | none | not shown click by click | none | none | none | none needed (say it in one line) |

## Scenes that need a new script
1a, 1b (console and log view after the dc1 reconnect), 2g (optional), 3c (p95 table picture), 4d (groups, computers, contacts live), 4a live overview, 5g (mail sink picture).
Everything else has an existing script; the fixture ones (3a, 3b, 4a, 4b, 5a, 5b, 5d, 5e, 5f) run without Docker but are not the live product, so the live ones (2, 4c, 5c) are the proof shots.

## Order and cost
Live: `lab/prod-add-directory.sh` (about 1 min after boot; first sync 6 min), `object-history-live` (by name, needs `ADIQ_E2E_SESSION`), `lab/e2e/mail-e2e.sh` (about 15 min). Fixtures: `cd web && npx playwright test user-search search-results object-page mail-settings reports-export-schedule`. None of it was run for this plan.
