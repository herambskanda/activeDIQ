---
title: M2a known limitations, cuts and deferrals
date: 2026-12-16
status: draft
owner: factory-director
---

# M2a: known limitations (read before accepting M2a)

Source: `/home/khushi/AD/workflow/trackers/M2a.md` (entries named in brackets) and the run plan. Rule from the tracker (14:5x, 9 Dec): "No 'later' without a milestone." Rows marked (proposed) got their milestone from the M2a session on 16 Dec; the CEO confirms them at the sitting.

## Object history (F4)
| What | Impact | Target |
|---|---|---|
| Deleted and purged marks written by reconcile, rewrites of descendant DNs when a parent moves, and clearing of the primary group write no history row [14 Dec 20:05 carry-in]; the dc1 run deleted its test user but delete is not claimed on the timeline | Those changes are missing from the timeline | M3 (proposed) |
| Who made a change is not recorded: the page says "who: not recorded" [dc1 F4 summary; plan F4 section 1] | No actor on a row | M3 (plan F4: actors for native changes) |
| Only users, groups, computers and contacts have a page; OUs and other kinds do not; no editing from the page; tabs Groups, Devices, Cloud, Member of, Who can manage not built; Home and AD Explorer are M2b [plan F4 section 1] | Smaller page than the mockup | M2b for Home and AD Explorer; others M3 (proposed) |
| F4's 8 information-architecture cuts, and palette recents (T-1697) [tracker 9 Dec 14:5x] | Fewer palette and nav extras | M2b (palette recents); the 8 cuts M3 (proposed) |
| History is kept from the first sync; nothing earlier [object-history-live.spec.ts text] | New directories start with no past | stays |

## Sync and feed
| What | Impact | Target |
|---|---|---|
| The sync feed does not apply the domain-head policy attributes (carried in from the orchestrator's list in the tracker handoff, 15 Dec) | Domain policy values are not shown from sync | M3 (no earlier target in plans F1/F3/F4) |
| First-sync speed is measured, not improved: the database part of a 5k first sync is about 2 min (about 40/s); the lab first sync took 6 min 15 s (13/s); no small fix found, S4 not built [`factory/demos/evidence/T-2627/first-sync-profile.md`, tracker 15 Dec] | A big first read is slow | follow-up ticket: split the upsert time out of the unattributed 70%, check the directory read and per-user reads; M3 (proposed) |
| Sync lease x20 stress test unproven [tracker 14 Dec 06:40] | Possible flaky test | M3 (proposed) |

## Directory search (F2)
| What | Impact | Target |
|---|---|---|
| A one-character search failed once on the live app with "Search is unavailable" (16 Dec). Not reproduced on a PostgreSQL 16 copy of 20,754 objects (letters and digits, admin and scoped, worst first run 176 ms). Cold cache, a running sync and real role rules were not covered; no root cause | A search may fail again; cause unknown | open |
| A failed search logs no trace id, elapsed time or failing step, and a cancelled request is labelled "timed out" | A repeat of the failure above is hard to diagnose | M3 wave 1 |

## Mail and reports (F5)
| What | Impact | Target |
|---|---|---|
| No **Run now** button for a schedule [tracker 14 Dec 06:40] | Demo fires it through the API | M3 (proposed) |
| The schedule sheet cannot choose an account recipient, so link mails are set up by API [same] | Link delivery is not clickable | M3 (proposed) |
| The relay cannot be removed from the Mail settings screen [tracker 14 Dec 01:54] | Admin must replace, not delete | M3 (proposed) |
| listReportRunPolicyTargets and replication-threshold return 501 [run plan 3.1] | Those report parts missing | 2b |

## Directories and connector (F1, F3)
| What | Impact | Target |
|---|---|---|
| The connections list has no "connector attached" column (carried in from the orchestrator's list in the tracker handoff, 15 Dec; the plan M2a-F3 section on the list specifies the column, so it is a gap against the plan; no later target written there) | Admin cannot see at a glance which connection has its connector | M3 |
| Single administrator: no role management in 2a [run plan 3.1, 6b] | One admin role only | M2b (proposed) |
| A keytab the DC refuses latches until the keytab or `connector.json` changes (about 1 s check) or the process restarts; a refused first open exits 78 and leaves `DataDir/refused.mark`; a silent network cut is noticed in about 25 s idle, at most the 30 s request timeout [tracker F1 S6 note] | Supervisor must not restart on exit 78 | stays |
| Enrolment on Windows (installer, `dial.ForAccount`) is not proven; only Samba lab [tracker 14 Dec 06:40] | | M3 (proposed) |
| Network-cut case on dc1 was not run; reconnect on dc1 is proven for two hard power cycles and a bad keytab only | Silent network cut on Windows: NOT YET PROVEN | M3 (proposed) |

## Failed or unproven at exit (16 Dec)
| What | Impact | Target |
|---|---|---|
| **Search misses 200 ms at 50,000 objects**: 15 Dec run, pg16 admin exact p95 201.7 ms, scoped exact 220.4 ms; pg18 not measured (90 min timeout, host load about 12 at queue) [`logs/m2a-speed50k.log`]. An older run passed all rows (10 Dec, tree m2a-land2b), but search code changed since | M2a's speed claim cannot be made | ? (rerun per version, then decide) |
| **Report truth test failed**: 15 Dec `lab-test-reportsgt` (usr-03/never mismatch against a stale known-bug entry, then 30 min timeout); fix af9940e8a not re-run; 16-report browser spec never ran [`logs/m2a-reports-browser/run.log`] | "Numbers match the directory" cannot be claimed | M3 (proposed) |
| Export and e-mail proven only on the lab build; the built image never sent a mail or wrote an export (plan F5 25, 28; `blob_volume_test.sh` was not written) | Shipped configuration unproven | M3 (proposed) |
| Group, computer and contact pages never opened against a real server (plan F4 17) | Only user pages are proven live | M3 (proposed) |
| No test that the connector token stays out of logs (F3 A7), that a fleet listener without a cert dir refuses to start (F3 A9), for the connection screen's loading and 5xx states (F3 A10), or for search right after a first sync (F2 A8) | Gaps in proof, no known defect | M3 (proposed) |

## Moved or cut
- **F6 search across domains** moved to M3 (user decision, 10 Dec 15:0x, option 2; run plan 4b). No two-forest or child-domain proof in M2a, so "search across domains" from the checkpoint sentence is not delivered.
- **F8 Microsoft sign-in test** moved to M2c (tracker 14 Dec 06:40). Not in the M2a demo.
- Entra deny-list `Exchange.AdminAPI.ManageAsApp` belongs to F8 [plan F7 section 1].

## Housekeeping to record at exit
- Doc reconcile (audit section E), dc1 `DC_MAC` row (the F1 dc1 run set `DC_MAC=BC:24:11:6E:FD:32` for its own run; the permanent setting is a dc1 task), P2-msi deferral expires 2027-01-30 [run plan 3.1].
- Three other flaky tests left open (`tools/fitness/audit/audit_test.go:83` and `:148`, `tools/fitness/keycustody/check_test.go:393`) [plan F7 section 1].
- Spend: about $144 on 14 Dec 19:45 IST against cap $250, stop $200 [tracker]; re-measure at exit.
