---
title: M2a known limitations, cuts and deferrals
date: 2026-12-15
status: draft
owner: factory-director
---

# M2a: known limitations (read before accepting M2a)

Source: `/home/khushi/AD/workflow/trackers/M2a.md` (entries named in brackets) and the run plan. Rule from the tracker (14:5x, 9 Dec): "No 'later' without a milestone." Rows with `?` have no milestone written down yet: assign one before the sitting.

## Object history (F4)
| What | Impact | Target |
|---|---|---|
| Deleted and purged marks written by reconcile, rewrites of descendant DNs when a parent moves, and clearing of the primary group write no history row [14 Dec 20:05 carry-in]; the dc1 run deleted its test user but delete is not claimed on the timeline | Those changes are missing from the timeline | ? |
| Who made a change is not recorded: the page says "who: not recorded" [dc1 F4 summary; plan F4 section 1] | No actor on a row | M3 (plan F4: actors for native changes) |
| Only users, groups, computers and contacts have a page; OUs and other kinds do not; no editing from the page; tabs Groups, Devices, Cloud, Member of, Who can manage not built; Home and AD Explorer are M2b [plan F4 section 1] | Smaller page than the mockup | M2b for Home and AD Explorer; others ? |
| F4's 8 information-architecture cuts, and palette recents (T-1697) [tracker 9 Dec 14:5x] | Fewer palette and nav extras | M2b (palette recents); the 8 cuts ? |
| History is kept from the first sync; nothing earlier [object-history-live.spec.ts text] | New directories start with no past | stays |

## Sync and feed
| What | Impact | Target |
|---|---|---|
| The sync feed does not apply the domain-head policy attributes (carried in from the orchestrator's list in the tracker handoff, 15 Dec) | Domain policy values are not shown from sync | M3 (no earlier target in plans F1/F3/F4) |
| First-sync speed is measured, not improved: the database part of a 5k first sync is about 2 min (about 40/s); the lab first sync took 6 min 15 s (13/s); no small fix found, S4 not built [`factory/demos/evidence/T-2627/first-sync-profile.md`, tracker 15 Dec] | A big first read is slow | follow-up ticket: split the upsert time out of the unattributed 70%, check the directory read and per-user reads; milestone ? (director to name) |
| Sync lease x20 stress test unproven [tracker 14 Dec 06:40] | Possible flaky test | ? (director to name) |

## Mail and reports (F5)
| What | Impact | Target |
|---|---|---|
| No **Run now** button for a schedule [tracker 14 Dec 06:40] | Demo fires it through the API | ? |
| The schedule sheet cannot choose an account recipient, so link mails are set up by API [same] | Link delivery is not clickable | ? |
| The relay cannot be removed from the Mail settings screen [tracker 14 Dec 01:54] | Admin must replace, not delete | ? |
| listReportRunPolicyTargets and replication-threshold return 501 [run plan 3.1] | Those report parts missing | 2b |

## Directories and connector (F1, F3)
| What | Impact | Target |
|---|---|---|
| The connections list has no "connector attached" column (carried in from the orchestrator's list in the tracker handoff, 15 Dec; the plan M2a-F3 section on the list specifies the column, so it is a gap against the plan; no later target written there) | Admin cannot see at a glance which connection has its connector | M3 |
| Single administrator: no role management in 2a [run plan 3.1, 6b] | One admin role only | M2b ? |
| A keytab the DC refuses latches until the keytab or `connector.json` changes (about 1 s check) or the process restarts; a refused first open exits 78 and leaves `DataDir/refused.mark`; a silent network cut is noticed in about 25 s idle, at most the 30 s request timeout [tracker F1 S6 note] | Supervisor must not restart on exit 78 | stays |
| Enrolment on Windows (installer, `dial.ForAccount`) is not proven; only Samba lab [tracker 14 Dec 06:40] | | ? (director to name) |
| Network-cut case on dc1 was not run; reconnect on dc1 is proven for two hard power cycles and a bad keytab only | Silent network cut on Windows: NOT YET PROVEN | ? (director to name) |

## Search (F2)
| What | Impact | Target |
|---|---|---|
| The 200 ms proof is from tree m2a-land2b (10 Dec), not re-run on main [`m2a-p95-night10.log`] | Must be re-run for exit | exit-checklist step 5 |
| The diagnostic 50k profile test times out at 90 min (run FAIL line) | Not part of the budget claim | F2 S3 |

## Moved or cut
- **F6 search across domains** moved to M3 (user decision, 10 Dec 15:0x, option 2; run plan 4b). No two-forest or child-domain proof in M2a.
- **F8 Microsoft sign-in test** moved to M2c (tracker 14 Dec 06:40). Not in the M2a demo.
- Entra deny-list `Exchange.AdminAPI.ManageAsApp` belongs to F8 [plan F7 section 1].

## Housekeeping to record at exit
- Doc reconcile (audit section E), dc1 `DC_MAC` row (the F1 dc1 run set `DC_MAC=BC:24:11:6E:FD:32` for its own run; the permanent setting is a dc1 task), P2-msi deferral expires 2027-01-30 [run plan 3.1].
- Three other flaky tests left open (`tools/fitness/audit/audit_test.go:83` and `:148`, `tools/fitness/keycustody/check_test.go:393`) [plan F7 section 1].
- Spend: about $144 on 14 Dec 19:45 IST against cap $250, stop $200 [tracker]; re-measure at exit.
