---
title: M2a backlog grooming (T-1460)
date: 2026-11-04
---

# M2a backlog grooming — T-1460

Start: 150 M2a tickets in backlog. End: 62 in backlog, each with a one-line reason note; 122 M2a tickets ready (was 10).

**Constraint found.** `ticket set` cannot edit a ticket's summary or acceptance, and `ticket ready` needs both. 52 of the 150 had one missing (29 no summary, 36 no acceptance, 13 neither). Those that were worth doing now were re-authored as new ready tickets (T-0877 precedent); the old one carries a "SUPERSEDED by" note for the director to cancel. Follow-up worth a ticket: let `ticket set` edit summary and acceptance on backlog tickets.

| Outcome | Count | Tickets |
| --- | --- | --- |
| Flipped to ready as written (summary, Given/When/Then, deps present) | 88 | all other M2a backlog tickets (list: `ticket list --status ready`) |
| Re-authored as new ready tickets | 29 | T-1461..T-1489 (see below) |
| Stay in backlog, superseded (director to cancel) | 41 | T-0870, T-0897-T-0900, T-0902, T-0919-T-0926, T-0935, T-1039, T-1079 and the re-authored originals |
| Stay in backlog, other reason | 21 | see notes on each |

Re-authored: T-1461-T-1468 (fitness-profiles chain, deps repointed to done T-0939/T-0940), T-1469 (ou_one_level API), T-1470 (gate ratchet, P1), T-1471 (dispatcher merge safety, P1), T-1472 (four-valued Cannot Change Password, per spec 4.2/D15), T-1473 + T-1474 (T-1127 split: console repoint, then deletion), T-1475 (AN-8 alert-channel ruling and split of T-0801), T-1476-T-1487 (reports/inventory/sync/lab items), T-1488 + T-1489 (step-up re-verify contract and handler: the external-recipient schedule of T-0965 cannot succeed without it).

Stays in backlog for a reason other than supersession:
- Parked outside the 2a goal (break-glass + TOTP, D-0018/T-0879): T-0204, T-0205 (wait on T-0197), T-0403, T-0512, T-0640, T-0492, T-0493, T-0784, T-0785.
- Duplicate or absorbed: T-1038 (T-1135), T-1042 (T-1073), T-1081 (T-1132), T-1026 (T-1191/T-1198), T-1009 (T-0967), T-0995 (T-1127 deletion).
- Not scopable: T-1017 (needs export research and spec), T-1018 and T-1201 (Entra scope T-1131 open), T-1317 (no install-guide ticket yet), T-0801 (T-1475 decides the alert channel first).

Dependency changes: T-1116/T-1117/T-1120 now depend on T-1395 (ADMP trial install) instead of blocked T-0673; T-1107/T-1109 on T-1472; T-1116 on T-1480. T-1243 (lab FullCycle test) added to M2a and readied because T-1301 depends on it. No cancelled dependencies and no cycles remain in ready or backlog M2a tickets.

Asks for the director: cancel the superseded originals; decide whether to release T-0197 with T-0204/T-0205 or move them to M2b; cancel T-1118 (done here).
