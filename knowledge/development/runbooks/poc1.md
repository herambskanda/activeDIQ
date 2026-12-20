---
title: "Runbook: POC #1, 20-user bulk onboarding with one approval"
date: 2026-12-15
updated: 2026-12-15
status: draft
owner: heramb
author: api-engineer
ticket: M2d-F6
---

# Runbook: POC #1, 20-user bulk onboarding with one approval

**Skeleton (M2d-F6 S2 first draft).** Written ahead of the code it describes. Every step marked **[pending: slice]** names the slice that
makes it real; the runbook is rehearsed on the Samba lab and then published (`sop-writing` skill) only when those slices have landed. No
command below has been run yet.

Plan: `workflow/plans/M2d-F6.md`. The exit criterion: an administrator uploads a 20-row CSV and the 20 accounts exist in the directory
after one approval, in under 5 minutes (each run) and a median of 3 runs under 3 minutes on Samba. AD only; Entra is not part of it.

## 1. What it proves, and what it does not

| Proves | Does not prove |
| --- | --- |
| 20 users created from one CSV, held `bulk_threshold`, one Request, one approval by a person who is not the requester | Enabling the accounts (a second operation, timed separately), group membership, scale beyond 20, Entra |
| The approver is a party to the Request; a manager-only account gets 404 (F1 FR-25) | Samba timings are not claimed for Windows; dc1 has its own run |
| One approval event in the audit log naming the approver and the plan hash | Mail delivery (the in-app Needs-you list is the notice) |

Accounts are created **disabled** (bulk create, spec e2-3 D4). That is the honest wording of the criterion (decision D-F6-2).

## 2. Prerequisites

| Need | Detail | Source |
| --- | --- | --- |
| Samba lab | `make lab-up`, `make lab-reset`; under the Docker lock; night lane for anything over 15 minutes | `runbooks/ad-lab.md` |
| Server booted on a fresh database | `lab/e2e/boot-lab-server.sh` creates a new PostgreSQL container and database on every boot, so S0 setup repeats on every boot | **[pending: F6 S2]** |
| M2b-F5 on main | CSV upload and preview, the bulk create Action, `BulkApprovalThreshold` | **[pending: M2b-F5]** |
| M2d-F1 S0 to S2 on main | the Request core, `workflow.enabled`, a published definition | **[pending: M2d-F1 S1, S2]** |
| AD-side identities | a target OU, a requester account, an approver account, a manager-only account (F7 seeds them) | **[pending: M2d-F7]** |
| dc1 run | only after the user's per-run yes via the controller, always under `lab/windows/bin/with-dc1-lock` | **[pending: F6 S3]** |

## 3. Setup (F6 S0, through the real UI and API)

`web/e2e/support/poc1-setup.ts` drives the product with step-up where required and never writes the database. It is idempotent and has a
check mode that the run uses as its pre-flight.

1. Tenant owner sets `BulkApprovalThreshold` to **10** (step-up: the authenticator code). 20 rows exceed it; the 5-row file does not.
2. Turn approval workflows on (`setWorkflowEnabled`, step-up).
3. Create the role "Onboarding requester": `objects.user.create`, the bulk-run permission (final name from M2b-F5), `workflow.request`. Grant it to the requester.
4. Grant the "Onboarding approver" role with `operation.approve` over the target OU only (not the domain) to the approver, a direct human.
5. Publish one definition: single stage, a named approver, matching `bulk_threshold`. The final stage must hold `operation.approve` (F1 FR-07).
6. Check mode asserts all five and fails loudly. It never repairs silently.

## 4. The run

Fixtures: `lab/e2e/fixtures/poc1-20-users.csv` (20 rows: name, logon, department; no password column, no `memberOf` column) and
`poc1-below-threshold-5.csv` (rows 1 to 5). A 3-character run id is prefixed to every logon at run time so reruns never collide; logons stay
at 20 characters or fewer. Everything goes to one target OU. The column set is provisional until M2b-F5's CSV slice is on main.

```bash
# [pending: F6 S1/S2] the entry point; not yet written
lab/e2e/run-poc1.sh
```

Timer rule (D-F6-5): the clock starts at the click on the CSV upload control and stops when a separate harness LDAP connection (not the
product) reads back all 20 distinguished names under the target OU. Each run under 300 s; median of 3 under 180 s on Samba; dc1 under 300 s.

## 5. Cleanup

The harness deletes only the DNs in its own run log (20 plus the 5 of the below-threshold run), each re-checked to sit directly under the
target OU, with filters built by `ldapfilter.Render` and DNs parsed by `dn.Parse`, never string-formatted. On dc1 it runs under the same
per-run yes and the same lock. **[pending: F6 S1]**

## 6. Evidence to keep

The phase-split timing JSON of each run, the Playwright video and screenshots, the audit excerpt of the one approval event, the cleanup log.
dc1 evidence goes under `factory/demos/M2d/poc1/`. No password appears in any of them (the harness checks the page text).

## 7. Failure modes

| Symptom | Likely cause | Do |
| --- | --- | --- |
| Not held; accounts appear at once | threshold not 10, or the workflow switch is off | run check mode; never edit the database |
| No Request appears, operation held | no published definition matches `bulk_threshold`, or `workflow.enabled` off | check mode; publish the definition |
| Approver gets 404 on the Request | the approver is not a current assignee of the stage (a party failure, by design) | fix the definition's assignee |
| Approve answers 403 `step_up_required` | session multi-factor time is stale | enter a fresh authenticator code and retry |
| Approve answers 409 `plan_changed` | the plan changed after the page loaded | reload the Request and approve the new plan |
| Over 5 minutes | read the phase split first; the sign-in phase costs the most (TOTP window) | do not retry the run to hide it: record it |

# POC #1 demo script (section for the M2d exit demo, owned by M2d-F8)

F8 owns the combined script. This is the POC #1 section; the rehearsal on a running product fills in the real numbers. Two browser windows,
two people: the requester (admin) and the approver, each with their own session. Time budget below is the plan's target: 135 s of 300 s.

| # | Who | Click or say | What the room sees | Budget |
| --- | --- | --- | --- | --- |
| 0 | narrator | "Twenty new starters, one CSV, one approval. The clock starts when I choose the file." | the empty Requests page | |
| 1 | requester | Open bulk create, choose `poc1-20-users.csv` (clock starts) | preview: 20 valid rows, none blocked | 15 s |
| 2 | requester | Submit | "Waiting for approval"; a Request appears under Mine | 20 s |
| 3 | approver | Sign in in the second window with the authenticator code | the Needs-you badge shows 1 | 30 s |
| 4 | approver | Open the Request; point at the counts (20 creates, 0 irreversible, 0 blocked), the stage and why this person was chosen | the Request page | 30 s |
| 5 | approver | Enter the reason, Approve, enter a fresh authenticator code if asked | the Request moves to executing | |
| 6 | system | nothing to click | 20 accounts are created | 30 s |
| 7 | narrator | clock stops when the directory read-back shows all 20 | elapsed time and phase split on screen | 5 s |
| 8 | narrator | **"These accounts start disabled. Creating them and enabling them are two separate approvals on purpose."** | | not timed |
| 9 | requester | Select the 20, bulk enable (its own approval, timed separately) | a second Request | reported separately |
| 10 | narrator | Show the audit log: one approval event, the approver's name, the plan hash; the requester is a different person | audit page | |
| 11 | narrator | Optional: a manager-only account opens the Request link | a plain "not found", the hold stays | |

Say plainly: the second step (enable) is not inside the 5 minutes. Do not say "created and enabled". Do not claim the Samba number for a
real domain controller; the dc1 run has its own recorded number. The below-threshold file (5 rows) can be shown last: it is not held and no
Request exists.

## Changelog

- 2026-12-15 · M2d-F6 S2 (F6-4) · skeleton and demo script written ahead of the code; nothing rehearsed.
