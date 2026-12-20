---
title: "Module: workflow"
date: 2026-12-15
updated: 2026-12-15
status: draft
owner: heramb
author: api-engineer
ticket: M2d-F1 S1
tier: server
---

# Module `workflow`

**Purpose.** Approval workflows: an operation the gate holds becomes a Request with stages and assignees; assignees approve or reject
it in the console or through the API; one approval releases the whole plan, and the approval is void if the plan changes.
**Owner:** backend-engineer (blueprint §5.4); the contract is the api-engineer's. **Epic:** E2.8. **Spec:**
[e2-8-approval-workflows](../../../product/specs/e2-8-approval-workflows.md). **Plan:** `workflow/plans/M2d-F1.md`, ruling
`workflow/plans/M2d-F1-c8-ruling.md` (security-architect, 2026-12-09).
**Parity:** ADM-116, ADM-117, ADM-118, ADM-119, ADM-120, ADM-121 (S1 covers ADM-116 and ADM-120; S2 to S5 the rest).
**Capabilities required (`Requires()`):** none; Requests are activeDIQ's own whichever directory is connected.
**Platform matrix:** windows / linux-oci / saas: same.

## Status

Contract written first (M2d-F1 S1-1, ADR-0004 rule 13): `api/openapi/modules/workflow.yaml`, tag `workflow`, eleven operations, six
`policy.yaml` rows. The module package, tables and handlers land in S1; the generated `internal/modules/workflow/api` package is in the
tree and `tools/fitness/api/unmounted-allowlist.txt` carries a `workflow` line that S1 deletes when it mounts the tag. Nothing below the
"Contract" section is built yet. S2 (definitions), S3 (`passRequestReview`, `runRequest`, `reassignRequestStage`), S4 (timers) and S5
(notices) extend this file.

## Owned tables

Names only; the migration numbers are taken at landing (next free number, not before).

| Table | Entity (DM-nn) | Migration | Partitioned | Retention |
| --- | --- | --- | --- | --- |
| `workflow_requests` | DM-65 | `NNNN_workflow_requests.sql` (S1) | no | audit retention (X10); a withdrawal is a state change, never a delete |
| `workflow_approval_decisions` | DM-66 | same | no | append-only, no update or delete for the runtime role |
| `workflow_decision_comments` | DM-66 side record | same | no | a decision's free-text comment; erased by deleting the row (X11) |
| `workflow_definitions` | DM-64 | `NNNN_workflow_definitions.sql` (S2) | no | published versions are immutable and never deleted |
| `workflow_settings` | module-owned, one row per tenant | same | no | life of the tenant; carries the last-change columns (direction, actor chain, time, drained count) |

Every table has `tenant_id`, `ENABLE` and `FORCE ROW LEVEL SECURITY`, a tenant policy and a tenancy-harness test.

## Contract (S1)

Source: `api/openapi/modules/workflow.yaml`. Stability `preview` for every operation. Compatibility: additive (a new tag).

| Operation | Method and path | Permission | Notes |
| --- | --- | --- | --- |
| `getWorkflowSettings` | GET `/workflow/settings` | `workflow.admin` | session only; the switch and its last change; answers while the switch is off |
| `setWorkflowEnabled` | PUT `/workflow/settings` | `workflow.admin` | session only; step-up both ways (authenticator code); a direct audited settings write, not an Action; drains open Requests on switch-off in one transaction |
| `listRequests` | GET `/requests?box=` | `authenticated` | TM-WF-PARTY; session only; party filter in SQL; `box=all` needs `workflow.admin` (403) |
| `getRequestCounts` | GET `/requests/counts` | `authenticated` | TM-WF-PARTY; counts per visible box |
| `getRequest` | GET `/requests/{requestId}` | `authenticated` | TM-WF-PARTY; non-party 404 identical to a missing id |
| `listRequestItems` | GET `/requests/{requestId}/items` | `authenticated` | TM-WF-PARTY; recorded plan rows, no live directory read |
| `approveRequest` | POST `/requests/{requestId}/approve` | `authenticated` | TM-WF-PARTY; session only; `Idempotency-Key` required; body `planHash`, optional `comment` |
| `rejectRequest` | POST `/requests/{requestId}/reject` | `authenticated` | TM-WF-PARTY; as approve; body `planHash`, `reason` 1 to 1,000 characters |
| `withdrawRequest` | POST `/requests/{requestId}/withdraw` | `workflow.request` | requester; a tenant-owner or `workflow.admin` holder may withdraw any open Request (checked in the handler) |
| `resubmitRequest` | POST `/requests/{requestId}/resubmit` | `workflow.request` | 202 with a new linked Request; `Idempotency-Key` required |
| `retryRequestFailedItems` | POST `/requests/{requestId}/retry-failed-items` | `workflow.request` | 202 with a new linked Request over the failed items; `Idempotency-Key` required |

Errors are `application/problem+json` from the shared catalogue; no new problem slug. The workflow reasons are `errors[].code` values:
`feature_disabled` (404, every operation but the two settings ones while the switch is off), `not_approver`, `self_approval`,
`step_up_required` and `assignee_changed` (403, from the kernel), `plan_changed` (409, stale `planHash`).
Lists page by cursor, at most 50 rows, newest first with a stable tiebreak. The server sets `canDecide`, `canWithdraw`, `canResubmit` and
`canRetryFailedItems`; a client never derives them.

**Party rule (TM-WF-PARTY, FR-25).** The six operations above marked TM-WF-PARTY are `authenticated` because a router permission cannot produce
the 404 a non-party must get (a failed permission is 403). The handler resolves the caller as a `Viewer` (requester, current or former
assignee, or `workflow.admin` holder for reading) before anything else; every store read takes the `Viewer` and filters in SQL
(FW-2). `workflow.request` grants no visibility, and `workflow.admin` is never a basis to decide. `passRequestReview` and `runRequest` (S3)
join the set and bring it to the eight that FW-1 pins. `reassignRequestStage` (S3) is not in the set: it is `workflow.admin`.

**Step-up is the authenticator code (TOTP), not a password** (user decision, 2026-12-14). It applies to a decision on an Irreversible or
StepUp plan whose session multi-factor time is stale, and to `setWorkflowEnabled` in both directions.

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| API (EP-2) | tag `workflow` | `api/openapi/modules/workflow.yaml`; mounted through `r.API(workflowapi.Bind(m))` in S1 |
| Permission (EP-6) | `workflow.request`, `workflow.define`, `workflow.admin` | already in the catalogue (S0c); `workflow.admin` and `workflow.define` are control-plane (personal to an account) |
| ApprovalGate (EP-4) | `workflow` | the one gate (K7); behaves as permission-only (`Allow`) while the switch is off; `OnHeld` takes the settings row `FOR SHARE` |
| AuditKind (EP-7) | `workflow.request.*`, `workflow.decision.*`, `workflow.settings.changed`, `workflow.settings.notice_failed` | never carries comment text |
| Job (EP-5) | S4 | reminder and escalation timers, one fire per (request, stage, level) |

There is no Action: `setWorkflowEnabled` is not in the operation registry and never calls `Route`.

## Dependencies

- **`platform.Deps` fields used:** `operation` (the Request entry points `ApproveRequest`, `RejectRequest`, `ExpireRequest`, `CheckDecider`), `audit`,
  `store` (`WithTenantTx`), `authz` (the `workflow.admin` check for the `all` box), `notify` (the non-suppressible switch notice).
- **`directory.Services` fields used:** none in S1 (S2 resolves assignees through `inventory`).
- **Other modules' Actions called by ID:** none. A withdrawal and a retry go through the kernel's Request paths, never another module's package.
- **Datasets consumed:** none in S1. S1b calls the M2b-F5 panel's own list function for Direct-approval rows.
- **Writes to other owners:** none; the kernel is reached only through its Request entry points (FW-2).
- **Third-party libraries:** none new.

## Web module

`web/src/modules/workflow`, registered in `web/src/app/modules.gen.ts`: `/requests` (boxes with counts from `getRequestCounts`,
state and priority filters, cursor paging, the settings-change banner from `getWorkflowSettings`, and the "Approval workflows are off"
state when `listRequests` answers `404 feature_disabled`) and `/requests/:id` (`getRequest`, `listRequestItems`, `approveRequest`,
`rejectRequest`, `withdrawRequest`, `retryRequestFailedItems`, and `reverifyStepUp` for the authenticator code). The nav badge and the
Needs-you card read `toApprove` from `getRequestCounts` plus the first five rows of `listRequests`. Every wire type is derived from
`web/src/api/schema.gen.d.ts`; `api.ts` implements the `WorkflowApi` seam (`types.ts`) over the generated client, and tests swap the
seam. The list has no search, sort or totals because the contract has none (newest first, cursor paging). A request has no number or
title in the contract: the page names it by `actionName`.

## Security notes

TM-WF-PARTY (threat model §5.2a): non-party enumeration, decision by a non-assignee, a token or automation principal deciding. Controls:
session-only security on every party operation, party guard first, SQL `Viewer` filter, the kernel re-checking approver rules, basis and
coverage, `workflow.admin` never a basis. `setWorkflowEnabled` turns approvals off for the tenant, so it is control-plane, needs step-up in both
directions, drains in one transaction and sends a notice that cannot be suppressed. Fitness: FW-1 (the authenticated set equals the policy
rows equals the eight named operations), FW-2 (Go AST on the store), FW-3 (`party_matrix_404`).

## Changelog

- 2026-12-15 · M2d-F1 S1-1 · created with the S1 contract (eleven operations, six `TM-WF-PARTY` policy rows).
- 2026-12-15 · M2d-F1 S1 web · the web module reads the generated contract and is registered in `modules.gen.ts`.
