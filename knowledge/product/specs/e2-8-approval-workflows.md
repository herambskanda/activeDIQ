---
title: "Spec: Approval workflows (M2d-F1): request, review, approve, execute"
date: 2026-12-09
updated: 2026-12-09
status: draft
owner: heramb
author: product-manager
prd: n/a (roadmap-skeleton E2.8; module row `workflow`, blueprint §5)
epic: E2.8
milestone: M2d
parity: [ADM-116, ADM-117, ADM-118, ADM-119, ADM-120, ADM-121]
scope: locked   # roadmap-skeleton.md:140 (E2.8) and checkpoint 2d (:157). Executor stage IS in scope (optional last stage). Cut: ADM-122 (per-object execution time) and ADM-123 (§11)
---

# Spec: Approval workflows (M2d-F1)

> A change that needs a second pair of eyes becomes one Request, bound to the exact plan, approved by the right people (the target's manager by default), run by the existing pipeline, with no way to approve your own work.

## 1. Problem

ADManager Plus Pro routes tasks through a business workflow: requester, up to 5 reviewers, up to 5 approvers and an optional executor, with assigning rules, SLAs and manager macros ([workflow help](https://www.manageengine.com/products/ad-manager/help/workflow/configuring-ad-workflow.html), [assigning rules](https://www.manageengine.com/products/ad-manager/help/workflow/workflow-assigning-rules.html), [SLA help](https://www.manageengine.com/products/ad-manager/help/workflow/service-level-agreement.html)). It is Pro only ([edition table](https://www.manageengine.com/products/ad-manager/pricing-details.html)). Its documented segregation-of-duties story is delegation plus workflow, with no SoD rule engine (matrix W14, [SoD blog](https://www.manageengine.com/products/ad-manager/blog/what-is-segregation-of-duties.html)). Workflows are sunk configuration that keeps customers on ME (customer voice, "Sunk configuration" row). Without this feature activeDIQ cannot take over a deployment where "disable accounts" or "create 20 users" waits for an HR manager. The kernel holds operations and binds approvals to `plan_hash` (ADR-0005 rule 8), but no gate, Request, inbox, SLA or notice exists (m2d audit D1), and the kernel seam needs changes first (§6a).

## 2. Personas and jobs to be done

| Persona | Job | Source |
| --- | --- | --- |
| Help-desk technician (requester) | When my role may only request a change (DM-34 request mode), I want to submit it and see who must approve and where it stands, so I can tell the caller when it happens. | IA §8.2 rule 3; ADM-120 |
| Manager (approver) | When my report's onboarding or leaver change needs my yes, I want to see exactly what changes and decide in a few clicks, so I do not block the start date. | ADM-121; [automation help](https://www.manageengine.com/products/ad-manager/help/automation/configuring-automation.html) |
| AD admin | When a class of change needs a second signature, I want to define who approves, how fast and what happens when they do not, without writing rules by hand. | ADM-116/118/119 |
| Compliance auditor | When I review a privileged change, I want proof of who requested, who approved which exact plan, and that nobody approved their own. | W14; ADR-0005 rule 8 |
| IT manager | When approvals stall, I want the oldest pending requests and escalations in one place. | ADM-119/120 |

## 3. ManageEngine parity

| ID | What ME does (edition) | Source | Our answer |
| --- | --- | --- | --- |
| ADM-116 | Requester, reviewers (up to 5), approvers (up to 5), optional executor; any number of workflows (Pro) | [help](https://www.manageengine.com/products/ad-manager/help/workflow/configuring-ad-workflow.html) | FR-06..08, FR-29: up to 5 review and 5 approval levels plus an **optional last `execute` stage** (default off: run on approval). Approve-by-email cut (§11) |
| ADM-117 | Requesters are technicians or any users, groups, OUs; scoped by OU, template, file server (Pro) | [help](https://www.manageengine.com/products/ad-manager/help/workflow/configuring-ad-workflow-agents.html) | FR-06 requester roles/groups/scopes; FR-21. End-user requesters out of scope |
| ADM-118 | Assigning rules by criteria; priority and notifications; `%manager%`, `%ManagerOfRequester%` with fallback (Pro) | [help](https://www.manageengine.com/products/ad-manager/help/workflow/workflow-assigning-rules.html) | FR-09, FR-11. ME priorities are low/normal/medium/high; ours are low/normal/high/urgent (deliberate deviation) |
| ADM-119 | Up to 3 escalation levels; reassign, change priority, close or cancel, notify (Pro) | [help](https://www.manageengine.com/products/ad-manager/help/workflow/service-level-agreement.html) | FR-12, FR-13 ("close" = reject with reason `sla`, DM-64) |
| ADM-120 | Requests tab: create, track, edit and resend failed requests (Pro) | [release notes 7230/7240](https://www.manageengine.com/products/ad-manager/release-notes.html) | FR-14..17 |
| ADM-121 | Assigns all managers as reviewers or approvers (Pro, build 7250) | [release notes](https://www.manageengine.com/products/ad-manager/release-notes.html) | FR-10 |

Not found in ME docs, so not claimed: lifecycle states, email-approval mechanics, rejection behaviour; API v2 has no workflow-approval endpoints ([API index](https://www.manageengine.com/products/ad-manager/active-directory-api/) lists workflow-request creation only, ADM-188). Whether "up to 5 reviewers" counts levels or people is `[UNVERIFIED]`; we support 5 levels with any number of people each, covering both readings.

## 4. What we do better

| Claim | ME baseline | Target | Proof |
| --- | --- | --- | --- |
| **E1 (v1)** Self-approval and approver collusion are refused by the kernel at every level, not by the workflow | ME documents no SoD rule engine (W14) | 3 of 3 bypass attempts refused (second account, token, automation) at every stage | AC-07, 08, 41, 46 |
| **E2 (v1)** One approval covers a whole bulk plan and is void if the plan changes | Plan-bound diff for approvers is not documented `[UNVERIFIED]` | 20-user onboarding = 1 Request; decision ≤ 3 interactions and ≤ 20 s from the notice link (+2 with step-up); workflow share of POC #1 ≤ 60 s of 5 min | AC-16, 17, demo |
| **E3 (v1)** Requester and admin see who was asked and why (manager, fallback, reason) before and after submit | Fallback exists (ADM-118); resolution display not documented `[UNVERIFIED]` | Reasons on 100% of requests, 0 extra clicks | AC-10, 11 |
| **E4 (v1)** First working "manager approves" definition without writing a rule | ME config spans Workflow Delegation, Assigning Rules, Business Workflow, SLAs (ADM doc §4); not timed | ≤ 8 interactions, ≤ 90 s from empty via preset; ME baseline measured by `product-designer` (ux-review) | AC-04 |
| **E5 (proposed, not v1)** Definition dry-run on the last 30 days of our audit | Not documented `[UNVERIFIED]` | n/a | CEO scope call |

## 5. UX flows

**Flow A, requester.** (1) Technician with a request-mode privilege opens an action ("Add to group → Request…") and confirms the impact preview; it shows "Will ask: Priya Rao (manager of the target); fallback: IT Approvers" (E3). (2) Submits with an optional note; lands on `/requests/{id}` showing stage, assignees, due time.

**Flow B, approver.** (1) Mail link or Home "Needs you" row, sign-in if needed, then `/requests/{id}`: diff counts, paged items, Irreversible and blocked badges, why I am the approver, plan valid until. (2) Approve, or Reject with a reason; step-up only if the plan is Irreversible/StepUp and the window is stale, and step-up is the authenticator code (TOTP), not a password. (3) Timeline updates. Execute-stage assignee sees "Run" instead.

**Flow C, admin.** (1) Automation → Workflows → New → preset "Manager approves": applies to (actions by name, scope, requester group; never a filter string) → stages → fallback → SLA → expiry. (2) Review and publish (step-up): plain-language summary and findings ("12 managers have no account: Admit managers group"). Publishing creates version N.

**Unhappy paths.** No permission: only permitted boxes show; a request the user is not party to is 404. Directory unreachable at submit: managers resolved from inventory with `observedAt`; request still created. Stale plan: Approve refused "plan changed", page reloads with the new diff. Partial failure: closes `partial`, "Retry failed items". 10,000 requests or 20,000 items: cursor paging, ≤ 50 rows, first page ≤ 1 s. Empty: "Nothing waiting for you." with no rows; All requests: "No requests yet" plus a link to Workflows when none exist. Error: inline error with retry. Mail not configured: see FR-22.

## 6a. Kernel prerequisites: slice S0

None of these exist on main (`internal/platform/operation`, read at 1d09f35a3); the spec requires them before the workflow module. Contract and ADR by `solution-architect`; build by `backend-engineer`; `security-sensitive`. **First S0 step, before any S0 code:** a dated ADR-0005 rule-8 amendment (ADR-0005 is ratified, so it is amended with a dated note, not replaced). It covers K1 to K8 including K4 and K8 (as refined by M2d-F4 A1), carries `security-architect` concurrence, is ratified by the M2d orchestrator in the factory-director role (factory off, procedures/m2-sessions.md) with a security-architect review agreeing and a recorded notice in the decisions log, and adds `fitness-operation` O-cases for K3, K4, K5 and K8.

| # | Change | Why |
| --- | --- | --- |
| K1 | `PlanSummary` gains `Tenant`, `Operation`, `Chain` (requester + `Via`) and a paged `Items` reader (coverage keys per ADR-0005 amendment M2c-F0 A5: the item's Subject when it has one, else its target GUID; whole plan, not the truncated sample) plus a full-plan digest | Resolve managers over 20,000 items and apply SoD at Route time (FR-05, 10, 19, 28) |
| K2 | `Route` is idempotent per (operation, plan_hash) and returns the same `Ref` for an open Request. The Request row is created in an `OnHeld(ctx, tx, op, ref)` callback inside the kernel's hold transaction, never in `Route` | No orphan Request when the hold transaction fails; no duplicate on re-plan |
| K3 | Exported, side-effect-free `CheckDecider(ctx, tenant, op, Approval, kind{Review,Approval,Reject}) error` running exactly the kernel's approver rules (interactive human, not in chain, sock-puppet both ways, step-up via the one `stepUpRequired(op, plan)` function). M2b's bulk amendment B6 extracts it from `checkApprover` with this signature and lands first; K3 exports it and adds `kind Review`, with no second copy. `ApproveRequest` calls the same function. A fitness check fails the build if `modules/workflow` references `Provenance` or implements its own tie check. `Chain` gains `Claimed []DirectoryRef` (directory connection id + objectGUID). `Claimed` is not part of `PlanSummary`, is never an input to definition matching (`applies_to`) or assignee resolution, and is read only by `CheckDecider` and the trace (fitness: `modules/workflow` does not reference `Claimed`). `CheckDecider` refuses a decider (review, approval, reject, run) when an account bound to a claimed GUID is the decider or is tied to it by the sock-puppet rule in either direction, evaluated at decision time. For an ITSM chain `CheckDecider` also refuses a decider whose bound `directory_ref` equals the subject or target GUID of any item they decide, on every hold reason including kernel single approval. Claims only exclude. Tests `claimed_decider_refused`, `claimed_bound_later_refused`, `claimed_tied_decider_refused`, `itsm_self_target_refused_kernel_path`, `gate_cannot_read_claimed` | One copy of the SoD rule (FR-05) |
| K4 | `ApproverBasis` supplied by the gate for Request-held operations: `Authorise(ctx, principal, targets) error`. Workflow basis: principal is a current assignee of the current stage and, for a manager assignee, is the recorded manager of every item they decide. The basis replaces `requireApproverScope` only when `HoldReason == gate`. For a kernel hold reason (`HoldReason.KernelOwned()`, M2b B5: today blast radius, `bulk_threshold` (M2b-F5 FR-41), irreversible, step-up, undo), `ApproveRequest` still requires the releasing principal to hold `operation.approve` over every item; FR-07 refuses to publish a definition that matches a kernel hold reason unless its final approval or execute stage resolves to such holders. `ApproveRequest` takes the stage's decision set `[]Decision{Approval, PlanHash, Targets}`: the kernel runs `CheckDecider` on each decision, checks each `PlanHash == op.PlanHash`, calls `basis.Authorise(principal, Targets)` for each, and requires the union of `Targets` to equal `loadItemTargets`, otherwise `ErrNotApprover`. The final `ApproveRequest` decision runs as an asynchronous check (M2b B6/B16.7: one `operation_approval_checks` row, path `request`, the same batched scope function; the last job re-checks `request_ref`, that the Request is open, revision and plan hash under the row lock; a check that loses a race with K5 ends `superseded` and the decision is refused `expired`). The kernel does not trust the gate's word on coverage. Tier-0 refusal still runs first | Line managers can approve without `operation.approve` (FR-09) |
| K5 | System path `ExpireRequest(ctx, t, op, requestRef, reason{expired,sla,withdrawn_by_admin,source_changed,source_closed,feature_disabled})`: `awaiting_approval → rejected`, no approver, audited as the system principal for `expired` and `sla`; for `withdrawn_by_admin` the human is the audit actor and the system is the mechanism; only when `request_ref` matches. `source_changed` and `source_closed` are a system mechanism: audit actor the system principal, detail `source_connection` and ticket number; accepted only when the operation's Origin is `itsm` and its `external_ref` connection equals the caller's connection, and while the operation is not `queued`; for an operation awaiting kernel single approval with no `request_ref` the same path as lifecycle L8. `feature_disabled` is the sixth reason: system mechanism, used only by the `setWorkflowEnabled` switch-off drain, for every open Request including kernel-held operations that carry a `request_ref`; operations already `queued` or running, and kernel holds without a `request_ref`, are left alone. **Two forms.** `ExpireRequest` opens its own transaction; a second form takes the caller's `store.Tx` (name fixed in S0b), because the drain must expire every open Request, write the setting and write `workflow.settings.changed` in one transaction (all or nothing). Both forms run the same checks and write the same audit. Tests `source_changed_reason`, `source_changed_foreign_op_refused`, `expire_request_in_caller_tx_rolls_back`. The lifecycle block of ADR-0005 adds `policy_inactive` (L10) and the kernel-single-approval form (L8) as its own extension. | SLA reject, expiry, admin withdrawal (FR-13, 15); `RejectRequest` needs a human, `Runner.Cancel` is requester-only |
| K6 | Re-validate on the final decision: if the plan lapsed or drifted the kernel re-plans before queueing and tells the gate the new `plan_hash` | FR-04 plan lapse |
| K7 | `Registrar.ApprovalGate` method plus fitness: at most one gate; `workflow` the only registrant; Request state written only inside gate callbacks, `withdrawRequest`, or, for `executing` and for `closed` or `cancelled` when the Operation ends without a callback, by the workflow job `workflow.request_close`, an idempotent consumer of the committed audit chain outside any kernel transaction (ADR-0005 K7, O27) | Extension point precedes the feature |
| K8 | `ListAwaiting` read port for operations awaiting kernel single approval; `OriginITSM` plus a distinct kernel `HoldReason` `itsm_origin`, evaluated **last** in `kernelHold` (any other kernel reason matches first and keeps its own rules). An operation with Origin `itsm`, or whose chain contains a `connection` principal, can never be `Allow`ed: a `Gate.Route` result of `Allow` for it is refused and the kernel holds it. When the gate returns `Hold` (a published definition matches) the recorded reason is `gate`, K4's basis applies and the operation becomes a Request; when none matches the reason is `itsm_origin` and release needs `operation.approve` over every item (kernel single approval). The `workflow.Requests` port is read and correlation only; the Request row is created only in K2's `OnHeld`; the ticket reference is read through the linked operation's write-once `external_ref` (no copy; ruling plans/M2d-F4-chain-ruling.md, 2026-12-09). Kernel tests `itsm_request_manager_can_approve`, `itsm_no_definition_needs_operation_approve`, `gate_allow_for_itsm_refused`. The translation `itsm_origin` → `gate` happens only when `kernelHold` returned `itsm_origin` and no earlier reason, in the one function both the first-plan and the re-plan hold paths call; the `operation.held` event carries `kernel_class=itsm_origin`. The blast-radius rule of `kernelHold` applies to Origin `itsm` as it does to `automation` (items > `MaxObjects` → `blast_radius`, matched before `itsm_origin`). Test `itsm_replan_keeps_gate_reason`, `itsm_blast_radius_kernel_floor`. | FR-16, FR-20 |
| K9 | Permissions added to `internal/platform/rbac/catalog.go`: `workflow.request`, `workflow.define`, `workflow.admin`. Deciding is by assignment, so there is no `workflow.decide`; no "Approver" role | FR-27 |
| K10 | Domain-model amendment (same change): DM-65 gains edge `approved → in_approval`, states `awaiting_run`, `withdrawn`, and every open state → `closed` and → `cancelled` (K7 consumer); DM-66 gains decision `pass`; DM-66.I2 is evaluated against the pinned definition version | FR-04, 08, 29 |

## 6. Functional requirements

| ID | Requirement | Parity / enh |
| --- | --- | --- |
| FR-01 | `workflow` MUST be the single EP-4 gate (K7). Per plan revision it returns `Hold` (Request ref, K2) or `Allow`. With no matching definition and no forced hold it returns `Allow`. It MUST NOT `Allow` an operation the kernel holds, nor any ITSM-origin operation (K8). 'ITSM-origin operation' means Origin `itsm` or a chain containing a `connection` principal. | ADM-116 |
| FR-02 | Kernel holds (`HoldReason.KernelOwned()`: blast radius, `bulk_threshold` (M2b-F5 FR-41), irreversible, step-up, undo of an approved operation) apply first, then `itsm_origin` (after the kernel hold list). A held operation a definition matches becomes a Request; otherwise the kernel single approval applies (`operation.approve` over every item, or `tenant-owner`); with no matching definition an ITSM operation takes kernel single approval. 'ITSM-origin operation' means Origin `itsm` or a chain containing a `connection` principal. | ADM-116 |
| FR-03 | A gate error or timeout MUST leave the operation `planned`, alert, and never allow. | ADM-116 |
| FR-04 | A Request wraps exactly one Operation. Every decision row stores the `plan_hash` the decider saw and is compared on each decision. Same hash on re-plan keeps decisions; a changed hash discards the open stage's decisions and notifies. **Plan lapse:** the Request shows `plan valid until` (24 h; 1 h for StepUp/Irreversible); a workflow job re-plans an open Request's operation before it lapses and applies this rule; the final decision re-validates (K6): if the hash changed, the Request returns to the **final approval stage only** (`approved → in_approval`); earlier stages repeat only if the target GUID set changed, any item's reversibility worsened, or any item's resolved assignee changed. A timeline entry "plan refreshed" records it. | ADM-116, E2 |
| FR-05 | The requester MUST NOT review or decide their own Request. Every decision at every level MUST pass `CheckDecider` (K3). Requester (including `Via` principals), reviewers and approvers of one Request MUST be pairwise distinct persons: one person cannot hold two levels. A late decider whose right is revoked is refused `not_approver`. | E1 |
| FR-06 | A WorkflowDefinition (DM-64) has name, `applies_to` (Action IDs by name, target scope as OU subtree, group or connection, requester roles/groups, origin, hold reason, min item count), integer order, stages, assigning rules, SLA, expiry. Several may match: lowest order wins; one Request. Published versions are immutable and Requests pin version, stages, assignees and SLA (X7). States `draft → published → archived`; archiving does not cancel open Requests. | ADM-116/117 |
| FR-07 | Create, publish, archive are Actions on the Step path (ADR-0005 rule 10); publish and archive need step-up and write a before → after diff. Publish MUST be refused with named findings when: an approval stage's assignees resolve to no account in scope; a dynamic assignee has no fallback; a limit is exceeded; two definitions share an order; or a definition governing `workflow.definition.*` lacks a `tenant-owner` fallback (lock-out guard); or a definition matches a kernel hold reason (`HoldReason.KernelOwned()`) and its final approval or execute stage does not resolve to holders of `operation.approve` over the scope. `itsm_origin` is not a kernel hold reason for the publish guard; a definition matching an ITSM chain is governed by the workflow basis (K4). Publish is refused with a finding when any stage assignee list resolves to or contains a `connection` principal, including fallback assignees. It lists managers with no account (count, sample) as a finding. Publish also warns (finding `matches_helpdesk_action`, not a refusal) when the definition matches `ad.user.resetPassword` or `ad.user.unlock`: it turns M2b's help-desk reset (≤ 3 interactions) into a Request (controller call 3, 2026-12-09).  | ADM-116|
| FR-08 | 0 to 5 review stages, then 1 to 5 approval stages, then optionally one `execute` stage (FR-29). Assignees: accounts, roles, or groups resolved through inventory (groups over 1,500 members work); quorum `any` or `all`. A reviewer may pass, reject or reassign. **A reject at a review or approval stage ends the Request** (operation `rejected`). Reassign targets are checked at runtime: never the requester, never tied to the requester. | ADM-116 |
| FR-09 | A dynamic assignee ("manager of the target" or "of the requester") MUST be resolved at submission from the AD `manager` attribute through inventory, mapped to the account bound to that GUID, and recorded with source, `observedAt` and the last `manager` write's actor and time. Fallback assignees apply when it is unset, disabled (`userAccountControl` ACCOUNTDISABLE), has no account, or is the requester. A `manager` value set by this operation's own plan is never used: the item uses the fallback, or the data-source value for an HR-origin chain (M2d-F2). A manager whose last `manager` write was made by the chain or a tied principal within 30 days (`sockPuppetWindow`) uses the fallback. A write younger than 24 h with an unknown actor (from replication metadata or the inventory change time) also uses the fallback and alerts. At every decision the recorded manager is re-checked against current inventory; if it changed, that item re-resolves and the decision is refused `assignee_changed`. A decider never covers an item whose target is themselves. For an ITSM-origin chain "manager of the requester" is not a valid assignee mode (publish finding; at resolution the stage uses its fallback assignees; a manager who is a claimed identity also uses the fallback); manager approval for tickets is the existing basis, the recorded manager of each target item (30-day stability above). No fallback result → submission fails `no_approver`, nothing held. Managers sign in through directory admission; the manager has **no** `operation.approve` need: the K4 basis authorises them for the items they are manager of. | ADM-118, E3 |
| FR-10 | "All distinct managers of the targets" resolves every distinct manager across the plan (up to 50; more → fallback). Coverage is per item and verified by the kernel: `ApproveRequest` receives the whole decision set and requires the union of decided targets to equal every item (K4). The stage completes when every item has a covering decider (quorum `all`) or any one decider (`any`, basis allows every item only if they manage every item, otherwise `any` is refused at publish for this mode). | ADM-121 |
| FR-11 | Assigning rules: ordered list, first match wins, default. Criteria: Action, target scope, item count, requester group, one target attribute equals. Outputs: priority, assignee override per stage, extra people to notify. | ADM-118 |
| FR-12 | Each stage MAY have up to 3 reminders and up to 3 escalation levels ("after N minutes/hours/days", min 1 minute, calendar time). Actions: notify, reassign, change priority, reject with reason `sla` (via K5). Timers run on `platform/jobs` (EP-5), survive restart, fire at most once per (request, stage, level). | ADM-119 |
| FR-13 | `expire_after` (default 14 days, 1 hour to 90 days; execute stage included). Expiry ends the Request `expired` and the operation `rejected` through K5 (reasons: `expired, sla, withdrawn_by_admin, source_changed, source_closed`). A decision on an expired Request, or racing the timer, is refused `expired`, no write. | ADM-119 |
| FR-14 | A rejection MUST carry a reason (1 to 1,000 chars) shown to the requester. A rejected or expired Request offers "Edit and resubmit" (linked new Request). A `partial` or `failed` Request offers "Retry failed items": a new linked Operation that passes the gate again (DM-65 I2). | ADM-120 |
| FR-15 | The requester MAY withdraw an open Request (operation `cancelled`). A `tenant-owner` or `workflow.admin` MAY withdraw it via K5 `withdrawn_by_admin` (K5 reasons: `expired, sla, withdrawn_by_admin, source_changed, source_closed`; operation `rejected`, Request `withdrawn`). `workflow.admin` MAY reassign an open stage. All audited. | ADM-120 |
| FR-16 | `/requests?box=to-approve|mine|all` is a union read of `workflow_requests` and kernel-held operations (`ListAwaiting`, K8). Rows are two labelled kinds: **Request** (stage, assignees) and **Direct approval** (shown only where the server's `approvable` flag is true for the viewer (M2b B8: `awaiting_approval`, empty `request_ref`, `operation.approve` over every item), so existence does not leak). Filters: state, priority, action, requester; cursor paging; counts per box and per kind. The Requests nav entry shows for `workflow.request` holders, anyone with an open request, and anyone currently assigned (a manager gets it when a request waits for them, not by definition membership). Direct-approval rows link to M2b-F5's approve/reject panel on the operation/bulk result page (M2b builds the panel only, no list); /requests is the one list of pending approvals (controller call 2, 2026-12-09).  | ADM-120|
| FR-17 | `/requests/{id}` shows: plan (counts by effect, Irreversible and blocked items, paged table), definition name and version, stages with assignees and why each was chosen, decisions and comments, `plan valid until`, notices with delivery status, linked Operation, external ticket. The timeline shows both the workflow's approver and the kernel's releasing principal (`approved_by`). | ADM-120, E3 |
| FR-18 | Decisions are by interactive session only. There is **no approve-from-email or chat link**: notices link to the request and approval needs the session (kernel rule). | cut, §11 |
| FR-19 | A bulk operation (CSV, API batch, chunked plan to 20,000 items) yields one Request and one approval over the whole plan; blocked and skipped items are part of what is approved. | E2 |
| FR-20 | An operation whose chain includes an ITSM connection principal (M2d-F4) is always held: Request if a definition matches, else kernel single approval; never `Allow`. The Request row is created only in K2's `OnHeld` (the `workflow.Requests` port of K8 is read and correlation only); the ticket reference is read through the linked operation's write-once `external_ref`, never copied. The ticket's opened-by and requested-for identities are mapped to directory GUIDs and recorded in `Chain.Claimed` (a person with no activeDIQ account has no principal id to put in `Via`); the claimed identities are the ticket's `opened_by` and `requested_for` only, and `CheckDecider` refuses them; an identity that cannot be mapped shows as `requester_unverified` and alerts. An ITSM principal never decides. | TM-TB2-T9 |
| FR-21 | A privilege held in request mode (DM-34 I2) passes the gate: Request if matched, else kernel single approval; never runs directly. | ADM-117 |
| FR-22 | Notices via `notify`, purposes `workflow.request.assigned`, `.decided`, `.reminder`, `.escalated`, `.expired`; bodies re-rendered from variables, counts and names only. Links are built only from the configured canonical console URL, never from the request Host header; they carry the request id and no token. Names are escaped, capped at 128 characters and never linkified. **Mail not configured:** the workflow still works; inbox and Home "Needs you" are the channel; notice rows read "not sent: mail not configured"; publish screen and Settings → Notifications warn once. Mail configured later does not send old notices. No address shows `no_address`. | ADM-118/119 |
| FR-23 | Home "Needs you" lists requests waiting for the viewer (count, top 5 deep links). | IA §4.2 |
| FR-24 | Request states follow DM-65 (`submitted`, `in_review`, `in_approval`, `approved`, `awaiting_run`, `executing`, `closed` as completed/partial/failed, plus `rejected`, `cancelled`, `withdrawn`, `expired`) and track the Operation's start (`executing`) and terminal state within 10 s (proven by bound tests with an idle chain and behind a 10,000-event backlog; amended to the measured figure if S1's read-rate benchmark does not fit), written by the workflow's completion consumer of the kernel's `operation.started`, `.completed` and `.cancelled` events from every open state, including `plan_failed` (closed failed) and an operation `cancelled` by requester withdrawal (K7; ADR-0005 M2d-F1 block), also while `workflow.enabled` is off. | ADM-120 |
| FR-25 | A user sees a request only as requester, current or former assignee, or `workflow.admin`; else 404 identical to a missing id. Tenant-scoped; target scope still applies to item detail. | ADM-117 |
| FR-26 | Audit events (§8) for every submission, assignment, decision, reminder, escalation, expiry, withdrawal, plan refresh, close and definition change. | W14 |
| FR-27 | Every §8 API operation is in the OpenAPI module `workflow` with exactly one `x-permission` (`workflow.request`, `workflow.define`, `workflow.admin`, or `authenticated` for party reads and assignee decisions, which the party filter and the basis then gate (ruling plans/M2d-F1-c8-ruling.md, 2026-12-09)), before any handler. | ADM-188 |
| FR-28 | Resolving assignees for a 20,000-item plan reads inventory in batches (≤ 50 queries); Request creation finishes in ≤ 5 s after the plan persists. | E2 |
| FR-29 | An optional last `execute` stage (default off, quorum any). After the final approval stage the operation stays `awaiting_approval`, the Request is `awaiting_run`, and an assignee clicks Run, which calls `ApproveRequest` as that principal. All kernel rules apply to them; they MUST NOT be the requester; the basis needs assignee status only. With the stage off, the last approval releases the operation. | ADM-116 |
| FR-30 | Concurrent decisions on one stage serialise per Request under a row lock: the first committed decision wins; the second gets 409 `application/problem+json` carrying the current stage state and writes no row. | ADM-116 |
| FR-31 | "Admit managers group": the publish screen offers a one-click directory-group admission for managers without an account (step-up, audited), instead of silently falling back. | E3 |
| FR-32 | Open Requests are capped per requester principal and per ITSM connection (tenant setting, default 50); over the cap the API returns 429 problem+json and writes an audit event. Beyond 10 notices per assignee per hour, a digest is sent instead. | E1 |

## 7. Platform matrix

Server-side module only; no DC-side component, so the Windows Server version is irrelevant. It wraps any registered Action. The lab proves AD only; Entra rows prove in M2c.

| FR | AD on-prem (WS 2016–2025) | Entra cloud-only | Hybrid | Exchange on-prem | Exchange Online | Web console | REST API | PowerShell | End-user portal | Logon agents |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 01–05, 19, 21, 24, 26, 30 | ✓ | ✓ `[UNVERIFIED]` until M2c Actions | ✓ (Action's source of authority) | n/a no Action in v1 | n/a | ✓ | ✓ | ✓ | n/a | n/a |
| 06–08, 11–13, 29, 31, 32 | ✓ | ✓ | ✓ | n/a | n/a | ✓ | ✓ | ✓ | n/a | n/a |
| 09, 10 manager | ✓ `manager` | ◐ Graph manager, M2c; none → fallback | ✓ AD `manager` is authority | n/a | n/a | ✓ | ✓ | ✓ | n/a | n/a |
| 14–18, 23, 25 | ✓ | ✓ | ✓ | n/a | n/a | ✓ | ◐ decisions session-only (FR-18), by design | ◐ list/show/withdraw/define; decisions console-only | n/a | n/a |
| 20 | ✓ F4 fake | ✓ | ✓ | n/a | n/a | ✓ | ✓ port only | n/a | n/a | n/a |
| 22 | ✓ needs M2a-F5 | ✓ | ✓ | n/a | n/a | ✓ | ✓ | ✓ | n/a | n/a |
| 16, 17, 27, 28 | ✓ | ✓ | ✓ | n/a | n/a | ✓ | ✓ | ✓ | n/a | n/a |

Deployment profile: assumed self-hosted; nothing profile specific (provisional until ADR-0001/0002).

## 8. Data and API impact

- **Directory**: reads only. `manager` (DN), `userAccountControl`, `objectGUID` via inventory; Graph `GET /users/{id}/manager` after M2c. Approved operations write through their own Actions.
- **New entities**: `workflow_definitions` (immutable versions), `workflow_requests` (DM-65), `workflow_approval_decisions` (DM-66, append-only, `plan_hash` per row, comment erasable X11), `workflow_timers`, `workflow_notice_state`. Retention follows audit retention (X10).
- **Events** (all carry request id, definition id and version, plan_hash, actor chain, reason code; never comment text): `workflow.definition.created|published|archived`, `workflow.request.submitted|assigned|reassigned|reminded|escalated|expired|withdrawn|plan_refreshed|executing|closed`, `workflow.request_close.stalled`, `workflow.decision.approved|rejected|passed|denied`, plus kernel `operation.held|approved|rejected`.
- **API operations (names only)**: `listRequests`, `getRequest`, `listRequestItems`, `approveRequest`, `rejectRequest`, `passRequestReview`, `runRequest`, `reassignRequestStage`, `withdrawRequest`, `resubmitRequest`, `retryRequestFailedItems`, `getRequestCounts`, `listWorkflowDefinitions`, `getWorkflowDefinition`, `createWorkflowDefinitionDraft`, `updateWorkflowDefinitionDraft`, `publishWorkflowDefinition`, `archiveWorkflowDefinition`, `previewWorkflowDefinitionPublish`, `resolveWorkflowAssignees`, `admitManagersGroup`. Internal, not public: `workflow.Requests.Create` (port, K8). Contract first, OpenAPI `workflow` module (`api-engineer`).
- **Scale**: 10k requests per tenant, plans to 20,000 items, ≤ 50 managers, groups to 100k members.

## 9. Security considerations

- **Privileges**: no new directory right; inventory reads, and post-M2c Graph user read `[UNVERIFIED until M2c]`.
- **Authorisation change (K4)**: the basis only releases what the initiator already may do; the chain is re-authorised at Apply, so nothing widens. Tier-0 refusal precedes the basis. Needs `security-architect` review of K3, K4, K5 and manager-attribute poisoning.
- **Abuse cases**: second-account approval (sock-puppet, both directions, per level); approver chosen by requester (assignees come from the definition only); `manager` poisoning (FR-09 audit link and 24 h rule; the `manager` write is itself a pipeline write); definition weakened by a compromised `workflow.define` holder (step-up, before → after audit, can be held); definition lock-out (FR-07 guard); ITSM spoof (FR-20); request enumeration (FR-25); concurrency double-approve (FR-30).
- **Safe primitives**: criteria are structured data, never filters or SQL fragments; parameterised SQL; no free text reaches a directory call; typed notice renderer.
- **Threat model**: S0 adds TM-TB2 rows to `threat-model.md` as amendments (not edited here): (a) a directory attribute used as an authorisation input (`manager`), proof AC-10 and `manager_from_own_plan_ignored`; (b) a gate-supplied approver basis, proofs `basis_cannot_release_kernel_hold` and `basis_union_must_cover_all_items`; (c) ITSM self-approval laundering, proof AC-27; (d) request flood and approval fatigue, proof `request_flood_capped`; (e) notice spoofing, proof AC-29 and the FR-22 link test.
- **Tag** build tickets `security-sensitive`. **Audit**: §8.

## 10. Acceptance criteria

The ACs are in Appendix A. Setup rules: lab accounts that act as requester, approvers and managers are **directory-admitted** (a fresh install ties the tenant-owner to every local account for 30 days, ADR-0005 rule 8); Entra rows prove in M2c; AC-02 uses a kernel-level test with an injected `automation` origin until M2d-F2/F3 land. AC-16, 17, 18 **need M2b bulk/CSV create**; AC-29 **needs M2a-F5 mail**.

## 11. Out of scope

- **ADM-122** per-object execution time (kernel has no scheduled start) and **ADM-123** failed-object alerts (Request shows failed items): later; ADM-122 is a recorded parity gap.
- **Approve from email or chat, mobile approvals** (ADM-203): kernel allows interactive sessions only; revisit with signed-link design and security review.
- **End-user requesters and self-service approvals** (ADM-124): M4 portal.
- **Business-hours SLAs**: calendar time only. **Access reviews** (M3/M5). **Definition dry-run** (E5).
- **ServiceNow adapter, polling, write-back**: M2d-F4 (this spec supplies the port and the always-hold rule). **Joiner, leaver, MIG-14**: M2d-F2/F3/F6.
- **Entra Actions**: proof arrives with M2c.

## 12. Slices

| Slice | Content | FR / AC | Blocked on |
| --- | --- | --- | --- |
| S0 | Kernel and gate contract §6a, ADR M2b-F5's kernel-held bulk approve/reject panel calls `Approve` (kernel single approval, no Request; `approve.go:108`) through ONE wrapper. S0 does not move no-Request kernel-hold approval to `ApproveRequest`: K3 makes both share `CheckDecider` internally; if S0 changes `Approve`'s signature it changes only that wrapper. Check: M2b-F5's panel tests pass unchanged after S0. The panel offers Approve only for operations without a `request_ref`; the kernel already refuses otherwise (`approve.go:141`). M2b's bulk amendment B5 adds `bulk_threshold` (M2b-F5 FR-41) and `HoldReason.KernelOwned()`; S0 reads `KernelOwned()` in K4 and FR-07 and lists no reasons itself. S0 builds after M2b B5, B6 and B8 land (B6 extracts `CheckDecider`, K3). rbac/catalog.go (K9) lands after M2a-F5 and M2b F2/F3 and rebases on them.  | K1..K10; AC-02, 03, 42, 43, plus kernel contract tests `basis_cannot_release_kernel_hold`, `basis_union_must_cover_all_items`, `expire_request_system` (K5), K6 re-validation, `one_gate_fitness` (K7) | none; blocks all|
| S1 | Request core, single approval stage, inbox, detail, Needs you, the K7 completion consumer (FR-24) | FR-01, 04, 05, 14, 15, 17, 23..26, 30; AC-01, 07, 08, 22, 24, 25, 32, 44, 49, 52 | S0 |
| S2 | Definitions, manager preset, manager resolution and basis | FR-06, 07, 09, 11 (default), 31; AC-04, 05, 06, 10, 11, 36, 47, 48, 51, 53 | S1 |
| S3 | Multi-stage, quorum, reviewers, assigning rules, execute stage | FR-08, 10, 11, 29; AC-09, 12..15, 34, 35, 39, 40, 41, 45, 46, 50 | S2 |
| S4 | SLA and expiry timers | FR-12, 13; AC-19, 20, 21, 37 | S1 |
| S5 | Bulk, ITSM, request-mode, notices | FR-16 (direct), 19..22, 28, 32; AC-16..18, 23, 26..31, 38, 54 | M2b CSV, M2d-F4, M2a-F5 |

**S0 + S1 + S2 meet the M2d demo clause "a workflow with manager approval".**

## 13. Open questions

| # | Question | Owner | Blocks | Decision |
| --- | --- | --- | --- | --- |
| Q1 | Final names of `workflow.request`, `workflow.define`, `workflow.admin` in the EP-6 catalogue | solution-architect | K9 | Added to `rbac/catalog.go` by S0 as named; confirm at review |
| Q2 | Dated ADR-0005 rule-8 amendment for K1 to K8, first S0 step | solution-architect, security-architect | S0 | Decided: orchestrator ratifies with a security-architect review before S0 code |
| Q3 | If v1 prices per console account, approval-only manager accounts (FR-31) are a pricing call. | CEO | none | Open |

## 14. Decisions

Product-manager: up to 5 review and 5 approval stages, quorum any/all; 50-manager cap; fallback mandatory; definitions matched by order, one Request per operation; no match on request-mode or ITSM hold → kernel single approval; publish/archive need step-up; approve-by-email cut; calendar-time SLAs, 1-minute minimum; default expiry 14 days; reject at any stage ends the Request.

**Orchestrator, 2026-12-09:** (1) Kernel contract changes are slice S0 (K1..K6). The final decision re-validates the plan; if the hash changed the Request returns to the final stage only, earlier stages repeat only if the item set grew; DM-65 gets `approved → in_approval` (K10). (2) Gate-supplied `ApproverBasis`: a manager must be the recorded manager of every item they decide, other kernel rules unchanged, managers sign in through directory admission; the "managers hold `operation.approve`" and "Approver role" designs are deleted. (3) Optional last `execute` stage is built (Run calls `ApproveRequest`); only ADM-122 is cut. (4) Inbox separates Request rows from kernel direct approvals. (5) Concurrent decisions: first committed wins under a row lock, second gets 409 problem+json. (6) AC-16/17/18 need M2b, AC-29 needs M2a-F5; lab ACs use directory-admitted accounts. (7) Slices S0 to S5; S0 to S2 meet the demo clause.

**Orchestrator, 2026-12-09 (second revision):** F1: the ApproverBasis applies to gate holds only; kernel holds keep `operation.approve` over every item. F2: `ApproveRequest` takes the whole decision set; the kernel checks every decider and joint coverage. F3: `manager` is never taken from the operation's own plan; 30-day stability window; re-check at each decision; nobody decides an item about themselves. F5: S0 starts with a dated ADR-0005 rule-8 amendment, ratified by the orchestrator with a security-architect review, before any S0 code. Pricing: see Q3.

## Changelog

- 2026-12-09 · created for M2d-F1 (draft)
- 2026-12-09 · revision 1 after architect review (blockers B1..B5, majors, minors applied)
- 2026-12-09 · revision 2 after security check (F1..F12 applied)
- 2026-12-09 · orchestrator: aligned with M2b bulk ADR-0005 amendment rev 3 (B5 `KernelOwned()`/`bulk_threshold`, B6 `CheckDecider` extracted by M2b + `stepUpRequired`, B6/B16.7 asynchronous final `ApproveRequest`, B8 `approvable` flag); S0 depends on M2b B5, B6, B8
- 2026-12-09: M2d-F4 (ServiceNow) amendments A1-A6 and AC-27 ratified into §6a K3, K5, K8, FR-01, FR-02, FR-07, FR-09, FR-13, FR-15, FR-20 and AC-27 by the M2d orchestrator (factory-director role), with security-architect concurrence (plans/M2d-F4-spec-check.md, re-check PASS 2026-12-09). The text is taken verbatim from e2-10 §6a.
- 2026-12-09: FR-27 wording (party reads, ruling plans/M2d-F1-c8-ruling.md); K8, FR-20, AC-27: `external_ticket` copy struck, ticket read through the write-once `external_ref` (ruling plans/M2d-F4-chain-ruling.md).
- 2026-12-09 · M2d-W1A-DOCS: the ratified K1 to K8 and K10 text written into ADR-0005 (§ Amendment 2026-12-09 (M2d-F1)); the `Route` signature corrected there; K5 gains the sixth reason `feature_disabled` and a caller-transaction form (C8 ruling 4c); TM-TB2-T11 to T16 and TM-WF-PARTY added to the threat model.
- 2026-12-09 · K7 and FR-24: Request states after release are written by the workflow completion consumer `workflow.request_close` (ADR-0005 K7, O27; check M2d-F1-S6 B1); no kernel change.
- 2026-12-09 · K7 recheck (M2d-W1A-O27-check): consumer closes from every open state (`plan_failed`, requester cancel), loops to the head, alerts on a stall; event `workflow.request.executing`; DM-65 edges in K10; FR-24 bound tested behind a backlog.

## Appendix A. Acceptance criteria

```
AC-01 (FR-01,02) Given a published definition on ad.group.addMember and a role that may execute
When a technician runs ad.group.addMember in scope Then the operation is awaiting_approval with a Request ref; ad.user.unlock (unmatched) executes with no Request
Evidence: test workflow_gate_hold_vs_allow

AC-02 (FR-02) Given a definition matching only ad.user.update and a delete of 12 users over max_objects (injected automation origin)
When planned Then it is held blast_radius with no Request and the kernel single approval; a tenant-owner other than the initiator approves it
Evidence: test kernel_hold_not_skipped_by_gate

AC-03 (FR-03) Given the gate returns an error When any operation is submitted
Then it stays planned, an alert is raised, LDAP write counter is 0
Evidence: test gate_error_fails_closed

AC-04 (FR-06,07, E4) Given no workflows and an admin with workflow.define
When they create "Manager approves" from the preset and publish with step-up Then v1 is published in ≤ 8 interactions and ≤ 90 s with a before → after audit event; a second publish makes v2
Evidence: Playwright run with interaction counter

AC-05 (FR-07) Given a draft whose last approval stage resolves to no in-scope account, and another with a dynamic manager and no fallback
When publish is attempted Then refused naming both findings; nothing published
Evidence: test publish_validation_findings

AC-06 (FR-07) Given a definition change submitted with an API token that cannot step up
When planned Then it is held for step-up approval and the definition is unchanged until approved
Evidence: test definition_publish_by_token_held

AC-07 (FR-05) Given a Request where the requester also holds approve rights
When the requester approves or passes a review Then refused as self-approval, no decision row, a denied audit event
Evidence: test self_approval_refused

AC-08 (FR-05, E1) Given a requester whose created account (within 30 days), an API token and an automation policy each try to approve
When they try Then all 3 are refused (sock-puppet, not human, not human), a critical alert reaches tenant-owners for the first, operation stays awaiting_approval
Evidence: tests sockpuppet_bidirectional, token_cannot_approve

AC-09 (FR-04) Given a single-stage Request with 1 approval recorded (S3 repeats it for stage 1 of 2) When a re-plan keeps the hash, and in a second case a target's group membership changes it
Then the first keeps the decision; the second discards it and notifies; an Approve with the old hash is refused stale
Evidence: tests replan_same_hash_keeps, replan_changed_hash_resets

AC-10 (FR-09, E3) Given an existing user whose manager attribute (not written by this operation) names an enabled, directory-admitted manager
When a technician submits an update on that user Then the Request lists that manager with "manager attribute, observed <time>" before and after submit
Evidence: test manager_resolution_recorded; screenshot

AC-11 (FR-09) Given four targets whose manager is unset, disabled, an AD user with no account, and the requester
When submitted Then each resolves to the fallback with reason unset, disabled, no_account, self; with the fallback emptied submission fails no_approver and nothing is held
Evidence: table test manager_fallback_reasons

AC-12 (FR-10, K4) Given a 20-user plan with 4 distinct managers who hold NO operation.approve, quorum all
When each approves their own items Then the stage completes only when all 4 have; one rejection ends the Request; 60 distinct managers use the fallback
Evidence: test all_managers_quorum_basis

AC-13 (FR-08) Given 5 review and 5 approval stages When all 10 complete Then the operation queues once; 6 review stages cannot publish
Evidence: test ten_stage_chain

AC-14 (FR-08) Given a stage assigned to a 2,000-member group including the requester
When submitted Then it resolves with ≤ 2 inventory queries (asserted), 1,999 may decide, the requester's decision is refused
Evidence: test large_group_assignee

AC-15 (FR-11) Given rules: item count > 10 → high, IT Approvers; default → normal, manager When 5-item and 20-item requests are submitted
Then each gets the matching outcome; reordering affects only new requests
Evidence: test assigning_rules_first_match

AC-16 (FR-19, E2; needs M2b) Given a 20-user CSV create in one operation and the manager definition When submitted and approved once
Then one Request and one approval exist, all 20 users are created, the approver paged the items, 1 blocked item was shown inside the approval
Evidence: lab run workflow_bulk20; screenshot

AC-17 (E2, POC #1; needs M2b) Given the AC-16 run When timed from submit to 20th user created
Then workflow share ≤ 60 s and whole run ≤ 5 min including upload; approver interactions ≤ 3 (≤ 5 with step-up)
Evidence: timing log

AC-18 (FR-19,28; needs M2b) Given a 20,000-item chunked plan When the Request is created
Then ≤ 5 s, ≤ 50 inventory queries, heap within the T-2073 bound, first item page ≤ 1 s
Evidence: test bulk20000_request_creation

AC-19 (FR-12) Given reminder at 1 min, escalation 1 at 2 min (reassign, priority high), level 2 at 3 min (reject `sla`), and a server restart at 90 s
When nobody acts Then each fires once within 60 s of its time with notices and audit events; the operation is rejected through ExpireRequest
Evidence: test sla_timers_survive_restart

AC-20 (FR-12) Given 4 escalation levels When publish is attempted Then refused; 3 publishes
Evidence: test sla_limit

AC-21 (FR-13) Given expire_after 1 hour and a test job clock advanced When time passes
Then Request expired, operation rejected, requester notified, no directory write
Evidence: test request_expiry

AC-22 (FR-14) Given a Reject with an empty reason, then 1,001 characters, then a valid one
When each is sent to the API Then the first two are refused 400; the third rejects the operation and shows the reason; "Edit and resubmit" creates a linked Request
Evidence: test reject_requires_reason

AC-23 (FR-14,24; needs M2b) Given an approved 20-user plan where 3 creates fail When it ends
Then the Request closes partial within 10 s listing 3 failed items; "Retry failed items" makes a new linked Operation held again by the gate
Evidence: test retry_failed_items_regates

AC-24 (FR-15) Given an open Request When the requester withdraws it; on another a workflow.admin withdraws it; a third user tries
Then the first operation is cancelled, the second rejected with Request `withdrawn`, the third refused; all audited
Evidence: tests withdraw_cancel, admin_withdraw_expire_request

AC-25 (FR-16) Given 3 requests to approve, 5 mine, 12 total, plus 2 direct approvals the viewer may approve and 1 they may not
When /requests is opened Then counts are 3 (+2 direct, labelled), 5, 12 (all only with workflow.admin); the unauthorised direct row is absent; empty shows "Nothing waiting for you."; a 500 shows an error with retry
Evidence: Playwright empty/loading/error; test box_visibility_union

AC-26 (FR-16) Given 10,000 requests When an admin pages All Then first page ≤ 1 s, ≤ 50 rows, cursor reaches the last
Evidence: load test requests_10k

AC-27 (FR-20) Given ITSM-initiated operations (one whose ticket opened-by is an admin, one with an unmappable identity) in a scope with and without a matching definition
When planned Then the opened-by admin is in Chain.Claimed and refused as decider, the unmappable one shows requester_unverified and alerts; both held (Request, kernel single approval), neither runs before a human decision, the ITSM principal cannot decide, the ticket reference readable through the operation's `external_ref`
Evidence: test itsm_origin_always_held (F4 fake)

AC-28 (FR-21) Given a request-mode role and no matching definition When used
Then the control reads "Request…" and the operation is held for kernel single approval
Evidence: test request_mode_without_definition

AC-29 (FR-22; needs M2a-F5) Given the SMTP sink When a Request is submitted, reminded and decided
Then the sink gets assigned, reminder and decided mails with links to the request, counts and names only
Evidence: sink API output

AC-30 (FR-22) Given mail not configured When the flow runs
Then the Request appears in To approve and Needs you; notice rows read "not sent: mail not configured"; publish warns; a missing address shows no_address
Evidence: test workflow_without_mail; screenshot

AC-31 (FR-18) Given a request link opened signed out When the user signs in
Then they land on the request; no one-click approve exists; an Irreversible plan with a stale step-up asks MFA
Evidence: test approve_requires_session_stepup

AC-32 (FR-25) Given a technician neither requester nor assignee When they GET /requests/{id}
Then 404 with the same body as a missing id
Evidence: test request_visibility

AC-33 (FR-26,27) Given AC-01 completed When audit and OpenAPI are read
Then every §8 event kind appears with ids, version, plan_hash, chain, no comment text; each operation has one x-permission
Evidence: audit query; make fitness-api

AC-34 (FR-05) Given an approver whose approval right is revoked mid-flight When they decide Then refused not_approver, no row; a Request with no eligible approver is flagged no_eligible_approver in All
Evidence: test approver_revoked

AC-35 (FR-04) Given the requester loses their right while waiting When the operation is approved Then Apply fails denied and the Request closes failed with the reason
Evidence: test requester_lost_right

AC-36 (FR-06) Given open Requests on v1 When v2 is published and v1 archived Then open Requests keep v1 stages, assignees and SLA; new ones get v2; none is cancelled
Evidence: test definition_pinning_open_requests

AC-37 (FR-13) Given an approve racing the expiry timer, and an approve after expiry When both run Then refused `expired`, no write
Evidence: test approve_vs_expiry

AC-38 (FR-22) Given mail unconfigured at submit and configured later When it is configured Then no old notice is sent and none duplicated
Evidence: test no_retroactive_mail

AC-39 (FR-08,09) Given A requests for B and B is A's manager; a manager chain looping; an escalation reassign resolving to the requester or a tied account
When resolved or escalated Then fallback or refusal at runtime, never the requester
Evidence: test manager_loops

AC-40 (FR-08) Given a reviewer rejects at a review stage When recorded Then the Request ends and the operation is rejected with the reason
Evidence: test review_reject_ends

AC-41 (FR-05) Given a sock-puppet, a token and a stale hash at an intermediate review and at approval stage 1 of 2 When each decides
Then CheckDecider refuses each at that level; a stale hash on pass is refused; an Irreversible plan with a stale step-up at approval stage 1 of 3 is refused; no row
Evidence: tests decider_every_level; fitness: workflow does not import Provenance

AC-42 (K3) Given CheckDecider on a held operation When called Then no state, audit or alert side effect occurs except the sock-puppet alert path
Evidence: kernel contract test checkdecider_pure

AC-43 (K2) Given the hold transaction fails after Route, and a re-plan with the same hash When both occur
Then no orphan Request and no duplicate; the same Ref returns
Evidence: test route_idempotent_onheld

AC-44 (FR-30) Given two assignees approve the same quorum-any stage at once When both commit
Then the first wins; the second gets 409 problem+json with the current state; one decision row
Evidence: test concurrent_decisions_one_wins

AC-45 (FR-04) Given an Irreversible plan waiting 25 h on the lab clock, and a re-plan with the same count but swapped targets When it lapses and when the final approver decides
Then the job re-plans (same hash keeps, changed hash discards the open stage) and a post-final-decision hash change returns the Request to the final stage only, with a "plan refreshed" entry; earlier stages repeat only if the target GUID set changed, any item reversibility worsened, or any resolved assignee changed (swapped-target case included)
Evidence: tests plan_lapse_same_hash, plan_lapse_final_stage_reopen

AC-46 (FR-05) Given one person assigned to review stage 1 and approval stage 3 of the same Request
When they decide the second time Then refused as not distinct; a requester's Via principal is also refused
Evidence: test pairwise_distinct_deciders

AC-47 (FR-31) Given 12 managers with no account When publish is reviewed Then the finding lists count and sample; "Admit managers group" (step-up) admits them and a re-check shows 0
Evidence: test admit_managers_group; screenshot

AC-48 (FR-07) Given a definition governing workflow.definition.* with no tenant-owner fallback When publish is attempted Then refused; with it, a mistaken definition is repairable by tenant-owner
Evidence: test definition_lockout_guard

AC-49 (FR-23) Given 7 waiting requests for the viewer When Home loads Then count 7 and 5 deep links; a viewer with 0 sees none
Evidence: test needs_you_counts (table)

AC-50 (FR-29) Given an execute stage and a final approval When approved Then the operation stays awaiting_approval, Request awaiting_run; the requester cannot Run; an assignee's Run queues it; the timeline shows approver and releasing principal
Evidence: test execute_stage_run

AC-51 (FR-09, demo clause) Given the "Manager approves" preset and a technician who submits ad.group.addMember for a target whose manager is directory-admitted with no operation.approve
When the manager approves on the Request page in the Samba lab Then the membership is read back from the DC, the timeline shows the manager and approved_by, and a non-assignee gets 404
Evidence: lab Playwright run

AC-52 (FR-17) Given a decided Request When /requests/{id} is opened Then it shows plan counts, Irreversible and blocked items, definition name and version, stages with assignees and reasons, decisions and comments, plan valid until, notice status, linked Operation and external ticket
Evidence: test request_detail_fields; screenshot

AC-53 (FR-09) Given a create whose plan sets manager to the requester's friend, and a manager written 2 days ago by the requester's tied principal, and a manager changed between submit and decision, and a manager written 3 hours ago by a write with no known actor (outside activeDIQ), and an operation whose items include the resolved manager's own account
When resolved and decided Then the first, second and fourth use the fallback, the third decision is refused assignee_changed, and the fifth leaves the manager's own item uncovered (another decider required) while the manager still covers the other items
Evidence: tests manager_from_own_plan_ignored, manager_recent_write_fallback, assignee_changed, manager_unknown_actor_write_fallback, manager_never_decides_own_item

AC-54 (FR-32) Given 50 open Requests from one requester or ITSM connection and 11 notices to one assignee in an hour
When a 51st is submitted Then 429 problem+json plus an audit event; the 11th notice becomes a digest
Evidence: test request_flood_capped
```
