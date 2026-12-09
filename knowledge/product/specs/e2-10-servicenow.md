---
title: "Spec: ServiceNow integration (M2d-F4): a catalog request becomes an approved, executed, written-back change"
date: 2026-12-09
updated: 2026-12-09
status: draft
owner: heramb
author: product-manager
prd: n/a (roadmap-skeleton E2.10; module row `itsm`, blueprint §5, DM-85)
epic: E2.10
milestone: M2d
parity: [ADM-188, ADM-189, ADM-190, ADM-191, ADM-204, RMP-043]
parity-later: [ADM-192, ADM-198, ADM-205, I360-022]   # placed in §3, not dropped
scope: locked   # roadmap-skeleton.md:157 (checkpoint 2d "a ServiceNow ticket executing a change") and :142 (E2.10). ADM-192, ADM-198 and the incident path are later (§3, §11). Answer 2026-12-09: stand-in in CI and demo plus ONE contract check against a free PDI; poll only, no inbound webhook
---

# Spec: ServiceNow integration (M2d-F4)

> A ServiceNow catalog request is read by activeDIQ over an outbound, polled connection, turned into one held operation, approved by a person in activeDIQ against the exact plan, run by the same pipeline as every other write, and reported back to the ticket. The ticket never writes anything, and the account that reads it can never approve it.

## 1. Problem

ADManager Plus drives AD from ServiceNow with a Store plugin. A requester raises a catalog request, which becomes an incident; an admin or operator opens the incident and submits the matching ADMP action; ServiceNow then calls ADMP's REST API with the technician's authtoken, through a MID Server when ADMP is not reachable ([ServiceNow help](https://www.manageengine.com/products/ad-manager/help/admin-settings/third-party-integrations/servicenow.html)). The help page describes no approver stage and no status write-back beyond the product returning the result, and says REST actions are subject to usage limits tied to technician licences (same page). ADMP meters REST at 50 successful calls per technician per day, US$1 per extra call/day ([KB](https://www.manageengine.com/products/ad-manager/admanager-kb/fix-daily-api-limit-exceeded.html); research ADM-190, line 30 says ServiceNow actions use the same REST APIs). Customers whose service desk is ServiceNow keep their requests there; a product that cannot take a ServiceNow ticket cannot replace ADMP for them (playbook line 138: "activeDIQ needs an equivalent before an ITSM-driven customer can cut over"). The roadmap makes it a demo clause of checkpoint 2d.

Threat model TM-TB2-T9 and TM-TB9-T3 fix the hard rule: an inbound ticket creates only a Request, and F1 K8, as refined in §6a, makes ITSM-origin operations always held ([e2-8](e2-8-approval-workflows.md) §6a, FR-20). This spec is the adapter, mapping, polling, identity and write-back side of that rule. Kernel and platform work it needs is in §6a: six refinements to F1, A1..A6 (table "F1 amendments needed", applied by the orchestrator) and platform items N1..N5. No customer voice about ServiceNow was found in the research corpus; the case is parity (matrix ADM-191, `par`, P2) plus the 2d demo clause, not sourced pain.

## 2. Personas and jobs to be done

| Persona | Job | Source |
| --- | --- | --- |
| AD admin | When our service desk wants "add me to group X" or "unlock my account" to be a ServiceNow catalog item, I want to map that item to one activeDIQ action and say who approves, so I do not run a second, ungoverned path into AD. | ADM-191; playbook line 138 |
| IT manager / approver | When a ticket asks for access to something my report needs, I want to see the exact change and approve it once, not trust the ticket text. | e2-8 E2 |
| Help-desk technician (ServiceNow operator) | When I work a ticket, I want it to say what happened and why, without opening a second console. | ADMP gap: write-back not documented |
| Compliance auditor | When I sample a ticket-driven change, I want ticket, requester claim, approver, plan hash and result in one trace, and proof that the ticket system could not approve. | W14; TM-TB2-T9 |
| End user (requester) | When I raise a catalog request, I want to be told it was refused or done, in the ticket I already use. | ADM-191 |

## 3. ManageEngine parity

Every ID in the m2-plan E2.10 row ([m2-plan.md](../../business/scoping/m2-plan.md), line 45) is placed. IDs and baselines come from [manageengine-admanager-plus.md](../../business/market-research/manageengine-admanager-plus.md) (rows at lines 681-710) and the matrix; none is invented.

| ID | What ME does | Placement | Reason |
| --- | --- | --- | --- |
| ADM-191 ServiceNow (matrix `par`, P2) | Store app, user-creation form and catalog, MID Server, several ADMP servers per instance, three plugin roles; actions: provision users, reset passwords, enable/disable, unlock, add/remove group members, folder permissions, delete users, modify department and manager ([help](https://www.manageengine.com/products/ad-manager/help/admin-settings/third-party-integrations/servicenow.html)) | **In M2d, partial.** Catalog request items, polled; actions in §6 FR-12. **Later:** reset password (no secret may be written to a ticket; needs a verified delivery design, e2-5), delete user, folder permissions (M3 file-server), ServiceNow Store app (Q1). **Not needed:** MID Server (we poll outbound). **Different by design:** operators do not execute from the ticket; approval and execution happen in activeDIQ | demo clause 2d; TM-TB2-T9 |
| ADM-188 REST API v1 (`lea`, P1), ADM-189 REST API v2 (`par`, P1) | Two metered REST APIs | **2a/exit, already owned by the API epic.** This spec adds only the `itsm` OpenAPI module (§8) | ADR-0004 rule 7: one `/api/v1`; these rows are about ME's two APIs |
| ADM-190 limits and quotas (no matrix row; research row) | 100 GET / 50 write per minute; 50 successful calls per technician per day ([API v2 intro](https://www.manageengine.com/products/ad-manager/active-directory-api/v2/introduction/)) | **In M2d as a property, not a feature:** the poller and write-back are not metered per ticket; only ServiceNow's own limits apply (FR-19) | matrix enhancement 18 (unmetered API) |
| ADM-192 ServiceDesk Plus (`par`, P2) | On-prem and cloud integration | **Later v1 checkpoint (Q2).** The `itsm` engine (mapping, intake, outbox, trace) is adapter-independent; only the `Source` port (FR-15) is ServiceNow-specific | demo clause is ServiceNow |
| ADM-198 SIEM and log forwarding (`enh`, P2) | Syslog, Splunk, Rapid7, Log360 | **Later** (blueprint: `audit` + `notify` sink, not `itsm`) | not ticketing |
| ADM-204 Notifications (`par`, P1), ADM-205 Mail, SMS and proxy (`enh`, P1) | Profiles, templates, mail and SMS settings | **2a (M2a-F5 mail settings), already owned.** This spec only raises alerts through `notify` (FR-41) | no transport here |
| RMP-043 Audit trail and SIEM (`par`, P1) | Logs every action; syslog forwarding | **Audit-trail principle only** (RMP-043 is Recovery Manager Plus's own audit row): ADR-0005 chain (2a), plus the events of §8. SIEM forwarding with ADM-198 | |
| I360-022 OAuth 2.0 API for single-user lifecycle actions (research row only, `[UNVERIFIED]`, [release notes](https://www.manageengine.com/identity-360/release-notes.html)) | ME exposes OAuth for its own API | **Out of this spec.** v1-scope-options "closed by the same build" as ADM-188: our API uses `adq_` tokens (TM-TB2-T1). The OAuth in this spec is outbound (we are the client of ServiceNow) and is a different thing | |

Not found and not claimed: how ADMP writes status back; whether ADMP checks the ticket approval state; whether a ServiceNow-side approval is required. Edition: the help page names no edition and the research row says Std+Pro (ADM-191).

## 4. What we do better

| Claim | ME baseline | Target | Proof |
| --- | --- | --- | --- |
| **E1 (v1)** A ticket cannot cause a directory write without a human approval of the exact plan in activeDIQ, and the connection cannot approve | Operator executes the action from the incident; no approver stage found on the help page | 0 writes without an approved plan across the abuse set (ServiceNow-approved ticket, forged requester, connection token, claimed approver): 4 of 4 refused | AC-09, 10, 11, 12, 13 |
| **E2 (v1)** No per-ticket call quota, no MID Server, no inbound port | 50 calls per technician per day (ADM-190); MID Server when ADMP is unreachable (help) | 120 tickets drained over the runs they need (50 taken per run, so at least 3), never more than 50 open Requests, 0 quota refusals from activeDIQ, no ticket skipped; 0 inbound ITSM routes (route allow-list unchanged) | AC-21, AC-38 |
| **E3 (v1)** The requester learns outcome and reason inside the ticket, with a per-ticket trace for the approver | Write-back not documented `[UNVERIFIED]` | Every terminal ticket has a closing work note within 60 s of the Request ending; refusal notes carry a closed ticket-side class and nothing else; the precise code stays in activeDIQ | AC-16, 24, 29, 56 |
| **E4 (v1)** Mapping is safe by construction: the admin picks the action, group and scope; the ticket supplies only typed values | ADMP form fields are text boxes (help) | A hostile ticket value (LDAP filter, DN, 1 MiB string) reaches no directory call: 0 of the hostile corpus accepted | AC-14, 15 |

Proposed, not v1: incident intake with structured fields (a CEO scope call when it is raised); a ServiceNow-side app (Q1, parked).

## 5. UX flows

**Flow A, connect (AD admin).** (1) Settings → Integrations → ServiceNow → "Connect". Fields: name, instance URL, OAuth client ID, client secret (write-only), poll interval, identity key. A side panel lists the ServiceNow-side setup (OAuth app, a service user with read on the catalog tables and write on work notes and state; the docs carry exact role names after the PDI run). Changing the instance URL or client ID later clears the stored secret and asks for step-up and the secret again. (2) "Test connection": rows for egress allowed, token issued, catalog read, request read, variables read, user read; write access is checked only if the admin names a test ticket number and ticks "post a test note". (3) Enable (step-up). The page shows contract status: "Verified against ServiceNow <release> on <date>" or "Stand-in contract only: not yet verified against a real instance".

**Flow B, map (AD admin).** (1) Mappings → New → pick a catalog item from a live list (read from the instance). (2) Pick one activeDIQ action from the allow-list. (3) Fill the slot table: each action input is "fixed by you" (picker, GUID-bound), "from a ticket variable" (variable, how to find the object), or "choice map" (ticket choice → fixed group). (4) Paste a ticket number: "Preview" shows the plan the Action would produce, writing nothing. (5) Publish (step-up); findings list refusals (FR-13).

**Flow C, a ticket runs (requester → approver).** Ticket raised in ServiceNow → within one poll interval a work note says "Received, waiting for approval, <link>" → approver opens the Request (F1 Flow B) and sees a "ServiceNow" panel (ticket, claimed requester with "unverified claim") → approves → membership changes → ticket gets "Completed" note and state.

**Unhappy paths.** Instance unreachable: connection page "Degraded since 10:02, retrying in 2 min", Requests unaffected, write-backs queue. Token rejected twice: "Sign-in failed: check the client secret", polling stops, alert. Ticket invalid or not eligible: refused with a generic work note (class only), row in the inbox with the precise reason. Ticket edited after submit: Request withdrawn, note written (FR-26). Empty inbox: "No tickets read yet" with the last poll time. 10,000 tickets: cursor paging, ≤ 50 rows, first page ≤ 1 s. No permission: only permitted tabs show; a Request the user is not party to is 404 (F1 FR-25).

**Demo path (checkpoint 2d, stand-in).** (1) On the stand-in page raise "Add me to Finance-Share" for a lab user. (2) Within 90 s the ticket shows "Received" and the Tickets inbox lists it. (3) The manager of that user (directory-admitted, F1 preset "Manager approves") opens the Request, sees the ServiceNow panel and the plan, approves. (4) The membership is read back from the Samba DC; the ticket shows "Completed". (5) Raise a second ticket with its required variable left empty: refused with a generic note, and the inbox shows the precise code. (6) Raise a third ticket and, before approval, edit its mapped variable on the stand-in: the Request is withdrawn and a note is written. (7) Show the connection page label "Stand-in contract only" (or the recorded PDI run, if it exists). The page title of the stand-in always reads "Local stand-in for ServiceNow, not ServiceNow" (FR-37).

## 6a. Kernel and platform prerequisites: slice S0

Verified against `internal/platform/operation`, `internal/platform/authority` and `internal/platform/egress` at 1d09f35a3. F1's K1..K10 ([e2-8](e2-8-approval-workflows.md) §6a) are assumed and not repeated; the scope sentence of F1's amendment names K1 to K7 and is corrected by A6, so K8 is inside the ratified rule-8 amendment. This spec needs F1 to **refine** six rows (first table; the orchestrator applies them, this spec does not edit e2-8) and adds five platform items N1..N5 (second table), which go into the same dated amendment if S0 code has not started, otherwise into a second dated amendment with the same ratification path (orchestrator, with a `security-architect` review). `security-sensitive`; each gets a `fitness-operation` O-case (N5 TM-F-EGRESS cases).

**How a ticket becomes a Request (stated once).** A Request exists only because the gate returned `Hold` inside K2's `OnHeld` callback in the kernel's hold transaction (F1 K2, K7). `itsm` submits the Action with Origin `itsm` and an `external_ref` (N2); the Request reads it through the linked operation (write-once, never copied; ruling plans/M2d-F4-chain-ruling.md). `itsm` reaches `workflow` only through the K8 `workflow.Requests` port, for reads and correlation (find the Request for a ticket, read its state); it never creates, advances or ends one. A changed or closed ticket ends a Request through K5 `ExpireRequest` (A4).

**F1 amendments needed** (applied by the orchestrator to [e2-8](e2-8-approval-workflows.md); until then F1 and this spec disagree on exactly these rows).

| # | F1 item | Exact change | Why |
| --- | --- | --- | --- |
| A1 | K8 | Replace the `OriginITSM`/`Requests`-port clause with: `OriginITSM` plus a distinct kernel `HoldReason` `itsm_origin`, evaluated **last** in `kernelHold` (any other kernel reason matches first and keeps its own rules). An operation with Origin `itsm`, or whose chain contains a `connection` principal, can never be `Allow`ed: a `Gate.Route` result of `Allow` for it is refused and the kernel holds it. When the gate returns `Hold` (a published definition matches) the recorded reason is `gate`, K4's basis applies and the operation becomes a Request; when none matches the reason is `itsm_origin` and release needs `operation.approve` over every item (kernel single approval). The `workflow.Requests` port is read and correlation only; the Request row is created only in K2's `OnHeld`; the ticket reference is read through the linked operation's write-once `external_ref`. Kernel tests `itsm_request_manager_can_approve`, `itsm_no_definition_needs_operation_approve`, `gate_allow_for_itsm_refused`. The translation `itsm_origin` → `gate` happens only when `kernelHold` returned `itsm_origin` and no earlier reason, in the one function both the first-plan and the re-plan hold paths call; the `operation.held` event carries `kernel_class=itsm_origin`. The blast-radius rule of `kernelHold` applies to Origin `itsm` as it does to `automation` (items > `MaxObjects` → `blast_radius`, matched before `itsm_origin`). Test `itsm_replan_keeps_gate_reason`, `itsm_blast_radius_kernel_floor`. | K4 replaces `requireApproverScope` only for `HoldReason == gate` and `kernelHold` is first-match, so a plain kernel reason would stop the F1 manager preset approving an ITSM Request, while a `gate` reason with no definition would leave FR-20's "never Allow" without a kernel backstop; K7 allows Request writes only in gate callbacks, so `itsm` cannot create them |
| A2 | FR-01, FR-02 and FR-07 | FR-01: "It MUST NOT `Allow` an operation the kernel holds, nor any ITSM-origin operation (K8)." FR-02: add `itsm_origin` after the kernel hold list, and "with no matching definition an ITSM operation takes kernel single approval". FR-07: `itsm_origin` is not a kernel hold reason for the publish guard; a definition matching an ITSM chain is governed by the workflow basis (K4). FR-01/02: 'ITSM-origin operation' means Origin `itsm` or a chain containing a `connection` principal. | Wording follows A1; without the FR-07 exclusion the manager preset could not publish for ITSM chains |
| A3 | K3 and FR-20 (and FR-09) | K3: `Chain` gains `Claimed []DirectoryRef` (directory connection id + objectGUID). `Claimed` is not part of `PlanSummary`, is never an input to definition matching (`applies_to`) or assignee resolution, and is read only by `CheckDecider` and the trace (fitness: `modules/workflow` does not reference `Claimed`). `CheckDecider` refuses a decider (review, approval, reject, run) when an account bound to a claimed GUID is the decider or is tied to it by the sock-puppet rule in either direction, evaluated at decision time. For an ITSM chain `CheckDecider` also refuses a decider whose bound `directory_ref` equals the subject or target GUID of any item they decide, on every hold reason including kernel single approval. Claims only exclude. FR-20: replace "added to `Chain.Via`" with "recorded in `Chain.Claimed`" (a person with no activeDIQ account has no principal id to put in `Via`); the claimed identities are the ticket's `opened_by` and `requested_for` only. F1 FR-09: for an ITSM-origin chain "manager of the requester" is not a valid assignee mode (publish finding; at resolution the stage uses its fallback assignees; a manager who is a claimed identity also uses the fallback); manager approval for tickets is the existing basis, the recorded manager of each target item (F1 FR-09 30-day stability). F1 AC-27: replace 'is in Chain.Via' with 'is in Chain.Claimed'. Tests `claimed_decider_refused`, `claimed_bound_later_refused`, `claimed_tied_decider_refused`, `itsm_self_target_refused_kernel_path`, `gate_cannot_read_claimed` | One SoD function (K3); a claim chosen by whoever edits the ticket must never select an approver or a definition; the kernel single-approval path needs the same self-target rule as the manager basis |
| A4 | K5 (and FR-13, FR-15 lists) | Reasons become `expired, sla, withdrawn_by_admin, source_changed, source_closed`. The last two are a system mechanism: audit actor the system principal, detail `source_connection` and ticket number; accepted only when the operation's Origin is `itsm` and its `external_ref` connection equals the caller's connection, and while the operation is not `queued`; for an operation awaiting kernel single approval with no `request_ref` the same path as lifecycle L8. Tests `source_changed_reason`, `source_changed_foreign_op_refused`. | A changed or closed ticket must end its Request and operation without a human reject |
| A5 | FR-07 | Publish is refused with a finding when any stage assignee list resolves to or contains a `connection` principal, including fallback assignees | F4 FR-24 depends on it; F1 FR-07 has no such finding |
| A6 | F1 §6a intro (scope sentence) | 'It covers K1 to K7 including K4' → 'It covers K1 to K8 including K4 and K8 (as refined by M2d-F4 A1), and adds `fitness-operation` O-cases for K3, K4, K5 and K8.' | The F1 text names K1 to K7 while this spec relies on K8 being inside the ratified amendment |

**Platform items (N1..N5).**

| # | Change | Evidence it is missing |
| --- | --- | --- |
| N1 | **A connection principal kind.** New `authority.PrincipalKind` `connection`. Every ITSM operation's chain is built only by `modules/itsm` (`itsm.ChainFor`): `Requester` = the publisher of the pinned mapping version (a `Human`); `Via` = [the connection principal], exactly one entry; `Claimed` per FR-23; `Excluded` = the re-ingester, every editor of the pinned mapping version, and the last changer of the connection's identity key. Origin `itsm` is set by the module only. Submit refuses Origin `itsm` without a connection in `Via`, and a connection in `Via` with any other Origin. `Authorize` takes the connection in its single delegate slot (the one an automation policy uses, never both) and evaluates it as its own subject, intersected with the publisher; a connection beside any other `Via` entry, or as Requester, is refused. A chain containing a connection principal is always held (A1), decided from the chain itself. `canStepUp` is false for it. `Approval` with a non-`Human` kind stays refused (`ErrNotHuman`). RBAC grants a `connection` subject only allow-listed Action permissions (FR-12) through a reserved role bound to that connection, never over a tenant or Tier-0-scope root, and refuses `operation.approve`, `tenant-owner`, any `workflow.*`, `authz.*`, `rbac.*`, `itsm.*` or control-plane permission, and token ownership. The grant is made by the publish write (FR-13) under the publisher's direct chain. It is revoked only by `RevokeConnectionGrants`, which is narrow-only and callable only from `modules/itsm`. `mappingAuthority` re-checks the publisher (active, still holds the permission over the scope) at every intake and in a sweep at least every 5 minutes. On failure the version is `orphaned`, its grant revoked, its held operations expired (`policy_inactive`) and their tickets invalidated, in one transaction. Test `itsm_grant_orphaned_blocks`, `orphan_with_sibling_grant_expired`. A distinct kind, not `Automation`: the kind is what makes "never Allowed" a chain rule rather than an origin rule, and keeps connection grants apart from automation grants. | `authority.go:17-26` has no such kind; `holds.go` has no ITSM origin; no grant path exists for a non-human principal |
| N2 | **External reference with non-expiring idempotency.** Operation gains `external_ref` = (connection, ticket sys_id, `intake_seq`) with a unique index per (tenant, Origin `itsm`, `external_ref`); a second submit with the same `external_ref` returns the existing operation, with no 24 h limit. `intake_seq` is 1 at first sight and is incremented only by `itsm.ticket.reingest` (FR-34); no automatic path increments it. A read port `OperationByExternalRef` serves the trace when no Request exists (K8 `ListAwaiting` shape) | `IdempotencyKey` de-duplicates per (tenant, requester) for 24 hours only (`runner.go:220`, ADR-0005 rule 4); a server down for more than a day would double-submit |
| N3 | **ADR-0005 rule 10 bookkeeping list gains one numbered item:** `itsm_poll_state`, `itsm_tickets`, `itsm_writeback` are `system` tables. Test: they hold values the system read from ServiceNow, a ticket chooses nothing that widens authority (always held, A1), and write-back only narrows or reports. The connection and mapping tables are `config` and written only by Actions with Step (rule 10) | the list is complete and "adding to it is an amendment" |
| N4 | **A platform self-rescheduling interval job, reusable.** DM-44 schedules have a one-hour floor (`jobs/schedule.go:42` `MinInterval`); a 30 s to 1 h poll is not a schedule. An EP-5 tenant job kind enqueues its own next run (`run_at`) in the same transaction as its completion (ModeDefault), with a per-owner unique key so a restart cannot start two loops, plus a sweeper that re-creates a missing loop. No change to the floor. It is generic so the M2d-F2 HR pull and later pollers use it and do not clone it. Job payload is (tenant, owner id) only; the job runs inside `WithTenant(tenant)` and loads the owner under RLS; the per-owner unique key includes the tenant; the sweeper enumerates tenants through the platform tenant iterator and enqueues per tenant; token cache and lease are keyed by (tenant, connection). Test `poll_job_cross_tenant_refused` (fitness-tenancy T5) | `schedule.go:42`; `registry.go` ModeDefault commits writes and completion together |
| N5 | **Per-client egress options `NoRedirects` and `PinnedHost` on `platform/egress`.** A per-client option set: `NoRedirects` (every 3xx is returned as `ErrRedirectDenied`, never followed) and `PinnedHost` (any request whose host differs, case-insensitively after IDNA normalisation, from the configured host is refused `ErrDestinationDenied` before resolution). The `itsm` client sets both from the saved URL; the oauth2 token source is driven through the same `*http.Client` adapter (the `oidchttp` precedent). Slice S2, with TM-F-EGRESS cases `pinned_host_refuses_other` and `redirect_refused` | `egress.go:59,141`: the client follows up to 5 redirects, has no option, and is a range deny-list with no host pin |

**Not kernel changes (stated so they are not reopened):** slot tables per Action are static data in `modules/itsm` (the Action's `Input` is validated canonical bytes, `operation.go:115`; modules cannot import `ad` types, ADR-0003), guarded by a contract test that each slot name decodes strictly into the Action's input; the credential seal is the existing `keys.Seal` pattern (FR-03).

## 6. Functional requirements

| ID | Requirement | Parity / enh |
| --- | --- | --- |
| FR-01 | An ItsmConnection (DM-85, `kind` `servicenow`) has: name, instance URL, OAuth client ID, sealed client secret, poll interval (30 s to 1 h, default 60 s), lookback (1 to 30 min, default 5; never 0, which would lose rows committed late), pickup states, identity key (`mail`, `userPrincipalName`, `employeeID`), write-back state map, state `draft → active ⇄ disabled → archived`. A tenant MAY have several connections (several instances), but at most one non-archived connection per (tenant, instance host); create or update to a host already in use is refused `instance_in_use`. All writes are Actions (ADR-0005 rule 10): `itsm.connection.create|update|enable|disable|rotate_secret|revoke_secret|archive`, each with preview, audit and undo where meaningful; enable, rotate, revoke and archive need step-up, and so does `update` when it changes the instance URL, the OAuth client ID or the identity key; a change of URL or client ID clears the sealed secret and is refused unless the new secret is entered in the same Action (FR-02). | ADM-191 |
| FR-02 | **Instance URL and egress.** The URL MUST be `https`, host only (no userinfo, path, query or non-443 port unless the installation operator allows it). The egress allow-list for a connection is **exactly the host of its saved URL**, enforced by the `PinnedHost` option of N5 (a request to any other host is refused before resolution): there is no wildcard and no default suffix in v1. Changing the instance URL or the OAuth client ID **clears the stored secret** and needs step-up and the secret entered again in the same Action, so a stored secret can never be sent to a host it was not entered for. A URL or client ID change is refused while open Requests or unsent write-backs exist (as `archive`, FR-07), and resets the cursor. Every call goes through the one egress client (`platform/egress`, TM-TB9-T1): resolve, vet, pin; loopback, private and metadata ranges refused unless the **installation operator** allow-lists the range; **no redirect is followed** (`NoRedirects`, N5); verified TLS only. The `itsm` egress client never sets `AllowHTTP` outside the lab profile (a build-tagged constructor; packaging fitness case `itsm_no_allowhttp_in_release`); a private-range `Allow` is honoured only for hosts the operator listed and is shown on the connection page. | TM-TB9-T1 |
| FR-03 | **Credential custody.** The client secret enters only as `SecretInput` (OpenAPI class `secret`), becomes `platform/secret.Secret`, and is stored in the connection's `sealed_credentials` with `keys.Seal` under the tenant DEK, bound to (tenant, table, row, column, key version, instance host, OAuth client ID), so a secret opens only for the host and client it was entered for; a mismatch is `auth_failed`, never a send. The same pattern as `internal/connector/credential/sealed` (migration 0125) and DM-85 (domain-model line 2032; TM-TB9-T5, TM-R24 residual). It is write-only: no response, event, log, error, plan or work note carries it or a prefix of it; only the `itsm` credential package opens it (a fitness rule like P8). Client ID is not secret. The access token is held in memory only and never persisted. | TM-TB9-T5 |
| FR-04 | **Token handling.** OAuth 2.0 client credentials against `<instance>/oauth_token.do` ([ServiceNow docs](https://www.servicenow.com/docs/r/platform-security/authentication/client-credentials-grant-workflow.html)) using `golang.org/x/oauth2/clientcredentials` (registered module, no new dependency), driven through the egress client (never its own transport), with an explicit auth style fixed by contract check C1. The token is refreshed at 80% of `expires_in`; one 401 on a Table call refreshes once and retries once; a second 401 sets state `auth_failed` (FR-08). ServiceNow must have client credentials enabled; a community report says this is the property `glide.oauth.inbound.client.credential.grant_type.enabled`, default false ([thread](https://www.servicenow.com/community/servicenow-ide-sdk-and-fluent/how-to-generate-oauth-token-with-grant-type-client-credentials/m-p/3252663)); an OAuth Application User is set on the client record ([docs](https://www.servicenow.com/docs/r/platform-security/authentication/create-cc-sys-prop.html)); the default `false` stays community-sourced, settled by C1. Basic auth is not supported. The licence register row for `golang.org/x/oauth2` is `Candidate` for another purpose: S2 sets its status to the level of the other direct dependencies and amends the purpose note (AC-37). | ADM-191 |
| FR-05 | **Test connection** (operation with permission `itsm.connection.manage`; no credentials in the request body for a saved connection) runs read-only checks and reports each: egress allowed, token issued, `sc_req_item` readable, `sc_request` readable, variables tables readable, `sys_user` readable, `sc_cat_item` readable, response shape matches the adapter (FR-20). A write probe runs only if the admin gives a ticket number and confirms; it posts one work note. ServiceNow may answer an ACL denial with an empty result instead of 403 `[UNVERIFIED]` (C8): the test therefore reads one record the admin names and fails if it is not found. | ADM-191 |
| FR-06 | **Rotate.** `rotate_secret` accepts the new secret, obtains a token with it **before** committing (precondition at Apply), then replaces `sealed_credentials` in place and drops the cached token. A failed token request leaves the old secret untouched. The prior secret is not kept. Rotation is audited (event carries ids, never secret material) and the page reminds the admin to revoke the old one in ServiceNow. | TM-TB9-T5 |
| FR-07 | **Revoke, disable, archive.** `revoke_secret` erases `sealed_credentials`, disables the connection and drops the token. `disable` stops polling and write-back dispatch; open Requests stay open and decidable; queued write-backs wait. `archive` is refused while any Request or unfinished write-back exists. Revoking in activeDIQ does not revoke the OAuth client in ServiceNow, and the page says so. Other server instances keep an in-memory token after a revoke, disable or rotate, so every poll and dispatch re-reads connection state and credential version and drops the token on change. | TM-TB9-T5 |
| FR-08 | **Health.** Connection state is one of `ok`, `degraded` (transient failure), `auth_failed`, `permission_denied`, `contract_drift`, `disabled`, with `last_poll_at`, `last_success_at`, `consecutive_failures`, backlog counts and write-back queue depth, readable through the API and shown on the page. A state change (not each failed tick) raises one audit event and one alert through `notify` (FR-41). | ADM-191 |
| FR-09 | **Contract status** is stored on the connection and shown everywhere the connection is named: `stand_in` (adapter ran only against the stand-in), or `verified` with ServiceNow release, date and the recorded run id. It becomes `verified` only when a recorded contract run (FR-39) with all required checks passing exists for the adapter's current version; a new adapter version resets it to `stand_in` until a run is recorded. No screen, doc or demo text says "verified" without it. | E3 |
| FR-10 | An ItsmMapping (new entity, §8) belongs to one connection and one catalog item (sys_id, display name captured), holds one allow-listed Action, a slot table, a scope, a completion note template, optional `require_sn_approval` (default off), a priority hint for F1 assigning rules, and is **versioned and immutable once published** (draft → published → archived). A ticket pins the mapping version it was read under. At most one published mapping per (connection, catalog item). | ADM-191, E4 |
| FR-11 | **Slots: ticket values become typed Action inputs only through safe builders.** Each Action input is one of: **fixed** (chosen by the admin in activeDIQ with a picker, stored as objectGUID, connection and naming context, never as DN or text); **from variable** (a ServiceNow variable of type `string`, `reference` to `sys_user`, `choice` or `boolean`, plus a typed resolver); **choice map** (ticket choice value → fixed GUID, exact match, unmapped value refused). A ticket value never becomes a DN, an LDAP filter, a query fragment, a path, an attribute name or an Action ID. A user resolver looks the user up by the connection's identity key through inventory with a parameterised exact-match query: 0 matches `user_not_found`, ≥ 2 `user_ambiguous`, never first-wins. Values are NFC-normalised, ≤ 256 characters, with control characters and bidi overrides refused. Groups and OUs are always fixed or choice-mapped, never typed by the ticket. Multi-row variable sets and attachments are refused `unsupported_variable`. | E4 |
| FR-12 | **Action allow-list for M2d (static, reviewed, in code):** `ad.group.addMember`, `ad.group.removeMember`, `ad.user.unlock`, `ad.user.enable`, `ad.user.disable` (all registered on main, `internal/modules/ad`), and, only after M2b-F4's first create slice and the shared creation profile of lifecycle FR-28 land, `ad.user.create` (disabled account with a generated password the pipeline never exposes; the mapping holds a reference to the same creation-profile type, not a copy) and `ad.user.update` for `department` and `manager` (typed, e2-9 L5). **Never allow-listed in M2d:** `ad.user.resetPassword` (a password may not be written to a ticket), delete, move/rename, Tier-0 targets (the kernel refuses them anyway), any Entra Action (M2c). Adding an Action is a code change with security review, not configuration. | ADM-191 |
| FR-13 | **Publish** is a direct audited write, not an Action: session only (a token is refused 403), step-up, one transaction, with a before → after diff. It is refused with named findings when: the Action is not on the allow-list; a slot has no source; a fixed or choice-mapped target is Tier 0, protected, or outside the mapping scope; two published mappings share a catalog item; the **publisher lacks** the Action's permission over the scope (no delegation upward, as lifecycle FR-09); the connection's `connection` principal would receive any permission N1 forbids. In the same transaction it creates the version's reserved role (bound to the connection) and grants it to the connection principal under the publisher's direct chain: exactly that (Action permission, scope) pair and nothing else. The publisher becomes the Requester of every operation the version produces. Archiving the mapping is a direct audited write (session, no step-up) that revokes that version's grant. The grant is re-checked by the kernel at Plan and at Apply (ADR-0005 rule 7), and the publisher by `mappingAuthority` (N1). | E4 |
| FR-14 | **Sample preview.** Given a mapping draft and a ticket number, `previewItsmMapping` reads that ticket (read-only), builds the typed input, runs the Action's Plan through its preview twin and returns the plan (counts, items, blocked reasons) or the refusal code. Preview is restricted to tickets whose `cat_item` equals the draft's catalog item, so a mapping editor cannot read arbitrary RITMs. It writes nothing to the directory, the intake tables or the ticket. | E4 |
| FR-15 | **What is read.** The adapter port `Source` (`Poll`, `Variables`, `ResolveUser`, `WriteBack`, `Test`, `Catalog`) has one ServiceNow implementation. M2d reads **catalog request items** (`sc_req_item`, "RITM") with `active=true`, `cat_item` in the published mappings, and the fields: `sys_id, number, cat_item, request, state, approval, active, opened_by, sys_updated_on` (names `[UNVERIFIED]` until C3). `requested_for` belongs to the parent `sc_request`: it is read with one batched call per page (`sys_id IN` the page's request ids, field `requested_for`); dot-walking `request.requested_for` in `sysparm_fields` is the alternative and both are `[UNVERIFIED]`, settled by C3. Variables are read with a further two calls (`sc_item_option_mtom` by request item, then `sc_item_option`) per the community-documented shape ([thread](https://www.servicenow.com/community/developer-forum/rest-call-to-get-associated-catalog-variables-for-a-request-item/m-p/2230344)), batched per page, settled by C4. Only fields listed in `sysparm_fields` are requested; reference links are excluded. **Incidents are not read in M2d (reason in §14, D1).** | ADM-191 |
| FR-16 | **Schedule.** One polling loop per active connection, run by the self-rescheduling job of N4, interval from FR-01 with ±10% jitter, a lease so two server instances never poll the same connection, a page size of 100 (max 500), at most 20 pages per run and at most 50 new tickets taken into intake per run (the rest wait for the next run, nothing is skipped; 120 waiting tickets therefore need at least three runs). A run that overruns its interval starts the next one only after it ends. | E2 |
| FR-17 | **Cursor.** State holds `cursor_updated_on` (UTC) and `cursor_sys_id`. Query order is `sys_updated_on` then `sys_id`; each run asks for `sys_updated_on >= cursor − lookback`, pages by keyset (the last row's `sys_updated_on`, skipping rows already seen at that instant by `sys_id`), and falls back to offset paging only for a run of rows sharing one `sys_updated_on` longer than a page ([pagination discussion](https://www.servicenow.com/community/developer-forum/best-practice-for-iterating-through-a-table-with-the-table-api/m-p/3387123): offset paging alone is fragile). The cursor advances only in the transaction that commits the intake rows of that page. Timestamps are parsed in UTC with an explicit layout; an unparseable value is `contract_drift`. A row with `sys_updated_on` later than server time + 5 min is `contract_drift` and the cursor never advances past server time + 5 min. Re-reading rows inside the lookback is harmless (FR-18), and so are our own write-back changes to `sys_updated_on`. **Invariant:** the rows updated inside the lookback window must fit in one run (20 pages x 100 = 2,000 at the defaults); a run that cannot read past the window sets `degraded` with reason `lookback_stall` and alerts instead of looping silently. `sysparm_query` is built only by the safe encoded-query builder of §9 (values limited to sys_ids, integers and timestamps; `^` and any other metacharacter refused). | E2 |
| FR-18 | **Idempotent intake.** `itsm_tickets` has a unique key (tenant, connection, ticket sys_id) and an `intake_seq` (1 at first sight, incremented only by FR-34; no automatic path increments it). First sight inserts the row (`received`); every re-read, duplicate row, restart or second server instance is a no-op or an update of `last_seen`. The operation is submitted with Origin `itsm`, `external_ref` (N2: connection, sys_id, `intake_seq`) and idempotency key `snow:<connection>:<sys_id>:<intake_seq>`; the Request is created only as described in §6a (gate, K2 `OnHeld`), and `itsm` records the link by reading it back through the K8 port. A crash at any point resumes from the row's state and yields one Operation and at most one Request per `intake_seq`. Only an admin re-ingest (FR-34) starts a second. | E2 |
| FR-19 | **Backoff and limits.** HTTP 429: wait `Retry-After` (cap 15 min), record `X-RateLimit-Limit/Reset/Rule` as metrics ([ServiceNow docs](https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/inbound-REST-API-rate-limiting.html)). HTTP 202 on a read is "accepted, not a result" (community-reported queueing, `[UNVERIFIED]`): not parsed, retried next tick. 5xx, timeout and connection errors: exponential backoff 5 s doubling to 15 min with ±20% jitter, state `degraded`; after 5 consecutive failures an alert (FR-41). Recovery resumes from the cursor and clears the state; no ticket is skipped or duplicated by an outage. Calls per run are bounded (≤ 5 per page in total: list, `sc_request`, the two variable tables and `sys_user`, each batched per page); there is no activeDIQ-side per-ticket quota. | ADM-190 |
| FR-20 | **Shape drift and ACL silence.** A response missing a required field, with an unexpected type, an unparseable timestamp or an unknown envelope sets `contract_drift`, stops intake for that connection and alerts; already-created Requests continue. Unknown **extra** fields are ignored. A 403 sets `permission_denied` naming the table. A read that returns zero rows for ≥ 24 h while the test-connection canary record is unreadable raises the same state (ACL silence, C8). | E3 |
| FR-21 | **Refusals have a closed vocabulary.** Precise codes, stored on the ticket and shown only to holders of `itsm.ticket.view`: `unmapped_item`, `mapping_not_published`, `not_ready`, `variable_missing`, `variable_invalid`, `unsupported_variable`, `value_not_allowed`, `user_not_found`, `user_ambiguous`, `out_of_scope`, `tier0_target`, `plan_refused`, `cap_reached`, `unexpected_shape`, `too_large`. The ticket-side work note carries only a **class**: `invalid_request` (`mapping_not_published`, `unmapped_item`, `variable_missing`, `variable_invalid`, `unsupported_variable`, `value_not_allowed`, `unexpected_shape`, `too_large`) or `not_eligible` (`user_not_found`, `user_ambiguous`, `out_of_scope`, `tier0_target`, `plan_refused`: everything that depends on a directory fact, one generic class so a ticket reader cannot probe the directory). A refused ticket is terminal (`refused`), gets one work note naming the class and a fixed sentence (never an echo of ticket values, never the precise code), and appears in the inbox with the precise code. `not_ready` and `cap_reached` are not refusals and not terminal: the ticket is re-evaluated when it changes or on the next run (`cap_reached` writes one fixed deferral note, kind `deferred`). Catalog items with no published mapping are never queried (FR-15), and no note is written to them; `unmapped_item` arises only for a ticket already in intake whose mapping was archived before it was processed. | E3 |
| FR-22 | **From ticket to held operation.** After mapping, the module submits the Action by ID through the runner with Origin `itsm` and the chain of N1 (`Requester` the version's publisher, `Via` the connection principal, `Claimed` per FR-23, `Excluded` per N1), `MaxObjects` 1 unless the mapping declares a count (a plan over it is held as `blast_radius`, matched before `itsm_origin`, A1), and the typed inputs frozen from the ticket. The kernel plans, authorises every target against the publisher intersected with the connection principal's published grant, and holds it (F1 K8 as amended, A1). The gate (F1) returns a Request if a definition matches on Origin `itsm`, Action and scope only, never on the Requester, a claim or `Excluded` (FR-23); otherwise the operation waits for kernel single approval under reason `itsm_origin` (F1 FR-20). It can never be `Allow`ed. **The ticket's own approval field is never an input to any decision.** | TM-TB2-T9 |
| FR-23 | **Requester identity and separation of duties.** The ServiceNow caller is **not** an activeDIQ principal. The ticket's `opened_by` and `requested_for`, captured at intake, are read from `sys_user` (`user_name`, `email`, `employee_number`) and mapped to a directory GUID by the connection's identity key through inventory (exactly one match). Each mapped GUID is recorded in `Chain.Claimed` (A3). A claim that cannot be mapped is stored `requester_unverified` and alerts. The last editor (`sys_updated_by`) is not a claim. **A claim is used for one thing: it joins the excluded set of F1 K3 `CheckDecider`, so that identity cannot review, approve, reject or run the operation, now or if an account is bound to it later.** `Claimed` is not part of `PlanSummary` and is never an input to definition matching or assignee resolution (A3). A claim never grants, never selects or influences an approver or a definition, never counts as an approval, and there is no "manager of the requester" mode for a ticket: manager approval is F1's basis, the recorded manager of each target item (F1 FR-09, 30-day stability); a manager who is a claimed identity uses the stage's fallback assignees. The Request shows the claims as "claimed by ServiceNow, not verified". The ticket's target (for example the user to add) is covered on both paths: by F1 FR-09 on the manager basis, and by K3 `CheckDecider` on every hold reason including kernel single approval, which refuses a decider whose bound `directory_ref` equals the subject or target GUID of any item they decide (A3). | E1, TM-TB2-T9 |
| FR-24 | **The connection cannot approve, decide, step up or sign in.** No console session, API token, password or factor exists for a connection principal; the kernel refuses its approvals as not human (N1); RBAC refuses the grants N1 lists, and an attempt to grant is refused and audited. A Request's stage assignee list refuses a connection principal at publish (F1 FR-07 finding, amendment A5). | E1 |
| FR-25 | **Caps.** Open Requests per connection default 50 (F1 FR-32, 429 problem+json is for API callers; for the poller the ticket is `cap_reached`, retried next run, with one work note on first deferral). Intake per run FR-16 (so 120 tickets drain over several runs and never hold more than 50 open Requests). A ticket larger than 2 MiB of response, with more than 50 variables or a value over 1,024 characters is `too_large`. | E2 |
| FR-26 | **Drift: the ticket changed after intake.** Each run re-reads tickets that have an open Request. A `content_hash` over (catalog item, mapped variable values, `requested_for`) is stored at intake; when it differs while the Request or kernel approval is open and the operation is not `queued`, the module ends it through K5 `source_changed` (A4), marks the ticket `invalidated`, and writes one note: "The request changed after it was submitted. Nothing was run. Open a new request." No new Request is created automatically; an admin may re-ingest (FR-34). Anything outside the hash is ignored: comments, work notes (ours included), assignment group, priority, `sys_updated_by`, and our own write-back's change to `sys_updated_on`. | E1 |
| FR-27 | **Ticket closed or cancelled in ServiceNow** (`active=false` or a configured closed state) while the Request is open and the operation not queued: withdrawn through K5 `source_closed` (A4), ticket `invalidated`, no note unless the ticket is still writable. After `queued` the operation completes as approved and the result is recorded; write-back to a closed ticket is attempted once and its failure is shown, not retried. | E1 |
| FR-28 | **Inputs are frozen at intake.** The typed inputs, the mapping version and the claims are stored on the ticket row and in the plan; Apply never re-reads the ticket. A re-plan (F1 FR-04, K6) reuses the frozen inputs and resolves live directory facts only. | E1 |
| FR-29 | **Write-back is an outbox.** `itsm_writeback` rows per (ticket, sequence, kind) with state `pending → sent \| failed → given_up`, dispatched in order per ticket by an EP-5 job enqueued in the transaction that writes the outbox row, independent of the poll interval, within 60 s of the transition that caused them. Kinds: `received`, `refused`, `deferred`, `approved`, `running`, `completed`, `partial`, `failed`, `rejected`, `expired`, `withdrawn`, `invalidated`. Each is a PATCH of `work_notes` and, per the connection's state map, `state` on the RITM. Delivery is at least once: every note starts `activeDIQ <short request id> · update <n>`, so a duplicate after an unknown outcome is visibly harmless; the state PATCH is idempotent. | E3 |
| FR-30 | **Content rules: codes and counts only.** Notes are rendered by a typed renderer from fixed templates, a ticket-side class (FR-21), a short request id and counts. Ticket values are never echoed. A note never contains a name, a UPN, an email, a group, a DN, an approver, a reject reason, a password, or any distinction between an unknown and an ambiguous user. The `completed` note may include the mapping's completion template, whose closed placeholder set is `{count}` only. Notes go to `work_notes`; `comments` (visible to the requester) only if the connection option is on (default off). Links use the configured canonical console URL (F1 FR-22). | E3 |
| FR-31 | **Write-back failure.** Transient failures retry with backoff 1 m, 5 m, 30 m, 2 h up to 72 h; 401 refreshes once; 403 and 404 are permanent (`given_up` with reason). Execution is never blocked or rolled back by a write-back failure: the Request page shows "ticket not updated: <reason>" with the queued note text and "Retry now" (`itsm.connection.manage`). A `given_up` row alerts. | E3 |
| FR-32 | **Tickets inbox** (`/settings/integrations/servicenow/tickets`): every ticket seen, with number, catalog item, state (`received`, `requested`, `approved`, `running`, `completed`, `partial`, `failed`, `refused`, `rejected`, `expired`, `withdrawn`, `invalidated`, `ignored`), reason code, age, link to the Request or operation, write-back state. Filters, counts, cursor paging (≤ 50 rows, first page ≤ 1 s at 10,000 rows). Empty state "No tickets read yet" with last poll time; error state with retry. | E3 |
| FR-33 | **Per-ticket trace on the Request** (and on the direct-approval page when no Request exists, via N2): ticket number linking to the instance (built from the configured URL only), mapping name and version, claims with "unverified" labels and mapped directory identity or `requester_unverified`, variables as received at intake (the frozen copy, FR-28; escaped, capped, never linkified) beside the resolved typed inputs, the timeline intake → plan → decisions → run → each write-back with sent/failed/retry and the exact note text. Visible to whoever can see the Request (F1 FR-25); raw variable payloads need `itsm.ticket.view`. | E3 |
| FR-34 | **Re-ingest.** `itsm.ticket.reingest` (Action, step-up) re-reads a refused or invalidated ticket and creates a new, linked intake (`intake_seq` + 1, N2), Operation and Request, with a reason, as a compare-and-set on the expected current `intake_seq` and on the current intake being `refused` or `invalidated`; a second concurrent re-ingest is refused `stale_intake`. The re-ingesting principal is recorded in the new operation's `Chain.Excluded`, so `CheckDecider` refuses them; `Chain.Via` holds only the connection principal, and the new intake pins to the mapping version published at re-ingest. It is the only way a ticket yields a second Request, and is audited with the previous and new ids. | E1 |
| FR-35 | Audit events (§8) for every connection and mapping change, state change, intake, refusal, request link, invalidation, re-ingest and write-back outcome, carrying ids, codes, mapping version and plan hash, and never ticket text, variable values, names, emails or secrets. Claimed identities appear only as directory GUIDs through the personal-value side store (ADR-0005 rule 12). | RMP-043 |
| FR-36 | Every §8 API operation is in the OpenAPI module `itsm` with exactly one `x-permission` and a declared rate class (`secret` for create, update and rotate, `bulk` for test, `read` and `write` otherwise), preview twins per ADR-0004 rule 14, and `x-activediq-parity` ADM-191. Permissions: `itsm.view`, `itsm.connection.manage`, `itsm.mapping.manage`, `itsm.ticket.view`, `itsm.ticket.reingest`, added to `rbac/catalog.go` by S0 after F1's K9 lands. No built-in role gets them except `tenant-owner`; the help-desk operator holds none. | ADM-188 |
| FR-37 | **The stand-in** implements the contract of §6b, is our own code (no third-party image or module), lives in `tools/snowstandin` with its fake `internal/modules/itsm/servicenow/snowtest` (the `graphtest` precedent), is excluded from every release artefact (fitness check on packaging manifests), and shows "Local stand-in for ServiceNow, not ServiceNow" on its page, in its responses' `Server` header and in every recording. | E2 |
| FR-38 | **CI and demo use.** Every build runs the contract suite and the end-to-end flow against the stand-in. The demo and the lab run the stand-in as a lab service reachable by the server; its address is allow-listed by the operator `Allow` and `AllowHTTP` settings of the lab profile only. | E2 |
| FR-39 | **Contract run.** The same suite runs with `-live` against a real instance (a free PDI) and records every request/response pair of checks C1..C10 (§6b), of which C1..C8 and C10 are required and C9 is best effort, as redacted golden files plus a signed-off run record (date, ServiceNow release, adapter version, per-check result). Redaction removes tokens, secrets, hostnames, names and emails and is itself tested. **Two modes.** Until a run exists, CI asserts the stand-in against `contract/shapes.json`, hand-written from the community sources, every entry tagged `source: unverified`. When a run is recorded its golden files replace the entries they cover (tagged `recorded`) and CI fails if the stand-in differs from any `recorded` shape (field set, types, envelope, headers). The PDI account is created by the user; **nothing in this spec or its slices assumes when**. Until a run exists the status is `stand_in` (FR-09). | E3 |
| FR-40 | No inbound ITSM route exists in M2d: the server exposes no unauthenticated or token-authenticated endpoint that ServiceNow calls; the route allow-list (`fitness-api` A3/A4) is unchanged by this feature. | TM-TB9-T3 |
| FR-41 | Alerts through `notify` (needs M2a-F5; without mail the console alert and Home banner are the channel, as F1 FR-22): connection state changes to `degraded` after 5 failures, `auth_failed`, `permission_denied`, `contract_drift`; `requester_unverified` claims; write-back `given_up`. Rate-limited to one per connection per state per hour. | ADM-204 |

## 6b. The stand-in contract and the contract run

The stand-in answers exactly what the adapter calls; anything else is a 400 `unsupported_by_standin`, so the adapter cannot drift onto features the stand-in (and therefore CI) never proved. Shapes marked `[UNVERIFIED]` are assumed from community sources until the check in brackets is recorded against a real instance.

| Endpoint | Behaviour | Check |
| --- | --- | --- |
| `POST /oauth_token.do` (`grant_type=client_credentials`) | `access_token`, `token_type`, `expires_in`; `401` with an OAuth error body for a wrong secret; configurable short expiry; client revocable from the control API | C1 |
| `GET /api/now/table/sc_req_item` and `GET /api/now/table/sc_request` (`sys_id IN` list, `requested_for`) | `sysparm_query` (only `=`, `>=`, `IN`, `^`, `ORDERBY`), `sysparm_fields`, `sysparm_limit`, `sysparm_offset`, `sysparm_exclude_reference_link`; `result[]` envelope; `X-Total-Count`; second-granularity `sys_updated_on` in UTC `[UNVERIFIED]`; `ORDERBY sys_updated_on^ORDERBY sys_id` `[UNVERIFIED]` | C3, C10 |
| `GET /api/now/table/sc_item_option_mtom` and `sc_item_option` | the variable read shape; reference variables as `{value}`; choice value and display; boolean encoding | C4 |
| `GET /api/now/table/sys_user`, `sc_cat_item` | fields the adapter requests | C5, C6 |
| `PATCH /api/now/table/sc_req_item/{sys_id}` | `work_notes` appends a journal entry; `state` set; unknown state value rejected | C7 |
| Faults | `401` expired token, `403`, `404`, `429` with `Retry-After` and `X-RateLimit-*` ([docs](https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/inbound-REST-API-rate-limiting.html)), `500/503`, `202` accepted-not-ready, slow responses, ACL silence (empty result) | C2, C8, C9 |
| Control API (not part of the contract, loopback or lab-network only) | create and edit tickets, set the stand-in clock, inject faults, revoke the client, read journals, reset | n/a |

**The contract run (C1..C10)** is one Go test table executed against the stand-in on every build and against the PDI on demand. C1 token and auth style, the Application User step, and the ServiceNow roles the integration user needed (the least-privilege doc depends on it); C2 expired token body; C3 list query, field types, envelope, headers, timestamp layout and zone, and the `sc_request` read of `requested_for` (batched `IN`, against the dot-walk alternative); C4 variables read, including a reference, a choice, a boolean and a multi-row set (refused path); C5 `sys_user` read; C6 catalog read; C7 PATCH note and state, bad state, the `sys_updated_on` and `sys_updated_by` values after our PATCH, and a PATCH on an inactive RITM (FR-27); C8 ACL denial shape (403 or empty); C9 rate-limit headers if a rule can be created (best effort, otherwise recorded as not proven); C10 timestamp granularity and ordering ties. Fidelity is proven by the recording, not by assertion. Before any recording exists the stand-in answers `contract/shapes.json` (every entry `source: unverified`); after AC-40 the recorded golden files replace those entries and CI fails when the stand-in differs from a `recorded` shape.

A PDI hibernates when idle and is reclaimed after 10 days without developer activity ([ServiceNow blog](https://www.servicenow.com/community/developer-blog/hibernation-and-developer-instances/ba-p/2289190); a newer rule change is `[UNVERIFIED]`), and its developer terms forbid production use: it is a one-time check, run the day the account exists, and nothing else depends on it staying alive.

## 7. Platform matrix

Server-side module and one outbound HTTPS client; no DC-side component, so the Windows Server version is irrelevant. The lab proves AD (Samba and dc1); Entra rows prove in M2c.

| FR | AD on-prem (WS 2016–2025) | Entra cloud-only | Hybrid | Exchange | Web console | REST API | PowerShell | End-user portal | Logon agents |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 01–09, 15–21, 25, 35, 40, 41 (connection, poll, intake) | ✓ | ✓ (directory-independent) | ✓ | n/a | ✓ | ✓ | ◐ list/show only, M3 module | n/a | n/a |
| 10–14 mapping | ✓ AD Actions | ✗ no Entra Action in the allow-list until M2c → proof arrives with M2c | ✓ AD side only | n/a | ✓ | ✓ | ◐ list/show | n/a | n/a |
| 22–24, 26–28 (hold, identity, drift) | ✓ | ✓ `[UNVERIFIED]` until M2c Actions | ✓ (Action's source of authority) | n/a | ✓ | ✓ | ◐ | n/a | n/a |
| 23 claimed-identity mapping | ✓ inventory `mail`, `userPrincipalName`, `employeeID` | ◐ Graph users after M2c; unmapped → `requester_unverified` | ✓ AD authority | n/a | ✓ | ✓ | n/a | n/a | n/a |
| 29–34 write-back, inbox, trace, re-ingest | ✓ | ✓ | ✓ | n/a | ✓ | ✓ | ◐ | n/a | n/a |
| 36, 37–39 API, stand-in, contract run | ✓ | ✓ | ✓ | n/a | n/a | ✓ | n/a | n/a | n/a |

**ServiceNow side.**

| Target | Status |
| --- | --- |
| Local stand-in (CI, demo) | ✓ every build |
| Free PDI, current release | ◐ one recorded run, user-created account, timing not assumed; release recorded in the run |
| Customer cloud instance | ◐ same adapter; contract status `verified` only for releases a run recorded; others work and show `stand_in` |
| Instance not reachable from the activeDIQ server (IP allow-lists, private network) | ✗ no MID Server in v1; the egress address must be allowed on the ServiceNow side, or the instance is out of reach → Q2 (follow-up, not M2d) |

Deployment profile: self-hosted assumed; SaaS-ready means the connection, cursor and outbox are tenant-scoped rows with RLS (fitness-tenancy T5) and the egress policy (operator `Allow` ranges, `AllowHTTP`) is installation configuration while the allowed host is the connection's own saved host, so no profile-specific code exists.

## 8. Data and API impact

- **Directory:** reads only through inventory (identity lookups, FR-11/23); writes only through the allow-listed Actions.
- **ServiceNow tables read:** `sc_req_item`, `sc_request`, `sc_item_option_mtom`, `sc_item_option`, `sys_user`, `sc_cat_item`. **Written:** `sc_req_item` `work_notes` and `state` only. Least-privilege ServiceNow role names are documented after C-run `[UNVERIFIED]`.
- **New or changed entities:** DM-85 ItsmConnection gains `poll_interval`, `lookback`, `pickup_states`, `identity_key`, `state_map`, `options`, `contract_status`; new `ItsmMapping` (versioned, config), `itsm_poll_state`, `itsm_tickets` (intake, system), `itsm_writeback` (outbox, system); `Chain.Claimed` (F1 amendment A3), Operation `external_ref` (N2), principal kind `connection` (N1). DM-85.I1 stands. Domain-model amendment lands with S0 (like F1 K10). Retention follows audit retention (X10).
- **Events:** `itsm.connection.created|updated|enabled|disabled|secret_rotated|secret_revoked|archived|tested`, `itsm.connection.degraded|recovered|auth_failed|permission_denied|contract_drift`, `itsm.mapping.created|published|archived`, `itsm.ticket.received|refused|requested|invalidated|reingested|deferred`, `itsm.writeback.sent|failed|given_up`, plus F1's `workflow.*` and kernel `operation.*`. All carry connection id, ticket number, mapping id and version, request and operation ids, plan hash where one exists, and a reason code; none carries ticket text, variable values, names, emails or secrets.
- **API operations (names only; OpenAPI module `itsm`):** `listItsmConnections`, `getItsmConnection`, `createItsmConnection`, `updateItsmConnection`, `testItsmConnection`, `rotateItsmConnectionSecret`, `enableItsmConnection`, `disableItsmConnection`, `revokeItsmConnectionSecret`, `archiveItsmConnection`, `getItsmConnectionHealth`, `listItsmCatalogItems`, `listItsmMappings`, `getItsmMapping`, `createItsmMappingDraft`, `updateItsmMappingDraft`, `previewItsmMapping`, `publishItsmMapping`, `archiveItsmMapping`, `listItsmTickets`, `getItsmTicket`, `retryItsmWriteback`, `reingestItsmTicket`. No inbound ServiceNow endpoint. Contract first (`api-engineer`).
- **Scale:** 10,000 tickets per tenant in the inbox, 50 tickets per page, 5 connections per tenant, 50 variables per ticket.

## 9. Security considerations

- **Privileges.** No new directory right. The connection principal holds, per published mapping, one Action permission over one scope, granted at publish by someone who holds it (FR-13), and nothing else (N1). ServiceNow side: a dedicated service user with read on six tables and write on two fields of one.
- **Tier-0 and kernel.** Tier-0 refusal and every kernel hold run first; the ITSM hold (F1 K8, A1) applies, and `max_objects` applies through the kernel blast-radius rule (A1); a step-up Action started by the connection is held for an approval that carries step-up.
- **Safe primitives.** Ticket text reaches only exact-match parameterised inventory queries and typed GUIDs (FR-11). New primitive: an **encoded-query builder** for `sysparm_query` (values limited to 32-hex sys_ids, integers and `YYYY-MM-DD HH:MM:SS` timestamps, field names from a closed list, `^` and all metacharacters refused), with a fuzz test and an FF-SP rule that no `sysparm_query` is built by string formatting. Notes use the typed renderer. No ticket text reaches a DN, filter, SQL fragment, log line or audit event.
- **Abuse cases.** (1) ServiceNow-approved ticket treated as approved: ignored (AC-09). (2) Forged `opened_by` naming a victim or an approver: claims only remove deciders; an unmappable claim alerts (AC-11, 12). (3) Ticket asks for Domain Admins: group is fixed or choice-mapped by an admin, Tier-0 refused (AC-14). (4) Hostile variables (filter, DN, bidi, 1 MiB): refused or typed-away (AC-15). (5) Compromised or malicious ServiceNow administrator forges any ticket: reaches only the mapped, scoped, always-held path and the approver sees the plan; **residual TM-X12**, a believable ticket for a mapped action still reaches an approver. (6) SSRF, redirect or secret exfiltration through the instance URL: exact-host allow-list, no redirects, and a URL change clears the secret (FR-02, AC-01, 02). (7) Stolen client secret: reads catalog tickets and can post work notes, cannot create an operation, cannot approve; rotate (FR-06). (8) Replay and flood: unique intake key, per-run and per-connection caps (FR-16, 25). (9) Ticket edited between approval and run: inputs frozen (FR-28), drift withdrawal (FR-26). (10) Approval by the ticket requester's own account: refused by F1 K3 with `Chain.Claimed` (A3) even if the account is bound after the ticket was read. (11) A ServiceNow user edits `requested_for` to steer which manager approves or which definition matches: impossible, a claim selects no approver and no definition (FR-23, AC-35, AC-57). (12) Credential in a note or log: renderer closed set, redaction, TM-F-SECRETOUT. (13) A ServiceNow agent edits the target of a fresh ticket to themselves, then approves it with `operation.approve`: refused on both paths (A3, AC-11). **Residuals.** Ticket-side accepted vs `not_eligible` reveals whether an identity-key value is an in-scope, non-Tier-0 user; accepted because the same facts are readable by any domain user over LDAP. A requester whose claim is `requester_unverified` is not excluded; alert only.
- **Threat model.** S0 adds TM-TB9 rows (amendments, not edited here): T11 forged ticket identity (proofs AC-11, 12), T12 ticket-variable injection (AC-14, 15), T13 SSRF, redirect and secret exfiltration through the instance URL (AC-01, 02), T14 drift between approval and run (AC-26, 28), T15 write-back as a data leak (AC-25), T16 poll flood and cursor replay (AC-18, 19); proof `connection_cannot_approve` under TM-TB2-T9. S0 also corrects TM-TB9-T3's wording "Inbound ITSM authenticated by API token or signature", which this spec makes false (no inbound route, FR-40). `security-architect` reviews N1, N2, F1 amendments A1 and A3, the encoded-query builder and FR-23 before S3.
- **Tag** build tickets `security-sensitive`. **Audit:** §8.

## 10. Acceptance criteria

The ACs are in Appendix A. Setup rules: accounts that act as approver, manager or admin are directory-admitted (ADR-0005 rule 8); the ServiceNow side is the stand-in unless an AC says PDI; `ad.user.create` ACs need M2b-F4; mail ACs need M2a-F5. **AC-40 needs the user-created PDI and is the only AC that does**; every other AC passes with no PDI (the stand-in is checked against `contract/shapes.json` until a recording exists, FR-39), and its absence leaves FR-09 at `stand_in`. ACs 34 to 36 are tests of the kernel and F1 amendments A1, A3, A4, run in S0, as is AC-59 (N3).

## 11. Out of scope

- **Incident intake** (free text; structured-field incidents): later, after the mapping model is proven on catalog items (D1). **Change requests, `sc_task`, approvals read from ServiceNow, SLA sync:** later.
- **Inbound webhook or Scripted REST push from ServiceNow, MID Server relay:** later, if a customer cannot be reached by polling (Q2).
- **ServiceNow Store app, update sets, ServiceNow-side forms:** Q1. M2d documents the catalog item the customer builds.
- **Reset password, delete user, folder permissions, Entra Actions, bulk tickets (several users in one ticket):** later (§3, FR-12). One ticket is one Action on one subject set the Action defines; a multi-row variable set is refused.
- **ServiceDesk Plus (ADM-192), SIEM (ADM-198), mobile or email approval, Basic auth, writing to `comments` by default, approver names in tickets.**
- **Requests created by ServiceNow users approving in ServiceNow:** never (TM-TB2-T9).

## 12. Slices

Slice names for the planner; **F1 S0..S2** are in [e2-8](e2-8-approval-workflows.md) §12.

| Slice | Content | FR / AC | Blocked on |
| --- | --- | --- | --- |
| S0 | Platform items N1..N4 (connection principal, `external_ref`, bookkeeping tables, self-rescheduling poll job), rbac catalog entries, DM-85 amendment, encoded-query builder, ADR amendment and security review. F1 amendments A1..A6 are verified here once F1 S0 applies them | N1..N4; AC-34, 35, 36, 59; contract tests `connection_cannot_approve`, `external_ref_idempotent` (with the re-ingest case), `poll_job_single_loop`, `poll_job_cross_tenant_refused`, `itsm_grant_orphaned_blocks`, and F1's `itsm_request_manager_can_approve`, `itsm_no_definition_needs_operation_approve`, `gate_allow_for_itsm_refused`, `itsm_replan_keeps_gate_reason`, `itsm_blast_radius_kernel_floor`, `claimed_decider_refused`, `claimed_tied_decider_refused`, `itsm_self_target_refused_kernel_path`, `gate_cannot_read_claimed`, `source_changed_reason`, `source_changed_foreign_op_refused` | F1 S0 (K1..K10 as amended); none else; blocks S3..S5 |
| S1 | The stand-in, its fake, the contract suite C1..C10 (stand-in mode, `contract/shapes.json`) and the redaction and shape-match checks | FR-37..39 (stand-in half); AC-37, 38, 39 | none (parallel to S0) |
| S2 | Connection: sealed credential, egress with the egress options (N5: no redirect, pinned host), OAuth, test, rotate, revoke, health, contract status, Actions and API (connection operations), connection page | FR-01..09, 36, 41; N5; AC-01, 02, 04, 05, 08, 31 (operations present at S2; re-run at S3 and S4), 48, 58, 61 | S1, M2a (connections, egress), M2a-F5 for alerts (console alert works without) |
| S3 | Mapping and read path: mapping editor, publish, sample preview, poll loop, cursor, intake, refusals, the outbox core (kinds `received`, `refused`, `deferred`) and content rules, tickets inbox, hold and Request link, connection principal cannot decide | FR-10..22, 24, 25, 29 (core), 30, 32; AC-03, 07, 09, 10, 14..23, 30, 33, 49..54, 56, 60 | S0, S2, F1 S1 (Request core), M2b-F1 (production write adapters), M2b-F2 (accounts and roles) |
| S4 | Identity, drift, the rest of the outbox (kinds `approved` to `invalidated`), failure handling, trace panel, re-ingest, audit, demo path | FR-23, 26..28, 29 (remaining kinds), 30 (rejection notes), 31, 33, 34, 35; AC-06, 11..13, 24..29, 32, 41..46, 55, 57 | S3, F1 S2 (manager preset), M2b-F5 (approve panel for the no-Request case) |
| S5 | `ad.user.create` and `ad.user.update` mappings; the shared creation profile | FR-12 (last sentence); AC-47 | S4, M2b-F4 first create slice, lifecycle S4 creation profile |
| S6 | Recorded PDI contract run, status `verified`, docs of the ServiceNow-side setup | FR-09, 39; AC-40 | S1, S2; the user's PDI account (no date assumed) |

**S0 + S1 + S2 + S3 + S4 meet the demo clause "a ServiceNow ticket executing a change" against the stand-in; S6 adds the real-instance proof and does not gate it.**

## 13. Open questions

| # | Question | Owner | Blocks | Decision |
| --- | --- | --- | --- | --- |
| Q1 | A ServiceNow-side app (Store listing, certification, partner programme)? | product-manager | nothing in M2d | Parked: not asked, no customer; revisit at v1 packaging |
| Q2 | When do ADM-192 (ServiceDesk Plus), the incident path and a push/MID-style option for unreachable instances land? The engine is built for it (FR-15 port) but no checkpoint is set. | project-manager, with the M2 plan owner | nothing in M2d | Open, scheduling |
| Q3 | Concurrence on N1..N5, the F1 amendments A1..A6 and the amendment form (same amendment as F1 or a second) | solution-architect, security-architect, orchestrator | S0 | Decided: same path as F1 Q2 |
| Q4 | ServiceNow field names, variable read shape, auth style and ACL-denial behaviour are `[UNVERIFIED]` until the recorded run | market-analyst / the contract run | S6 only; the adapter fails closed on mismatch (FR-20) | Settled by AC-40 |

## 14. Decisions

Product-manager: **D1 catalog request items, not incidents, in M2d.** A RITM carries typed variables defined by a form, which is what lets a ticket fill typed action inputs; an incident is free text and would need the action inferred, which is unsafe and what ADMP's operator step exists to compensate for. Incidents come later through the same mapping model. **D2 poll only**, as decided; no inbound route. **D3 OAuth client credentials only**, no Basic auth (a user password has a wider blast radius). **D4 inputs frozen at intake**; a changed ticket is withdrawn, never silently re-planned. **D5 re-ingest is the only second Request**. **D6 one ticket = one Action**; no multi-row tickets. **D7 notes carry codes and counts only**: no names, UPN, email, groups, reject reasons or values, and no option to add them; ticket-side refusals are one of two classes so the directory cannot be probed. **D8 work notes, not comments**, by default. **D9 write-back is at least once and visibly numbered**, not exactly once, because ServiceNow offers no idempotency key for a PATCH `[UNVERIFIED]`. **D10 allow-list is code, not configuration.** **D11 the stand-in is held to `contract/shapes.json` (every entry `source: unverified`) until a PDI run is recorded, then to the recorded shapes, and CI fails on a mismatch**, so a fake can only prove what a source showed and never claims more. **D12 contract status is a stored fact** shown wherever the connection is named. **D13 the secret is sealed like DM-85 requires; rotation is test-then-swap.** **D14 `ad.user.resetPassword` is excluded** until a delivery design exists. **D15 a claimed identity is evidence against a decider, never for one and never a way to choose one.** **D16 ITSM chains are held by a kernel rule (`itsm_origin`), not by gate configuration; a matching definition turns the hold into a Request.**

## Changelog

- 2026-12-09 · created for M2d-F4 (draft)
- 2026-12-09: N1, FR-13, FR-22, FR-34, AC-46, AC-49 per chain ruling plans/M2d-F4-chain-ruling.md
- Revision 1, 2026-12-09: review 1 + orchestrator calls (plans/M2d-F4-spec-review-1.md)
- Revision 2, 2026-12-09: revision 2 after security check (plans/M2d-F4-spec-check.md): H1-H2, M1-M11, L1-L11, A1-A6 exact texts, B2/M1/M8 closed; `[UNVERIFIED]` removed from the OAuth Application User step
- 2026-12-09 · M2d-W1A-DOCS: ADR-0005 block I1 to I5 written (§ Amendment 2026-12-09 (M2d-F4), Proposed); DM-85 and Operation `external_ref` amended; TM-TB9-T11 to T16, T3 corrected, TM-F-EGRESS cases added. The `external_ref`-to-`external_ticket` clause stays struck from A1 and from e2-8 K8.

## Appendix A. Acceptance criteria

```
AC-01 (FR-01,02,03) Given an admin with itsm.connection.manage and step-up
When they create a connection with a client secret Then the secret is accepted once; GET returns no secret field; the stored column is a keys.Seal blob; audit, logs and the response contain no secret or prefix of it. When the instance URL or client ID is later changed Then the stored secret is cleared and the update is refused without step-up and the secret entered again; a change of the identity key also needs step-up. A row whose instance host or client ID was edited outside the Action does not open the secret (auth_failed, nothing sent)
Evidence: tests itsm_secret_write_only, itsm_secret_sealed_aad, itsm_secret_aad_host_bound, itsm_url_change_clears_secret, itsm_identity_key_change_step_up; grep of captured logs

AC-02 (FR-02, N5) Given instance URLs http://x, https://u:p@x, https://x/path, https://x:8443, https://169.254.169.254, and a saved host whose server answers with a redirect to another host
When each is saved or tested Then each is refused with a named reason; the client calls only the exact saved host and follows no redirect; the operator Allow range is required for loopback; a release-profile build never constructs the itsm client with AllowHTTP
Evidence: tests itsm_url_refusals, itsm_redirect_refused, itsm_only_saved_host, itsm_no_allowhttp_in_release (packaging fitness); TM-F-EGRESS cases redirect_refused, pinned_host_refuses_other

AC-03 (FR-04) Given a token that expires and a Table call that answers 401
When the poller runs Then it refreshes once and retries once; a second 401 sets auth_failed, stops polling and raises one alert
Evidence: test itsm_token_expiry_refresh_once (stand-in)

AC-04 (FR-05) Given a saved connection When Test connection runs
Then each check is reported separately; with the read ACL removed (403, and separately an empty result for a known canary record) the test fails naming the table
Evidence: tests itsm_test_connection_checks, itsm_acl_silence_detected

AC-05 (FR-06) Given a rotation with a wrong new secret, then a right one
When each is applied Then the first leaves the old secret working and reports the token failure; the second replaces it, drops the cached token and the next poll uses it; the audit event carries no secret
Evidence: test itsm_rotate_test_then_swap

AC-06 (FR-07) Given revoke, disable and archive
When used Then revoke erases sealed_credentials and disables; disable stops polling but an open Request can still be decided; archive is refused with an open Request or unfinished write-back
Evidence: tests itsm_revoke_erases, itsm_disable_open_request, itsm_archive_refused

AC-07 (FR-08) Given the stand-in down for 6 runs and then up
When time passes Then the state is degraded with one alert after the 5th failure, no ticket is skipped or duplicated after recovery, and state returns to ok with one event
Evidence: test itsm_outage_recovery_no_loss

AC-08 (FR-09) Given a build with no recorded PDI run, and one with a recorded run for the current adapter version
When the connection page, API and docs are read Then the first says "Stand-in contract only", the second (a test fixture run record, and the screenshot is taken from it) "Verified against ServiceNow <release> on <date>"; bumping the adapter version resets it
Evidence: tests itsm_contract_status_label, itsm_contract_status_resets; screenshot

AC-09 (FR-22, E1) Given a RITM whose approval field is approved and a published mapping, once with a matching workflow definition and once with none
When it is read Then with a definition it becomes a Request (reason gate) that the manager of the target can approve without operation.approve; with none it is held under reason itsm_origin and needs operation.approve over every item; in both cases nothing is written to the directory until a human approves in activeDIQ, and the ticket's approval field changes nothing
Evidence: tests itsm_sn_approval_ignored, itsm_request_manager_can_approve, itsm_no_definition_needs_operation_approve, itsm_origin_always_held (F1 AC-27 runs against the S1 stand-in)

AC-10 (FR-24, E1) Given the connection principal, an API token owned by it, and a stage assigning it
When each tries to approve, sign in, hold operation.approve, or be an assignee Then every attempt is refused (not human, no credential, grant refused, publish finding), audited, and the operation stays awaiting approval
Evidence: tests connection_cannot_approve, itsm_no_session_no_token, itsm_grant_refused

AC-11 (FR-23, E1) Given a ticket opened by user A (directory-bound account X) requesting for user B, targeting user C
When X, B's account or C's account tries to approve Then each is refused (claims, and the K3 self-target rule); C's manager, who is none of them, can approve; an account bound to A's GUID after the ticket was read is also refused. Run once with a matching definition and once without (kernel single approval): C, holding operation.approve, is refused in both
Evidence: tests claimed_decider_refused, claimed_bound_later_refused, itsm_self_target_refused_kernel_path

AC-12 (FR-23) Given tickets whose opened_by maps to no directory user, two directory users, and an unreadable sys_user
When intake runs Then each stores requester_unverified (or, where the unresolved user is the Action's target, refuses `not_eligible`), alerts, and the Request shows "claimed by ServiceNow, not verified"; no claim selects or grants an approver
Evidence: tests itsm_claim_unmapped, itsm_claim_ambiguous

AC-13 (FR-23,24) Given a ticket claiming the tenant-owner as requester
When the tenant-owner is the only holder of operation.approve Then the operation cannot be approved by them and is flagged no_eligible_approver (on the Request when a definition matched, F1 AC-34; in the direct-approval panel when none did); another holder can
Evidence: test itsm_claim_tenant_owner

AC-14 (FR-11,13) Given a mapping whose group slot is fixed and a ticket that supplies a different group name, a DN, and "Domain Admins"
When intake runs Then the group is always the mapped GUID; the ticket values reach no directory call; a mapping aimed at a Tier-0 group is refused at publish; a choice value not in the map is value_not_allowed
Evidence: tests itsm_slot_fixed_wins, itsm_publish_tier0_refused, itsm_choice_map_unmapped

AC-15 (FR-11) Given a hostile variable corpus (*)(uid=*, ")(objectClass=*, DN with escaped commas, NUL, bidi override, 1 MiB, SQL quote, ^ and ORDERBY)
When used as a user identifier or text Then each is refused variable_invalid or finds no user, 0 reach LDAP or SQL as syntax, and the encoded-query builder refuses every metacharacter
Evidence: fuzz and corpus tests itsm_hostile_variables, itsm_encoded_query_fuzz; FF-SP rule

AC-16 (FR-21,29) Given tickets with a missing required variable, an unknown target user, an out-of-scope target and a plan refusal
When processed Then each is refused once with a work note naming the ticket-side class (invalid_request or not_eligible) and a fixed sentence containing no ticket value, and appears in the inbox with the precise code
Evidence: table test itsm_refusal_codes; stand-in journal

AC-17 (FR-13) Given a mapping publish by an admin who lacks the Action's permission over the scope, then by one who holds it
When published Then the first is refused naming the finding; the second publishes with step-up and a before → after audit; archiving removes the connection principal's grant; an item the publisher no longer covers is blocked grant_orphaned at Plan and Apply and the mapping is flagged
Evidence: tests itsm_publish_authority, itsm_archive_removes_grant, itsm_grant_orphaned_blocks

AC-18 (FR-17,18) Given 250 tickets updated within one second, a page size of 100, a restart mid-run, and the same ticket read twice
When the poller runs over the runs needed, with a test approver deciding each Request, Then every ticket is taken exactly once, the cursor never skips or loops, one Operation and at most one Request exist per ticket, and nothing duplicates after the restart
Evidence: tests itsm_poll_ties_larger_than_page, itsm_poll_idempotent_restart

AC-19 (FR-18, N2) Given the server down for 30 hours between submit and intake bookkeeping, and a refused ticket that an admin then re-ingests
When it restarts Then the ticket resubmits to the same Operation (not a new one) through external_ref, with one Request; the re-ingest has intake_seq 2 and creates a new Operation and a new Request, while a repeat at intake_seq 1 still returns the first
Evidence: tests external_ref_idempotent_after_24h, external_ref_reingest_new_seq

AC-20 (FR-16, N4) Given two server instances and a restart
When running Then exactly one poll loop exists per connection, a missing loop is recreated by the sweeper, and the interval is within ±10% jitter of the setting; a job payload naming another tenant's owner is refused
Evidence: tests poll_job_single_loop, poll_job_cross_tenant_refused

AC-21 (FR-16,19, E2) Given 120 tickets waiting on the stand-in and a test approver that decides each Request as it appears
When the poller runs Then the tickets are taken over at least 3 runs of at most 50 each, never more than 50 Requests are open, no ticket is skipped, activeDIQ issues 0 quota refusals, and calls per run stay within the bound of FR-19
Evidence: test itsm_120_tickets_drain_no_quota; per-run call-count assertion

AC-22 (FR-19) Given the stand-in answers 429 with Retry-After, 503, a timeout and 202-accepted
When polling Then Retry-After is honoured (capped at 15 min), the others back off 5 s doubling with jitter, 202 is not parsed as data, and the state and alert follow FR-08
Evidence: tests itsm_429_retry_after, itsm_backoff, itsm_202_not_data

AC-23 (FR-20) Given a response missing a required field, one with a new extra field, and an unparseable sys_updated_on
When read Then the first and third set contract_drift, stop intake and alert while open Requests continue; the extra field is ignored. A row with sys_updated_on 2099 is contract_drift, the cursor stays at most server time + 5 min and later tickets are not skipped
Evidence: tests itsm_contract_drift, itsm_extra_fields_ignored, itsm_future_timestamp_no_skip

AC-24 (FR-29,30) Given the ticket flow of AC-09 completing
When it ends, with the poll interval set to 1 h, Then notes arrive in order received, approved, running, completed within 60 s of each transition, each starting activeDIQ <id> · update <n>, containing no approver name, reject reason, password, DN, UPN or email; the state map is applied
Evidence: test itsm_writeback_order_and_content; stand-in journal

AC-25 (FR-30) Given a rejection with a reason and a completion template with a bad placeholder
When written back Then the rejection note is the fixed text only (no reason, no name); a template placeholder other than {count} is refused at publish
Evidence: tests itsm_note_fixed_text, itsm_template_placeholders

AC-26 (FR-26) Given a ticket whose mapped variable, catalog item or requested-for changes after intake while the Request is open, and another where only the priority, a comment and the assignment group change
When the next run reads them Then the first Request is withdrawn (source_changed), the ticket invalidated with one note, nothing runs and no new Request exists; the second is ignored
Evidence: tests itsm_drift_withdraws, itsm_unmapped_field_change_ignored

AC-27 (FR-27) Given a ticket closed in ServiceNow before approval and another after the operation is queued
When read Then the first is withdrawn (source_closed); the second completes as approved and records the result
Evidence: tests itsm_closed_before_queue, itsm_closed_after_queue

AC-28 (FR-28) Given an approved plan whose ticket variables are edited before Apply
When the operation runs Then it applies the frozen inputs and plan_hash, never the edited values
Evidence: test itsm_inputs_frozen

AC-29 (FR-31) Given ServiceNow down, token revoked, and a 404 for the ticket while write-backs are queued
When retried Then the operation still completes, the Request page shows "ticket not updated: <reason>", transient failures back off 1 m to 2 h, 404 is given_up with an alert, and Retry now works
Evidence: tests itsm_writeback_failure_modes, itsm_retry_now

AC-30 (FR-25) Given 50 open Requests from the connection and 3 more tickets
When read Then the 3 are cap_reached with one fixed deferral note each, are not lost, and are taken as capacity frees; an oversized ticket (51 variables, a 1,025-character value, a 3 MiB response) is too_large
Evidence: tests itsm_cap_deferral, itsm_too_large

AC-31 (FR-36) Given the OpenAPI module itsm with the operations present at the slice (re-run at S3 and S4)
When fitness-api runs Then every operation has exactly one x-permission and a rate class, no operation is anonymous, secret input is class secret, parity ADM-191 is declared, and no ServiceNow-facing route exists
Evidence: make fitness-api; route allow-list unchanged (also FR-40)

AC-32 (FR-36) Given a help-desk operator, an auditor on a custom role holding itsm.ticket.view, and a tenant-owner
When they open the connection page and the trace Then the operator sees none; the auditor sees traces and no secret fields; only itsm.connection.manage sees the secret controls
Evidence: test itsm_permission_matrix; screenshots

AC-33 (FR-32) Given 10,000 ticket rows
When an admin pages the inbox Then the first page returns in ≤ 1 s with ≤ 50 rows, the cursor reaches the last row, empty shows "No tickets read yet" with the last poll time, a 500 shows an error with retry
Evidence: load test itsm_tickets_10k; Playwright empty/error

AC-34 (N1, A1) Given Origin itsm set by the module and a request body that tries to set another origin or omit the hold
When submitted Then the origin is the module's, the operation is held, and a chain containing a connection principal is held even if the origin were wrong, and a gate that answers Allow for it is refused; a re-plan of an itsm_origin operation keeps reason gate only when a definition matched (a Request exists), and the operation.held event carries kernel_class=itsm_origin; a plan over MaxObjects is held as blast_radius
Evidence: kernel tests itsm_origin_not_from_body, connection_chain_always_held, gate_allow_for_itsm_refused, itsm_replan_keeps_gate_reason, itsm_blast_radius_kernel_floor

AC-35 (A3) Given a Chain.Claimed GUID and an approver bound to it before or after
When CheckDecider runs at decision time Then the approver is refused in both cases, for review, approval, reject and run, as is an account tied to a claimed GUID by the sock-puppet rule in either direction; no claim appears in PlanSummary, definition matching or assignee resolution (fitness gate_cannot_read_claimed)
Evidence: kernel tests claimed_decider_refused, claimed_bound_later_refused, claimed_tied_decider_refused, gate_cannot_read_claimed (F1 S0)

AC-36 (N2, A4) Given a submit repeated with the same external_ref and a K5 call with reason source_changed on a queued operation
When run Then the same Operation returns; source_changed is refused once queued and valid before, audited as the system principal with source_connection and ticket number; a source_changed call for an operation whose Origin is not itsm, or whose external_ref belongs to another connection, is refused
Evidence: kernel tests external_ref_unique, source_changed_reason, source_changed_foreign_op_refused

AC-37 (FR-37) Given the repository, the lab compose file and release manifests
When checked Then the stand-in is in-repo code, go.mod and go.sum gain no module, the licence register needs no new row (the x/oauth2 row's purpose note is amended), and no release artefact contains the stand-in
Evidence: make licence-check; packaging fitness case itsm_standin_not_shipped

AC-38 (FR-37,40) Given the stand-in page, its Server header and the demo recording
When read Then each says "Local stand-in for ServiceNow, not ServiceNow"; the server under test exposes no inbound ITSM route
Evidence: screenshot; test itsm_no_inbound_route

AC-39 (FR-39) Given the stand-in in each of its two modes: before any recorded run (shapes.json, every entry tagged unverified) and with a recorded run
When CI runs standin_matches_shapes Then field sets, types, envelope and headers match for C1..C10; removing a field from the stand-in or from shapes.json fails the build; in the recorded mode any shape tagged recorded that differs fails the build; the redaction test finds no token, secret, hostname, name or email in a recording
Evidence: tests standin_matches_shapes, standin_matches_recording (recorded mode), recording_redaction_clean

AC-40 (FR-09,39; needs the user-created PDI) Given a real PDI with a catalog item and the client credentials set up as documented
When the suite runs with -live Then C1..C10 are recorded with the ServiceNow release; failures are listed per check; with all required checks (C1..C8 and C10; C9 is best effort) passing the connection becomes verified for that adapter version
Evidence: the recorded run file and golden files; screenshot of the connection page

AC-41 (FR-38) Given the stand-in as a lab service
When the demo path runs Then tickets raised on the stand-in page appear in the inbox within 90 s (one poll interval at the 60 s default, plus jitter and dispatch) and every write-back shows in the stand-in's journal
Evidence: Playwright run itsm_standin_flow

AC-42 (FR-33) Given a ticket-driven Request with a definition, and another without
When the Request page and the direct-approval page open Then both show the ServiceNow panel (number linking to the configured instance URL, mapping version, claims labelled unverified, frozen variables escaped beside resolved inputs, timeline with each write-back and its text); a non-party gets 404
Evidence: tests itsm_trace_panel, itsm_trace_no_request; screenshots

AC-43 (FR-34) Given a refused and an invalidated ticket
When an admin with itsm.ticket.reingest re-ingests each Then one new linked intake (intake_seq + 1), Operation and Request appear per click with a reason and step-up, audited with both ids; two concurrent clicks yield one, the second refused stale_intake; the re-ingesting admin, added to Chain.Via, cannot approve the new Request; a user without the permission is refused
Evidence: tests itsm_reingest_once, itsm_reingest_concurrent_once, itsm_reingester_cannot_approve, itsm_reingest_denied

AC-44 (FR-35) Given AC-09 completed
When audit is read Then every §8 event appears with ids, mapping version, plan hash and reason code and none carries ticket text, variable values, names, emails or secrets; claimed identities appear as GUIDs only
Evidence: audit query; test itsm_audit_no_personal_values

AC-45 (FR-41) Given mail configured and not configured
When a connection goes degraded or auth_failed Then one alert per state per hour reaches the owner channel by mail, or by console and Home banner when mail is absent
Evidence: tests itsm_alerts_mail, itsm_alerts_without_mail

AC-46 (demo, FR-22..24, 29) Given the Samba lab, the "Manager approves" preset published for an ITSM chain (A2: itsm_origin is not a kernel reason for the publish guard), the directory-admitted manager of the target user (no operation.approve), and the stand-in
When that user raises "Add me to Finance-Share" and the manager approves Then membership is read back from the DC, the ticket shows Completed, a non-assignee gets 404, and the Request shows the change as requested via the ServiceNow connection under the authority of the mapping's publisher (who cannot approve it), with the claimed requester labelled "claimed by ServiceNow, not verified"
Evidence: lab Playwright run itsm_demo_manager_approves; DC read-back

AC-47 (FR-12; needs M2b-F4 and lifecycle S4) Given a create-user mapping with a shared creation profile
When a ticket requests an account Then the account is created disabled with a generated password the plan, audit, log and note never contain, the note reports the count only (no UPN, name or password placeholder exists)
Evidence: test itsm_create_user_no_secret; stand-in journal

AC-48 (FR-05) Given Test connection run without a ticket number, then with a ticket number and confirmation
When each runs Then the first sends no PATCH to the stand-in; the second posts exactly one work note; every other check is read-only
Evidence: test itsm_test_probe_opt_in; stand-in journal

AC-49 (FR-10) Given a published mapping, an attempted edit, a second publish for the same catalog item, and a ticket read under version 1 after version 2 is published
When each is tried Then the edit creates a draft of version 2 and leaves version 1 unchanged; the second publish for the (connection, item) pair is refused; the ticket stays pinned to version 1 and its Request runs version 1. A ticket is pinned at the intake that submits or refuses it; a `not_ready` deferral does not pin.
Evidence: tests itsm_mapping_immutable, itsm_one_published_per_item, itsm_ticket_pins_version

AC-50 (FR-12) Given mappings that name ad.user.resetPassword, a delete, a move or rename, a Tier-0 target and an Entra Action
When each is published Then each is refused with the allow-list finding; the allow-list equals the static list in code, so adding an entry without a code change fails the test
Evidence: test itsm_allowlist_closed

AC-51 (FR-14) Given a mapping draft and a ticket number, with a valid ticket and with a refusing one
When previewItsmMapping runs Then the plan or the refusal code is returned and the directory, the intake tables, the outbox and the stand-in journal show 0 writes; a ticket whose cat_item is not the draft's catalog item is refused and not read
Evidence: test itsm_preview_writes_nothing, itsm_preview_cat_item_only (lab read-back, row counts, journal)

AC-52 (FR-15) Given a poll against the stand-in with two mappings published and ten other catalog items in use
When the request log is read Then every call carries sysparm_fields and sysparm_exclude_reference_link, no call asks for an unlisted field, and only items with a published mapping are queried
Evidence: test itsm_read_fields_minimal; stand-in request log

AC-53 (FR-16, 17) Given 75 new tickets, two server instances, a run that overruns its interval, and a lookback window holding more rows than one run can read
When the poller runs Then at most 50 tickets are taken per run and the rest on the next with none skipped; a page is at most 100 rows and a run at most 20 pages; only the lease holder polls; the next run starts after the overrun ends; the stalled window sets degraded with reason lookback_stall and one alert
Evidence: tests itsm_run_caps, itsm_lease_single_poller, itsm_lookback_stall_alert

AC-54 (FR-21) Given a ticket that is not_ready and one that is cap_reached
When the next run reads them after the ticket changes or capacity frees Then neither was terminal, each is re-evaluated, and each is processed once it is ready or has capacity
Evidence: test itsm_non_terminal_reevaluated

AC-55 (FR-27) Given a ticket closed in ServiceNow after the operation is queued, and the stand-in refusing the write-back
When the operation completes Then the result is recorded, the write-back is attempted once, the Request page shows "ticket not updated: <reason>", and it is not retried
Evidence: test itsm_closed_ticket_writeback_once

AC-56 (FR-21, 30) Given three tickets: an unknown target user, a target user matching two directory users, and a known user outside the mapping scope
When each is processed Then the work-note text on the stand-in is byte-identical across the three, carries no UPN, email, name or group, and the inbox shows the precise code only to a holder of itsm.ticket.view
Evidence: test itsm_refusal_text_identical; stand-in journal

AC-57 (FR-23) Given a ticket with requested_for A and a target user B (A is not B), where A's manager and B's manager are both directory-admitted
When the Request is created and each tries to decide Then B's manager can approve; A's manager is not an assignee and is refused; A, bound to an account, is refused; the assignee resolution does not read the claim
Evidence: test itsm_claim_never_selects_approver

AC-58 (FR-01, FR-02) Given an active connection to host H, an attempt to create or update a second non-archived connection to H, and an instance URL change while an open Request and an unsent write-back exist
When each is tried Then the first is refused instance_in_use; the second is refused until they end (as archive), and an allowed change resets the cursor
Evidence: tests itsm_one_connection_per_instance, itsm_url_change_refused_with_open_work, itsm_url_change_resets_cursor

AC-59 (N3) Given the platform bookkeeping list of ADR-0005 rule 10
When the fitness check reads the schema Then itsm_poll_state, itsm_tickets and itsm_writeback are system tables and the connection and mapping tables are config, written only by Actions with Step
Evidence: test itsm_bookkeeping_tables_system

AC-60 (FR-20) Given a read that returns zero rows for 24 h while the test-connection canary record is unreadable
When the poller runs Then state is permission_denied with an alert; with the canary readable the same silence raises nothing
Evidence: test itsm_acl_silence_runtime (stand-in clock)

AC-61 (FR-06, FR-07) Given two server instances, one holding a cached token, and a rotate, then a revoke on the other
When either instance next polls or dispatches Then it re-reads connection state and credential version, drops its token and uses the new secret or stops
Evidence: test itsm_token_dropped_on_credential_change
```

## Revision 2 notes

Exact check text was applied verbatim except where listed.

| Item | What I wrote | Why |
| --- | --- | --- |
| FR-01 / FR-02 (M10, M1 partial, L7) | Step-up for the identity key sits in FR-01; the secret clearing is stated for URL and client ID only; the "refuse URL change while open Requests or unsent write-backs, reset cursor" sentence sits in FR-02 | The check's text for M10 and L7 touches the same FR-01 sentence; identity-key change must not clear the secret |
| FR-02 last sentence (M3) | Check text only; the stand-in sentence was dropped | The check says to replace the last sentence; FR-37/38 still state the lab-only stand-in address |
| FR-07 (L11) | Token re-read sentence added to FR-07 (covers revoke, disable, rotate) | Check names FR-06/07; one place avoids duplication |
| FR-22, FR-23 (H1, H2) | Wording that claims are not in `PlanSummary`, never match definitions, and the kernel-path self-target rule; fallback assignees for a claimed manager | The check gives A3 text only; the FR text had to match it. "F1 FR-31" removed |
| §9 abuse cases, residuals (L9) | Cases renumbered 10, 11, 12 in order, new case 13 (self-target edit), residuals paragraph | Cosmetic numbering fix from §4 of the check, and L9 |
| ACs (all new tests) | Test names added to AC-01, 02, 11, 13, 17, 18, 20, 23, 24, 34, 35, 36, 43, 46, 51; new AC-58 (instance uniqueness, URL change), AC-59 (N3), AC-60 (runtime ACL silence), AC-61 (token re-read) | Every new test the check names needs an AC; slice table updated (S0: 59; S2: 58, 61; S3: 60) |
| A6 | Added as a new row; "five refinements" became "six" in §1 and §6a, Q3 and S0 | The check's M11 |
| §6a intro | Reworded: K8 is inside the amendment once A6 applies | The old sentence contradicted F1's "K1 to K7" |
