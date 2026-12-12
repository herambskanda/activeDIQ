---
title: "Spec: Lifecycle policies (M2d-F2 + F3): HR-driven joiner, mover and leaver with one preview"
date: 2026-12-09
updated: 2026-12-09
status: draft
owner: heramb
author: product-manager
prd: n/a (roadmap-skeleton E2.9; module row `lifecycle`, blueprint §5.4)
epic: E2.9
milestone: M2d
parity: [ADM-039, ADM-041, ADM-042, ADM-043, ADM-044, ADM-045, ADM-047, ADM-104, ADM-105, ADM-106, ADM-107, ADM-114, ADSS-091]
scope: locked   # roadmap-skeleton.md:141 (E2.9) and checkpoint 2d (:157). ADM-040 and ADM-146..148 move to a later v1 checkpoint (§14 O3); NTFS block M3; licence/mailbox blocks M2c / E2.14
---

# Spec: Lifecycle policies (M2d-F2 + F3)

> A row in an HR file becomes a created, moved or offboarded person through the same pipeline as every other write: one preview of everything that will happen to everyone, one plan hash, one approval if the policy or the volume demands it, and a hard ceiling on how many people a feed can change before a human has to look.

## 1. Problem

Onboarding and offboarding are the work help desks repeat daily and the work auditors sample. ADManager Plus Pro drives it from HR data (HCM webhooks, a watched CSV, a database), from automations and from disable and delete policies ([HCM page](https://www.manageengine.com/products/ad-manager/hcm-integration.html), [automation help](https://www.manageengine.com/products/ad-manager/help/automation/configuring-automation.html), matrix ADM-039..045, 104..107). Reviewers name HR-connector gaps (SAP HCM, BambooHR mapping; customer voice §5.3, W9) and ME's event triggers fire on ADMP's own actions only (W10, `[UNVERIFIED]` for changes made elsewhere). Without this feature activeDIQ cannot take over a deployment whose leavers are disabled by an ADMP policy, and without a ceiling on it we would ship the attack the threat model already names: an HR feed that mass-offboards (TM-TB9-T4, open until this spec). The kernel can plan, hold and approve one Action's steps (ADR-0005), but it has no policy object, no feed, no multi-Action plan and no per-person volume limit (m2d audit D2, D3; §6a).

## 2. Personas and jobs to be done

| Persona | Job | Source |
| --- | --- | --- |
| AD admin | When HR sends a new-hire list, I want accounts created from the right creation profile without hand-editing, so I can hit the start date. | ADM-039/041; W9 |
| AD admin | When someone leaves, I want one preview of every change to them before anything runs, and to know a bad feed cannot offboard the company. | ADM-043..045; TM-TB9-T4 |
| Help-desk technician | When a manager asks for an offboard, I want to run the standard plan on named people and see exactly what it did. | IA T09 |
| Manager (approver) | When my leavers or joiners wait for my yes, I want to see the people and steps, not a count (F1). | e2-8 |
| Compliance auditor | When I sample leavers, I want per-person proof of which steps ran, when, from which HR file and who approved. | ADM-114 |

## 3. ManageEngine parity

| ID | What ME does (edition) | Our answer |
| --- | --- | --- |
| ADM-039 | HR-driven joiners through inbound webhooks, automations create accounts (Pro) | ◐ **File feed only** (FR-01..07, 28). HRIS webhook/REST connectors: not in M2d (needs a named partner HRIS; audit needs §2) |
| ADM-040 | Database rows (MS SQL, Azure SQL, Oracle, AWS SQL), Pro `[UNVERIFIED]` | ◐ **Later v1 checkpoint** (not M2d; sequencing by orchestrator, CEO informed, §14 O3). MS SQL first, licence row first. Source `kind` is a closed enum that reserves `database` |
| ADM-041 | Watches a CSV on a path, optionally only appended rows (Pro) | ✓ with deviation: the "drop folder" is the source's blob prefix filled by console or API upload (DM-63.I1: never a server path). Appended-rows-only → FR-04 (key + row hash) |
| ADM-042 | Modify by template or CSV, schedulable (Std manual, Pro automated) | ✓ FR-29, policy rule table (no templates in 2b, Q6) |
| ADM-043 | On disable: move OU, remove groups, hide from address list, revoke licences, run script (n/s) | ◐ disable, move, remove groups, reset password; mailbox/GAL/licence blocks conditional (FR-25); **run script cut** (arbitrary code, safe-primitive rule) |
| ADM-044 | On delete: delete home/profile folders, mailbox, run script | ◐ AD account delete after N days (FR-14); folder and mailbox → M3 / E2.14 |
| ADM-045 | Remove direct reports, groups, NTFS, shared mailbox, licence, inbox rules, tokens (Pro) | ◐ direct reports ✓, groups ✓, console sessions/tokens ◐ (FR-16); NTFS M3; mailbox, licence M2c/E2.14 |
| ADM-047, ADSS-091 | Password-expiry reminders, email/SMS/push, days before, scoped (Pro; ADSelfService Std+) | ✓ email only (FR-32), one build for both IDs. SMS/push out |
| ADM-104 | Scheduled automation from a report, CSV or external app, hourly to monthly, can skip objects changed by its last run (Pro) | ✓ FR-08, 12, 13 (selector: data-source batch, report result, named people) |
| ADM-105 | Ordered steps with delays, e.g. disable → move after x days → delete after y | ✓ FR-14 |
| ADM-106 | Automated tasks sent through a workflow (Pro) | ✓ FR-26 via F1 |
| ADM-107 | About 30 AD and 30 M365 tasks automatable | ◐ every Action on the allow-list (FR-08); M365 tasks arrive with M2c Actions |
| ADM-114 | Execution and audit history, failure notifications | ✓ FR-15 |

## 4. What we do better

| Claim | ME baseline | Target | Proof |
| --- | --- | --- | --- |
| **E1 (v1)** One preview of all blocks for all people, bound to the plan hash that runs | Matrix ADM-043 lists a combined preview as the enhancement; ME's own preview is not documented `[UNVERIFIED]` | 100% of steps previewed; executed hash equals previewed hash on an unchanged directory; 0 writes in preview | AC-10, 11 |
| **E2 (v1)** A feed cannot change more than N people (per run and per day) without a human approver, nor touch Tier 0 | No documented per-run limit `[UNVERIFIED]` | Limit mandatory on every policy; over-limit run 100% held; Tier-0 person 0 steps run | AC-14..17 |
| **E3 (v1)** A feed is diffed and validated before any policy acts, with row-level reasons | Not documented `[UNVERIFIED]` | Every refused or errored row names row, column, reason; shadow mode writes nothing | AC-02..05, 20 |
| **E4 (v1)** Offboard one named person in the console | IA §9.1 T09: ME 17 interactions, 31.3 s (BM §2) | ≤ 5 interactions, ≤ 17 s | AC-12 (`product-designer` measures) |
| **E5 (v1)** First standard-leaver policy from a preset | ME config spans automation, policies, workflow (not timed) | ≤ 8 interactions, ≤ 120 s | AC-18 |

## 5. UX flows

**Flow A, feed to run.** (1) Automation → Data sources → New → "CSV feed": name, upload a sample, map columns (preview of first 50 rows, key column, status value table). (2) Upload each batch (console or API token). (3) Batch page shows the diff: new, changed, unchanged, left, errors with row numbers; nothing has acted. (4) Policies decide what a batch triggers.

**Flow B, define a leaver policy.** Automation → Policies → New → preset "Standard leaver": blocks (checkboxes with reasons for unavailable ones), destination OU picker (GUID, never a typed DN), groups to keep, `max people per run` and per day (mandatory, defaulted), run expiry, controlled yes/no → Shadow → review findings → Activate (step-up).

**Flow C, preview and run.** From a batch, a policy "Run now", or a person page "Offboard…": the **Run plan** page: totals per block, people table (paged), per-person ordered steps with before → after and a reversibility badge, blocked people (Tier-0 path), scheduled later items ("Delete on 2027-01-15, re-checked on that date"), limit gauge ("7 of 10 people, 7 of 25 today"), who must approve and why, plan hash, valid until. **Run** sends `planHash`; stale → "plan changed", page reloads.

**Flow D, approver.** F1 `/requests/{id}`; the lifecycle run's people and steps are the plan items (F1 FR-17). **Flow E, history.** Policy → Runs: one row per firing; drill to person and step.

**Unhappy paths.** No permission: controls absent, direct URL 404. Directory unreachable at plan: run `plan_failed`, batch rows stay pending, owner notified. Partial failure: `completed_with_errors`, "Retry failed people". 10,000 people: cursor paging ≤ 50 rows, first page ≤ 1 s. Empty feed: "No rows". Mail not configured: inbox and Home only (F1 FR-22 pattern).

## 6a. Kernel prerequisites: slice S0 (with F1 S0)

Verified against `internal/platform/operation` at 1d09f35a3. None exist. **One ADR-0005 amendment**, shared with F1 (K1..K10) and written after M2c's (ADR-0005 § Amendment 2026-12-09 (M2c-F0), on main; E2.7 §14.1 items 1 and 9), precedes S0 code; `security-architect` concurs; new `fitness-operation` O-cases for each row. `security-sensitive`.

| # | Change | Evidence it is missing |
| --- | --- | --- |
| L1 | **Composite plan: owned by M2c's single kernel amendment** (e2-7 FR-09/10, §8, §14.1 item 1, FIT-1/FIT-2: one request = one Operation, one preview, one approval, planned as a coupled item group, all-or-nothing Plan checks). Lifecycle consumes it and adds no design of its own. Input to that amendment, from the F2/F3 review, now in ADR-0005 § Amendment 2026-12-09 (M2c-F0) A1, A2, A6: `StepPlan` gains `Member ActionID` and `Subject`; permission, target class, StepUp, audit kind and reversibility come from the member Descriptor at Plan, step token and Apply re-check, with the composite's `lifecycle.policy.run` required in addition; member Actions are a static `Composable` allow-list in the kernel registration; `Member` and `Subject` enter the plan hash and step digest; `PlanChunk` plans whole Subjects; composite reversibility is the worst of its members; O-case: a non-Composable member or an unheld permission never reaches Apply. | One Action has one `Descriptor.Permission` (`operation.go:68`); submit and apply authorise every step with it (`submit.go:339`, `apply.go:192`); `ChunkPlanner` returns one step per item (`operation.go:307-317`) |
| L2 | **`max_objects` counts distinct accounts written**: Subjects with a runnable step (non-empty diff, not blocked; Tier-0-blocked Subjects do not count, they write nothing) ∪ secondary targets such as reassigned reports (FR-24). **Covered by M2c-F0** (2026-12-09, A5 as revised: volume thresholds count distinct Subjects with a runnable step; a single Action counts exactly as today); lifecycle's part is that every secondary-target step (a reassigned report's `manager` write) is planned under that account's own Subject (`SubjectOfObject`), never the leaver's, so it is counted and blocked on its own (FR-24); `PlanSummary.Subjects`; the chunked finalise computes it too. **Check:** if `holds.go:74` changes, M2b-F5's bulk approve-panel tests must still pass (S0 runs them). | The hold compares `sum.Items`, the step count (`holds.go:74`, `submit.go:692`, `stepsummary.go:43`); `MaxObjects` is plumbed (`submit.go:167`, `runner.go:219`) but nothing sets it or `OriginAutomation`. |
| L3 | **`controlled` policies are gate-class holds** (`HoldReason` `gate`): the policy flag reaches the gate in `PlanSummary` (F1 K1) and the gate must hold, never `Allow`, using the same always-hold path F1 K8 adds for ITSM chains; it is not a kernel hold reason, so F1 K4's basis applies and a kernel hold (blast radius, step-up, irreversible) on the same run still takes precedence and still needs `operation.approve`. The gate picks a Request or kernel single approval and cannot `Allow`; F1's `ApproverBasis` may release it. No separate `AlwaysHold` field. | `PlanSummary` has no such input (`gate.go:22-38`); F1 K8 supplies the rule |
| L4 | **Per-Subject ordering as a claim-time check:** before a phase-k step of Subject S runs, S has no failed, skipped or blocked item in an earlier phase (phase = block index). Tier-0 all-or-nothing per person is the coupled-group rule of L1. | Phases are global: all phase-0 steps of all people run first (`submit.go:804-837`, `runner.go:632`); Tier-0 refusal is per item (`submit.go:431-448`) |
| L5 | **Dependency M2b-F4:** `ad.user.update` takes typed `manager` (objectGUID, safe DN built server-side) and `accountExpires`; refusals are problem+json (unknown GUID, out of scope, self). Contract: [e2-2](../../../../m2b-specs/knowledge/product/specs/e2-2-create-modify-preview-undo.md) (in review). Nothing here writes `manager` any other way. | `profileAttrs` has neither (`lifecycle.go:63-67`) |
| L6 | *Retired.* The declared-approver idea is deleted (review B3): approvers come only from F1 definitions (FR-27). | n/a |
| L7 | `StepUpWhen` of the composite is true when the policy selects the reset-password block. | `ad.user.resetPassword` is StepUp, Irreversible, `SecretInput` (`actions.go:149`); automation cannot step up (`holds.go:84-96`), so such a run is always held (`step_up`) |
| L8 | **Expiry of a run held for kernel single approval:** F1 K5 `ExpireRequest` is extended to an operation awaiting kernel single approval with no `request_ref` (system principal, reason `expired`), so FR-13's 72 h expiry has a mechanism when no definition matches. | K5 requires a matching `request_ref` (e2-8 K5) |
| L9 | `Chain.Excluded []PrincipalID`: read only by `CheckDecider` (excluded or sock-puppet-tied deciders refused), never by `Authorize`, the gate or `modules/workflow`; persisted write-once in `operations.chain_excluded` (chain ruling plans/M2d-F23-chain-ruling.md, 2026-12-09) | No exclusion field; `Via` refuses people (`authorizer.go:124-138`) |
| L10 | K5 gains reason `policy_inactive`, system principal, for an operation whose `JobOrigin` names a policy that left `active` (chain ruling, 2026-12-09) | K5 has five reasons (F1 §6a K5) |

**Dependency, not fallback:** S3 and S4 wait for the **M2c composite-plan amendment**; if it is refused, return to product-manager, never one approval per block. Transient secrets live at most 72 h and are never regenerated (`secrets.go:30-31`), and a plan with a secret-carrying step is not chunked (`submit.go:232`); chunked re-plans never keep an approval (`planchunk.go:32-33`). Directory plans are valid 1 h (`submit.go:161`); FR-19 says what happens on drift.

## 6. Functional requirements

| ID | Requirement | Parity / enh |
| --- | --- | --- |
| FR-01 | A DataSource (DM-63) of kind `csv`: a Batch is a file uploaded through the console or API (`lifecycle.source.upload`) into the source's blob prefix. The server never reads a filesystem or UNC path. Limits: 50 MB, 200,000 rows, UTF-8 (BOM allowed), delimiter chosen explicitly, value length 1,024. A Batch stores file SHA-256, uploader, time and counts. Kind is a closed enum (`csv`; `database` reserved, FR out of M2d). | ADM-041 |
| FR-02 | Mapping: source column → directory attribute from the Action allow-list (`profileAttrs`, `employeeID`, `manager`-by-key) or to a policy input (department, status, start date, end date). Transforms: trim, upper/lower, date format, join of two columns, lookup table. No expression, script or regex-replace language. A mapping preview shows the first 50 rows. | ADM-039/041 |
| FR-03 | A source key is bound to an `objectGUID`. Binding happens only (a) when the policy creates the account (key → the returned `objectGUID`), (b) by an audited, step-up **Bind** action naming the account, or (c) by an **adopt** Batch whose every match an admin confirmed. A matching `employeeID` alone never binds. A bound account whose `employeeID` no longer equals the key is `key_drift`, not acted on, owner alerted. A mapping never writes the key attribute onto a matched account. Never match by name, UPN or mail. Two rows with one key → both `error duplicate_key`; an unbound key that matches a directory account → `unbound_match`, listed, not acted on. | ADM-041; DM-63.I2 |
| FR-04 | Change detection: per-key row hash over mapped, normalised columns. A Batch is classified per row: `new`, `changed`, `unchanged`, `left`, `rehire`, `error`, `ambiguous`, `out_of_scope`, `key_drift`, `unbound_match`. The first Batch may be **adopt**: matches become the baseline and cause no change. The diff is shown before any policy acts. | ADM-041, E3 |
| FR-05 | A leaver signal is only an explicit status column mapped by the admin's value table (active / leave / ended); an unmapped value is a row error, never a leaver. End date: future → a due track, past → immediate, more than one year ahead → row error. Absence from the file means leaver only if `absent_means_left` is on and the Batch is not held by FR-06's shrink rule. | ADM-043; TM-TB9-T4 |
| FR-06 | **Feed integrity.** Every Batch carries a monotonic `as_of` (a mapped column or an upload header) and a content hash. A Batch whose `as_of` is not later than the last accepted one, or whose hash was processed, is `refused: out_of_order` or `duplicate_batch`. An API upload sends `Content-Length` and the SHA-256; the Batch is stored only when both match, else `refused: incomplete`. A Batch whose row count falls by more than `shrink_percent` (default 10) against the last accepted Batch is `held_shrink` for confirmation and never produces leavers by itself. Also refused: missing required column, invalid rows above 2%, duplicate keys. An admin may accept a refused or held Batch with step-up; audited. An `as_of` more than 24 h in the future is refused `as_of_future`. `shrink_percent` is 1..50; changing it is a source edit (step-up, audited). | E3, TM-TB9-T3 |
| FR-07 | Only a principal with `lifecycle.source.upload` uploads. The uploader, every editor of the pinned source and mapping version, the policy version's author, the principal who last moved the policy to `activediq` (`execution_owner_changed_by`, excluded until the next owner change, M2d-F5 MIG-14), the principal who accepted a refused or held Batch (FR-06), the principal who pressed Run now, Retry failed people or changed a due date, and the principal who Bound or confirmed the binding of a Subject's key (FR-03, for that Subject's items) are recorded in `Chain.Excluded` of every operation the Batch or action causes (the policy owner, who is also the activator and the grantor of the policy principal, is the chain's Requester), so `CheckDecider` (F1 K3) refuses each as approver; `Chain.Via` holds only the policy principal. Target OU, groups, creation profile and destination come from the **policy**, never from a row; a row supplies only key, status, dates and mapped attribute values. | TM-TB9-T3 |
| FR-08 | AutomationPolicy (DM-60) kinds `joiner`, `mover`, `leaver`, `automation` (ordered steps from the Action allow-list, ADM-107) and `reminder` (FR-32). Every policy has a mandatory **scope** (OU and group GUIDs, built by the connector's scope builder) and a **protected** list (group GUIDs; Tier-0 and the tenant's break-glass and service-account groups are always protected). A match outside scope or inside protected is `out_of_scope` and never acted on. Selector: a Batch, a report result (reports results port) or named people. Versions immutable, runs pin the version (X7). States `draft → shadow → active ⇄ paused → archived`; `orphaned` when the owner is inactive or loses the role: the policy stops (fails closed, grant revoked, held runs expire `policy_inactive`, leavers stay pending), a daily critical alert goes to tenant-owners, and a holder of the right takes it over with step-up (chain ruling plans/M2d-F23-chain-ruling.md, 2026-12-09). | ADM-104/105/107 |
| FR-09 | Create, update, activate, pause, archive and Bind are Actions on the Step path (ADR-0005 rule 10); activate and archive need step-up and write before → after. Activation is refused with named findings when: no scope; no `max_people_per_run`; a block unavailable (FR-25); scope includes a Tier-0 OU or group; the activator lacks any block's permission over the scope (DM-36.I1); two active policies share source and kind; a creation profile, rule table or destination OU or group that is Tier 0, in the protected list, or outside the policy scope (OUs). Selecting reset password is a warning finding, not a refusal: every run waits for step-up approval (L7). | ADM-105 |
| FR-10 | Every policy carries `owner_account_id` and `execution_owner` (`activediq` default, `external`); its schedules carry no owner column. The policy runner refuses a firing of an `external` policy, writing `skipped_external_owner` to history; a policy in `shadow` still runs its shadow firing (reads only, no operation submitted), so the parallel run can compare it with ADMP (orchestrator, 2026-12-09). The switch Action and its UI are M2d-F5 (MIG-14); this spec stores the field on the policy (the tick reads it through the policy's `jobowner.Port`; `job_schedules` has no owner column) and honours it. On every owner change the policy's pending queue and delay tracks are marked `revalidate` (re-read against the directory at the next firing, rows already in the target state dropped as `already_done`). A refusal never consumes work: a delay-track due refused while `external` stays pending, and the people of an operation refused `external_owner_epoch` or `external_owner_at_apply` return to the policy's pending queue (as FR-13 expiry), all marked `revalidate`. An operation whose submit time precedes `execution_owner_changed_at` is refused by the kernel guard (`external_owner_epoch`, MIG-14 FR-27). | MIG-14 |
| FR-11 | **Shadow**: import, plan and preview run on schedule or on demand, never submit (DM-60.I4). The run is recorded `shadow` with the preview digest and the counts it would have changed. | E3 |
| FR-12 | Triggers: Batch upload, a schedule (DM-44; minimum interval one hour, `schedule.go:42`; one firing after downtime, never a burst), or manual "Run now". `directory_state` triggers are out (E6). Each firing is one AutomationRun keyed (policy, firing); a retried firing is a no-op (DM-62.I1). | ADM-104 |
| FR-13 | **One run = one Operation** (composite per L1), Origin `automation` **set by the module, never read from a request field**, `MaxObjects` from FR-22, `Chain` = Requester the policy owner (Human), `Via` = [the policy principal], `Excluded` per FR-07, `JobOrigin` = (`lifecycle_policy`, policy id); a firing of a policy that is not `active` is recorded as skipped and submits nothing. One active run per policy at a time: a firing while a run is held or executing is `skipped: run_active`. The input is the Batch snapshot, so re-plans do not re-read the file. Idempotent per (policy, firing). `run_expires_after` defaults to 48 h and is at most 72 h (secret life) minus plan time; expiry goes through F1 K5, which S0 extends to an operation awaiting kernel single approval with no `request_ref` (system principal, reason `expired`), rows return to the pending queue (FR-15). | ADM-104/106 |
| FR-14 | Delays (DM-61): a step "after N days" (delete, move) is **not** in the first operation. It becomes a due track per person; when due, the policy re-checks the selector (a re-enabled or rehired person leaves the track) and submits a new operation with its own preview, hash and approval, counted against FR-22. The first preview lists it as "Scheduled: delete on <date>, re-checked then". Admins can view, change the date or cancel (audited). | ADM-044/105 |
| FR-15 | History: per policy a run list (firing, trigger, Batch, people and steps by outcome, operation id, Request link, state `started/completed/completed_with_errors/failed/held/skipped/deferred_volume/expired/shadow`) with drill to person and step from the audit trail; retention as audit (X10); failed or partial runs notify the owner. **Pending queue:** people from an expired, deferred or failed run stay in a durable per-policy queue, re-planned at the next firing (a delta feed never repeats them) and re-validated against the directory when older than `pending_max_age` (default 7 days). | ADM-114 |
| FR-16 | **Leaver blocks in M2d:** (1) disable; (2) reset password (random, sealed, never shown; step-up approval each run); (3) clear manager / reassign direct reports to the leaver's own manager or a named fallback (L5); (4) remove from groups, direct memberships only, with a keep-list, excluding the primary group; (5) move to a destination OU; (6) delete after N days (FR-14); (7) revoke the person's activeDIQ console sessions and tokens when they hold an account (needs an `authn` Action name; if none exists, a ticket and the block shows unavailable). A leaver policy MUST include (1) and (1) always runs first. | ADM-043/045 |
| FR-17 | Block order is canonical: disable, reset password, manager/reports, groups, move, delete. The admin selects blocks and sets parameters; ordering beyond that is not offered (a mistaken order is the main way to half-offboard). A step on a person is skipped when an earlier block on the same person failed (L4). | ADM-105 |
| FR-18 | **Combined preview**, a persisted `planned` Operation (no directory write, audited `preview`, swept after plan validity): per person the ordered steps with before → after, reversibility, blocked reason; totals per block; blocked people; the FR-22 gauge; approval path; `plan_hash`; valid until. Paged (≤ 50 people), CSV export through the report export path. "Scheduled:" items (FR-14) are **not** covered by this hash. | E1 |
| FR-19 | **Run from a preview** sends the `planHash` within plan validity (1 h) or re-previews; a mismatch is `stale_plan`. A scheduled or fed run has no prior preview: the plan in the held Request is the preview. **Drift:** plans re-validate at the final decision and at apply (F1 K6). If the hash changed, the approval clears and the Request returns to its final stage showing a diff against the approved plan; `run_expires_after` is not restarted; a chunked re-plan follows the same rule. For kernel single approval the approval clears and the operation returns to `awaiting_approval` with the diff shown in the inbox (F1 K8 `ListAwaiting`). E1 (executed = previewed hash) is claimed only for an unchanged directory inside plan validity. | E1 |
| FR-20 | **Tier-0:** a person who is Tier 0, directly or through a Tier-0 group (TM §6.4 C2) and accounts with `adminCount=1` (M2b `protected_object`), has every step blocked `tier0`, none planned, and the plan names the path ("member of Domain Admins via Tier0-Ops-Admins", IA :514). The other people proceed unless the policy sets `stop_on_blocked`. A blocked HR leaver alerts the owner "needs manual offboarding". Approval binds the blocked set (`submit.go:462`). | E2 |
| FR-21 | A failed block ends that person's run, not the batch's. Result `completed_with_errors`; "Retry failed people" creates a linked operation that passes the gate again. | ADM-114 |
| FR-22 | **Volume limits (closes TM-TB9-T4).** (a) Every joiner, mover, leaver and automation policy has `max_people_per_run` ≥ 1 (defaults leaver 10, joiner 50, mover 50), bounded by `lifecycle.max_people_ceiling` (default 100; raising needs step-up and `tenant-owner`). (b) `MaxObjects = max_people_per_run`; a larger run is held `blast_radius` (`holds.go:74`, L2), no gate can `Allow` it, and approval needs `operation.approve` over every item from someone outside the chain (DM-60.I3, F1 K4). (c) Per-policy `max_people_per_day` (leaver default 25) and a tenant-wide `lifecycle.max_people_per_day_ceiling` (default 100) across all policies and the manual path. A run's `MaxObjects` is the least of the per-run limit and the policy's remaining day; above it the run is held `blast_radius` and may be approved. The **tenant ceiling is hard**: no approval and no run makes the tenant's day exceed it (refused `daily_ceiling`, rows stay pending, owner alerted). Raising either ceiling needs step-up and `tenant-owner`, is audited before → after, and a raise of the daily ceiling may carry an `until` of at most 7 days, after which it reverts (planned mass onboarding). The day is the tenant's calendar day in its configured time zone. (d) Budget is counted in the submit transaction under a row lock on `lifecycle_budget` for an unheld run, and at approval for a held run (re-checked against both remainders at that moment); people return when a run is rejected, expires, or its approval clears on drift (FR-19), without having written. (e) "Run now" is origin `automation`. A technician-picked offboard (person page) is origin `console`, at most `manual_max_people` (default 25, refused above) per call and counted in the tenant daily ceiling and a per-principal daily count. | TM-TB9-T4 |
| FR-23 | Moves and group rules come from the policy table (department → OU, group sets) with GUID pickers; a row value is only matched against the table. No match means no move. No DN, filter or group name is accepted from a feed. | TM-TB9-T3 |
| FR-24 | Reassigning direct reports writes `manager`. Those writes are by the policy chain, so F1 FR-09's 30-day rule applies: the reports' approvals fall back for 30 days. The plan states it. Reassigned reports count toward `MaxObjects` as distinct accounts written (Subjects ∪ reports), so a run whose total exceeds the limit is held `blast_radius`. A Tier-0 report is not written: that report's step is `blocked tier0` outside the leaver's coupled group, the leaver's other blocks run, and the owner is alerted to reassign it manually. | F1 FR-09 |
| FR-25 | **Unavailable blocks** are listed with reasons and cannot be selected: hide from address list (`msExchHideFromAddressLists` is not writable today, L5; a forest with Exchange needs the conditional Exchange sidecar, FD-04), mailbox, licence and M365 group removal (M2c), NTFS (M3), run script (never). | ADM-043/045 |
| FR-26 | `controlled` makes every run a gate-class hold (L3): a Request when an F1 definition matches, else kernel single approval. Never `Allow`. | ADM-106 |
| FR-27 | **Approvers come only from F1 definitions.** Manager approval of a lifecycle run uses F1's `ApproverBasis` (directory `manager`, 30-day rule, never taken from the operation's plan or from the feed). The feed's manager column is written to `manager` only by FR-28/29 steps and never selects an approver. A created user has no directory manager before apply, so for creates F1 resolves the fallback. For a create item the Subject is the binding key `(source_id, keyed hash of the source key)` of `lifecycle_key_bindings`, never the raw `employeeID` or any directory attribute. It is stable across re-plans, enters the plan hash (§14.1 item 9), and F1 K1 `Items` carries it in place of a GUID so K4's union-coverage check matches on it. After apply, FR-03 binds it to the returned `objectGUID`, and every later operation addresses the GUID. | F1 FR-09 |
| FR-28 | **Joiner:** a `new` row creates the account through M2b-F4 (`createUser` POST /objects/users, `previewCreateUser`, `undoUserOperation`, GET /operations/{id}; the result carries `objectGUID`, which FR-03 binds). The policy holds its own versioned **creation profile** (target OU, groups, naming rule, UPN suffix, disabled-until-start). (M2b C18 = a, answered 2026-12-09: no templates in 2b, so the profile lives in the policy.) Accounts are created disabled through M2b-F4's `generatePassword: true` (server-set unknown password, never stored, never in a plan, preview, audit event or log; rule 9). The joiner plan carries no secret and chunks: M2b confirmed (2026-12-09) that M2b-F4 makes the `generatePassword` path non-`SecretInput` (today static, `submit.go:143, 232`), with the password generated by a CSPRNG inside the executor at apply time and the account created disabled; a typed initial password is never used by the joiner (it would stay `SecretInput` and plan inline). `create_lead_days` (default 7) creates at start date minus N; a due track enables the account (`ad.user.enable`) on the start date; the user's first password comes from a verified help-desk reset (e2-5, which sets must-change) or self-service enrolment. A naming collision resolves only as the profile's naming rule says, else the row errors. | ADM-039/041 |
| FR-29 | **Mover:** a `changed` row updates only the mapped fields that changed (`ad.user.update`) and applies the policy's rule table (department/title/location → OU move, groups to add or remove). Per mapping, `overwrite` is `always` or `if_empty`. A mover step on a person in an open leaver track is skipped. | ADM-042 |
| FR-30 | **Rehire:** an `active` row whose bound account has a lifecycle track (the person was offboarded by a policy) is `rehire`: default `review`, option `reenable` (step-up; groups not restored). A disabled matched account with no track and an `active` row is `ambiguous`. No duplicate is ever created. | ADM-039 |
| FR-31 | Joiner, mover and leaver runs without a secret-carrying step are chunk-planned (T-2073) to 20,000 people. A run with a secret-carrying block (leaver reset password) plans inline, bounded by `lifecycle.max_people_ceiling` per run and the tenant daily ceiling; larger batches split into runs of at most `lifecycle.max_people_ceiling`. In M2b's shape bulk create is one Action over N items and group adds are a separate operation: **the single-approval 20-user joiner of POC #1 needs the M2c composite amendment**; until then S4 yields create and group adds as two operations. | E2 |
| FR-32 | `reminder` policy (no directory write, no operation): days-before list (1..8 values of 1..90), scope by OU or group GUID, one email per (person, threshold, `pwdLastSet`), to the person's `mail` (missing → skipped and counted). Uses the password-expiry value the directory and reports already carry (`password_expires`, `passwordExpiresInDays`). History as FR-15. Needs M2a-F5 mail; without it runs are recorded `not_sent: mail not configured`. | ADM-047, ADSS-091 |
| FR-33 | Permissions (catalogue by S0): `lifecycle.policy.view`, `.define`, `.run`; `lifecycle.source.view`, `.define`, `.upload`. Approving is F1's. The policy principal's reach is a RoleAssignment (DM-60.I2) and never exceeds its grantor's (DM-36.I1). `acceptRefusedBatch` and Bind need `lifecycle.source.define`; `changeDueDate`, `cancelOffboarding` and `retryFailedPeople` need `lifecycle.policy.run`; ceiling changes need `tenant-owner`; `offboardPeople` needs only the member Actions' permissions (no lifecycle permission), origin `console` for a session and `api` for a token, both counted as FR-22(e). | IA §8 |
| FR-34 | Audit (§8) for every Batch, classification, policy change, firing, run outcome, block per person, hold, deferral and acceptance, carrying ids, version, `plan_hash`, chain; never row contents beyond the keyed hash (HMAC under a tenant key; an employee ID is guessable). | ADM-114 |
| FR-35 | Scale: parse, validate and diff 200,000 rows ≤ 60 s; preview first page ≤ 1 s; ≤ 50 inventory queries per 20,000-person plan. | E2 |
| FR-36 | Every §8 API operation sits in the OpenAPI module `lifecycle` with exactly one `x-permission`, `Idempotency-Key` on writes, `If-Match` on edits. | ADM-188 |

## 7. Platform matrix

Server-side module; no DC-side component, so the Windows Server version is irrelevant. Lab: Samba AD (functional level 2008 R2 `[UNVERIFIED]` for recycle-bin behaviour) and dc1 (Windows). Entra and mailbox rows prove in M2c.

| FR | AD on-prem (WS 2016–2025) | Entra cloud-only | Hybrid | Exchange on-prem | Exchange Online | Web console | REST API | PowerShell | End-user portal | Logon agents |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 01–07 feed | ✓ | n/a feed is directory-neutral; matches `employeeID` ◐ cloud-only: Graph `employeeId`, M2c | ✓ AD key | n/a | n/a | ✓ | ✓ upload by token | ◐ list/show; upload by API | n/a | n/a |
| 08–15, 33–36 policy engine | ✓ | ◐ M2c Actions | ✓ AD authority | n/a | n/a | ✓ | ✓ | ◐ list/show/run; define console and API | n/a | n/a |
| 16–25 leaver | ✓ blocks 1–6 | ✗ licence, group, session blocks → M2c | ◐ AD blocks; Entra side M2c | ✗ GAL/mailbox → E2.14 conditional | ✗ → M2c | ✓ | ✓ | ◐ | n/a | n/a |
| 26–27, 31 approval, scale | ✓ F1 | ✓ | ✓ | n/a | n/a | ✓ | ✓ | ◐ | n/a | n/a |
| 28–30 joiner, mover | ✓ needs M2b | ✗ cloud-only create → M2c | ◐ AD create, sync to Entra by customer | n/a | n/a | ✓ | ✓ | ◐ | n/a | n/a |
| 32 reminder | ✓ needs M2a-F5 | ✗ no Entra expiry source → M2c | ✓ AD value | n/a | n/a | ✓ | ✓ | ◐ | ◐ no portal link, M4 | n/a |

Deployment profile: self-hosted assumed; nothing profile-specific (provisional until ADR-0001/0002).

## 8. Data and API impact

- **Directory**: reads via inventory (`employeeID`, `userAccountControl`, `memberOf`, `manager`, `directReports`, Tier-0 facts); writes only through member Actions (`ad.user.create/update/disable/move/delete/resetPassword`, `ad.group.removeMember`). Rights: whatever each Action needs, held by the policy principal; nothing new.
- **New entities**: `lifecycle_sources` (DM-63), `lifecycle_batches`, `lifecycle_batch_rows` (key hash, class, row hash; no raw row after the retention window), `lifecycle_policies` (DM-60, immutable versions), `lifecycle_runs` (DM-62), `lifecycle_key_bindings`, `lifecycle_pending`, `lifecycle_progress` (DM-61), `lifecycle_budget` (rolling counts), `lifecycle_reminder_state`.
- **Events**: `lifecycle.source.defined|batch.received|batch.refused|batch.accepted`, `lifecycle.policy.created|activated|paused|archived`, `lifecycle.run.started|held|deferred|expired|completed|failed|shadow`, `lifecycle.person.step`, `lifecycle.reminder.sent|skipped`, plus kernel `operation.*`.
- **API operations (names only)**: `listDataSources`, `createDataSourceDraft`, `updateDataSourceDraft`, `previewMapping`, `uploadBatch`, `listBatches`, `getBatch`, `listBatchRows`, `acceptRefusedBatch`, `listPolicies`, `getPolicy`, `createPolicyDraft`, `updatePolicyDraft`, `previewPolicyActivation`, `activatePolicy`, `pausePolicy`, `archivePolicy`, `previewRun`, `runPolicy`, `listRuns`, `getRun`, `listRunPeople`, `retryFailedPeople`, `listDueTracks`, `changeDueDate`, `cancelOffboarding`, `previewPersonOffboard`, `offboardPeople`. Contract first (`api-engineer`).
- **Scale**: 200,000-row files, runs to 20,000 people, 10k runs per policy history.

## 9. Security considerations

- **Privileges:** no new directory right. The policy principal holds each block's permission over the scope only; activation refuses a grantor with less (FR-09). The composite's `lifecycle.policy.run` never substitutes for member permissions (L1).
- **Tier-0:** FR-20; the kernel refusal runs first; a Tier-0 leaver is never half-offboarded (L4).
- **TM-TB9-T4 is closed by:** FR-22 (mandatory per-run, per-policy-day and tenant-day limits, atomic budget, a kernel hold no gate can skip, approver outside the chain incl. policy author and activator), FR-03/08 (scope, protected list, GUID binding: a feed reaches only accounts bound to the policy), FR-05/06 (explicit signal, order and replay guards, shrink hold), FR-07/23 (feed supplies no targets), FR-13 (module-set origin, one active run, expiry), FR-19 (drift), FR-20. Residual: a believable HR change inside the limits flows, as the threat model says. S0 adds TM-TB9 rows as amendments with proofs AC-14..17, 21, 51, 52, 54, 55, 57.
- **TM-TB9-T3:** feed in by authenticated upload only; sources of kind `database` (later) pull over verified TLS with sealed credentials (DM-63.I3), never from the console.
- **Abuse cases:** uploader approves own leavers (`Chain.Excluded`, FR-07, L9); crafted CSV (formula leads, huge values: values stored as data and neutralised on every export through `cellsafe`); feed that names an OU or group (FR-23); rehire flapping; trickle of small runs under the limit (FR-22c); stale HR decision executed days later (FR-13); manager poisoning by reassigning reports (FR-24, F1).
- **Safe primitives:** selectors, mappings and tables are structured data; no filter, DN or SQL fragment from a row or an admin; parameterised SQL; DN built only by the connector's builders.
- **Tag** build tickets `security-sensitive`; `security-architect` reviews L1, L2, L4 and FR-22 before S3.

## 10. Acceptance criteria

The ACs are in Appendix A. Setup: accounts acting as admin, uploader, owner and approver are **directory-admitted** (ADR-0005 rule 8); the Samba lab proves AD only. **Needs another session:** AC-24, 25, 49 (M2b-F4 create), AC-27, 44 (M2a-F5 mail), AC-26, 28, 30, 54 (F1 request path), AC-15, 21, 57 (F1 S0 K3 CheckDecider), AC-58 (FR-03 Bind and adopt, S2), AC-35 and the joiner single-approval case (M2c composite amendment), AC-37 (S0). AC-38..42 retired in revision 1.

## 11. Out of scope

- **ADM-040** database source and **cleanup ADM-146..148**: later v1 checkpoint, sequencing by orchestrator, CEO informed (§14 O3); MS SQL first. **HRIS connectors**: M3 after a partner names one.
- **Sync to another domain ADM-046**: separate spec.
- **Mailbox, licence, M365 group, Teams blocks**: M2c / E2.14. **NTFS and home-folder blocks**: M3 (file-server agent). **Run script**: never.
- **Event-driven movers (E6)**, `directory_state` triggers: proposed, awaits the change feed.
- **MIG-14 switch, import of ADMP automations**: M2d-F5.
- **ServiceNow-originated leavers**: F4 creates Requests through F1; this spec adds nothing.
- **SMS and push reminders**; self-service links in reminders (M4).

## 12. Slices

| Slice | Content | FR / AC | Blocked on |
| --- | --- | --- | --- |
| S0 | Kernel contract L2, L3, L4, L7, L8 and the shared ADR amendment (L1 comes from M2c); security review | AC-37 plus contract tests `subjects_not_steps`, `controlled_not_allowed`, `earlier_phase_gate`; M2b-F5 approve-panel tests unchanged | none; blocks S3..S5 |
| S1 | Data source, batch upload, mapping, diff, guards, history of batches (no policy, no write) | FR-01..07, 35; AC-01..06, 20, 36, 45 | none (builds against nothing in the pipeline) |
| S2 | Policy object, versions, shadow, owner field, run history, schedules | FR-03 (Bind, adopt), 08..13, 15, 33, 34, 36; AC-07..09, 19, 43, 51, 56, 58 | S1; shadow needs only reads |
| S3 | Leaver policy: blocks, combined preview, Tier-0, volume limits, delayed delete | FR-14, 16..26; AC-10..18, 21, 22, 23, 29..35, 46..48, 52..55, 57 | S0, S2, F1 S0, **M2c composite-plan amendment (ADR-0005 "Amendment 2026-12-09 (M2c-F0)", reviewed and security-concurred at m2c-specs ed1cdf02b, on main at 594af79d4 with status "Proposed; ratification pending"; design hold released 2026-12-09; build waits for F0's first slice to land) §14.1 item 9 containing** per-member Permission/StepUp/AuditKind at Plan, token and Apply, the static Composable list and its O-case in CI (Q3), M2b-F4 (L5) |
| S4 | Joiner, mover, rehire | FR-28..31; AC-24..26, 28, 49, 50, 53 | S3, M2b-F4, M2c amendment (single-approval joiner), §14.1 item 9 (whole-Subject chunking, stable-key Subject for creates), F1 S2, M2b-F4's first `ad.user.create` slice (`generatePassword` non-SecretInput, confirmed by M2b 2026-12-09) |
| S5 | Reminders (ADM-047/ADSS-091) | FR-32; AC-44 | M2a-F5; independent of S0 |

**S0 + S1 + S2 + S3 meet the demo clause "a leaver policy with preview"; S4 meets "an HR-driven joiner".** S5 is the first cut if capacity runs short.

## 13. Open questions

| # | Question | Owner | Blocks | Decision |
| --- | --- | --- | --- | --- |
| Q1 | HR source: CSV file (upload/watched) is the M2d source; a customer-visible choice depends on the CEO's open question of the same name | CEO (orchestrator's open Q1) | FR-01 wording only | Spec follows the orchestrator's choice; revisit if Q1 answers otherwise |
| Q2 | Names of `lifecycle.policy.*` and `lifecycle.source.*` in the EP-6 catalogue | solution-architect | FR-33 | Added by S0 as named; confirm at review |
| Q3 | Whether M2c's composite-plan amendment covers lifecycle's needs (Subject chunking, per-member permission, static Composable list) | solution-architect, security-architect | S3, S4 | Review gate; no per-block fallback (§6a) |
| Q4 | Name of the `authn` Action revoking a person's sessions and tokens, if one exists | backend-engineer | FR-16 block 7 | Block shows unavailable until it exists |
| Q5 | Does Samba expose password expiry the way `password_expires` expects | directory-engineer | AC-44 | Check in S5; else AC-44 runs on dc1 |
| Q6 | Whether M2b ships templates | answered 2026-12-09: C18 = a, none in 2b | FR-28 profile | Closed: profile in the policy |

## 14. Decisions

**Orchestrator, 2026-12-09 (scope; the HR-source item depends on open CEO question Q1):** HR source is a CSV file in a watched folder (ADM-041); no HRIS connector in M2d. Joiner, mover and leaver are policies whose run is one operation through the pipeline, approvable via F1. Leaver blocks are ordered with one combined preview and the same `plan_hash`; Tier-0 accounts are blocked and shown; a per-run volume limit holds for approval above it; licence and mailbox blocks need M2c, NTFS is M3. Owner field on every policy and schedule; run history through the audit trail.

**Orchestrator, 2026-12-09 (revision 1, after architect review):** (A) The composite plan is **M2c's single kernel amendment** (E2.7 §14.1 item 1); lifecycle consumes it, S3/S4 depend on it; the review's smaller-design notes are input to it. (B) L2 and L4 stay M2d kernel work in S0, with the M2b-F5 approve-panel test check. (C) L5 reuses M2b-F4's typed `manager` and `accountExpires`. (D) Joiner creation uses M2b-F4's createUser, previewCreateUser, undoUserOperation and GET /operations/{id}. (E) No templates in 2b (M2b C18 = a): the joiner policy holds its own creation profile. (F) 2b bulk create is one Action over N items and group adds are separate; the single-approval 20-user joiner needs the M2c amendment. **O1** no secret in the joiner plan: disabled accounts with an apply-time random password, the help-desk reset sets must-change (revision 2, FR-28), first password via help-desk reset; lifecycle holds are capped at 72 h. **O2** policy scope, protected list and objectGUID binding; `employeeID` alone never binds. **O3** ADM-040 and ADM-146..148 are not cut from v1; they move to a later v1 checkpoint (M2 exit or M3), sequencing by orchestrator, CEO informed. Reminders stay S5. **O4** the declared approver is deleted; `AlwaysHold` replaced by F1 K8's rule; drift per F1 K6; feed `as_of`, hash and 10% shrink hold; tenant-wide daily ceiling, one active run per policy, budget reserved at approval.

**Product-manager:**
- **D1 "folder" is an upload.** DM-63.I1 (ratified domain model) forbids a server path; a watched UNC share would also need a credential and an egress rule. The folder is the source's blob prefix, filled by console or API token; a customer script can POST each file. If a customer insists on a path, that is a separate directional decision.
- **D2 ADM-040 and cleanup (ADM-146..148) are not cut from v1.** They move to a later v1 checkpoint (see O3). Reason for not building ADM-040 in M2d: it adds sealed credentials, an egress allow-list, verified TLS, introspection and query limits, and a Postgres-only source gives almost no parity (ME lists MS SQL, Azure SQL, Oracle, AWS SQL; only pgx is in the licence register). The `kind` enum leaves the door open.
- **D3 One engine, typed presets.** `joiner`, `mover`, `leaver` are presets over the generic composite run; `automation` gives ADM-104/105/107 without a second code path.
- **D4 Limits count people, not steps** (L2), and are mandatory; there is no "unlimited".
- **D5 Reset password is available but not in the preset**: it forces step-up approval on every automated run (L7); disable already stops sign-in.
- **D6 Delayed steps are separate operations** (FR-14): the kernel has no scheduled start and a day-0 hash cannot bind a plan made weeks later.
- **D7 Hide-from-GAL, mailbox, licence blocks unavailable** in M2d rather than faked.
- **D8 ADM-047/ADSS-091 in** as S5 because the expiry value already exists in reports and the directory search; email only.

## Changelog

- 2026-12-09 · created for M2d-F2 + F3 (draft)
- 2026-12-09 · revision 1 after architect review (B1..B3, M1..M7, m1..m6; orchestrator decisions A..F, O1..O4)
- Revision 2, 2026-12-09: Opus check fixes H1-H2, M1-M7, lows applied (plans/M2d-F23-spec-check.md).
- 2026-12-09 · FR-07 and FR-10 one sentence each, from MIG-14 review (switcher in approver exclusion set; epoch refusal and revalidate on owner change)
- 2026-12-09 · FR-10: policies only carry the owner (schedules none); a refusal never consumes work (MIG-14 Opus check M5, M7)
- 2026-12-09: FR-07, FR-08 (orphaned stops), FR-13, §6a L9/L10, §9 abuse case per chain ruling plans/M2d-F23-chain-ruling.md
- 2026-12-09 · M2d-W1A-DOCS: L3, L8, L9 and L10 written into ADR-0005 (§ Amendment 2026-12-09 (M2d-F2/F3), Proposed); TM-TB9-T17 to T20 added to the threat model.

## Appendix A. Acceptance criteria

```
AC-01 (FR-01) Given a source with a mapping When a 50 MB file, a 200,001-row file, a file with a 1,025-character value and an upload by a user without lifecycle.source.upload are sent
Then the first three are refused 400 naming the limit and the fourth 403; a valid 5,000-row file becomes one Batch with hash, uploader and counts
Evidence: test batch_limits; API output

AC-02 (FR-03) Given rows whose key duplicates in the file, matches two directory accounts, matches none, and one whose name equals an existing user but key differs
When the Batch is classified Then duplicate_key (both rows), ambiguous, new, new (never matched by name)
Evidence: test match_by_key_only

AC-03 (FR-04) Given an adopt Batch of 100 rows matching 100 existing accounts, then the same file again, then one row edited
When each is processed Then the first causes no change and 100 unchanged, the second is duplicate_batch, the third shows one changed
Evidence: test batch_adopt_and_diff

AC-04 (FR-05) Given status values "Terminated" (mapped), "Sabbatical" (unmapped), a row absent with absent_means_left off, and end dates in the future, past and 2 years ahead
When classified Then left, error unmapped_status, unchanged; the future date makes a due track, the past is immediate, the 2-year date is a row error
Evidence: tests leaver_signal_explicit, end_date_semantics

AC-05 (FR-06) Given last accepted Batch 1,000 rows and a new Batch of 880 with absent_means_left on, an older as_of with different content, a replay of an accepted hash, and an API upload whose SHA-256 mismatches
When each is uploaded Then held_shrink (no leavers planned), refused out_of_order, refused duplicate_batch, refused incomplete; accepting the held Batch needs step-up and is audited
Evidence: tests feed_shrink_hold, feed_replay_out_of_order, upload_hash_mismatch

AC-06 (FR-06) Given a file with 3% invalid rows, then 1%
When uploaded Then the first is refused with row-level reasons and the second proceeds with the invalid rows listed
Evidence: test invalid_row_threshold

AC-07 (FR-08, 09) Given an admin with lifecycle.policy.define When they activate a policy with no max_people_per_run, one selecting a Tier-0 OU, one selecting an unavailable block, and one whose activator lacks objects.user.disable over the scope, and one whose creation profile adds to a protected group
Then each is refused with its named finding; the policy stays draft; activation by token is held for step-up
Evidence: test policy_activation_findings

AC-08 (FR-08) Given v1 active and a run in flight When v2 is activated Then the run keeps v1 parameters, new firings use v2, v1 is immutable
Evidence: test policy_version_pinning

AC-09 (FR-10) Given a policy with execution_owner external When its schedule fires and a Batch arrives
Then no operation is submitted, history shows skipped_external_owner; switching back by an Action (F5 stub) runs the next firing
Evidence: test external_owner_refused; test external_owner_shadow_runs (a shadow external policy records its shadow run, submits nothing)

AC-10 (FR-18, E1) Given 12 leavers and the standard blocks When the run plan is opened
Then every person lists ordered steps with before → after and reversibility, totals per block, blocked people, gauge, plan hash; the directory write counter is 0
Evidence: test leaver_preview_no_write; screenshot

AC-11 (FR-19, E1) Given the AC-10 preview When Run is sent with that planHash on an unchanged directory, and again after one leaver's group changed
Then the first executes with the same plan_hash; the second is refused stale_plan and the page shows the new plan
Evidence: test preview_hash_equals_executed, stale_plan_refused

AC-12 (E4) Given a person page When "Offboard…" is used from search Then ≤ 5 interactions and ≤ 17 s to a confirmed run measured on the lab (Samba), not comparable to the ME figure of another environment
Evidence: Playwright run with interaction counter

AC-13 (FR-16, 17) Given a leaver with the standard preset (disable, groups, move) When run
Then disable is first for that person; group removals leave the primary group; the person ends disabled, in the destination OU, with only kept groups; read back from the DC
Evidence: lab run leaver_standard

AC-14 (FR-22a) Given a leaver policy When activation is attempted with limit 0, 101 against ceiling 100, and 10
Then the first two are refused; the third activates; raising the ceiling needs step-up and tenant-owner
Evidence: test volume_limit_mandatory_ceiling

AC-15 (FR-22b, TM-TB9-T4) Given limit 10 and a Batch of 40 leavers marked left (a bad feed) with no workflow definition
When the run plans Then it is held blast_radius with 40 people shown, nothing disabled, LDAP write counter 0; a tenant-owner who is neither owner, uploader, author, activator nor in the chain approves it
Evidence: test mass_leaver_held; kernel test kernel_hold_not_skipped_by_gate

AC-16 (FR-22b, L2) Given 8 leavers each with 6 steps and limit 10 When planned Then not held (8 people, 48 steps); with 11 leavers it is held; 2 leavers with 9 reports each under limit 10 are held (FR-24)
Evidence: test subjects_not_steps

AC-17 (FR-22c) Given max_people_per_day 25, 20 people already in submitted runs today, and a Batch of 10
When it plans Then MaxObjects is 5 and the run is held; with 25 used the run is deferred_volume, rows remain pending, owner alerted, none dropped; next day it plans
Evidence: test daily_budget_defer

AC-18 (E5) Given no policies When an admin creates "Standard leaver" from the preset and activates it Then ≤ 8 interactions and ≤ 120 s
Evidence: Playwright run

AC-19 (FR-12, 13) Given a policy firing retried after a crash, and a schedule down for 3 days
When it recovers Then one AutomationRun and one operation per firing; one catch-up firing, no burst
Evidence: tests run_idempotent_per_firing, schedule_no_burst

AC-20 (FR-11) Given a policy in shadow When a Batch arrives Then the run is recorded shadow with counts and digest; no operation exists; the LDAP write counter is 0
Evidence: test shadow_never_submits

AC-21 (FR-07) Given the uploader holds operation.approve over the scope and opens the held run
When they approve Then refused (not_approver, in chain), as is the policy owner; a third admin may approve
Evidence: test uploader_and_owner_cannot_approve

AC-22 (FR-20) Given a leaver who is a member of Domain Admins through a nested group, and 9 normal leavers
When planned Then the Tier-0 person has 0 steps planned and a blocked line naming the path, the other 9 plan; with stop_on_blocked the whole run is refused; the owner is alerted
Evidence: test tier0_leaver_blocked; lab on dc1 and Samba

AC-23 (FR-21, L4) Given disable fails for person 3 of 5 (lab fault) When the run executes
Then person 3's group removal and move are skipped earlier_block_failed, the other four complete, the run is completed_with_errors, "Retry failed people" makes a new operation held again by the gate
Evidence: test person_failure_isolated

AC-24 (FR-28; needs M2b-F4) Given a Batch of 20 new rows and a creation profile When the joiner run is approved
Then 20 accounts exist disabled in the profile OU with profile groups and naming, each bound key → objectGUID, no password in plan, preview, audit or log, enabled on the start date; no password is retrievable by anyone
Evidence: lab run joiner20; test no_secret_in_plan

AC-25 (FR-29, 30; needs M2b) Given 3 changed rows (title, department→OU, overwrite if_empty on a filled field) and one rehire
When run Then only changed fields are written, the OU move follows the rule table, the filled field is kept, the rehire is listed review and no duplicate exists
Evidence: tests mover_changed_fields_only, rehire_review

AC-26 (FR-26; needs F1) Given controlled on and no matching definition, then a matching manager-approves definition
When runs plan Then the first is held for kernel single approval and the second becomes a Request; neither runs unapproved
Evidence: test controlled_gate_class_hold

AC-27 (FR-15; needs M2a-F5) Given a failed run When it ends Then the owner receives a mail with counts and a link; without mail it shows in Home and the run list as not sent
Evidence: sink API output; test failure_notice_without_mail

AC-28 (FR-27; needs F1) Given an uploader who names an accomplice as manager of 40 joiners in the feed
When the Request resolves approvers Then the feed value never selects an approver (F1 ApproverBasis or the fallback); the accomplice is refused as decider
Evidence: test feed_manager_never_approver

AC-29 (FR-14) Given a leaver policy with delete after 30 days When run and the lab clock moves 31 days
Then the day-0 preview listed "Scheduled: delete"; the due run re-plans with its own hash and approval rules; a person re-enabled meanwhile is not deleted
Evidence: test delayed_delete_replan

AC-30 (FR-13) Given a run held 80 h with run_expires_after 72 h, with and without a matching definition When the timer fires
Then the operation is rejected through ExpireRequest, no write occurred, the run is expired, the people enter the pending queue and are re-planned at the next firing (FR-15)
Evidence: test stale_run_expires

AC-31 (FR-16, 25) Given the block list When an admin selects hide from address list, mailbox or licence
Then they are not selectable and each names its reason; run script does not exist; the API refuses them 400
Evidence: test unavailable_blocks_refused; screenshot

AC-32 (FR-23, 07) Given a row whose department column contains an OU DN and another containing "Domain Admins"
When a mover or leaver run plans Then neither value is used as a target; no move or group change results
Evidence: test feed_cannot_name_targets

AC-33 (FR-24) Given a leaver with 6 direct reports When the block runs Then the reports' manager becomes the leaver's manager (or the fallback), the plan states the 30-day fallback, and F1 resolves those reports' approvers to the fallback
Evidence: lab run reports_reassigned

AC-34 (FR-16 block 2, L7) Given a policy selecting reset password When an automated run plans
Then it is held step_up every time, the activation finding shows it, and the preset omits it
Evidence: test reset_password_always_held

AC-35 (FR-18, FR-31; needs M2c amendment) Given a tenant-owner raised the tenant daily ceiling to 20,000 until tomorrow, and 10,000 leavers over the per-run limit, held blast_radius and approved (the per-run ceiling is not raised)
When the preview is paged Then first page ≤ 1 s, ≤ 50 rows, cursor reaches the last; a 20,000-person joiner plan without secrets is chunked within the T-2073 heap bound
Evidence: tests preview_10k, bulk20000_lifecycle

AC-36 (FR-35) Given a 200,000-row file and a 20,000-person plan When processed
Then parse, validate and diff ≤ 60 s and the plan needs ≤ 50 inventory queries (asserted)
Evidence: load tests batch_200k, plan_query_count

AC-37 (L2, L3, L4, L5, L7) Given kernel contract tests When run
Then 100 steps over 10 Subjects with MaxObjects 10 is not held and 11 Subjects is; a controlled run is never Allowed; a controlled run's hold reason is `gate`; a controlled run over `MaxObjects` is `blast_radius`; a phase-1 step of a Subject with a failed phase-0 step is skipped; manager by GUID plans while a DN string, a deleted GUID or self is refused problem+json; StepUpWhen is true with reset password; M2b-F5 bulk approve-panel tests still pass
Evidence: kernel tests subjects_not_steps, controlled_not_allowed, earlier_phase_gate, manager_write_typed (runs in M2b-F4's suite), composite_stepup_when; M2b-F5 suite

AC-57 (FR-07, FR-06, FR-13) Given an admin with `lifecycle.policy.run` and `operation.approve` who is neither owner, uploader, author nor activator
When they accept a `held_shrink` Batch, press Run now on the resulting over-limit run, and try to approve it; and separately press Retry failed people and try to approve that
Then each approval is refused `not_approver` (in chain); a fourth admin may approve
Evidence: test trigger_and_acceptor_in_via

AC-58 (FR-03) Given an unbound key matching an in-scope account
When an admin Binds it without step-up, with step-up, and an adopt Batch of 100 matches is accepted with 99 confirmed
Then the first is 401 step-up-required; the second binds key → objectGUID, audited with before → after; the adopt binds only the 99 confirmed, the 100th stays `unbound_match`; a Bind or adopt match outside scope or in protected is refused `out_of_scope`
Evidence: tests bind_requires_stepup, adopt_binds_confirmed_only

AC-43 (FR-33, 36) Given a user with only lifecycle.policy.view When they call define, run or upload, and a user outside the tenant requests a run id
Then 403 and 404 identical to a missing id; each operation has exactly one x-permission
Evidence: tests lifecycle_permissions; make fitness-api

AC-44 (FR-32; needs M2a-F5) Given thresholds 7 and 1 days, 3 users expiring in 7 days (one with no mail), and the sink
When the policy runs twice the same day and again after one user changes their password
Then 2 mails in the sink, 1 skipped no_mail, no duplicate; the changed user restarts their thresholds; history counts match
Evidence: sink output; test reminder_once_per_threshold

AC-45 (FR-02, §9) Given a mapping with trim, date format, lookup and join, a column with =HYPERLINK() and a 1,025-character value
When previewed and exported Then transforms apply as defined, no expression language exists, the formula is neutralised by cellsafe on every export, the long value is a row error
Evidence: tests mapping_transforms, csv_formula_neutralised

AC-46 (FR-15, FR-34) Given a completed_with_errors run When the run list and a person are opened
Then counts per outcome, Request link and per-step results show; audit events carry ids, version, plan_hash and key hash, no row contents and no secret
Evidence: tests run_history_drill, audit_no_row_contents

AC-47 (FR-16 block 7) Given no authn Action that revokes sessions and tokens, then one
When the block list is read Then it is unavailable with its reason, then selectable and revokes the leaver's console sessions and tokens
Evidence: test revoke_console_block

AC-48 (FR-22e) Given manual_max_people 25 and a tenant daily ceiling of 100
When a technician offboards 26 people, then 25 four times Then the 26 is refused; the fifth call is refused daily_ceiling; each call is counted
Evidence: tests manual_max_people, manual_daily_cap

AC-49 (FR-28) Given two joiners whose names collide and create_lead_days 7
When run Then the collision resolves only by the profile naming rule or errors; accounts are created 7 days before the start date; enable runs on the start date
Evidence: tests naming_collision, lead_days_due_track

AC-50 (FR-30) Given an active row for a bound, disabled person with a lifecycle track, and one for a disabled account with none
When classified Then rehire (review by default; reenable needs step-up) and ambiguous; no duplicate account
Evidence: test rehire_rules

AC-51 (FR-03, FR-08; B2) Given a row key matching a protected service account, an account whose employeeID was edited after binding, and a matching employeeID on an unbound account
When classified Then out_of_scope, key_drift (owner alerted), unbound_match; no step planned for any
Evidence: tests protected_not_acted_on, key_drift, employeeid_alone_never_binds

AC-52 (FR-22c,d) Given two policies whose daily caps sum above the tenant ceiling, and two runs submitted concurrently
When both plan Then the tenant ceiling holds (row-locked budget, no overshoot); a rejected or expired run returns its people; a held run reserves on approval and an approval over the remainder is refused daily_ceiling; a raised daily ceiling reverts at its `until`
Evidence: tests budget_race, tenant_daily_ceiling, budget_returned

AC-53 (FR-29, FR-20) Given a changed row for a Tier-0 person
When planned Then the person has no planned step and a blocked line; other movers proceed
Evidence: test tier0_mover_blocked

AC-54 (FR-19, F1 K6) Given an approved held run and a leaver's group membership changed before queue
When the kernel re-plans Then the hash changed, the approval clears, the Request returns to its final stage with a diff, run_expires_after is not restarted; an unchanged directory keeps the approval; a chunked re-plan behaves the same
Evidence: tests drift_clears_approval, replan_same_hash_keeps

AC-55 (FR-13, FR-07) Given a run held and a second firing, and a policy's author and activator who also hold operation.approve
When the second fires and they try to approve Then the firing is skipped run_active; both are refused as approvers; Origin is automation whatever the request body says
Evidence: tests one_active_run, author_activator_in_via, origin_module_set

AC-56 (FR-15) Given a run expired after 48 h and a delta feed that never repeats its rows
When the next firing occurs Then the people are re-planned from the pending queue; those older than pending_max_age are re-validated against the directory first
Evidence: test pending_queue_replan
```
