---
title: Roadmap v2 draft — M3 and later, cut by capability
date: 2026-12-15
updated: 2026-12-15
status: draft
owner: solution-architect
---

# Roadmap v2 (draft, revision 2): M3 and later, cut by capability

Proposal only. It does **not** replace [roadmap-skeleton.md](roadmap-skeleton.md), which stays the
record until the CEO accepts a cut. **M2 stays as built** (E2.1–E2.14, checkpoints 2a–2d, exit demo;
[m2-plan.md](m2-plan.md), [m2c-plan.md](m2c-plan.md)). Scope lock, §4 retire conditions and §5 account
profiles: [v1-scope-options.md](v1-scope-options.md). Revision 2 answers two adversarial reviews; the
change log is §12.

Conventions as in the skeleton. **Estimate** = analyst arithmetic, not a measurement. `[ASSUMPTION]`,
`[UNVERIFIED]`, `[CEO-FORK]`, `[DISCOVERY]` keep their meaning. Partner names never appear here.
"Row" = a row of `knowledge/business/competitive-analysis/feature-parity-matrix.csv` (578 rows).

## 0. Why re-cut

The skeleton cuts by ManageEngine (ME) product, so one capability lands in two or three milestones.

| Defect | Skeleton | Fix here |
|---|---|---|
| Audit/history three times | M2 own actions, M3 "who", M3 ADAP import | One event model (P2) decided before M3; history, "who" and import write to it |
| Undo/recovery three times | M2 undo, M3 backup, M5 cloud recovery | One snapshot and recovery service (P3); producers arrive per milestone (§2 states which) |
| Help-desk reset twice | M2 console, M4 assisted reset | M4a adds factors and approvals to the M2 flow; no rebuild |
| MFA three times | M2 admin MFA, WebAuthn, OTP; M4 "rebuild" | One authenticator service (P1) is the EP-10 host built in M2; M4a only adds factors |
| One importer per ME product | E2.11, E3.9, E4.2 | One adapter framework (P4); each adapter ships with the capability it imports into |
| Alerts and notifications twice | E2.10, E3.5, E4 | One sink (P5): e-mail and webhook in M3, push/SMS owned by M4a |
| Writes before audit/backup | M2 delete-class jobs | Pilot gate G5: delete-class jobs stay preview-only until a restore drill passes (built on M2 code) |
| Pilot at 2c | skeleton row 2c | Pilot at M2 exit behind a 16-item gate (§4) |
| M3 overloaded | collector, file agent, backup, ADAP import, ADMP residuals | M3 splits in three demos (3a, 3b, 3c); file agent moves to its own milestone; residuals to the pool |
| M4 gated on an enrolment never started, two open forks | LSA signing, IdP, macOS/Linux | M4a ships no Windows-native code; M4b gated; IdP and macOS/Linux leave M4 (pool) |
| M5 not one demo | RMP, M365MP, ERP, GPO, governance, Google, SaaS | Mail/M365 estate and file estate are separate demos; the rest is pulled slice by slice |
| 10 ew per factory-week unmeasured | skeleton header | Estimates are in engineer-weeks; ratio flagged; re-baseline recipe (§7) |

**Scope vs estimate.** M3 narrows in scope (file agent and ADMP residuals leave) but its estimate **rises**
against the skeleton's 25–45 fw. The skeleton figure was a calendar-anchored judgement. The row sum of
the skeleton's own M3 scope (all 115 P2 must/should rows, deduplicated) is 308–846 ew before any
allowance, and 250–450 ew is below its low end. The rise comes from the method (§7), not new scope.

## 1. Cut rules

1. **One capability, one milestone.** A milestone ships a capability from collection to UI to recovery,
   once. Later milestones add a producer, method or adapter to a shared piece, never a rebuild.
   **Accepted exceptions (decided, not accidental):** E1 the leaver policy (ADM-043/044/045) ships its
   directory, licence, group and mailbox-free blocks in M2 and its NTFS block (ADM-045, Windows
   file-server agent) in the file-estate milestone; E2 AD and Entra recovery ship in M3b while mailbox,
   Exchange and DNS recovery ship in the mail milestone; E3 audit covers AD and Entra at M3, file events at
   the file milestone and Exchange audit at the mail milestone. Each exception is named in the
   retirement matrix (§5.0) so no account is promised more than shipped.
2. **Dependencies run forward only.** A milestone may need earlier milestones and its own entry gate. An
   unsettled outside fact becomes a dated start-now item (§3) or a fallback on the cut line. §6 is a table
   whose check fails the build if a "needs" points to the same or a later milestone.
3. **Shared pieces get an ADR and a fitness ticket before their second consumer** (§2).
4. **Adapters follow destinations.** An importer adapter ships in the milestone that makes the product
   retireable.
5. **Each milestone ends in a scene the CEO can judge** plus a buyer line with a number.
6. **Windows-native code is isolated** (agent modules, password filter, credential provider).
7. **Platform matrix stated per capability;** asymmetry is a decision.
8. **Every must/should row has exactly one home** (§10). A named fitness ticket checks it.

## 2. Shared platform pieces (build once)

Numbers below reserve ADR files. `ls knowledge/development/decisions/` shows ADR-0001–0018, with **0017
used twice** (group-member writes; import-rule waivers). New ADRs take **0019 and up**; each author creates
the file at once to claim the number (adr skill) and re-checks the directory first.

| ID | Piece | What it is | State after M2 | ADR | Fitness ticket (to file) | Built when |
|---|---|---|---|---|---|---|
| P1 | Authenticator service | EP-10 `platform/authn` plus a **factor registry** and **enrolment store** | Password, TOTP, WebAuthn (T-0772), ENH-09 OTP exist | ADR-0023 (written at start of M4a; freeze deferred until then) | FF-P1: a factor registered outside the registry fails CI | M4a |
| P2 | Event and audit store | One query surface and one event shape `{origin, actor, target GUID, action, before/after, time, source}` over two stores: ADR-0005 chain (own actions) and a partitioned, batch-signed store (native, Entra, imported) | Own-action chain exists | ADR-0019, **after** the S5 spike result | FF-P2: only `platform/audit` and `platform/events` may write `audit_*`/`event_*` tables; a **third write path** (any other package, including importers and collectors) fails CI; sqlc table-owner check | M3a |
| P3 | Snapshot and recovery service | Snapshots keyed by `objectGUID`, recovery-plan builder, restore executor as an ADR-0005 Action | Foundation exists (MIG-18, undo) | ADR-0020, M2 close-out | FF-P3: no restore code outside the Action pipeline | M3b |
| P4 | Adapter framework | `ImportAdapter`: intake, hostile-file limits, classifier, fidelity report, proposals, step-up apply, technician mapping | ADMP importer in M2c | ADR-0021, **interface review against [e2-11-migration-importer.md](../../product/specs/e2-11-migration-importer.md) now (S10)** | FF-P4: an adapter that does not implement the interface cannot register; no per-product importer package | M2 check; M3c, M4a, M5 adapters |
| P5 | Notification sink | `platform/notify` behind one rate-limited audited interface. **M3 owns e-mail and webhook only**; push app, SMS gateway and push relay are M4a deliverables | SMTP, SIEM, ITSM (E2.10) | ADR-0022 (channel contract), start of M3 | FF-P5: no SMTP/HTTP egress outside the sink | M3a; channels M4a |
| P6 | Agent host and module contract | `cmd/agent`, `internal/agentmodules/<id>`, fleet contract, signed policy | `addc` module skeleton in tree | **ADR-0006 and ADR-0007** (both `proposed`; ratify), ADR-0008 ratified | FF-P6: [agent-host-fitness-rulings.md](../../development/decisions/agent-host-fitness-rulings.md) checks promoted to CI | M3a; `fileserver` module in the file milestone |
| P7 | Windows-native lane | `native/` Rust workspace, signing, LSASS/LogonUI review rule | None (`native/` does not exist) | ADR-0024, start of M4b | FF-P7: native code builds only in the signed lane; review marker required for `credprov`/`passfilt` paths | M4b |

**Producers honestly:** P2 and P3 get a new producer in each later milestone (file events and ACL
snapshots at the file milestone, Exchange audit and mailbox/DNS recovery at the mail milestone). The
interface is frozen at M3; producers are additions, which is why they are not rebuilds. **Single-architect
risk:** all seven ADRs have one author (§9); order is P3 and P2 (close-out), P5 (M3 start), P1 (M4a), P7
(M4b).

## 3. Start now, before M2 ends

Today is 2026-12-15. Dates are proposals. Items that spend money or leave the building are CEO calls (§8).

| # | Item | Why now | Owner | Start by | Done when |
|---|---|---|---|---|---|
| S1a | **Code-signing certificate** for MSI and signed updates | Pilot gate G1 (signed updates). Decision draft is [release-signing-hsm-kms-decision-prep.md](../../development/decisions/release-signing-hsm-kms-decision-prep.md) (`draft`) | devops-engineer, security-architect; CEO approves spend | 2026-12-16 | Certificate in the pipeline; release key custody per [release-signing-key-custody.md](../../development/architecture/release-signing-key-custody.md) |
| S1b | **LSA plug-in signing enrolment** | Separate decision, §8 F1. Not a pilot-gate item; gates M4b | CEO | Decide at M3 scope lock (recommended) | Per option chosen |
| S2 | **Partner discovery** | Unblocks DC agent vs WEF, Exchange helper, ADSSP use, NAS, M5/M6 order, ADAP and DC event volumes, Windows Server versions in use. Condition (Windows demo passed) met 2026-12-08 | service-manager; CEO OKs text, names accounts | Send by 2026-12-18 | Replies by 2027-01-15; profiles in `partnerships/` |
| S3 | **Pentest vendor** | [pentest-programme-prep.md](../../development/decisions/pentest-programme-prep.md) §6: go-ahead T minus 20 weeks, booking T minus 16, 3–5 week window. T = frozen pilot release candidate | security-architect; CEO books | CEO go-ahead 2026-12-21; quotes by 2027-01-15; book by 2027-01-22 | Booking with an earliest-start date. If it cannot meet T, scope falls back to option B and the pilot date moves |
| S4 | **Agent module contract** (the 2026-10-02 direction "D-0003"; the board's D-0003 is the lab decision) | ADR-0006/0007 are `proposed`. UEM compatibility is a review note, **not a gate** | solution-architect | 2026-12-17 | Both ratified by 2027-01-31 |
| S5 | **Event-ingest spike at 15,000 events/s including file-server events** (E1.5, never run) | Sizes P2 once for all producers; steady target is about 3k events/s per collector (FEAS §6.2). P2's ADR waits on this result | directory-engineer, windows-engineer | 2027-01-04 | Throughput, p95 lag, store size per million events, and query time at 100M and 1B rows measured; recorded in ADR-0019 |
| S6 | **ADAP and ADSSP lab installs** (E1.3 did ADMP only) | Adapter and history formats are `[UNVERIFIED]`; counsel review of reading ME data is `[TODO]` (MIG §9, v1-scope §8 Q5) | devops-engineer; service-manager (counsel) | 2027-01-11 | Both installed with sample data; export and DB formats written down |
| S7 | **Password-filter fail mode** ([draft](../../development/decisions/passfilt-fail-mode-decision-prep.md)) | M4b scope | security-architect | 2027-01-18 | Decision recorded |
| S8 | **Throughput baseline** | Every estimate rests on it | project-manager | 2026-12-31, then each M2 checkpoint | ew per factory-week table |
| S9 | **Push app, SMS gateway and push relay: vendor choice and licence check** | M4a owns these; licence register applies | backend-engineer; CEO if vendor spend | 2027-02-01 | Choice recorded before the M4a scope lock |
| S10 | **P4 interface review against the e2-11 spec** | The M2 importer must not merge as ADMP-specific | solution-architect | 2026-12-17 | Review note on the importer ticket before it merges (by 2026-12-22); if not adapter-shaped, fix there, not in M3 |
| S11 | **G5 restore-drill ticket** (M2 close-out, on M2 undo/snapshot code, not P3) | Pilot gate | backend-engineer, ad-expert | 2026-12-21 | Drill passes on the lab |
| S12 | **E2.14 decision**: the Exchange helper is built in M2 only if S2 shows on-prem or hybrid Exchange at a pilot account; then M2 builds a **minimal sidecar skeleton** (typed client plus host, two operations: ADM-026/070) that the mail milestone extends, not rebuilds. Otherwise E2.14 **does not ship in M2** and such an account cannot retire ADMP or join the first pilot. This replaces FD-04's "otherwise M3" (needs director ratification) | S2 | factory-director | 2027-01-15 | Recorded |

CEO budget: only F1, F2, F3 (§8) are filed now (three-open limit).

## 4. Pilot entry gate (applies at M2 exit; no exceptions)

The pilot starts at **M2 exit**, as a parallel run: preview-only automations, nothing decommissioned
(PILOT scope). Source: [pentest-programme-prep.md](../../development/decisions/pentest-programme-prep.md)
§6a — answers recorded 2026-12-09, **given by the user to the M2 controller and relayed; the user did not
say whether the CEO confirmed them**. F4 (§8) asks the CEO to confirm. **Pilot date = the later of M2 exit
and completion of the G4 retest.** No gate is waived; a red gate moves the date. An account that needs
something not shipped (on-prem Exchange without E2.14) is not eligible for the first pilot.

| # | Gate | Pass condition (numbers are `[ASSUMPTION]` until a partner sets them) | Owner |
|---|---|---|---|
| G1 | Signed updates and rollback | Signed staged update applies; a deliberately bad update rolls back within 10 min; on Windows and Docker profiles, also under HA | devops-engineer |
| G2 | No Domain Admin install | Install transcript on the WS2025 lab; service identity has no Domain Admin membership (MIG-12) | directory-engineer |
| G3 | Import never copies stored secrets | CI check: seed 20 canary secrets in an ME dump, import, grep database, blob store, logs and fidelity report: zero hits | security-architect |
| G4 | Pentest of the exact build | Vendor tests a **frozen release candidate**. After fixes either the retest covers the **same hash with no code change**, or fixes ship as a **signed fix-delta** the vendor retests. The pilot build is the retested hash or that delta. Any other change means a new hash and a delta review. No open critical or high | security-architect |
| G5 | Delete-class jobs preview-only until restore drill passes | Built on M2 undo/snapshot code (S11). Delete a user and a group with 200 members; restore from the audit record; 100% of attributes and memberships back except those flagged non-revertible **before** execution; ≤ 5 min. Also a 1,000-object delete job undone in ≤ 15 min | backend-engineer, ad-expert |
| G6 | Audit chain verified | `cmd/auditverify` over a 1M-entry lab chain finishes in ≤ 15 min with 0 breaks; a single altered row is caught at that row; checkpoints anchored at ≤ 1 h intervals | backend-engineer |
| G7 | Product backup restore | Restore on both profiles; RPO 24 h, RTO 4 h | devops-engineer |
| G8 | Kill switch | One operator action freezes tenant writes: 0 writes start after 5 s; an in-flight job finishes its current step, becomes `paused`, and can be resumed, discarded or undone; drilled with a 100-object bulk job | backend-engineer |
| G9 | Partner, terms, counsel | Checkable list: pilot agreement id on file; decisions Q1, Q2, Q5 answered with D-ids; counsel memo on reading ME data filed; `partnerships/` profile exists | CEO, service-manager |
| G10 | Support capacity | Named engineer per pentest-scope component; on-call rota covering the pilot window; triage drill: a seeded critical finding acknowledged ≤ 4 working hours | project-manager |
| G11 | Scale run | 100,000-object forest: full sync completes ≤ 2 h; list p95 < 300 ms; search < 1 s (engineering-standards §7 budgets, extended from the 50k fixture) | test-engineer |
| G12 | Partner-data handling and retention | Data inventory of what the pilot tenant holds; retention period stated; encrypted at rest; end-of-pilot purge verified: 0 rows and 0 blobs for the tenant within 24 h | security-architect |
| G13 | Pilot rollback and uninstall | Uninstall plus the ENH-08 wizard reversal leaves the ACL diff against the pre-install snapshot at zero; ≤ 2 h | directory-engineer |
| G14 | Upgrade test | N−1 to N on both profiles with data, under HA, no data loss | devops-engineer |
| G15 | Incident drill | Tabletop and live: leaked service credential; keys rotated; partner informed ≤ 24 h per disclosure policy | security-architect |
| G16 | Go/no-go threshold (set before the pilot starts, read at its end) | Go if: ≥ 90% of the partner's tracked ADMP tasks done in activeDIQ in parallel; 0 data-loss incidents; 0 writes without an audit record; top-10 task times at or under the ME baseline; no open critical or high finding. No-go path: 4-week remediation then one re-run; second no-go ends the pilot and records why (§9) | factory-director, CEO |

## 5. Milestones

Row ranges come from the CSV by the rule in §10; rows already in M2 are excluded. Ranges list must and
should rows. Platform matrix per milestone is given where it differs from "server on both profiles".

### 5.0 Retirement matrix: "can retire if…" by account profile (v1-scope §5)

| Profile | M2 exit | M3a + M3b (AD and Entra auditing, undo) | M3c (ADAP switch) | M4a | M4b | Mail/M365 (M5) | File estate (M6) |
|---|---|---|---|---|---|---|---|
| ADMP Standard only | ADMP, if no Exchange helper need | — | — | — | — | — | — |
| ADMP Pro (± M365 tab) | ADMP, unless backup add-on, NTFS, GRC, dynamic groups, on-prem Exchange (v1-scope §4 #1) | Backup add-on (ADM-149–153) | — | — | — | EXO mailboxes, M365 canned reports | NTFS management |
| ADMP + ADAP | ADMP | ADAP's AD and Entra auditing, **only if** no file/NAS auditing and no long-tail rows (pool M7h) used | History comes across; no ADAP read-only copy needed | — | — | — | ADAP file auditing |
| ADMP + ADSSP | ADMP only if ADSSP approvals and assisted reset unused (§4 #2) | — | — | ADMP may go: approvals no longer need it (ADM-124) | ADSSP fully, **only if** no SSO/IdP or RADIUS rows used (pool M7j) | — | — |
| AD360 / 3+ products | ADMP | ADAP (as above) | ADAP | ADSSP web half | ADSSP rest | RMP rest, M365MP, ERP | then the shell after the last component (SUITE §1.3) |
| ADAP-only | Nothing | **Conditional:** viable only if no file/NAS and no pool-M7h rows used | Yes | — | — | — | Yes for file auditing |
| ADSSP-only | Nothing | — | — | Web SSPR, enrolment, MFA for web | Logon-screen reset, native filter | — | — |
| Heavy on-prem Exchange | ADMP only if E2.14 shipped (S12) | — | — | — | — | ADM-063/064 mailbox management; ADMP full retire | — |

Order of M5 and M6 when discovery is silent (S2 unanswered by M4a scope lock): **mail/M365 first.** It
retires three ME products, needs no new customer-side agent and reuses Graph and the sidecar; the file
milestone needs another install on customer servers and the effective-permissions long pole. Swap if the
pilot uses file auditing or NTFS management.

### M3a — Know who

**Scene.** An admin changes a Tier-0 group's membership in ADUC. Within seconds activeDIQ shows who, from
which host, before and after. A notify-only alert reaches e-mail and webhook. The CEO runs the audit
report "membership changes, last 7 days" from the library.
**Buyer line.** "An auditor asks who changed this group last Tuesday and what it was before; the answer is
on screen in under 60 s from a store sized from the partner's own ADAP volume. The event-to-alert p95 is
under 60 s." Store size = partner events/day × retention days, taken from discovery (S2); until it
arrives, the lab uses a floor of 100M events. (The earlier "50M events in 90 days" was about 6 events/s
and said nothing about collector load; the 3k events/s figure is the sustained ingest target, proven by S5.)
`[ASSUMPTION]`
**Epics.** 3a-1 DC collector as `addc` module (P6 ratified and accepted) with a normaliser behind a
collector interface; WEF receiver is a second source on the same normaliser. 3a-2 P2 store and query
surface; "who" and before/after on the object timeline. 3a-3 Entra sign-in and directory audit as a source,
hybrid correlation. 3a-4 Logon, lockout, privileged monitoring; audit report library on the M2 report
engine; ADM-122/123 (scheduled execution, failed-object notifications), which use the P5 sink. 3a-5
Notify-only alert rules (e-mail, webhook). Parity: ADA-1–14, 21–28, 37–38, 41–42, 46–47, 49, 54, 72–73, 80,
92–94, 97–98, 100–106, 108, 110, 113–115, 117–119; M365-12; ADM-122–123. ENH-12.
**Owns.** P2, P5 (e-mail, webhook), P6 acceptance.
**Matrix.** Server: both profiles. DC agent/WEF: Windows DCs; supported versions WS2016–WS2025 `[ASSUMPTION]`,
confirmed against S2 replies. Entra: Graph.
**Entry.** S4, S5, S2 (DC agent vs WEF; default agent), ADR-0019 after S5.
**Pentest.** Delta test of DC agent, fleet protocol and ingest (pentest prep component 5 minus the password
filter), booked 16 weeks before M3a exit. Must pass before any agent is installed on a partner DC.
**Cut line.** Entra source slips to M3a.1; WEF-only with 1k events/s per collector if agents are refused;
audit report library trimmed to the 20 most used. Never cut: P2 interface, the `origin` field.
**Estimate** (§7): range 302–802 ew; **P50\* 552, P90\* 802**. No calendar dates until re-baselined from M2
actuals.
**Forks.** None. (Pentest booking: F2.)

### M3b — Undo

**Scene.** A native change to a Tier-0 group is detected, alerted, and a second admin approves "revert";
the group is back, verified. The CEO then restores a deleted OU subtree with memberships from a recovery
plan, and sees the plan before it runs.
**Buyer line.** "A malicious Tier-0 change is reverted in three clicks from the alert; a 500-user OU subtree
is restored with memberships in under 10 minutes from a plan the admin reviewed; every restore leaves an
audit record." `[ASSUMPTION]`
**Epics.** 3b-1 P3: backup schedule, versions, Backup Explorer, quick recovery, recovery plans, bulk and
point-in-time rollback, restore executor as an Action; Entra user and group snapshots through the same
service. 3b-2 ENH-22 detect, attribute, revert: the **alert is only the trigger**; revert works from the
timeline with no alert. 3b-3 Event-driven automation, webhooks (ADM-108–111, 113). Parity: ADM-108–111,
113, 149–154, 156; ADA-90–91, 95–96; RMP-1–14, 16–19, 22, 26–27, 37–41, 45, 47; I360-5, 8.
**Owns.** P3. **Matrix.** AD: Recycle Bin plus snapshots; Entra: soft-delete plus snapshots. Passwords
cannot be restored (ADM-152 note); flagged before execution.
**Entry.** P3 ADR (M2 close-out); G5 drill already passed. **Pentest.** Revert path and restore executor in
the M3a retest window if M3b ends within 8 weeks of it; otherwise a small separate delta.
**Cut line.** Entra snapshots, then bulk rollback; keep Tier-0 revert with approval and the Backup Explorer.
**Estimate:** range 134–345 ew; **P50\* 239, P90\* 345**. No calendar dates until re-baselined from M2 actuals.

### M3c — Switch ADAP

**Scene (two).** (1) The CEO opens an object and sees its history across three origins: own actions,
native events, and imported ADAP events labelled *imported*. (2) The ADAP agent-swap kit shows no duplicate
audit GPOs. Scene 1's imported history is gated on S6; scene 2 and EVTX import are not.
**Fallback if ADAP history cannot be imported** (formats or counsel): the demo shows the fidelity report
classifying every ADAP item as imported, rebuilt by hand, or lost; an EVTX file import with the *imported*
label; and the partner keeping ADAP read-only for old history while activeDIQ holds history from the cut-over
date. That is guided rebuild, and the retire claim becomes "AD and Entra auditing from cut-over date".
**Buyer line.** "ADAP's last 12 months of change history is searchable in activeDIQ within 4 hours of
import, every imported record labelled, 99% of records resolved to a live or tombstoned object."
`[ASSUMPTION]`
**Deleted-object resolution rule.** Imported records name targets by DN, SID or name. Resolve by SID first;
then by DN against inventory and tombstones as of the event time. If unresolved, keep the original strings
as `unresolved_target`, searchable, **never joined to a live object by name or DN alone** (names are reused);
a later object joins only when its SID matches.
**Epics.** 3c-1 ADAP adapter (config, rules, alert profiles) on P4 and history bridge into P2 with
`origin=imported`. 3c-2 EVTX import as another imported source; compliance packs. 3c-3 Agent-swap kit
(MIG-11), duplicate-GPO guard (MIG-08), parallel-run comparator for ADAP events. Parity: ADA-99
(compliance); MIG-02, 07, 08, 11; ENH-06.
**Owns.** One P4 adapter. **Entry.** S6, counsel review (G9 dependency), S2 for ADAP volumes.
**Pentest.** Importer hostile-file limits are covered by the G4 scope for the importer; ADAP adapter by the
M3a delta. **Cut line.** History bridge to guided rebuild (above). **Estimate:** range 45–109 ew; **P50\* 77,
P90\* 109**. No calendar dates until re-baselined from M2 actuals.

**M3 exit.** ADAudit Plus for **AD and Entra auditing** (not file, NAS or long-tail rows), RecoveryManager
Plus for AD and Entra identity objects, the ADMP Backup add-on. Accounts per §5.0. ADAP-only accounts are
viable only on the stated conditions.

### M4a — Self-service and one authenticator service

**Scene.** A user who has never enrolled opens the portal on a phone, proves identity with a factor the
system already holds (TOTP, WebAuthn or an e-mail OTP to a contact held in AD/HR), resets a forgotten
password and is unlocked. A help-desk agent verifies a caller the same way and resets; the audit trail names
the factor. **Push is shown only if the push app exists at the demo date.** A pilot OU shows every user
with a working reset factor on day one.
**Buyer line.** "A user resets a forgotten password in under 90 s without the help desk; an agent verifies and
resets in under 45 s; 95% of a pilot OU has a working factor on day one without action." `[ASSUMPTION]`
**Epics.** 4a-1 P1 factors and enrolment store; MFA policy; the no-skip-MFA rule (STRAT §7.2 #3); old
admin/help-desk factor code deleted in the same change. 4a-2 SSPR portal (reset, unlock, change, Entra SSPR,
branding). 4a-3 Enrolment and carry-over, ADSSP adapter on P4 (ENH-03, MIG-09). 4a-4 Assisted reset and
approvals on the M2 workflow engine (ADM-124). 4a-5 **Push app, SMS gateway and push relay** (S9; vendor
and licence). Parity: ADM-6, 124; ADSS-1–19, 21–29, 31–36, 38–41, 43–48, 50–53, 87–88, 90, 92–96, 110–116,
118–125, 128, 130, 133–134, 136; I360-11, 18–19, 21. **Not promised:** SSO/IdP and RADIUS (pool M7j).
**Owns.** P1, push/SMS channels of P5. **Matrix.** Internet-facing portal on both profiles; no
Windows-native code; Entra SSPR defers to Entra for cloud-mastered accounts.
**Entry.** ADR-0023; S9; S6 (ADSSP); S2 (ADSSP usage).
**Pentest.** Delta test of the internet-facing portal (component 4). No portal on the internet before it passes.
**Cut line (in order).** 1 **push** (and its app/relay); 2 SMS; 3 conditional access and branding rows;
4 ADSSP adapter becomes a guided runbook. Never cut: factor-registry interface, no-skip-MFA rule.
**Estimate:** range 259–576 ew; **P50\* 417, P90\* 576**. No calendar dates until re-baselined from M2 actuals.
**Forks.** F5 (IdP build/integrate) applies only to the M7j slice.

### M4b — Native password control and the logon screen (Windows-native)

**Scene.** A user at the Windows logon screen resets a forgotten password after MFA and signs in. A password
set in ADUC that is on a breached list or breaks policy is rejected at the DC.
**Buyer line.** "A locked-out user resets from the logon screen in under 2 minutes; a violating native
change is rejected in under 1 s with a message the user can act on." `[ASSUMPTION]`; fail mode per S7.
**Epics.** 4b-1 Password filter GA with breached-password ban (ADSS-97–105, 108–109, 132). 4b-2 Credential
provider GA: logon-screen reset and unlock, endpoint MFA (logon, RDP, UAC, offline), cached credentials
(ADSS-54–65; I360-12, 14–15). Expert human review of LSASS/LogonUI code (STRAT R4). **Owns.** P7.
**Matrix.** Windows only. macOS/Linux login is out (pool M7f).
**Entry.** LSA signing in hand (F1); S7; a Windows lab with RunAsPPL. **Testing note** `[UNVERIFIED]`: an
unsigned LSASS plug-in may not load under RunAsPPL, so any audit-mode build needs a lab with PPL off or a
signed test build; no unsigned "audit-mode first" shipment is planned.
**Pentest.** Separate delta: filter, credential provider, red team. **Cut line.** Credential provider slips
alone; if signing is not in hand 12 weeks before the planned 4b-1 start, M4b moves behind the next milestone.
**Estimate** (Windows-native uplift applied): range 240–497 ew; **P50\* 368, P90\* 497**. No calendar dates
until re-baselined from M2 actuals; no M2 data exists for Windows-native work.

### M5 — Mail and M365 estate

**Scene.** A leaver runs on AD and M365 together: mailbox converted to shared, delegated to the manager,
licence removed, previewed first. Then a deleted mailbox and a deleted Entra group are restored from a plan.
**Buyer line.** "A full AD plus M365 leaver, including mailbox conversion and delegation, takes under 3
minutes of admin time from preview to verified; a deleted mailbox is restored in under 10 minutes."
`[ASSUMPTION]`
**Epics.** 5-1 PowerShell sidecar: **extends** the minimal M2 skeleton if S12 built one, otherwise built here
(`proc`, `pslit`, `psx`, `pshost` were never cut). 5-2 Exchange on-prem and Online mailbox management
(ADM-54, 63–69, 71, 163, 165–168; ADM-28). 5-3 M365 and Exchange reports, auditing, Teams (M365-1–3, 6, 8–11,
13, 15–17; ERP-1–4, 6–10, 15; ADM-88, 94). 5-4 Mailbox, Exchange and DNS producers into P3 (RMP-15, 23–25,
28–34). 5-5 Adapters: RMP, M365MP, ERP. Custom scripts (ADM-112) need the sidecar and land here.
**Entry.** Graph + EXO certificate smoke test (M1 spike (b) fallback), directory-engineer, start in M4a.
**Matrix.** On-prem Exchange: Windows PowerShell remoting only. Exchange Online and Graph: both profiles.
**Pentest.** Delta test of the sidecar (argument injection, remoting credentials). **Cut line.** Teams and ERP
reports. **Estimate:** range 143–363 ew; **P50\* 253, P90\* 363**. No calendar dates until re-baselined from
M2 actuals.

### M6 — File estate (file-server agent)

**Scene.** "Who can reach the HR share and who touched it last week" answered with effective permissions and
the access log. A leaver's ADM-045 NTFS block runs on a large tree, previewed then verified.
**Buyer line.** "A file-server owner learns who accessed a folder last week in under 60 s; a leaver's NTFS
access is previewed and removed across 10,000 folders in under 15 minutes, resumable, old ACLs kept for
undo." `[ASSUMPTION]`
**Epics.** 6-1 `fileserver` agent module (P6): auditing, NTFS reads, effective-permissions engine (FEAS §6.2
long pole; also lets ENH-08 verify). 6-2 NTFS management and reports (ADM-78–82, 91). 6-3 ADM-45 NTFS block
(exception E1). 6-4 NAS auditing (ADA-55–65) only if S2 shows demand. Events go to P2, ACL snapshots to P3.
**Entry.** Effective-permissions golden tests re-run on the Windows lab (ad-expert, start M4a); S2 acceptance
of a second agent install. **Matrix.** Windows file servers only; NAS may be asymmetric per vendor.
**Pentest.** Delta test of `fileserver` module. **Cut line.** NAS auditing and sized reports. **Estimate**
(Windows-native uplift applied): range 200–495 ew; **P50\* 347, P90\* 495**. No calendar dates until
re-baselined from M2 actuals.

### M7+ — Pulled slices (not a milestone)

Each slice has its own scene and scope lock, pulled by a named lead. Counts are must/should/could.

| Slice | Scene | Rows (CSV) | Gate or fork |
|---|---|---|---|
| M7a GPO editing and GPMC reports | A GPO change previewed, approved, applied, undone | ADM-72, 74–76, 90 | XL; GPMC helper |
| M7b Governance and access analysis | An access review closes with revocations executed | ADM-170, 174–180; ADA-88–89 | GRC is Pro-only; ENH-26 candidate |
| M7c Google Workspace | Joiner gets a Google account from the same template | ADM-29, 95, 155; RMP-35 | A lead needs it |
| M7d SaaS profile and MSP | A second tenant onboards in under 10 min on the hosted profile | E5.6 (no rows) | `[CEO-FORK]` F8; full retest |
| M7e AI operator | Assistant proposes; preview, approve, undo | ADM-181–184; ENH-20 | `[CEO-FORK]` F7 |
| M7f macOS/Linux login | A Mac user resets at login | E4.9 (no rows) | XL; default not built |
| M7g Long tail | Mobile, AD migration, convergence (D-0003 "later"), deferred could rows | ADM-31, 144, 171–173, 185–187, 196–197, 199–203, 211; ADA-109, 120; ADSS P4 rows; M365-14, 19; ERP-13, 16; I360-6, 10, 16–17 | Re-triage per lead |
| M7h Audit long tail | ADAP rows an account actually uses | ADA P4 rows (17 should, 23 could): ADA-15–20, 29–33, 35, 39–40, 43–45, 48, 50–53, 66–71, 74–76, 79, 81–85, 87, 107; ADM-140 | Condition in §5.0 |
| M7i Automation and API residuals | Dynamic groups, delayed tasks, other ITSM/HCM connectors, MCP | ADM-19, 32, 35–36, 46, 52–53, 115, 193–195; I360-7; ENH-11 MCP | ServiceNow-style connector variants **need M2 E2.10** and nothing later |
| M7j SSO/IdP and RADIUS | A user signs in to a SaaS app via activeDIQ; VPN MFA | ADSS-68–70, 73–80, 82–86, 137–138; I360-9, 13, 23 | `[CEO-FORK]` F5; default integrate, not built |

## 6. Dependency table (forward-only check)

Order: M2 < M3a < M3b < M3c < M4a < M4b < M5 < M6 < M7. Check (FF-DEPS, to file): for every row, the
milestone in "provided by" is strictly earlier than the item's milestone, or is a start-now item (S-id).
M5 and M6 may swap; the check then uses the swapped order.

| Item | Needs | Provided by |
|---|---|---|
| M3a collector | P6 ADRs; S4 | S4 |
| M3a store | S5 result; ADR-0019 | S5 |
| M3a Entra source | Entra connection and Graph audit access | M2 (E2.7) |
| M3a alerts | P5 e-mail and webhook | M2 (E2.10) |
| M3a ADM-122/123 | Workflow engine | M2 (E2.8) |
| M3b revert | Native events with "who" | M3a |
| M3b revert trigger | Alerts (**trigger only**) | M3a |
| M3b restore | P3, G5 drill | M2 close-out (S11) |
| M3b event-driven automation | Events | M3a |
| M3c ADAP history | P2, P4 adapter, S6 | M3a, M2 (S10), S6 |
| M3c EVTX | P2 normaliser | M3a |
| M4a factors | P1 registry; M2 authn host | M2 |
| M4a push/SMS | S9 vendor choice; P5 contract | S9, M3a |
| M4a assisted reset | M2 workflow and help-desk console | M2 |
| M4a ADSSP adapter | P4; S6 | M2 (S10), S6 |
| M4b filter | LSA signing; S7; P7 | F1, S7, M4b start |
| M4b credential provider | P1 factors | M4a |
| M5 sidecar | Minimal skeleton (if S12) | M2 (S12) |
| M5 recovery producers | P3 | M3b |
| M5 reports | M2 report engine | M2 |
| M6 file module | P6, P2, P3 | M3a, M3a, M3b |
| M6 NTFS block | M2 leaver policy | M2 |
| M7i connectors | E2.10 | M2 |
| M7j IdP | P1 | M4a |
| Pilot | G1–G16 | M2 close-out |

## 7. Estimates and method

All figures are **Estimates**, in **engineer-weeks (ew)**, from FEAS bands (S 1–2, M 2–6, L 6–16, XL 16–24;
FEAS §6, CSV `complexity`).

**Method (reproducible from the CSV).**
1. Each must/should row has a home (§10). Rows with "Same capability as…" notes count once.
2. Row range = sum of band lows and highs. **Windows-native rows (`windows_native = Y`) are multiplied by
   1.5 on both ends, in every milestone**, because no M2 work includes Windows-native code. This covers the
   DC collector rows in M3a, M4b, the file milestone and the mail milestone. The uplift is dropped
   milestone by milestone as actuals arrive.
3. Add named allowances (below). Multiply by 1.08 for pentest triage and gate work.
4. Report **Range = Low to High**. **P50\* = midpoint; P90\* = High.** These are proxies: P90\* is "every
   row at band high", an upper bound, not a statistical 90th percentile, and P50\* assumes symmetric error.
   They become true P50/P90 only after re-baselining. The earlier 0.4 and 0.85 weights are dropped. Their
   rationale (v1's planning range of 25–40 fw against row arithmetic of 25–68 fw) was a judgement spanning
   about a third of the row-arithmetic range; it was not evidence.

Allowances (ew): M3a store and query 30–70, DC collector module core 30–70 (×1.5), alert engine 10–25;
M3b P3 extension 30–70, ENH-22 15–35; M3c adapter and bridge 30–70, EVTX 10–25; M4a P1 and enrolment 25–50,
push/SMS/relay 30–60, ADSSP adapter 15–30; M4b LSASS review and red team 20–40 (×1.5), P7 lane 15–30;
M5 sidecar 30–70, adapters 20–40; M6 file module core 40–100 (×1.5), effective-permissions engine 30–60
(×1.5).

| Milestone | Low | **P50\*** | **P90\*** | fw at 10 ew/fw (P50\* / P90\*) | Calendar |
|---|---|---|---|---|---|
| M3a Know who | 302 | **552** | **802** | 55 / 80 | none until re-baselined from M2 actuals |
| M3b Undo | 134 | **239** | **345** | 24 / 34 | none until re-baselined from M2 actuals |
| M3c Switch ADAP | 45 | **77** | **109** | 8 / 11 | none until re-baselined from M2 actuals |
| **M3 total** | 481 | **868** | **1,256** | 87 / 126 | none until re-baselined from M2 actuals |
| M4a Self-service | 259 | **417** | **576** | 42 / 58 | none until re-baselined from M2 actuals |
| M4b Native password | 240 | **368** | **497** | 37 / 50 | none until re-baselined from M2 actuals |
| M5 Mail and M365 | 143 | **253** | **363** | 25 / 36 | none until re-baselined from M2 actuals |
| M6 File estate | 200 | **347** | **495** | 35 / 49 | none until re-baselined from M2 actuals |
| **M3–M6 total** | 1,323 | **2,255** | **3,186** | 226 / 319 | none until re-baselined from M2 actuals |

These exceed the reviewers' first recomputation (M3 about 605/877 ew; total about 1,600/2,270) for three
stated reasons: the 1.5× uplift is now applied everywhere (M3a alone has 31 Windows-native rows,
92–258 ew before uplift), allowances are itemised, and the midpoint replaces the 0.4 weight. Skeleton M3–M5
was 80–145 fw; the two are not comparable (§0).

**The 10 ew per factory-week ratio is `[ASSUMPTION]` and unmeasured** (v1-scope §3.8; the dispatcher runs at
most two workers). **Re-baseline from M2 actuals** (project-manager; first read 2026-12-31 (S8), final at
M2 exit):
1. Per closed M2 checkpoint (2a, 2b, 2c, 2d, exit), sum the band midpoints (S 1.5, M 4, L 11, XL 20) of
   merged tickets: ew delivered. Divide by factory-weeks elapsed: r.
2. Rework factor = tickets rejected or gate-failed at least once ÷ tickets merged.
3. Calendar P50 = ew ÷ median r; P90 = ew ÷ second-lowest r × (1 + rework).
4. Replace row bands with actual-to-band ratios per epic class (directory, report, UI, Windows-native). Keep
   the 1.5 uplift until Windows-native actuals exist (first in M3a).
5. Scope locks for M3 and later follow a re-baseline.

## 8. CEO forks and decision dates

| # | Fork | Framing | Default | Needed by |
|---|---|---|---|---|
| F1 | **LSA plug-in signing enrolment (S1b)** | The CEO's 2026-12-07 answer C4: "LSA plug-in signing is research only, no enrolment, no spend (plans/research-lsa-signing.md: feasible, about USD 350-1,000/yr plus liability insurance, lead time unpublished)" ([decisions-log](../../memory/decisions-log.md); the research file is not in this checkout). Options: **(a) enrol now:** about USD 350–1,000 a year plus insurance `[UNVERIFIED]` for roughly the whole of M3 and M4a before any use; starts the unpublished clock early. **(b) enrol at the M3 scope lock** (recommended): same cost starts later; the plan's own need-by is 12 weeks before 4b-1, and 4b-1 cannot start before M3 and M4a finish (about 130 ew at P50\* before M4b at any ratio), so (b) leaves a wide margin; risk is a lead time longer than that margin. **(c) never:** zero cost; no logon-screen reset and no native password enforcement, so ADSSP stays for accounts that use them. | (b) | M3 scope lock |
| F2 | Pentest go-ahead (option A: about USD 25k–45k up front, 50k–90k total `[UNVERIFIED]`, quotes pending) | No booked test, no pilot; lead 20 weeks | Go | 2026-12-21 |
| F3 | Name pilot accounts and ME footprint (Q1) | Settles DC agent vs WEF, Exchange, ADSSP use, M5/M6 order | Two accounts, one ADMP-centric with ADAP | 2026-12-22 |
| F4 | Confirm pilot start at M2 exit (Q3) | Source is a relayed answer (§4) | Exit | 2027-01-08 |
| F5 | IdP build or integrate (slice M7j) | Building adds an internet-facing identity provider | Integrate | Before M7j |
| F6 | macOS/Linux login (M7f) | XL; Mac/Linux fleets only | Not built | Before M7f |
| F7 | AI operator posture (M7e) | After USP-2 proven | Defer | Before M7e |
| F8 | SaaS and MSP timing (M7d) | D-0002: self-hosted first | Defer | Before M7d |
| F9 | Pricing and pilot commercials (Q2) | Needed before any offer | per STRAT §9 | Before G9 |

File F1 (later), F2, F3 first; the rest when due. Factory decisions: collector source order, M5/M6 order,
adapter shape, P1–P7 interfaces, S12 (needs director ratification of the FD-04 change).

## 9. New risks (add to the register)

| Risk | Effect | Response |
|---|---|---|
| Capacity: ew per fw unmeasured; M3–M6 about 2,255 ew at P50\* | Dates wrong by 2× either way | §7 re-baseline; no calendar dates before it |
| One solution-architect writes P1–P7 ADRs and reviews every spec | Queue | Order in §2; ADRs for P2, P3 at close-out only; **mitigation date 2027-01-15:** director names a second reviewer (principal-engineer or ad-expert) for ADR drafts, else P5 and P7 drafts go to security-architect |
| No pilot partner named by 2027-01-31 | G9 and every `[DISCOVERY]` item blocked | Fallback: proceed on defaults (agent first, M5 mail first), run the gate on the lab with a synthetic ME estate, and take the first discovery responder as pilot |
| Pentest vendor and timing | Pilot waits | S3; option B fallback; pilot date = later of M2 exit and G4 retest |
| LSA lead time unpublished | M4b unknowable | F1; M4b behind the next milestone on its cut line |
| ME formats unverified; **legal reading of ME data** (EULA, counsel) | Importers become guided rebuild | S6; counsel memo is G9; fidelity report always produced |
| **Moving ME parity baseline**: the matrix is dated 2026-10-02 and ME ships (e.g. ADAP 9000, STRAT R7) | Rows and estimates drift | Monthly competitive refresh; re-score rows at each scope lock; matrix sync (v1-scope §9) |
| **Pilot fails (no-go)** | Wasted quarter, partner trust | G16 no-go path: 4-week remediation, one re-run, then stop and record; the CEO is told the same day |
| **Windows Server matrix for the DC agent** (WS2016–2025, signing/CBT, Server Core) | Crash on a DC is catastrophic | Support matrix written in M3a entry; lab per version; ADR-0006 restricted-token rule; pentest delta |
| **SMS/push vendor and licence** | M4a push or SMS slips; licence conflict | S9; licence register check; push first on the cut line |
| Delete-class automation before recovery proven | Data loss | G5 |
| Row-count overstatement from shared engines | Inflated | Re-baseline with actual-to-band ratios |

## 10. Traceability: every parity row, one home

**Rule** (script kept with FF-ROWCOV): home = M2 if `phase = P1` or in the FD-02/FD-03 pull list; `wont` or
no phase = N/A; rows noting "Same capability as X" follow X; otherwise by product and module as the table
states. 578 rows: 103/38/2 must/should/could in M2, 1 exception (ADM-045), 2 conditional
(ADM-26, 70: M2 only if S12 says so, else the mail milestone), 15 N/A (13 wont, 2 could out of v1 scope).

| Home | Must / should / could | Rows |
|---|---|---|
| M2 | 103 / 38 / 2 | P1 rows; ADM-9, 39–44, 47, 104–107, 114, 116–121, 147, 160, 191–192, 198; ADSS-91 |
| M2c / E1 | 3 / 0 / 0 | ADM-26, 70 (if S12); ADM-45 (M2 blocks + M6 NTFS block, exception E1) |
| M3a | 43 / 13 / 0 | ADM-122–123; ADA-1–14, 21–28, 37–38, 41–42, 46–47, 49, 54, 72–73, 80, 92–94, 97–98, 100–106, 108, 110, 113–115, 117–119; M365-12 |
| M3b | 3 / 37 / 6 | ADM-108–111, 113, 149–154, 156; ADA-90–91, 95–96; RMP-1–14, 16–19, 22, 26–27, 37–41, 45, 47; I360-5, 8 |
| M3c | 1 / 0 / 0 | ADA-99 (plus MIG work with no row) |
| M4a | 44 / 35 / 3 | ADM-6, 124; ADSS-1–19, 21–29, 31–36, 38–41, 43–48, 50–53, 87–88, 90, 92–96, 110–116, 118–125, 128, 130, 133–134, 136; I360-11, 18–19, 21 |
| M4b | 15 / 11 / 1 | ADSS-54–65, 97–105, 108–109, 132; I360-12, 14–15 |
| M5 mail/M365 | 0 / 26 / 25 | ADM-28, 54, 63–69, 71, 88, 94, 112, 163, 165–168; RMP-15, 23–25, 28–34; M365-1–3, 6, 8–11, 13, 15–17; ERP-1–4, 6–10, 15 |
| M6 file | 5 / 8 / 4 | ADM-78–82, 91; ADA-55–65 |
| M7a–M7j | 3 / 55 / 79 | As the M7 table above; ADM-168 (could) is out of v1 (ADR-0002 rule 9, D-0007, m2-plan) and sits in M5 |
| N/A | 0 / 0 / 15 | wont/skip rows: ADM-30, 157; ADA-34, 36, 77–78, 86; RMP-20–21, 36; ERP-5, 11–12; I360-1, 24 (RMP-20/21 DC image backup is out of v1 per the row note) |

Specific rows reviewers asked about: ADM-82 → M6; ADM-54, 65–68, 88, 94, 167–168 → M5; ADM-175 → M7b;
ADM-174 and 176 → M7b; ADM-90 → M7a; ADM-91 → M6; ADM-73 is P1 (M2); ERP-1–13 → M5 (1–4, 6–10),
ERP-13 → M7g, ERP-5, 11, 12 N/A; the E4.8 IdP slice is M7j; ADA P4 rows (20 should, 28 could): file/NAS in
M6, ADA-88–89 in M7b, 109 and 120 in M7g, the rest in M7h.

**Old epics to new homes (nothing dropped)**

| Old | New |
|---|---|
| E3.1 collection; E3.2 "who" | M3a 3a-1, 3a-2 |
| E3.3 Entra audit; E3.4 logon, lockout, privileged | M3a 3a-3, 3a-4 |
| E3.5 alerts, reports, compliance, archive, SIEM, EVTX | Alerts and reports M3a; response actions M3b; EVTX and compliance packs M3c; SIEM forwarding already in M2 |
| E3.6 file-server agent, NTFS, ADM-045 NTFS block | M6 |
| E3.7 backup, Backup Explorer, recovery | M3b |
| E3.8 residual ADMP P2 | ADM-108–113: M3b (ADM-112: M5); ADM-122–123: M3a; 19, 32, 35–36, 46, 52–53, 115, 193–195: M7i; 90: M7a; 91: M6; 174, 176: M7b; 181: M7e |
| E3.9 ADAP migration kit | M3c |
| E3.10 ENH-11, ENH-22, ENH-12 | ENH-11 webhooks and PowerShell module M3b, MCP M7i; ENH-22 M3b; ENH-12 M3a |
| E4.1 SSPR; E4.2 enrolment; E4.3 authenticators | M4a |
| E4.4 filter; E4.5 credential provider | M4b |
| E4.6 RADIUS | M7j |
| E4.7 approvals, assisted reset | M4a |
| E4.8 SSO/IdP | M7j |
| E4.9 macOS/Linux | M7f |
| E4.10 AI operator | M7e |
| E5.1 recovery (Entra, M365, Exchange, DNS) | Entra identity: M3b; mailbox, Exchange, DNS: M5 |
| E5.2 Exchange, M365 reports, Teams | M5 |
| E5.3 GPO editing | M7a |
| E5.4 governance | M7b |
| E5.5 Google, NAS, mobile, AD migration | Google M7c; NAS M6; rest M7g |
| E5.6 SaaS/MSP | M7d |
| E5.7 convergence | M7g |

**FF-ROWCOV (named fitness ticket, to file, owner test-engineer).** A CI job loads the CSV and this
document's home table and fails if any must/should row has zero or two homes, or if a home names a row
that does not exist. Pairs with FF-DEPS (§6).

## 11. Open questions

1. Is the M2 ADMP importer adapter-shaped? S10 answers it before merge.
2. Does the ADR-0005 `audit_event` schema carry `origin` and before/after, or does P2 need an erratum?
3. Do partners accept an agent on DCs? If not, WEF needs a Windows Event Collector host (asymmetric server).
4. ADSS P3 rows were homed by module rule (Endpoint MFA, Password policy, Password sync, Agents → M4b);
   a row-by-row check by ad-expert is needed, as is I360 rows homed by their "same as" target.
5. The board's D-0003 differs from the roadmap's D-0003; rename the roadmap reference.
6. `[UNVERIFIED]` ADAP exports usable without a database read (S6, counsel).
7. M3a's collector load may justify splitting the DC agent into its own demo; decide after S5.
8. S12 changes FD-04; the director must ratify.

## 12. Change log (revision 2)

**Moved or changed**

| # | Review point | What changed |
|---|---|---|
| 1 | Push dependency | P5 in M3 is e-mail and webhook only. Push app, SMS gateway, relay are M4a epic 4a-5 with vendor choice S9. Push is first on M4a's cut line. The M4a scene works with TOTP, WebAuthn, e-mail OTP; push shown only if the app exists |
| 2 | G5 and E2.14 | G5 is an M2 close-out ticket (S11) on M2 undo/snapshot code. E2.14 resolved in S12: minimal skeleton in M2 only if S2 says on-prem Exchange, else not in M2; contradiction with the mail milestone removed. M6 "pilot exception" text deleted |
| 3 | Honest producers | §2 says producers arrive per milestone; M3 exit relabelled "AD and Entra auditing"; "ADAP-only viable" conditioned; rule 1 lists accepted exceptions E1–E3 (NTFS half of ADM-045 stays in the file milestone) |
| 4 | Traceability | Regenerated from the CSV by rule; 578 rows homed; named rows fixed; ADA P4 rows homed; FF-ROWCOV added |
| 5 | ADRs and fitness | One ADR and one fitness ticket per P1–P7 (P6 uses ADR-0006/0007); numbers from 0019; 0017 duplicate noted; P2 forbids a third write path |
| 6 | M3 split | M3a Know who, M3b Undo, M3c Switch ADAP; 3e and MCP to pool M7i; buyer line fixed; deleted-object rule added; S5 spike at 15k events/s including file events |
| 7 | M2 close-out | S10 (P4 review now), P1 freeze deferred to M4a, only P2 and P3 ADRs at close-out, P2 waits for S5 |
| 8 | Dependencies | Linear chain replaced by the §6 table and FF-DEPS; ENH-22 needs alerts only as trigger; connector variants need only M2 E2.10 |
| 9 | Estimates | Recomputed with consistent 1.5× uplift; 0.4/0.85 weights dropped for midpoint/ceiling labelled as proxies; false v1 rationale corrected; why M3 grew stated; "no calendar dates" in every cell; pilot date rule |
| 10 | Buyer | Retirement matrix by profile (§5.0); ADAP history a gated second scene with a fallback; M4a claims match the cut (RADIUS, SSO in M7j); ADM-122/123 pulled into M3a; default M5/M6 order; ADM-045, ADM-063/064 reconciled with §4 blockers |
| 11 | LSA | S1a/S1b split; F1 with three options, recommendation (b), C4 quoted; audit-mode claim removed and tagged `[UNVERIFIED]` |
| 12 | Pilot gate | G1–G16 with numbers, G4 retest rule, new gates G11–G16; the 2026-12-09 source cited exactly and its relayed status stated |
| 13 | Risks | Seven added (§9) |

**Rejected, with reason**

- *Move the NTFS half of ADM-045 into M3*: it needs the file-server agent, a Windows-native component and a
  second install. Chosen instead: accepted exception E1.
- *Pull ADM-122/123 into M2*: M2's workflow work is nearly closed; M3a carries them at small cost and they
  use the P5 sink. Revisit if a pilot uses scheduled workflows.
- *Keep the reviewers' first-pass totals (about 1,600/2,270 ew)*: they did not apply the Windows-native
  uplift the reviewers also asked for; applying it consistently gives §7's numbers.
- *Present true statistical P50/P90*: no spread exists until M2 actuals; labelled proxies instead.
- *Recommend enrolling LSA signing now*: no scope needs it before M4b; deferral is cheaper and reversible.

## 13. Gap view: ADManager Plus highlights that v1 does not cover

Added 2026-12-15 from a comparison of ADManager Plus's eight marketing highlights with the v1 lock
([v1-scope-options.md](v1-scope-options.md) §3, §3.6) and this roadmap. It adds no scope: every item
already has a home in §5 and §10. It exists so a reader can answer "ManageEngine ships this; when do we?"
without reading the row tables. Row IDs are from the parity CSV.

| # | ManageEngine highlight | In v1 (M2) | Not in v1: where it lands | Gate or condition |
|---|---|---|---|---|
| 1a | AD, Exchange, M365, Teams and Google Workspace from one console | AD, plus Entra ID / M365 via Graph (ADM-159–162, 164, 169) | **Exchange on-prem and Online mailboxes** (ADM-54, 63–69, 71, 163, 165–168; ADM-28): **M5**, epic 5-2. **Teams** and M365 reports (ADM-88, 94): **M5**, epic 5-3, first on the cut line. **Google Workspace** (ADM-29, 95, 155): **M7c** | Exchange needs the PowerShell sidecar (FEAS §1.9). M7c waits for a lead who needs it |
| 1b | Same, for hybrid mailboxes at creation | Only if discovery finds on-prem or hybrid Exchange (FD-04): ADM-026 and ADM-070 are built in M2 | Otherwise **M5** with 1a | S2 and S12 settle this in M2 |
| 2 | 200+ prebuilt AD reports, plus custom reports | 16 first-slice reports answering 54 ManageEngine report names, a builder, scheduling, export (ADM-083–101) | The rest of the AD library follows the first slice ([reports-2a.md](../../product/specs/reports-2a.md) §12). **Audit-event reports** (ADA report library, trimmed to the 20 most used) in **M3a**. **M365 and Exchange reports** in **M5** | The count stays well below 200 on purpose (the matrix asks for "fewer, filterable views"). A crosswalk maps ManageEngine report names to ours |
| 3 | Bulk Exchange mailbox creation for AD users and groups | Not in v1 (see 1b) | **M5**, epic 5-2 | Same as 1a |
| 4 | Bulk M365 users with licences, via templates or CSV | **Covered** (ADM-160, 161, ADM-010–012) | Exchange Online mailbox step of the same flow: M5 | Not a gap, listed so row 3 is not misread |
| 5 | Automate provisioning and AD cleanup | Joiner, mover, leaver, scheduled and policy automation, cleanup (ADM-039–045, 047, 104, 105, 107, 114, 146–148) | **Event-driven automation, webhooks, macros** (ADM-108–111, 113): **M3b**. **Custom scripts** (ADM-112): **M5**, needs the sidecar. **Dynamic and time-bound groups, delayed tasks** (ADM-52, 53, 36): **M7i**. **NTFS block of the offboarding flow** (ADM-045): **M6** | M3b's event-driven rows need the event model (P2) from M3a |
| 6 | Ticket-based tasks with multi-level workflow | Business workflows, technician and requester roles, assigning rules, SLAs, requests tab, managers as approvers (ADM-116–121) and the ServiceNow connector (E2.10) | **Scheduled workflows and failed-object notifications** (ADM-122, 123): **M3a**. **Other ITSM and HCM connector variants**: **M7i** | Variants need only M2 E2.10 |
| 7 | Compliance reports (SOX, GLBA, PCI-DSS, HIPAA) | Compliance report sets over directory data (ADM-093) | **Compliance packs over audit events** (ADA-099 and the ADAP report names): **M3a** and **M3c** | These need DC events, which arrive with the M3a collector |
| 8 | iOS and Android apps | None | **Mobile** (ADM-171–173): **M7g**, long tail, re-triaged per lead. **Push verification** needs the app and is first on M4a's cut line | v1 help-desk verification uses one-time codes and TOTP only (ENH-09) |

**Other ManageEngine capabilities not in v1.** They are not on the slide but belong in the same answer.
GPO editing and GPMC reports (M7a); governance and access reviews (M7b); NTFS management and file
reports (M6); backup and recovery (M3b, M5); SSO, IdP and RADIUS (M7j, `[CEO-FORK]` F5); macOS and
Linux login (M7f); AI operator (M7e, `[CEO-FORK]` F7).

**Honest summary.** Of the eight highlights, v1 fully covers two (rows 4 and 6), covers four in part
(rows 1a, 2, 5, 7) and leaves two to later milestones (rows 3 and 8). Row 3 is conditional: it moves
into M2 if a pilot account runs on-prem or hybrid Exchange.

**Known inconsistency to settle.** [v1-scope-options.md](v1-scope-options.md) §3.3 says ADM-026 and
ADM-070 go to M3 when no pilot needs them; this roadmap and v1-scope §3.6 place mailbox work in M5. Open
question 8 (S12 and FD-04) covers it. Use M5 until the director ratifies one answer.
