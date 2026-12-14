---
title: "Spec: E2.11 ManageEngine (ADMP) migration kit — importers as proposals, hostile-file limits, secret and grantee controls"
date: 2026-10-28
updated: 2026-12-09
status: draft            # review pending: round-2 fixes of 2026-12-09 await re-review
owner: heramb
author: product-manager
ticket: T-0151, T-0633
epic: E-001
milestone: M2
parity: [ADM-012, ADM-015, ADM-017, ADM-018, ADM-019, ADM-020, ADM-097, ADM-100, ADM-101, ADM-104, ADM-105, ADM-106, ADM-113, ADM-116, ADM-117, ADM-118, ADM-119, ADM-120, ADM-121, ADM-122, ADM-123, ADM-125, ADM-126, ADM-127, ADM-128, ADM-129, ADM-130, ADM-131, ADM-132, ADM-133, ADM-135, ADM-139, ADM-158]
scope: locked
sources_last_checked: 2026-12-09
supersedes_draft: 2026-10-28
reviews: [reviews/2026-11-11-e2-11-architecture-review.md, reviews/2026-11-11-e2-11-security-review.md, M2c-E211-review (security-architect, 2026-12-09, round 2)]
---

# Spec: E2.11 ManageEngine importer (ENH-02, ADMP part)

> An AD admin hands us their ManageEngine configuration and gets back a **reviewable set of
> proposals** and a fidelity report that says, row by row, what carried over exactly, what changed,
> what needs a human and what is not supported. Nothing an importer reads can run, escalate anyone,
> or go live without a named person applying it, and nobody is granted authority because a file
> said so.

Revision of 2026-12-09 answers the architecture and security reviews of 2026-11-11 (both
**reject**). Section 13 maps every finding to its fix. Changes in one paragraph: the 2c cut is
explicit (§2a); applying a proposal runs the **owning modules' Actions**, with no migration-private
privilege path (§6.3); the dump route is a non-restoring `COPY` parser or an extract bundle (§6.10);
grantees are bound by a named person in a separate audited step, never taken from the file (§6.7a); the file route has secret
controls (§6.4a); parsing runs in an isolated process (§7); the lifecycle change-volume limit
(old §8) moved to E2.9; MIG-04 bulk CSV is E2.3's.

**Round 2 (2026-12-09)** answers the fresh security review of the same day (6 majors, 9 minors, 1 nit;
rows in §13). Changes in one paragraph: grantee binding is one separate, audited step with its own
permission (§6.7a); the intake delta to what is built on main is stated as required code change (§2a);
parser isolation is one process per job with server-side validation of parser output and a global cap
(§7), with the ADR-0002 amendment a precondition of the demo slice (§12); the ADMP 8043 research (T-2061)
is cited and what each 2c demo part waits on is listed (§11, §12); every acceptance criterion carries a
threshold or an `[EST]` with the measurement that sets it (§7, §10); parity IDs are checked against the
matrix (§2); a cross-tenant criterion is added (AC-33).

Closes TM-F-MIGRATE's spec dependency and binds TM-D21 and TM-TB18-T1…T12. Input to the E-017 build
tickets. Review pending: round-2 re-review by `security-architect` and `solution-architect`. **Tag every build ticket from
this spec `security-sensitive`.** Threat model:
[threat-model.md §5.18](../../development/architecture/threat-model.md); playbook requirements:
[manageengine-migration-playbook.md §8](../../business/service/manageengine-migration-playbook.md).

Scope anchor: ENH-02 (ADMP part) is in v1 per D-0004 in
[v1-scope-options.md](../../business/scoping/v1-scope-options.md); the ADAP and ADSSP adapters are
M3 and M4 and each is an RT-18 trigger (threat model §14), so they get their own spec.
Playbook IDs covered: MIG-02, 03, 05, 06, 16 at 2c; MIG-01, 10, 14 (switch) at 2d. MIG-04 (ADMP
bulk CSV) is **E2.3's CSV planner**, not defined here; this spec does not define a second CSV intake.

## 1. Problem and user

- **AD admin / migration lead (customer or partner engineer).** Job: move a configured ADMP
  estate (templates, naming formats, roles, workflows, automations, custom reports, schedules)
  to activeDIQ without re-keying it by hand and without a risky big-bang. Once per customer,
  but it decides whether the purchase happens: sunk configuration is the named switching barrier
  (matrix ADM-012 note "Sunk-config barrier"; AD360 §8.2 in
  [manageengine-ad360-suite-and-commercials.md](../../business/market-research/manageengine-ad360-suite-and-commercials.md)).
- **Security reviewer / auditor.** Job: be sure the import cannot widen anyone's access. ADMP's
  own history is the reason: CVE-2022-28810 (custom script, KEV) and CVE-2025-10020 (Custom
  Script command injection) are script-bearing content; CVE-2024-24409 is the privilege class
  (ME-SEC §4.1 in
  [manageengine-ad-customer-voice-and-security.md](../../business/market-research/manageengine-ad-customer-voice-and-security.md)).
- **What it costs today.** ADMP has no template export and its REST API v2 has no template or
  workflow-approval endpoints; its backup is a proprietary `.ezip` and is not a migration source
  (matrix ADM-158 note; playbook §4.1). So the customer rebuilds from screenshots. ADMP's bundled database is restricted to localhost and
  its secrets are AES-256 encrypted inside it; no schema is published
  ([T-2061 findings](../../business/market-research/admp-8043-db-export-eula-findings.md) §2-3). Role-to-person
  mapping is hard because technicians share logins (playbook R8, CV §5.3).

## 2. Parity baseline

There are no ManageEngine features to match here; the baseline is the **ManageEngine objects we
must be able to receive**, from the matrix (no new IDs invented). The "Lands" column is the
checkpoint at which the importer **classifies** the object (all rows are classified at 2c); apply
depends on the target module (§12).

| Object | Matrix IDs | Input route | Playbook ID | Classified | Applies when |
| --- | --- | --- | --- | --- | --- |
| Creation / modification templates, mover rules | ADM-012, ADM-015 | Dump (§6.10); else guided rebuild | MIG-02 | 2c | E2.3 Actions (2b) |
| Naming formats, macros, custom functions | ADM-017, ADM-018, ADM-113 (macros), ADM-019 (custom functions) | Dump (macros); functions never executable | MIG-02 | 2c | E2.3 Actions (2b) |
| Duplicate-prevention rules | ADM-020 | Dump | MIG-02 | 2c | E2.3 Actions (2b) |
| Technicians, roles, OU/group scope | ADM-125–130, ADM-132 (technician-specific templates); ADM-131 (cloud delegation) and ADM-133 (site-based) classify `manual` or `not supported`; ADM-139 (technician report) | Technician report export `[UNVERIFIED]`: T-2061 found ADM-139 export formats not documented (lab step L4); dump (gated) | MIG-02, MIG-16 | 2c | `authz`/`delegation` Actions (2b) |
| Workflows, approvals | ADM-116–123 (ADM-119 SLAs, ADM-122 scheduled execution, ADM-123 failed-object notifications classify per target capability) | Dump | MIG-02 | 2c (classify-only) | `workflow` (2d) |
| Scheduled automations and policies | ADM-104, ADM-105, ADM-106 (controlled, approval-gated automation) | Dump | MIG-02, MIG-14 | 2c (classify-only) | `lifecycle` (2d) |
| Custom reports | ADM-097; export formats ADM-100 | Dump | MIG-05 | 2c | E2.6 builder (2c) |
| Scheduled reports, recipients | ADM-101 | Dump / screenshots | MIG-06 | 2c | `reports.schedule.*` (2a/2c) |
| Discovery (reads existing native ACL delegation) | ADM-135 (native AD security roles) is the object read; the scan itself has no matrix row `[TODO]` (§11 Q6) | AD read | MIG-01 | 2d | n/a (read-only) |
| Parallel run | ADM-104–113 (automation rows; ADM-115 is on-demand orchestration, not a parallel-run source) | Dry-run vs ADMP results | MIG-10 | 2d | n/a (advisory) |
| ADMP product backup (refused as a source) | ADM-158 | `.ezip` refused (§6.4a.5) | MIG-02 | 2c | n/a |

Parity IDs were re-checked on 2026-12-09 against
`knowledge/business/competitive-analysis/feature-parity-matrix.csv`, which holds the full list; the
`.md` table lists a subset, so ADM-019, 106, 113, 118-123, 131-133, 139 and 158 resolve only in the
CSV. The scan itself (discovery) has no ID. Frontmatter `parity:` equals the IDs in this table. ADMP bulk-CSV rows (ADM-010/011) and the lifecycle HR-source rows
(ADM-040–045) are **no longer in this spec's parity list** (E2.3 and E2.9 own them).

Report exports are CSV, PDF, XLSX, HTML or CSVDE (ADM-100); whether every format is available for
the technician report (ADM-139) is `[UNVERIFIED]` in the playbook, so the importer accepts CSV and
XLSX and HTML where present and never requires one format. Whether API v2 returns full automation
definitions is `[UNVERIFIED]` (playbook §4.1); the API is a listing source only until the lab
proves more, and is not built at 2c (§2a).

### 2a. The 2c cut (rulings of the architecture review, adopted)

| Part | Checkpoint | Notes |
| --- | --- | --- |
| Intake, quarantine, size gate, hostile-file limits, parsers (CSV/XLSX/HTML report exports) | 2c | Intake, upload, size gate and quarantine **exist on main** (`internal/modules/migration`) for the file kinds; the dump kind and the secret controls need the code changes listed below; parsers do not exist |
| Dump route (§6.10) | 2c, **gated** | Not Ready for build until the build-8043 column allow-list is signed off (§6.10), the lab install exists (§12) and the EULA question is answered (§11 Q1) |
| Classification, fidelity rows, fidelity export | 2c | Exist on main (`classify.go` reason codes, `fidelity_action.go` `migration.fidelity.record`, `fidelity_store.go`, `fidelity_export.go`); this spec extends them (§6.2, §6.11) |
| Inert proposal store | 2c | Exists on main; extended with target action and schema (§6.2) |
| Ownership **lock** (refusal guard), `execution_owner` field | 2c | Because 2c applies imported report schedules (§6.8a) |
| Ownership **switch**, comparator, discovery | 2d | §6.8b, §6.9 |
| Live DB route, API v2 route, sealed credential, egress for them | later (after 2d) | Needs a vetted non-HTTP dial seam (`platform/egress` is HTTP only) |
| Lifecycle change-volume limits | **E2.9** | Removed from this spec (old §8) |

**Required code changes to what is on main** (a build ticket may not "use what exists" for these;
`intake.go`, `upload.go`):
1. **Dump kind.** Today `Upload` streams every kind, `db_dump` included, to a `QuarantineSink`.
   Required: for `SourceDBDump` `Upload` takes **no** `QuarantineSink`; it hands the request body
   through a pipe to the isolated parser (§7) and writes only the job record, SHA-256 and size.
   AC-14a asserts the blob store holds no object for a dump job. A parser death mid-stream aborts
   the job and the client re-uploads (§6.10.3).
2. **Secret check before anything is persisted.** The LAPS/secret-column check (§6.4a.1) runs in the
   upload stream on the header bytes, **before the first blob byte is written**; a matching file is
   rejected at upload with no object and no derived data. Where a format needs more than the header
   to decide (XLSX shared strings), the check runs in the isolated parser and the only persisted
   copy is the quarantine object of item 3.
3. **Quarantine blob is crypto-shredded.** Each quarantine object is encrypted under a per-job key
   that is destroyed at job end (§6.4a.6 covers it), not merely deleted.
4. **TTL.** A job in `quarantined` or `parsing` past its TTL (default 24 h, configurable down only)
   is aborted, its upload shredded, audit `migration.job.aborted reason=ttl` (§6.14, AC-15b).
5. **Fidelity export** replaced by the dataset run (§6.11).

## 3. Enhancements (all v1; each tied to a sourced pain)

1. **Fidelity report** (MIG-03): every inventory row appears once as `exact`, `changed` (with
   diff), `manual` or `not supported`; exportable for customer sign-off through the shared
   report export (§6.11). Pain: undocumented import limits and sunk configuration (ADM-012 note;
   CV §5.2).
2. **Proposals, not live** (TM-D21): the safety property ADMP lacks. Pain: ME-SEC §4.1 CVEs above.
3. **Authority is bound by a person, not by a file** (§6.7): nobody receives a role, approver seat
   or schedule ownership because an export named them. Pain: shared technician logins
   (playbook R8, CV §5.3) and the privilege class of CVE-2024-24409.
4. **One writer per job** (MIG-14): the lock at 2c, the switch at 2d. Playbook risk R2.

Not enhancements, not v1: ADMP REST shim (MIG-17, proposal only), cockpit (MIG-15, P1 after
checkpoint 2c), baseline snapshot (MIG-18, owned by the snapshot spec). Unmodified ADMP CSV with
row-level dry-run (old enhancement 3) belongs to E2.3.

## 4. Experience target (to be confirmed with `product-designer`)

| Task | ManageEngine / manual today | Target |
| --- | --- | --- |
| Get the first fidelity report from a lab-sized estate (≤ 200 config items) | Not possible: no export; rebuild by screenshot | Upload → report in ≤ 4 clicks, ≤ 5 min `[EST]` |
| Review and apply one non-grant proposal | n/a | Diff visible without leaving the screen; apply in ≤ 2 clicks plus step-up |
| Apply 50 non-grant proposals of one kind | n/a | Select-all with per-row exclusions, **one Operation per proposal**; one step-up covers the batch only inside the TM-D16 freshness window; a refused Plan does not stop the others |
| Apply a grant-bearing proposal | n/a | Never in a batch: each is applied with its diff open (§6.3) |

The admin never writes an LDAP filter, a DN or a column mapping by hand: filters are shown as
typed conditions, group names resolve to objects by exact lookup, and column mapping is suggested
and remembered.

## 5. Platform matrix

| Dimension | Decision |
| --- | --- |
| Source product | ADMP builds recorded per adapter; first target is lab build 8043 (playbook MIG-02). Any other build → adapter refuses with "build not supported", never best-effort parses |
| Source routes at 2c | File upload of report exports (CSV, XLSX, HTML); PostgreSQL plain-format `pg_dump` (§6.10). Not supported, stated in UI: SQL Server `.bak`, `pg_dump -Fc`, `.ezip`, ADMP configuration files |
| Source routes later | Live read-only DB (PostgreSQL, SQL Server Kerberos-only, TM-D10) and API v2 listing: after 2d, need a vetted dial seam; ACs AC-16–18 wait with them |
| Target directory | On-prem AD (functional levels as set in the forest-connection spec), Entra ID, hybrid. A proposal naming a capability the tenant's provider lacks is `not supported` with the capability named (EP-11 provider facets), never silently dropped |
| Imported creation templates with O365 settings | Map to DM-50 `provider = hybrid` templates through the target's validate-only; see §6.5 |
| Discovery scanner (2d) | On-prem AD via the connector; Entra: users and groups counts only. No Entra delegation-ACL equivalent exists: reported "not applicable" |
| Windows Server versions | No DC-side component. Server runs on the supported host OS set of ADR-0002. A Samba AD lab covers file and proposal tests; a Windows lab covers discovery against native ACLs (2d) |
| Parser host | A separate OS process (§7): Linux cgroup/rlimit, Windows Job Object. Both are required; neither may lag |
| Delivery | Self-hosted and SaaS-ready: uploads go to the per-job quarantine store; the SaaS case keeps the same limits |

## 6. Functional behaviour

### 6.1 Intake
An admin with permission `migration.import` creates a **migration project**, picks a source route
and gets a job. Each job records actor, source kind, source SHA-256, ADMP build and starts in
`quarantined`. Parsing happens only after the size gate (§7). Jobs have quotas: ≤ 3 concurrent per
tenant, ≤ 1 per user (built). The job is labelled "source asserted by the uploader, not verified":
the SHA-256 proves what was uploaded, not that ADMP produced it. The import job runs with **no
principal of its own**: the audit initiator is the creating account, its writes are migration's own
rows, and it holds no grants and no Action permission.

### 6.2 Classification, proposals and the class table
Each parsed item becomes exactly one fidelity row (MIG-03) and, unless `not supported` or `manual`,
one **proposal**: inert, migration-owned data holding the **target Action ID**, the target's
parameters **in the target's own schema and version**, the fidelity row ID and the source item
reference. A proposal has no effect on authorisation, jobs, schedules or notifications until applied.

The classes agree word for word with E2.6 §11.2 (the report instance); non-report kinds use the
general definition:

| Class | General definition | Notes |
| --- | --- | --- |
| `exact` | Every field, operator and object class maps with the same meaning | Gets a proposal |
| `changed` | Same intent, different representation or a narrower result; the diff is shown | Gets a proposal |
| `manual` | A human step makes it importable: an unregistered attribute (one click, "Add `<attribute>` to the sync set"), an unbound grantee (§6.7a), an ambiguous or unresolved reference (§6.12), a shared technician login; **and any script-bearing content**, kept as inert escaped text | No proposal until the blocker is cleared |
| `not supported` | No equivalent, or never imported: raw SQL, a secret attribute, a cross-dataset reference, the §6.4 list, a capability the provider lacks | Reported, never dropped silently; reason code shown (`classify.go` codes) |

**Re-classify.** A `manual` row whose blocker the admin cleared (sync-set add, technician bound,
reference resolved) is re-evaluated without a re-upload; the old row version stays in the audit
trail. A proposal edited after review, or whose target changed since import, re-plans (§6.3).

**Acceptance number (2c).** 100 % of inventory rows are classified exactly once (asserted from the
first build). The `exact + changed` share on the lab ADMP 8043 estate is a target set from the lab
corpus `[LAB]`; E2.6 §11.4 names it as E2.11's number. **Until the corpus exists (§11 Q3, §12) the
share is reported, never asserted**, and AC-29 is gated on it. A grant-bearing row is `manual`, has
no proposal and shows no apply control until a binder binds it (§6.7a); only then does a proposal
exist, and it is apply-ready only in that bound state.

**Proposal-target seam.** Each target owner (reports, `reports.schedule`, `delegation`/`authz`,
E2.3 templates and naming, later `workflow` and `lifecycle`) exposes the same three things for its
proposal kind: a versioned schema, a validate-only call returning per-path reasons and classes, and
the Action ID. `migration` holds only source-side parsers. A proposal kind with no registered target
schema fails boot (fitness). Apply is offered **only when the Action is in the operation
catalogue**; otherwise the row says "available when <module> ships", with no control.

### 6.3 Applying a proposal (no migration-private pipeline)
Applying a proposal is an **Operation planned for the applier** that runs the **owning modules'
Actions by ID**: report definition create and `reports.schedule.*` (landing disabled), `delegation`
scope create, `authz` role and assignment create, E2.3 template and naming Actions, later
`workflow` and `lifecycle`. There is **no** `migration.proposal.apply` Action that writes target
tables, and migration re-implements no privilege check:

1. The privilege rule is the **owners' own invariants**: DM-36.I1 (the applier holds every
   privilege of every grant over the whole scope) for roles and assignments, DM-60.I2 for
   automation, DM-73.I2 for external delivery. Migration only **pre-computes the missing
   privileges for display** by calling the target's Plan. The test runs at Plan **and again at
   Apply** (ADR-0005 rule 7); a `granted_by` is the applier. Step-up is required (threat model §7.4).
2. `plan_hash` covers the proposal version. A target that changed since import (name collision,
   deleted scope, a tier0 set change, §6.12) fails Plan with the target's reason. Apply runs the
   target's validate-only first.
3. **Undo** is the target family's `<owner>.<noun>.restore` (ADR-0005 T-0892 amendment). The HTTP
   surface is a preview twin plus the undo pair (ADR-0004 rule 14). One apply that spans families (a
   technician = scope + role + assignment) uses the operation-level routes of the 2b multi-family
   work (C-07); a composite proposal is **one Operation**, so it lands all or nothing (a scope never lands
   without its role).
4. Applying is idempotent per (project, source item key): a second apply of the same item is
   refused, not duplicated.
5. **Separation of duties for grant-bearing proposals** (role assignments, delegation scopes,
   workflow definitions, automation RoleAssignments). They are excluded from select-all and applied
   one at a time with the diff open. Three roles are distinct: **uploader** (creates the job),
   **binder** (§6.7a) and **applier**. No person holds two of the three unless that person is
   `tenant-owner`; that case is recorded in the audit event with all three identities.
6. **Audit provenance.** The owner's Operation event carries `origin = migration proposal <id>,
   job <id>` (TM-TB18-T11). The `migration.*` audit kinds are listed in §9.

### 6.4 What is never imported
`tenant-owner`; any permission that administers RBAC, delegation scopes or connections; any scope
or target resolving to a `tier0` object (reported `not supported`; re-checked at Apply, §6.12);
script bodies; raw SQL; any credential, key, token or technician password; open requests (drained
in ADMP per playbook §4.1); `.ezip` backups and ADMP configuration files.

### 6.4a Secrets on the file route
ADMP reports carry secrets: LAPS passwords with history (ADM-060) and BitLocker recovery keys
(ADM-087), per
[manageengine-admanager-plus.md](../../business/market-research/manageengine-admanager-plus.md).
1. **Reject at upload, before the first blob byte is written,** when a header or column matches
   `SecretAttrs` (safe-primitives §3.7) or a reviewed list of ADMP display labels ("LAPS Password",
   "Recovery Password", "Password"…). The failure names the column, never a value, and tells the
   admin to re-export without it. What persists is bounded in §2a item 2: no derived data ever, and
   no raw bytes beyond the encrypted quarantine object. The label list is English; localized exports
   and low-entropy script passwords can evade it and the shape scan (residual risk, stated in the
   UI); the mitigation is the job-end crypto-shred (item 6) plus a localized-label review as a
   build-ticket item.
2. A **value-level shape scan** (high-entropy tokens; the BitLocker 48-digit recovery format) runs
   on every persisted string. A hit sets the row `not supported` with the value withheld.
3. **Every upload of every route is deleted at job end** (success, failure or abort) **or at the
   job TTL** (§6.14), whichever is first. Only extracted, non-secret proposal data survives.
4. Script bodies are shown in the console only to `migration.import` holders. Fidelity **exports**
   carry the item name, SHA-256 and length, never the body.
5. `.ezip`, ADMP configuration files and any file ADMP marks encrypted are refused by magic bytes
   and name.
6. **Quarantine objects and any spool** are encrypted under a per-job key that is destroyed at job
   end or TTL (crypto-shred), not merely deleted.
   **Where the key lives (S0 decision, ADR-0002 amendment).** The per-job key is a random 256-bit
   AEAD key generated in the server process, never in the parser process. It is stored only as a
   wrapped value in a sealed column of its own table `migration_job_keys` (`key_wrapped`, written by Upload outside the operation kernel, one row per job, wrapped under the tenant DEK
   by the keys custody service with the job id as associated data), and in server memory while the
   server decrypts the quarantine object and streams plaintext to the parser over the framed pipe.
   It is destroyed in the same transaction that moves the job to `classified` or `aborted` (or TTL
   abort): the column is set empty, the same "empty iff destroyed" shape as a shredded `tenant_keys`
   row (keys-custody-design), and the in-memory copy is zeroed. A database backup taken before job end
   still holds the wrapped key; that is why the quarantine object is also deleted at job end and why
   backups are covered by the tenant crypto-shred and the backup retention, not by this item.

### 6.5 Scripts, filters, macros, templates
- Script-bearing content: escaped text in the console, class `manual`. activeDIQ has no
  custom-script feature.
- Custom-report LDAP filters: parsed through `ParseAdminFilter` (P1) run with a **fixed
  least-privilege importer caller**, so a secret attribute is `ForbiddenAttribute` whoever
  uploaded. The target grammar is E2.6 §11.2 (`ReportAst`); the original ADMP text is display-only.
  The intake is the single RP-B1 allow-listed operation (input: the file, not a string member).
- Naming macros: parsed into a typed rule; unknown macro → `not supported`.
- **Templates** (creation, modification, mover rules, post-steps) are `not supported`, named and
  never approximated, for: any attribute in `SecretAttrs`; any attribute in `guarded-v1` including
  its `denied` class; `ms-DS-ConsistencyGuid` (a constant or stamped anchor is the hybrid
  takeover of E2.7 A-B2; Entra Connect uses it as sourceAnchor for hard match,
  [Microsoft](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/plan-connect-design-concepts));
  `adminCount`; `nTSecurityDescriptor`. This holds regardless of when `ms-DS-ConsistencyGuid`
  joins `guarded-v1`. Template default passwords are never imported; the template references a
  DM-52 policy that the applier picks. Rules that add tier0 groups or groups that are RBAC subjects
  (TM-D18) are `changed`, reason shown. No imported template grants a cloud permission (DM-50.I3);
  a cloud group not on the writable list is `manual` and the import never extends that list.

### 6.6 Schedules and notifications
Imported scheduled reports and notifications land **disabled**, with recipients shown and the
`execution_owner` locked (§6.8a). A recipient outside `notify/settings` allowed recipient domains
(T-0950) is flagged; enabling an external recipient needs DM-73.I2's external-delivery permission
plus step-up on `reports.schedule.*`, audited. The applied schedule's `owner_account_id` is the
applier, never an ADMP name.

### 6.7 Grantees are bound by a person, not named by the file
A role, assignment, workflow approver, automation owner or schedule owner in a proposal is a
**binding a person makes** in the separate step of §6.7a; the file only **suggests** one.
1. The binder picks from directory-resolved identities: an account bound through the DM-30.I5
   anchors, or a security group by `objectGUID` satisfying DM-36.I2. A suggestion resolves only by
   exact anchor or GUID, never by UPN, e-mail, `sAMAccountName` or display name alone. Unbound →
   `manual`; ambiguous (two groups with one display name) → `manual`, naming the candidates.
2. Invitations go only to the address on the **bound directory object**, or are replaced by SSO
   admission (DM-30). An e-mail address from the file is never a destination. No imported password.
3. The Plan diff of a grant-bearing proposal shows each grantee as canonical DN plus GUID, beside
   the file's original string with bidi, zero-width and control code points made visible.
4. A technician login used by more than one person (detected, or marked by the admin) yields no
   role proposal until each use is bound to a named person or group (MIG-16). The same binding is
   required for non-shared logins.
5. Technician mapping is carried **inside the proposal** (a binding is part of the proposal
   version, §6.7a) and shown in the Plan the applier signs.
6. A role proposal holding `request`-mode privileges (DM-34.I2) depends on its workflow proposal
   and cannot be applied first. At 2c its row state is "waits for workflow (2d)" with no apply
   control, consistent with AC-30.

### 6.7a Grantee binding (one model)
Binding is a **separate step** from upload and from apply:
1. **Who and with what.** A person holding `migration.bind` (new; EP-6; not `control_plane`) and
   step-up. `migration.import` does not include it.
2. **Separation of duties** (inside §6.3.5): the binder is not the uploader, and the binder is not the
   applier, unless that person is `tenant-owner`; the audit records all three.
3. **Effect.** A grant-bearing row is `manual` (reason `unbound_grantee`) with no proposal. A bind
   re-classifies it (§6.2) and creates the proposal version holding the binding. The proposal is
   **apply-ready only in the bound state**; editing a binding creates a new version and re-plans, so
   `plan_hash` covers the binding (§6.3.2).
4. **Audit.** Kind `migration.proposal.bound` (§9) carries before and after as canonical DN plus GUID,
   the file's original string (control characters made visible), binder, uploader and job. A
   rebind and an unbind are audited the same way.
5. **Data.** The binding is a write on the proposal store (§6.14), inert until applied.

### 6.8a Ownership lock (2c)
Every imported schedule, automation and notification carries `execution_owner` using the domain
vocabulary of DM-60 and DM-73: `activediq` or `external`, plus `source_product` (`admp`) and build,
so ADAP and ADSSP reuse it (playbook P7). Imported items start `external`. E2.6 §11.3 and AC-B29
say "manageengine": they need an erratum to `external`.
- **One enforcement point.** The operation kernel refuses, at Plan **and** Apply, any Operation
  whose origin is a schedule or automation policy with `execution_owner ≠ activediq`, whatever the
  trigger: schedule, API, run-now, `operation_event`, `directory_state`, delivery retry. No module
  carries its own check.
- The field sits **outside versioned content**: restore cannot unlock, clone inherits the lock.
- A write that sets `execution_owner = activediq` is a widening decision, so the owner table is
  write class `config` (ADR-0005 rule 10, T-1221). The kernel guard is an **ADR-0005 amendment**
  (§12 precondition).
- **Who may write `external`.** The owner's `reports.schedule.*` Action accepts `execution_owner =
  external` only from (a) an Operation whose origin is a migration proposal (§6.3.6), or (b) an actor
  who holds `migration.ownership.switch` (the 2d switch permission, §6.8b), whose write is audited
  like a switch (same audit kind and step-up as the switch itself, so a hand edit to `external` is
  never silent). Any other actor creating or editing a schedule gets `activediq`. (C9, controller
  2026-12-09.)
- **At 2c the imported schedules are parked.** Until the 2d switch they stay `external` and disabled,
  so MIG-06 at 2c lands configuration, not running reports.

### 6.8b Ownership switch and parallel run (2d)
Switching is an Action with step-up, audited with actor and time, and reversible; the owner is
re-checked between Plan and Apply (a switch-back in between refuses). Comparator runs are
**Plan-only**: no Apply path exists, output is advisory with the source of each row shown.

### 6.9 Discovery scanner (MIG-01, 2d)
Needs its own permission `migration.discover`, uses only read rights (R1, threat model §6.3), writes
nothing, and its output is inventory under normal RBAC trimming. Exports use the standard encoders
and are audited (TM-TB18-T10). Groups > 1,500 members are read through ranged retrieval. Reading
proposals and fidelity reports (the same recon class, T10) needs `migration.import` or the new
`migration.read`.

### 6.10 The dump route (PostgreSQL plain `pg_dump`)
A dump is **parsed, never restored, replayed or attached** by any database engine, and no statement
in it executes. A restore into a scratch database would run attacker-supplied functions, `DO`
blocks, triggers and `COPY … PROGRAM`, which breaks TM-D21.
1. **Format.** PostgreSQL plain-format `pg_dump` only: a Go streaming parser that understands
   only `COPY … FROM stdin` data blocks of allow-listed tables; every other statement is skipped as
   data. `pg_dump -Fc`, SQL Server `.bak` and everything else are `not supported`, stated in the
   UI. (We take plain over custom: custom adds a compressed TOC and block parser; the
   extract-bundle alternative is Q2.)
2. **Deny-listed and non-allow-listed bytes** are discarded as they stream. They are never
   buffered, logged, echoed in a parse error or written to disk.
3. **Single pass.** The dump is parsed while it is received, through a pipe to the isolated parser,
   never stored in the blob store (the code change is §2a item 1; AC-14a). A failed job, including a
   parser that dies mid-stream, is `aborted` and needs a new upload; in HA the job is pinned to the
   receiving node. Both are stated in the UI. A spool, if one is unavoidable, follows §6.4a(6).
4. §7 decompression limits apply to any compressed dump entry.
   **Formats the parser detects and refuses by name:** a plain dump made with `--inserts` or
   `--column-inserts` (no `COPY` blocks) fails with "unsupported dump format (INSERT statements)";
   an allow-listed table that yields zero rows is reported as such in the fidelity report, not
   hidden. The customer takes the dump on the ADMP host, since the bundled database is local-only
   (T-2061 §3); the default database name and port are `[UNVERIFIED]` in hardened installs.
5. **Allow-list.** A column-level allow-list per build, established from the 8043 lab schema:
   **every column of the schema is classified** and an unclassified column fails CI; changes need
   `security-architect` approval via CODEOWNERS. The deny list is therefore a consequence, not a
   claim about a schema we have not seen.
6. **Not Ready for build** until the build-8043 allow-list exists and is signed off (needs the lab
   install, T-2061 L1-L3, L6), and the EULA question (§11 Q1) is answered.
7. Dump parser has a fuzz target (RT-13, FF-SP5).

### 6.11 The fidelity report is a report
`migration` registers an EP-8 dataset over its fidelity rows. The export is a normal run: ADR-0010
rows, digest, `platform/export` encoders (CSV, XLSX, PDF, HTML), T-0150 escaping. No second encoder
path; the built `ExportFidelityCSV` is replaced by the dataset run in the same change. Exports are
audited, carry no script body (§6.4a), and need `migration.import` or `migration.read`.

### 6.12 Directory references
Proposals store `(connection_id, objectGUID)` for every directory reference; DNs and names move.
A name or DN from ADMP resolves **exactly** through the `inventory` batch resolver (FB-6b
`inventory.ResolveIdentifiers`; DNs through the `dn` package), with lookups built only through the
P1/P2 builders (a metacharacter name like `x)(cn=*` is a literal). Zero or several matches →
`manual`, naming candidates; no fuzzy match decides a grant target. A resolved `tier0` object →
`not supported`. The tier0 check **runs again at Plan and Apply** of the owner's Action; the
classification result is advisory. The UI shows the file string with control, bidi and zero-width
characters visible, beside the resolved canonical DN and GUID.

### 6.13 Imported workflows (classify-only at 2c)
When apply exists (2d): imported definitions land `draft` with `auto_execute` off and never replace
or shadow a published definition. The Plan shows the **effective-gating diff** (every Action ID
whose gate changes and in which direction); any loosening needs `tenant-owner`. Assignees bind per
§6.7. What a `request`-mode privilege does when no definition matches is an open question (§11 Q4).

### 6.14 Data model and retention
Entities, all owned by `modules/migration` (DM entries are a C-27 sub-deliverable): **project**,
**job** (`quarantined → parsing → classified | cancelled`; an aborted job ends in the stored state `cancelled`, and the
reason (`user` or `ttl`) is on the audit event `migration.job.aborted`; a job in `quarantined` or `parsing` past its
TTL, default 24 h, configurable down only, ends `cancelled` with reason `ttl` and its upload is shredded),
**fidelity row**, **proposal** (`pending → applied | rejected | superseded`; `pending` is apply-ready
only when bound, §6.7a), **binding** (a proposal-version write, inert). Every table carries the tenant key and a write class under
ADR-0005 rule 10: fidelity rows and proposals are inert (cannot widen until a target Action
applies them). Technician mapping lives inside the proposal (§6.7.5). Retention: uploads deleted at
job end; fidelity rows and recipient lists carry personal data, so a closed project's rows are
deleted at project close unless a retention period is configured (`[OPEN, §11 Q5]`); no
retention longer than project close without a configured period. Only `migration` reads
the proposal store (fitness).

## 7. Hostile-file limits (binding; TM-TB18-T1, T12)

Defaults are **configuration ceilings, not floors**: an operator may lower them; raising needs a
change of the build constant (built for sizes: `MaxReportBytes`, `MaxDumpBytes`). `[EST]` values
are confirmed against the lab corpus (the ratio, in particular, against legitimate
`sharedStrings.xml`).

**Isolation requirement.** Parsers run in a **separate OS process** with no credentials, no database
role and no network, OS-enforced memory and CPU limits (cgroup/rlimit on Linux, Job Object on
Windows) and a hard kill at the wall time below; a parser crash cannot reach the server.
- **One fresh process per job, never reused** (no memory or bytes cross a tenant boundary).
- **Parser output is hostile input.** It returns typed results only, and the server validates every
  result against a versioned schema before `Classify` sees it (`Declared`, `Credential`, `RawSQL`,
  `Grants` included); any violation aborts the job and is audited.
- **Global ceiling** on concurrent parser processes (configuration, default = CPU count), with
  queueing, on top of the per-tenant and per-user quotas (§6.1).
- **Precondition.** The new process role needs an **ADR-0002 amendment** (and the kernel guard an
  ADR-0005 amendment, §6.8a), owner `solution-architect`, ratified before the demo slice (§12).
  Linux cgroup and Windows Job Object are both required; neither may lag. All caps below are counted on **bytes actually produced** (our own depth counter and a
bounded token reader around the decoder), never on declared sizes or the library defaults.
Placement of the process is the module design's call.

| Limit | Value | On breach |
| --- | --- | --- |
| Upload size, report/CSV/XLSX/HTML | 256 MiB (built) | Reject at the size gate before any read |
| Upload size, database dump | 4 GiB, streamed through the pipe (§2a item 1), never stored in the blob store | Reject |
| Decompressed size per archive | 1 GiB total and ≤ 100:1 ratio per entry, on actual output | Abort job |
| Archive entries | ≤ 10,000 | Abort job, name the entry (encoded) |
| Rows per sheet / CSV | 1,000,000 | Abort job at the row |
| Columns per row; bytes per row | 1,024 columns; 1 MiB per row `[EST]` | Abort job at the row |
| **Total cells per file** | 20,000,000 `[EST]` | Abort job |
| Cell / field length | 32,767 characters | Abort job at the cell |
| XML/HTML nesting depth | 64 | Abort job |
| **Items / proposals per job** | 100,000 (built: `MaxItemsPerRecord`) | Abort job |
| Hostile-file effect on the server | Server RSS growth ≤ 128 MiB over baseline and p95 of an unrelated read endpoint ≤ 1.5× its idle p95 during the attack `[EST]`; both confirmed from the lab in Q3; proven by AC-03 | Abort job |
| Parser peak memory | cgroup/Job limit 512 MiB `[EST]`, set from the lab corpus in Q3; growth linear in row size, not row count (AC-25) | Kill, abort job |
| Parser wall time | 30 min from the first byte handed to the parser to the last result, **excluding time blocked waiting for client input** | Hard kill, abort job |
| Idle-read timeout | 60 s with no bytes received | Abort job |
| Overall upload deadline | 2 h from the first byte, all routes (a 4 GiB dump needs ≥ 4.8 Mbit/s sustained; a 10 Mbit/s link takes ≈ 55 min and fits) | Abort job; the client re-uploads |

**Format rules.**
- **ZIP/XLSX:** never extract to the filesystem; entries are read in memory. Refuse nested
  archives, duplicate entry names, names with `..`, absolute paths, backslashes, NUL, drive or UNC
  prefixes, NTFS stream syntax and reserved device names, links. XLSX: cached values only; never
  evaluate formulas; never resolve `TargetMode="External"` relationships, `externalLinks/` or DDE;
  refuse macro-enabled content types (`vbaProject.bin`). Overlapping-entry bombs are defeated by
  counting actual output `[UNVERIFIED: technique per Fifield, https://www.bamsoftware.com/hacks/zipbomb/ — cited from the security review; page refused automated fetch]`.
- **XML parts** (XLSX): Go `encoding/xml` behind our bounded reader; it has no documented depth
  limit and has had stack-exhaustion bugs on deep nesting (CVE-2022-28131,
  [GO-2022-0521](https://pkg.go.dev/vuln/GO-2022-0521)). **Any `DOCTYPE` aborts the job**
  (deterministic).
- **HTML:** `golang.org/x/net/html` pinned at **v0.33.0 or later** (earlier versions parse crafted
  input in non-linear time, CVE-2024-45338,
  [GO-2024-3333](https://pkg.go.dev/vuln/GO-2024-3333)); package use added to the licence-register
  row (module is on the register, BSD-3, T-0950; build ticket re-checks
  `knowledge/business/licensing/`); depth cap applies; `src`, `href` and `<base>` are never
  fetched. The XLSX reader is our own over `archive/zip` + `encoding/xml`; no XLSX library is on the
  register.
- **Encodings:** detect from BOM or declared encoding: UTF-8, UTF-16LE, Windows-1252. Reject
  invalid sequences (no U+FFFD substitution); reject NUL and C0 controls except TAB, CR, LF.

Every importer format has a fuzz target with a stated minimum time (FF-SP5, §10 AC-05). Imported
strings are data and re-encoded on every output (T-0150). An aborted job leaves no proposals and a
failure row giving the **location** (entry, sheet, row, column) and the limit, never a value; entry
names are attacker text and pass through the encoders. Partial results are never applied.

## 8. Lifecycle change-volume limit — moved

The per-run lifecycle limits (old §8, ADM-040–045, AC-26–28) are **not importer scope**. They
overlap DM-60.I3 `max_objects` and the ADR-0005 O8 case, and belong to the **E2.9 spec**, with an
ADR-0005 amendment generalising `max_objects` into a limit set evaluated at Plan. They are filed as
E2.9 input in §11 Q6. The one sentence this spec keeps: an imported automation, once owned by
activediq, is subject to E2.9's limits. AC-26–28 are retired (§10).

## 9. Security and audit

- **Directory privileges.** Importers need none (no directory access). Discovery (2d) needs R1
  reads. Applying a proposal needs what the owner's Action needs (§6.3).
- **Database access.** At 2c there is **no database connection** and no credential: the dump is
  parsed as a byte stream (§6.10). The sealed-credential, read-only-transaction and egress controls
  (TM-TB18-T4/T5/T6) apply to the later live route, which gets its own revision; they are not
  weakened here. A dump is never stored: it streams through a pipe to the isolated parser (§6.10.3, §2a item 1), so there is no dump object in the blob store to delete at job end (AC-14a); only the job record, SHA-256 and size persist.
- **Outbound.** None at 2c. For the live and API routes, only through a vetted dial seam;
  loopback, link-local, metadata and private ranges refused unless allow-listed; Kerberos only, no
  NTLM.
- **Audit.** Kinds: `migration.job.created|aborted|classified` (`aborted` carries `reason`, including `ttl`), `migration.fidelity.recorded`
  (built), `migration.proposal.bound` (§6.7a), `migration.proposal.applied|rejected|superseded`, `migration.export`, plus the owners'
  own kinds carrying provenance (§6.3.6) and, at 2d, the switch. Every run records actor, source
  kind, SHA-256, ADMP build and counts per class. Raw file bytes, script bodies and secrets never
  appear; the configuration diff of an applied proposal is audited as for any `Store` Action.
- **Tenancy.** Proposals, fidelity rows and per-job blobs carry the tenant key; a fitness function
  asserts only `migration` reads the proposal store and applying goes only through target Action IDs;
  AC-33 proves a second tenant cannot read, apply or detect them.
- **`security-architect` must review:** the dump parser and allow-list, grantee binding (§6.7a), the
  process isolation, the lock enforcement point, template exclusions.

## 9a. API surface (contract is a later `api-engineer` spec; ADR-0004 limits)

- **Upload operations** with `maxBodyBytes` 256 MiB (files) and 4 GiB (dump); both exceed the
  16 MiB default, so each has a `largeBodies` entry with a reason (A12). The §7 size gate is
  `apihost.Upload`'s cap.
- **One intake operation** per RP-B1's single allow-listed exception for file-borne filter text,
  named at contract time.
- **Async job:** `202` then poll the job.
- **Apply surface** per §6.3: preview twin, `ActiveDIQ-Operation-Id`, undo pair, operation-level
  routes (A15).
- **Permissions (EP-6):** `migration.import`, `migration.read`, `migration.bind` (§6.7a),
  `migration.discover` (2d). There is no `migration.apply`: applying needs the target Actions' permissions. None is `control_plane`;
  the contract ticket states each `kind` against the DM-33 backstop.

## 10. Acceptance criteria — TM-TB18 rows

Proof owner writes the proof; `qa-verifier` re-runs it against the running product. Fixture names
are placeholders. **Phase** shows when it is verified: 2c, 2d, or live-route (after 2d).

| ID | TM row | Phase | Given / When / Then | Proof owner |
| --- | --- | --- | --- | --- |
| AC-01 | TB18-T1 | 2c | **Given** an XLSX part and an HTML export each carrying a `DOCTYPE` with an external-entity declaration (a CSV cannot), **when** imported, **then** the job aborts on the `DOCTYPE`, no file or URL is read, and a canary file's content never appears in any proposal or log. | `backend-engineer`; fuzz corpus `test-engineer` |
| AC-02 | TB18-T1 | 2c | **Given** an XLSX/ZIP with entries named `../x`, `/etc/x`, `C:\x`, a backslash name, a duplicate name, a nested archive and a symlink, **when** imported, **then** the job aborts naming the entry (encoded), nothing is extracted to the filesystem, and nothing is created outside memory. `zip_duplicate_entry_refused`. | `backend-engineer` |
| AC-03 | TB18-T1, T12 | 2c | **Given** a 1 MiB archive that expands past 1 GiB (or > 100:1), and an archive whose central directory **lies** about sizes, **when** imported, **then** the job aborts on actual output, the parser process is killed and the server holds no parser memory, and during the attack server RSS growth stays ≤ 128 MiB and an unrelated read endpoint's p95 stays ≤ 1.5× its idle p95 (§7 `[EST]`, confirmed from the lab in Q3) (`bomb_kills_parser_not_server`, `zip_declared_size_lies_aborts`). | `test-engineer` |
| AC-04 | TB18-T1 | 2c | **Given** files with one row over 1,000,000, one cell of 32,768 characters, nesting depth 65, a row of 1,025 columns, and a file over the total-cells cap, **when** imported, **then** each aborts at the stated limit, no proposal exists, and the failure row gives the location and the limit, not a value. | `backend-engineer` |
| AC-05 | TB18-T1 | 2c | **Given** each importer format and the dump parser, **when** CI runs nightly, **then** a fuzz target exists and runs ≥ 10 minutes per target with zero crashes (FF-SP5). | `devops-engineer` |
| AC-06 | TB18-T1 | 2c | **Given** a cell containing `=cmd|' /C calc'!A0`, `<script>` and a 5,000-character string, **when** it appears in the UI and in a fidelity export (CSV, XLSX, PDF, HTML), **then** it is escaped/encoded and inert in each. | `qa-verifier` |
| AC-06a | TB18-T1 | 2c | **Given** an XLSX with an external link, a DDE field, a formula and a `.xlsm` content type, a UTF-16LE CSV with BOM, an invalid-UTF-8 CSV and a quadratic-input HTML, **when** imported, **then** the external link is never fetched, formulas are never evaluated, `.xlsm` is refused, the UTF-16LE file parses, invalid UTF-8 aborts, and the HTML parses within the cap (`xlsx_external_link_not_fetched`, `xlsm_refused`, `utf16_bom_csv_parses`, `invalid_utf8_aborts`, `html_quadratic_input_within_cap`). | `test-engineer` |
| AC-07 | TB18-T2 | 2c | **Given** a completed import, **when** the admin reads configuration, **then** no role, delegation, approver, schedule or automation from the import is active, and the tenant behaves identically to before the import. | `qa-verifier` |
| AC-08 | TB18-T2 | 2c; reports and schedules proven on the 2c builder, roles and scopes need the 2b Actions and C-07 | **Given** a proposal whose grant needs a privilege the applying admin lacks (over any part of its scope), **when** they apply it, **then** the **target Action's** Plan refuses, names the privilege, and nothing changes; a complete-privilege admin without step-up is also refused; the check is repeated at Apply; no migration-owned privilege code exists (fitness). | `backend-engineer` |
| AC-08a | TB18-T2 | 2c, needs the 2b Actions and C-07 operation-level routes | **Given** a composite proposal (scope + role + assignment) whose last step is refused, **when** applied, **then** nothing lands; **given** an applied proposal, **when** undone, **then** the owner's `restore` Action reverts it. | `backend-engineer` |
| AC-08b | TB18-T2 | 2c | **Given** a proposal edited after review, or a target that changed since import, **when** applied, **then** it re-plans and fails with the target's reason; **given** the same item applied twice, **then** the second is refused. | `backend-engineer` |
| AC-09 | TB18-T2 | 2c | **Given** an export containing `tenant-owner`, an RBAC-administering permission, a connections-administering permission and a scope that is a `tier0` object, **when** classified, **then** each is `not supported` (reason shown), none appears as a proposal. | `backend-engineer`, `ad-expert` on the tier0 set |
| AC-09a | TB18-T2 | 2c | **Given** a scope that was not tier0 at import and is tier0 at apply, **when** applied, **then** Apply refuses (`tier0_added_after_import_refused_at_apply`). | `backend-engineer` |
| AC-10 | TB18-T2 | 2c | **Given** a technician login (shared or not), **when** roles are imported, **then** the row is `manual` (`unbound_grantee`), no proposal exists and no apply control is shown until a holder of `migration.bind` binds each use to a directory identity; **after** the bind a proposal exists in the bound state (`role_proposal_unbound_subject_is_manual`, `bound_proposal_is_apply_ready`). | `qa-verifier` |
| AC-10a | TB18-T2 | 2c | **Given** an export naming a technician with an attacker e-mail, **when** a binder binds a directory account, **then** no invitation or mail goes to the file's address (canary absent from outbound mail, `invitation_never_uses_file_email`); **given** two groups with one display name, **then** the proposal is `manual` (`group_subject_resolved_by_guid_not_name`); **given** an applied schedule or automation, **then** `owner_account_id` is the applier (`applied_schedule_owner_is_applier`). | `qa-verifier`, `backend-engineer` |
| AC-10b | TB18-T2 | 2c | **Given** the Plan of a grant-bearing proposal, **when** displayed, **then** each grantee shows canonical DN plus GUID beside the file string with a U+202E name rendered visibly (`bidi_name_rendered_visible`). | `qa-verifier` |
| AC-10c | TB18-T2 | 2c | **Given** select-all on a list containing grant-bearing proposals, **then** they are not selectable (`grant_proposal_not_bulk_selectable`); **given** the job's uploader, **then** applying a grant-bearing proposal is refused unless tenant-owner, recorded in audit (`uploader_cannot_apply_grant_proposal`). | `backend-engineer` |
| AC-10d | TB18-T2 | 2c | **Given** a name with filter metacharacters (`x)(cn=*`), **then** it resolves as a literal (`lookup_name_with_filter_metachars_is_literal`); **given** an ambiguous or zero-match name, **then** `manual` (`ambiguous_name_is_manual`). | `directory-engineer` |
| AC-10e | TB18-T2 | 2c | **Given** a binding attempt by the job's uploader, **or** by the person who will apply, **when** neither is `tenant-owner`, **then** it is refused (`binder_cannot_be_uploader_unless_tenant_owner`, `binder_cannot_be_applier_unless_tenant_owner`); **given** a binding by a third `migration.bind` holder without step-up, **then** refused; **given** a valid bind, **then** audit `migration.proposal.bound` carries before and after canonical DN plus GUID, binder, uploader and job (`binding_audited_with_dn_and_guid`); **given** a binding edited after review, **then** the proposal re-plans and `plan_hash` changes (`rebind_changes_plan_hash`). | `backend-engineer`, `qa-verifier` |
| AC-11 | TB18-T3 | 2c | **Given** a custom script, a script-backed automation and a custom naming function, **when** imported, **then** each is escaped text classed `manual`; no code path executes it; the CI check finds no script-execution route reachable from importer output. | `backend-engineer`; `security-architect` |
| AC-12 | TB18-T3 | 2c | **Given** custom-report filters — one valid, one with unbalanced parentheses, one raw SQL, one naming a secret attribute — **when** imported, **then** the first becomes a `ReportAst` per E2.6 §11.2 (via `ParseAdminFilter` with the fixed importer caller), the other three are `not supported`, an unregistered valid attribute is `manual`, and no string-built filter or SQL reaches a directory or database (FF-SP1, SP5). | `directory-engineer` |
| AC-13 | TB18-T3 | 2c | **Given** a naming macro with an unknown token, **when** imported, **then** the item is `not supported` and named, never approximated. | `backend-engineer` |
| AC-13a | TB18-T3 | 2c | **Given** a template carrying `ms-DS-ConsistencyGuid`, a `guarded-v1` attribute, `adminCount` and a default password, **when** imported, **then** the first three are `not supported`, the password is dropped (`template_consistencyguid_not_supported`, `template_guarded_attr_not_supported`, `template_default_password_dropped`). | `backend-engineer` |
| AC-14 | TB18-T4 | 2c, **gated** | **Given** a lab dump containing credential and password tables, **when** the dump route runs, **then** the extracted tables ⊆ the allow-list; a planted deny-listed table's bytes appear nowhere on disk, in the blob store or in a log (`dump_denied_table_bytes_not_retained`); the blob store holds no object for the dump job (`dump_job_has_no_blob_object`); an unclassified schema column fails CI (`allowlist_unclassified_column_fails_ci`). | `devops-engineer` (CI), `directory-engineer` |
| AC-14a | TB18-T1, T4 | 2c, **gated** | **Given** a plain dump containing `COPY … FROM PROGRAM`, a `DO` block and a `SECURITY DEFINER` function, **when** imported, **then** nothing executes and no database connection is opened by the job (`dump_with_copy_program_is_inert`); `pg_dump -Fc` and `.bak` are `not supported`; a `--inserts` dump fails "unsupported dump format (INSERT statements)" (`dump_inserts_format_refused`); an allow-listed table with zero rows is reported, not hidden (`zero_row_table_reported`); a parser killed mid-stream leaves the job `aborted`, no blob object and no spool (`dump_parser_death_aborts_job`); any spool is unreadable after the job (`dump_spool_unreadable_after_job`). | `backend-engineer`, `test-engineer` |
| AC-15 | TB18-T4 | 2c | **Given** any upload of any route, **when** the job ends (success, failure or abort), **then** the upload no longer exists on disk or in the blob store, and its per-job key is destroyed so a retained ciphertext copy cannot be decrypted (`upload_deleted_at_job_end_all_routes`, `quarantine_key_destroyed_at_job_end`); technicians arrive only as bound identities. | `qa-verifier` |
| AC-15a | TB18-T4 | 2c | **Given** a report export with a LAPS-password column, **then** the upload is rejected before the first blob byte is written, naming the column, and the canary password is absent from blob store, DB, logs and audit (`laps_column_export_aborts_before_persist`); a LAPS-column file whose header the stream check missed (XLSX) leaves only the encrypted quarantine object, destroyed at job end (`laps_canary_gone_after_job`); **given** a 48-digit BitLocker-shaped value in a cell, **then** the row is `not supported`, value withheld (`bitlocker_key_shape_withheld`); **given** `.ezip` or an ADMP configuration file, **then** refused (`ezip_refused`); **given** a fidelity export of a script item, **then** it carries name, SHA-256 and length, not the body (`fidelity_export_has_no_script_body`). | `qa-verifier`, `backend-engineer` |
| AC-15b | TB18-T4 | 2c | **Given** a job left in `quarantined` or `parsing` past the TTL (24 h default; test with the TTL lowered to 60 s), **then** the job is `aborted reason=ttl`, no upload and no key remain, and audit shows `migration.job.aborted` with the reason (`quarantine_ttl_shreds_upload`); **given** a configuration raising the TTL above its default, **then** boot fails. | `backend-engineer`, `qa-verifier` |
| AC-16 | TB18-T5 | live-route | Saved DB/API credential absent from every API response, log, audit entry and export (TM-F-SECRETOUT); only read-only select can be issued. | `backend-engineer`, `test-engineer` |
| AC-17 | TB18-T5 | live-route | A closed project's stored credential is gone. | `qa-verifier` |
| AC-18 | TB18-T6 | live-route | An ADMP server URL resolving or redirecting to a refused range is refused; no NTLM (TM-F-EGRESS, TM-F-NTLM). | `backend-engineer` |
| AC-19 | TB18-T7 | 2c (refusal); 2d (comparator) | **Given** an imported schedule with `execution_owner = external`, **when** a run is triggered by schedule, API, run-now, `operation_event` or retry, **then** the kernel refuses at Plan and Apply and the audit shows why (`locked_policy_refused_all_triggers`); a clone inherits the lock (`clone_inherits_lock`); restore cannot unlock (`restore_cannot_unlock`). If report apply has not landed, this is proven with a seeded external-owned schedule. **2d:** a comparator run has no Apply path and writes nothing. | `backend-engineer`; operation fitness O7 |
| AC-20 | TB18-T7 | 2d | An ownership switch without step-up is refused; with step-up it is recorded with actor and time and reversible; a switch-back between Plan and Apply refuses (`switch_back_between_plan_and_apply_refuses`). | `qa-verifier` |
| AC-21 | TB18-T8 | 2d | **Given** a fixture with N seeded divergences between ADMP results and activeDIQ dry-run, **when** the comparator runs, **then** all N are listed (100 %) each with its source, and zero writes follow (audit and directory unchanged). | `test-engineer` |
| AC-22 | TB18-T9 | 2c | **Given** an imported scheduled report with an external recipient domain, **when** imported (proposal) and when applied, **then** it is disabled, recipients are shown, the external one is flagged against `notify/settings` allowed domains, and enabling needs DM-73.I2's external-delivery permission plus step-up, audited. | `qa-verifier` |
| AC-23 | TB18-T10 | 2d | **Given** a user without `migration.discover`, **then** discovery is denied; **given** a holder, **then** the result is RBAC-trimmed and each export is audited. | `qa-verifier` |
| AC-23a | TB18-T10 | 2c | **Given** a user without `migration.import` or `migration.read`, **when** they request the proposal list or a fidelity report or export, **then** denied (`fidelity_report_denied_without_permission`); exports are audited. | `qa-verifier` |
| AC-24 | TB18-T11 | 2c | **Given** any import run, apply or abort, **when** the audit trail is read, **then** each appears with actor, source SHA-256, ADMP build and per-class counts, the applied owner Operation carries `origin = migration proposal/job`, and no raw file content appears. | `qa-verifier` |
| AC-25 | TB18-T12 | 2c: 1M-row export half; 2d: 100k-object discovery half | **Given** a 1M-row export, **when** run, **then** it completes inside the §7 caps within the 30 min parser wall time, with peak parser RSS ≤ the 512 MiB limit (`[EST]`, §7) and growth linear in row size, not row count (checked at 1 MiB and 100 KiB rows with row counts differing 10×); **2d:** discovery of 10,000 objects completes in under 30 minutes (MIG-01 `[EST]`), and 100,000 objects within a time set by the Q3 measurement (`[EST]`). | `test-engineer` |
| ~~AC-26–28~~ | TB9-T4 | retired | Moved to E2.9 with the lifecycle change-volume limit (§8). | — |
| AC-29 | none | 2c, share gated on Q3 and the lab install | **Given** a lab ADMP 8043 import, **when** classified, **then** 100 % of inventory rows are classified exactly once and a `manual` row whose blocker is cleared re-classifies without re-upload; the `exact + changed` share is **reported**. **Gated** on Q3 and the lab corpus: the share is asserted against the `[LAB]` target (§6.2) only once the corpus exists and the target is set. | `qa-verifier` |
| AC-30 | none | 2c | **Given** a proposal kind with no registered target schema, **then** boot fails (fitness); **given** a kind whose Action is not in the catalogue, **then** the row says "available when <module> ships" and shows no apply control. | `backend-engineer` |
| AC-31 | none | 2c | **Given** the fidelity report, **then** it is produced by an EP-8 dataset run through `platform/export`, and no migration-private encoder exists (fitness). | `reporting-engineer` |
| AC-32 | none | 2d | **Given** an imported workflow that overlaps a published stricter definition, **when** applied, **then** it lands `draft`, `auto_execute` off, cannot un-gate an Action (`imported_workflow_cannot_ungate_existing_action`); a `request`-mode role cannot be applied before its workflow (`request_mode_role_blocked_without_workflow`); loosening needs `tenant-owner`. | `backend-engineer` |
| AC-33 | TM-TB18 tenancy | 2c | **Given** tenant A's job, fidelity row, proposal, binding and export, **when** a user of tenant B (holding every `migration.*` permission in B) requests each by id, lists them, or tries to bind or apply, **then** each returns the same not-found response as a nonexistent id (no existence or timing difference beyond noise), the list is empty, no audit event of A is visible to B, and a parser process never serves two tenants (`cross_tenant_job_not_found`, `cross_tenant_apply_refused`, `parser_process_not_shared_across_jobs`). | `test-engineer`; fitness-tenancy |

Cases applied to the feature as a whole: **empty** (a file with headers only → job completes with
zero rows and says so); **error** (unreadable file, unsupported ADMP build, unsupported dump format
→ named reason, no partial state); **partial failure** (some items parse, one fails → the fidelity
report lists the failure; successes remain proposals; nothing is applied automatically); **large**
(1M-row export at 2c; 100k-object directory and groups > 1,500 members at 2d).

## 11. Out of scope and open questions

**Out of scope.** ADAP and ADSSP adapters (M3/M4); ADMP REST shim (MIG-17); migration cockpit UI
(MIG-15); baseline snapshot (MIG-18); enrollment migration (MIG-09); audit-history bridge (MIG-07);
executing or translating scripts; importing open requests; cross-forest migration (ADM-185…187);
ADMP bulk CSV and ADMP-format column mapping (E2.3); lifecycle change-volume limits (E2.9); the live
DB and API v2 routes (after 2d).

**Open questions.** None of these is decided here.
1. **EULA / counsel review (roadmap Q5, G4).** Whether the ADMP trial EULA allows studying the
   database schema for the importer, and whether counsel review is required before the schema
   study. Human (CEO, legal). Facts from T-2061
   ([findings](../../business/market-research/admp-8043-db-export-eula-findings.md) §5, a set of facts,
   not legal advice): the licence page has **no clause on database access**; it bars reverse
   engineering (§5(vi)), modification (§5(v)) and third-party access except employees and contractors
   (§5(vii)); the customer is the licensee, so a **customer-run dump** is the lowest-exposure shape
   and an activeDIQ-operated read needs counsel first. Whether the EULA shown at install of 8043
   matches the web copy is `[UNVERIFIED]` (lab step L5). **Blocks the dump route (§6.10).** The file
   route needs the lab install only to build its corpus (§12): it is **not** independent of the lab
   unless the corpus is supplied as customer exports, which is a stated alternative, not the plan.
2. **Dump versus live DB versus an extract bundle (G7).** Depends on Q1. Both forms stay
   specified: the plain-dump parser (§6.10) and the alternative of a read-only `SELECT` script per
   build that the customer's DBA runs, producing CSVs of allow-listed columns only (credential
   tables never leave ADMP; import then uses the file route). Which ships first is an engineering
   call once Q1 answers.
3. **The `exact + changed` target and the numeric limits** (`[EST]` in §7 and §10): need the lab ADMP
   8043 corpus, which needs the lab install (T-2061 L1-L4). Owner `test-engineer` with
   `directory-engineer`. Each `[EST]` is set by this measurement: server RSS growth and unrelated p95
   under the AC-03 attack; peak parser RSS and wall time on the 1M-row export (AC-25); the
   `sharedStrings.xml` ratio; discovery time at 10k and 100k objects (2d).
4. **`request`-mode privilege with no matching WorkflowDefinition** (DM-34.I2 versus ADR-0005 rule 8
   `permission-only`): hold for kernel single approval, never allow. `solution-architect` (security
   follow-up F2), P2; blocks the workflow apply at 2d only.
5. **Retention period** of closed projects' fidelity rows and recipient lists (personal data).
   `security-architect` with `backend-engineer`; set at the build ticket. **Fail-safe until set:**
   deleted at project close (§6.14).
6. **Hand-offs (not part of this spec):** the lifecycle limit set to E2.9 plus an ADR-0005
   amendment; an E2.6 erratum (`manageengine` → `external`); threat model §5.18 rows for grantee
   nomination, dump replay, file-route secrets, gating weakening and lock-bypass triggers, and
   TM-F-MIGRATE extension (security follow-up F1); `ms-DS-ConsistencyGuid` into `guarded-v1`
   (carry-over row 2; not a dependency of §6.5); a `market-analyst` request for a parity row for
   the discovery scan (§2); the director's filing list: reconcile C-29, A-0024 and A-0036
   (plan-row and action-id reconciliation, A-n3).
7. ~~Do ADMP report exports include the technician report in all formats (ADM-139)?~~ **Answered by
   T-2061 §4:** not documented. Formats are confirmed only for the sibling help-desk audit report
   (CSV, PDF, XLSX, HTML); CSVDE and XLS appear only on marketing pages. Decision: keep the
   accept-any-format design (§2); no customer-facing text says a technician export exists until the
   lab step L4 records it.

## 12. Dependencies

The importer imports into features built elsewhere; it builds in this order and applies only what
exists.

| Importer part | Needs | From |
| --- | --- | --- |
| Intake, quarantine, size gate, classification, fidelity rows, inert proposals | Nothing new | on main |
| Parsers (CSV/XLSX/HTML), isolation, secret controls, limits | **ADR-0002 amendment** (new process role; Linux cgroup and Windows Job Object), owner `solution-architect` | 2c, precondition |
| Ownership lock (kernel guard) | **ADR-0005 amendment** (§6.8a), owner `solution-architect` | 2c, precondition |
| Intake code changes (§2a) | Dump no-quarantine path, header check in stream, per-job key, TTL | 2c, build tickets |
| Fidelity dataset and export | EP-8 dataset registration, `platform/export` | built |
| Directory references (§6.12) | FB-6b `inventory.ResolveIdentifiers`, `dn` package | E2.6 FB-6b |
| Report proposals: apply | E2.6 builder (definition create, validate-only, `ReportAst`) | checkpoint 2c, plan M2c-F1 (slice that lands the server draft and E2.11 landing; M2c-F1 §1 defers "migrated-report landing" to the importer; its single-filter file intake is separate) |
| Schedule proposals: apply, the lock | `reports.schedule.*` Actions, operation-kernel guard | 2a / 2c |
| Template and naming proposals: apply | E2.3 template, naming-format Actions and validate-only; create/modify/bulk with preview and undo | checkpoint 2b |
| Role, scope, technician proposals: apply | `delegation`, `authz` Actions; operation-level multi-family routes with preview and undo | checkpoint 2b |
| Workflow proposals: apply | `workflow` module (E2.8) and its Actions | checkpoint 2d |
| Automation proposals: apply; lifecycle limits | `lifecycle` (E2.9), ADR-0005 limit-set amendment | checkpoint 2d |
| Ownership switch (MIG-14), comparator (MIG-10), discovery (MIG-01) | Job-ownership switch, approvals, directory reads | checkpoint 2d |

**The 2c demo slice** is the roadmap's sentence: "A lab ADMP 8043 configuration is imported, with a
fidelity report." Importer-as-proposal: parsers, classification of every item, the fidelity report,
the lock. **No apply is needed for the demo**; no review finding requires one. Report and schedule
apply ride on the builder when it lands and are an extension, not the demo.

**Preconditions of the demo slice (every parser, so the whole demo):** the ADR-0002 amendment (process
role) ratified, with the isolation fitness running in CI; the ADR-0005 amendment for the lock; the
§2a code changes merged; the build ticket C-29.

**What each demo part waits on** (T-2061 found no public schema, so every part below that reads real
ADMP output needs a lab install):

| Demo part | Waits on |
| --- | --- |
| Parsers and hostile-file tests on synthetic and fuzz input | nothing outside the factory |
| Fidelity report, classification, proposals, lock | nothing outside the factory, on synthetic fixtures |
| Parsing real ADMP report exports (file route corpus) | **Lab 8043 install**: installing the trial may involve a vendor sign-up, so **CEO approval** is required before registering (leaves the building); lab steps L1, L4 |
| `exact + changed` number (AC-29 share) | The corpus above (Q3) |
| Dump route (§6.10) | The lab install (L1-L3, L6 allow-list), the **EULA** (roadmap Q5, §11 Q1; capture at L5) and counsel sign-off |
| "Lab exports carry enough configuration" | `[UNVERIFIED]`; checked at C-29; unknown until L4 |

Without the install the demo shows the fidelity report on synthetic fixtures only and says so.

## 13. Review disposition

Architecture review (`A-`) and security review (`S-`) of 2026-11-11, both on the draft of
2026-10-28.

| Finding | Severity | Disposition |
| --- | --- | --- |
| A-B1 apply path undefined, second pipeline | blocker | Fixed §6.3, §6.2 seam, §9a |
| A-B2 dump route unspecified | blocker | Fixed §6.10 (plain `pg_dump`, no restore, streaming skip, single pass, extract bundle as Q2) |
| A-M1 §8 lifecycle limits not importer scope | major | Fixed §8 (moved to E2.9), AC-26–28 retired, title and frontmatter cleaned |
| A-M2 lock and switch fused; vocabulary; enforcement point | major | Fixed §6.8a/b, `execution_owner` vocabulary, one kernel guard, class `config`; E2.6 erratum in §11 Q6 |
| A-M3 no proposal-target seam | major | Fixed §6.2 seam, AC-30 |
| A-M4 fidelity classes and acceptance number | major | Fixed §6.2 class table, acceptance number, re-classify, AC-29; number itself open §11 Q3 |
| A-M5 limits not enforceable; missing caps | major | Fixed §7 (isolation, columns/bytes per row, total cells, items per job, memory as outcome) |
| A-M6 no data model or write classes | major | Fixed §6.14; DM entries are a module-design sub-deliverable; retention open §11 Q5 |
| A-M7 references by name/DN | major | Fixed §6.12, AC-10d |
| A-M8 no API section | major | Fixed §9a |
| A-M9 bespoke fidelity exporter | major | Fixed §6.11, AC-31 |
| A-m1 DB reads via egress | minor | Fixed §5, §9 (live route deferred, needs a dial seam) |
| A-m2 ranged retrieval is discovery | minor | Fixed §6.9, §10 "large" |
| A-m3 importer service identity | minor | Fixed §6.1 (no principal) |
| A-m4 Action vs Operation; step-up scope | minor | Fixed §4, §6.3 |
| A-m5 allowed domains and override | minor | Fixed §6.6, AC-22 |
| A-m6 E2.7 template cross-check | minor | Fixed §5, §6.5 |
| A-m7 HTML parser named | minor | Fixed §7 (`x/net/html`, XLSX reader ours) |
| A-m8 AC-01 deterministic | minor | Fixed AC-01 (abort on any DOCTYPE) |
| A-m9 MIG-04/ADM-010/011 are E2.3's | minor | Fixed header, §2, §3, frontmatter |
| A-m10 audit provenance | minor | Fixed §6.3.6, §9, AC-24 |
| A-n1 title names lifecycle limit | nit | Fixed title |
| A-n2 `scope: locked` / `sources_last_checked` | nit | `sources_last_checked` fixed; `scope: locked` kept: ENH-02 is in v1 (D-0004), the cut is in §2a |
| A-n3 OQ1 cite C-29, action-id reconcile | nit | Rejected in part: OQ1 now §11 Q1/Q2; the plan-row and action-id reconciliation is a director filing item outside the spec |
| S-B1 grantee chosen by the file | blocker | Fixed §6.7, §6.3.1, §6.6, AC-10/10a/10b |
| S-B2 dump read unspecified | blocker | Fixed §6.10, AC-14/14a; chose plain-only (not "custom or plain") to keep the parser surface to `COPY` blocks only |
| S-B3 file route has no secret control | blocker | Fixed §6.4, §6.4a, AC-15/15a |
| S-M1 parsers in Tier-0 process | major | Fixed §7 isolation requirement, AC-03; placement left to module design (ADR-0002 amendment if a new role) |
| S-M2 format gaps (ZIP/XLSX/HTML/encoding) | major | Fixed §7 format rules, AC-02/06a |
| S-M3 workflows weaken controls | major | Fixed §6.13, §6.7.6, AC-32 |
| S-M4 separation of duties; recon map | major | Fixed §6.3.5, §6.9, AC-10c, AC-23a; label in §6.1 |
| S-M5 lock enforcement and coverage | major | Fixed §6.8a, AC-19 |
| S-M6 templates carry takeover attributes | major | Fixed §6.5, §6.10.5, AC-13a |
| S-M7 name/DN resolution, tier0 recheck | major | Fixed §6.12, AC-09a, AC-10b/10d |
| S-m1 AC-12 grammar and caller | minor | Fixed §6.5, AC-12 |
| S-m2 failure rows not echo values | minor | Fixed §7, AC-04 |
| S-m3 ADMP CSV passwords vs §6.4 | minor | Fixed (row dropped; MIG-04 is E2.3's, §2) |
| S-m4 audit wording | minor | Fixed §9 |
| S-m5 fitness, tenancy | minor | Fixed §6.14, §9 |
| S-m6 2c cut for ACs | minor | Fixed §2a, §10 Phase column |
| S-n1 AC-01 CSV cannot carry entity | nit | Fixed AC-01 |
| S-n2 100:1 ratio vs sharedStrings | nit | Fixed §7 (`[EST]`, lab corpus check) |
| S-n3 minimum fuzz time | nit | Fixed AC-05 (10 min per target nightly) |
| S-F1 threat model rows | follow-up | Recorded §11 Q6; not spec scope |
| S-F2 `request`-mode with no workflow | follow-up | Recorded §11 Q4; not spec scope |

**Round 2** (fresh review of 2026-12-09, security-architect: 6 majors, 9 minors, 1 nit).

| Finding | Severity | Disposition |
| --- | --- | --- |
| F1 grantee binding self-contradictory | major | Fixed with one model, a variant of the review's fix: binding is a **separate step** with its own permission `migration.bind`, not made at Plan time (§6.7a). Reason: it keeps the Plan the applier signs identical to what the binder reviewed and lets the three-person rule (uploader, binder, applier) work. §6.2, §6.7, §6.3.5, §9, §9a, §6.14 and AC-10/10e agree; audit kind `migration.proposal.bound`; no proposal is apply-ready until bound |
| F2 file-route secrets persisted before the check; stuck job holds them | major | Fixed §2a items 2-4, §6.4a.1/3/6, §6.14 TTL, AC-15a/15b. "Abort before anything persists" replaced by "rejected before the first blob byte" with the exact residual stated |
| F3 spec says intake exists on main, built code stores dump bytes | major | Fixed §2a (delta listed as required code change), §6.10.3, AC-14a |
| F4 parser isolation controls open | major | Fixed §7: one fresh process per job, server validates parser output, global ceiling; ADR-0002 and ADR-0005 amendments are preconditions in §12 and the demo |
| F5 open questions the demo depends on | major | Fixed §11 Q1/Q3/Q7, §12 demo table citing T-2061; AC-29 gated; unsupported claims dropped (§2 technician-export row `[UNVERIFIED]`) |
| F6 blank thresholds, wall time vs 4 GiB | major | Fixed §7 (`[EST]` values and the measurement that sets each, parser wall time excluding client waits, 60 s idle timeout, 2 h upload deadline), AC-03, AC-21, AC-23, AC-25 |
| m1 parity IDs | minor | Fixed §2 against the CSV; discovery has no matrix row (noted, §11 Q6); frontmatter equals the table |
| m2 lock details | minor | Fixed §6.8a (a) who may write `external`, (b) schedules parked until 2d, (c) ADR-0005 amendment in §12 |
| m3 AC-08 phase | minor | Fixed AC-08/08a: 2c, needing 2b Actions and C-07 |
| m4 `request`-mode row state at 2c | minor | Fixed §6.7.6 |
| m5 retention fail-safe | minor | Fixed §6.14, §11 Q5 |
| m6 `--inserts` dumps, zero rows | minor | Fixed §6.10.4, AC-14a |
| m7 shape scan residual risk | minor | Fixed §6.4a.1 (stated; crypto-shred; label review as build item) |
| m8 no cross-tenant AC | minor | Fixed AC-33 (§9 refers to it) |
| m9 stale "Reviewed by" | minor | Fixed header and `status` note: review pending |
| n1 record C-29 / A-0024 / A-0036 reconciliation | nit | Recorded §11 Q6 as a director filing item |
