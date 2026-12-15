---
title: "ADR-0002: Two self-hosted profiles from one codebase, multi-tenant from migration 1, SaaS by composition, standalone from UEM with a shared agent-host contract"
date: 2026-10-02
updated: 2026-10-30
status: ratified
owner: heramb
kind: strategic-fork
ticket: T-0003
decision: D-0002, D-0003, D-0005, D-0007, D-0013
ratified_on: 2026-10-02
ratified_by: factory-director
---

# ADR-0002: Two self-hosted profiles from one codebase, multi-tenant from migration 1, SaaS by composition, standalone from UEM with a shared agent-host contract

**Status:** **ratified 2026-10-02** by factory-director at review of T-0003, applying the CEO's answers **D-0002** (self-hosted first, SaaS-ready) and **D-0003** (standalone from UEM, converge later). Binding on design. The decisions the factory took *inside* those answers, listed in "Decisions taken inside the CEO's answers" below, went to the CEO as notice **D-0007**, which the CEO can veto. The ADR becomes `accepted` when `fitness-tenancy` and `fitness-profiles` run green in `make ci` on `main` (see "Fitness function").
**Kind:** strategic fork. The direction is the CEO's; the detail is the factory's.
**Deciders:** heramb (D-0002, D-0003); solution-architect (author); factory-director (ratifier). **Ticket:** T-0003. **Parity / scope refs:** ADM-158, ADM-209, ADM-210, ADM-213, RMP-046 (platform hygiene, updates, HA).

> Amendments (ratified ADRs only):
> - 2026-10-02 · factory-director · **D-0005** (CEO): activeDIQ is a **separate brand**. In "The boundary with UEM", the *skenzeriq design system* row changes from *Consumed, never forked* to *Not shared*: activeDIQ keeps its own tokens and brand guidelines in this repository (T-0043), and `../design-system/` is not a build dependency. No other rule changes. Where Context quotes D-0003's "design system", that is historical.
> - 2026-10-02 · solution-architect · T-0048 (non-substantive clarification, from the T-0004 review): Go and protobuf package names cannot carry hyphens, so the agent modules first written `ad-dc` and `mgmt-helper` are spelled `addc` and `mgmthelper` everywhere, this text included (`internal/agentmodules/addc`, `activediq.addc.v1`), as in blueprint v0. `fileserver` is unchanged. No rule changes.
> - 2026-10-02 · solution-architect · T-0155, applying ADR-0005 rule 6 (ratified 2026-10-02, D-0015; backend-engineer finding B1) · **Jobs row, `ManagedTx` mode.** The bullet "One job wrapper opens `WithTenantTx` before the job body runs" becomes: "the wrapper establishes the tenant before the body runs; a kind either runs inside one wrapper transaction (the default) or declares `ManagedTx` and receives the tenant-bound transaction runner". The operation job kinds use `ManagedTx`, so a job never holds a transaction across a directory call. The tenant is still established by the wrapper and never by the body, every job still carries `tenant_id`, and `fitness-tenancy` T5 (`job-carries-tenant`) is unchanged. T-0084 implements both modes. No other rule changes.
> - 2026-10-02 · solution-architect · T-0209, from T-0084's block; security-architect consulted (concurs with conditions, all applied; objects to A); ratified 2026-10-07 by factory-director at the T-0209 review, notice **D-0017** · **Jobs: our own `SKIP LOCKED` queue replaces River.** River's driver is built from a raw pool (`riverpgxv5.New(dbPool *pgxpool.Pool)`, [riverpgxv5](https://pkg.go.dev/github.com/riverqueue/river/riverdriver/riverpgxv5)), and its transactional insert takes the driver's transaction type ([river](https://pkg.go.dev/github.com/riverqueue/river)). Our `store` keeps both private (Transaction row; `store.go`: unexported pool, `store.Tx` with only `Exec`/`Query`/`QueryRow`). **Chosen (B):** a `jobs` table owned by `platform/jobs`, reached only through `store.WithTenant`/`WithPlatform`. Enqueue runs natively in the caller's `store.Tx`, and a trigger makes the database refuse cross-tenant enqueue. No pool leaves `store`, and the MPL-2.0 legal check disappears. **Rejected (A):** keep River behind a store accessor that hands the pool to `platform/jobs`, vendor River's migrations, and enqueue transactionally with a hand-written `INSERT` into `river_job`. A buys a mature runner: retries, the rescuer, the cleaner, `LISTEN` wake-up, leader election, a UI. It costs: (1) a second route to a connection that skips `store`'s `set_config` and `statement_timeout`, at a Tier-0 tenancy boundary; (2) an insert coupled to River's internal schema (state, unique-key hash, unique-states bitmask), which breaks silently on upgrade; (3) a global `river_job` that trusts tenant IDs from Go arguments. We would also use none of River's other features. ADR-0005 makes the domain record the system of record with its own fenced `SKIP LOCKED` claims and sweeper, DM-06 leases are ours, and DM-44 schedules (IANA zones, misfire-once) are ours. Only the easy part of a queue was left to River. Changes: Transaction row (the `tenants`/job-table sentence); Jobs row (last bullet replaced by four); rule 4's starting registry; Consequences (River's tables outside RLS → four bullets); T5 (River rule retired, `job-args-reference` added, T-0213); Bypasses (job-table example, new cross-tenant-enqueue bullet). Follow-ons: T-0213 (fitness), T-0214 (SaaS fairness), T-0215 (threat model). T-0084 is re-cut to build the queue. ADR-0001 erratum E3 and the licence register (River **Rejected**) carry the same change.
> - 2026-10-29 · solution-architect · T-0712 (security-sensitive; security-architect review on the ticket) · **Rule 4: a second registered cross-tenant mechanism, the column-limited `SECURITY DEFINER` reader.** The gateway's client-CA pool must read every tenant's `fleet_ca` certificates, and `fleet_ca` stays a Tenant table. **Chosen:** `public.fleet_ca_trust_anchors()`, owned by a dedicated `NOLOGIN NOBYPASSRLS` role that holds `SELECT` on public columns only plus one policy, callable only in platform scope, from one registered `WithPlatform` site. **Rejected:** a global trust table (readable by every tenant transaction, drifts), a `tablekind` "platform-readable" extension (row-level, would expose `sealed_key`), BYPASSRLS. A registered `securityDefiner` entry for a cross-tenant read must name its role, its column list and its single call site, and the role must lack privilege on every non-public column. Detail and fitness functions: [fleet-contract](../architecture/fleet-contract.md) "Gateway client-CA pool". The installer creates a third role.
> - 2026-10-30 · solution-architect · T-0889 (rulings on the red `fitness-profiles` run); ratified 2026-10-30 by factory-director at the T-0889 review, notice **D-0013** (current board) · **Errata E-1 to E-4 to the `fitness-profiles` checks.**
>   - E-1: P1 accepts a profile word only inside a registered Microsoft Graph or Entra term, such as `onPremisesSyncEnabled` or `onprem_sid`. A bare token or stem such as `onPremises` cannot be registered. A profile word in an identifier we invent still fails.
>   - E-2: forwarding the environment unchanged to a child process is not a read.
>   - E-3: P2 is split into `P2-oci` and `P2-msi`; the activation paths become `packaging/linux-oci/`; and activation rows get time-boxed deferrals, each approved only by this ADR's "Activation deferrals" table.
>   - E-4: P6 runs on every merge against `linux-oci`, and the `windows` profile runs nightly.
>
>   The detail, the ruling for each class and the deferral table are in Fitness function, "Rulings on the 2026-10-30 red run". The rule text above is unchanged; where the errata differ, they prevail.

## Context

**Business framing.** ManageEngine's customers bought on-premises software. A tool with write access to AD is Tier 0, and regulated buyers keep their control plane in-house (`knowledge/business/strategy/product-strategy.md` §7.1, §13 Q2). The CEO therefore chose to ship **self-hosted first**, as a Windows installer and a Linux/Docker image. This serves Windows-standard and Linux-standard estates alike. FEAS §4.3 names the Windows installer the mid-market default. It also needs no hosting operation from us before revenue. The CEO also required the core to be **SaaS-ready and multi-tenant from the first migration**. A hosted offering, and an MSP channel after it, must then be a packaging and operations project, not a rewrite (D-0002). The switch condition is stated in the strategy: if discovery shows the warm accounts prefer SaaS, we switch (§13 Q2). This ADR keeps that switch cheap. On the platform question, the CEO chose **standalone now**: own codebase, UEM's principles, the house stack, the skenzeriq design system. The endpoint agent is to be shared with UEM through module contracts, with convergence on a common core later (D-0003). That keeps our pilot dates independent of UEM's schedule, which is also pre-implementation.

**CEO answers this ADR implements** (`knowledge/memory/decisions-log.md`, 2026-10-02):
- **D-0002, deployment:** "Self-hosted first, SaaS-ready. Windows installer + Linux/Docker; multi-tenant-ready code." Rejected: SaaS first with an on-prem connector; both at once.
- **D-0003, platform:** "Standalone, converge later. Own codebase on UEM principles + stack + design system; shared agent via module contracts." Rejected: a shared skenzeriq core now; fully independent.

**Constraints already in force.**
- **ADR-0001 (ratified)** fixes Go for the server and agents, cgo-free and cross-compiled, with PostgreSQL as the only stateful service. It left the support matrix, installer topology and tenancy topology to this ADR (`0001-technology-stack.md`, "Out of scope here").
- **UEM's ADR-0001 and ADR-0002**, the principles D-0003 tells us to build on:
  - one codebase composed into profiles;
  - no profile conditionals in domain code;
  - tenancy bypasses declared in a registry;
  - the extension point exists before a tier's first feature;
  - an ADR is accepted only when its CI check runs.

  Sources: `../UEM/knowledge/development/decisions/0001-one-codebase-deployment-profiles.md` and `0002-extension-points-precede-features.md`.
- **The feasibility study.** It sketches five deployment shapes and the multi-tenancy design: `tenant_id` and RLS from migration 1, a tenant derived from mTLS certificates, per-tenant keys (`knowledge/development/architecture/build-feasibility/ad-technical-feasibility.md` §4.3, §4.5). It puts the tenant and RBAC core first in build order (§6.1 #1). It describes the directory connector as "embedded in the server (on-prem) or a standalone process near the DCs (SaaS/MSP)" (§4.1).
- **The roadmap.** M2 exit criterion 8 reads: "on both the Windows and the Docker profile, an update applies automatically, and a deliberately bad update rolls back. Both also work with HA enabled" (`knowledge/business/scoping/roadmap-skeleton.md`). Parity rows ADM-209 and ADM-210 are must-have leapfrogs: "zero-downtime updates with rollback, incl. under HA"; "HA in every tier without same-subnet limits" (`feature-parity-matrix.csv`).
- **D-0001 and the v1 scope lock.** D-0001 puts Graph-based Entra ID/M365 provisioning in v1 (ADM-159 to ADM-169), so every profile needs an Entra credential and a Graph path. FD-11 keeps the Tier-0 connector out of v1 (`knowledge/business/scoping/v1-scope-options.md`).
- **Safe primitives P5.** These set the SQL tenant-context rules: `set_config('app.tenant_id', $1, true)` per transaction, RLS plus `FORCE`, and an app role that is neither the owner nor `BYPASSRLS` (`knowledge/development/architecture/safe-primitives.md` §7, FF-SP7).

**PatchIQ evidence** (`../UEM/knowledge/development/legacy/patchiq-postmortem.md`):
- **Tenancy came late and stayed partial.**
  - Multi-tenancy was a separate workstream, not migration 1 (§3).
  - The HTTP tenant came from a raw, client-supplied `X-Tenant-ID` header (§3).
  - `BypassPool()` reached 18 call sites with no record of why (§3).
  - The tenant context was built with `fmt.Sprintf` and leaked across pooled sessions (§11 #1, NC1/NC2).
  - Hub and server had two tenancy models that were never unified (§3).
- **Topology fixed at one shape.** A single hub address was required to boot, and one customer's hostnames appeared in 18 files. The multi-site ADR was "Accepted" with zero code (§7).
- **The offline installer was a separate pipeline**, beside the release flow, and unsigned (§7).

**Why the decision is not obvious.** "SaaS-ready" is cheap to say and expensive to keep. Four things make it hard:
1. **Tenancy is only half of it.** In SaaS, AD credentials must stay at the customer site, so the control plane reaches AD only through a connector that dials out (FEAS §4.2, §4.3). If the self-hosted server calls LDAP in-process with direct function calls, SaaS needs a re-architecture of every directory call site. That is the extraction PatchIQ never paid for (UEM ADR-0002, Context).
2. **A single-tenant install tempts shortcuts.** It invites a hard-coded "default tenant", unscoped queries and "temporary" bypasses. All of them look harmless on-prem and become cross-tenant leaks in SaaS.
3. **Two profiles on two OSes tempt per-OS copies.** That is PatchIQ's per-vertical cloning and its "compiles to no-ops" self-update (postmortem §11 #3, #9).
4. **D-0003 promises a shared agent, but no shared agent exists yet.** UEM's module-system and agent-hosting ADRs (A3, A5) are still queued (`../UEM/knowledge/development/architecture/adr-queue.md`). Our DC agent arrives in M3.

## Decision

We will ship activeDIQ as **one codebase composed into deployment profiles**. v1 ships two self-hosted profiles: **Windows installer** and **Linux / OCI**. The **SaaS** profile is designed, composed and tested in CI from M1, but not shipped. Every profile runs the same multi-tenant code path with `tenant_id` and RLS from migration 1. The server reaches directories only through the **connector contract**, which has an embedded transport and a remote transport. activeDIQ is standalone from UEM, except for the **agent host and module contract**. We build that contract as a skenzeriq-wide artefact, reviewed with UEM's owners.

### At a glance: profiles, tenancy and the UEM boundary

| Profile (id) | Ships | Packaging and processes | Datastore | Directory identity and credentials (AD and Entra ID) | Where tenancy lives | Updates | Relationship with UEM |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Windows installer** (`windows`) | **v1 GA** (M2 exit) | <ul><li>One signed MSI.</li><li>One Windows service runs the `server` role with the `connector` role embedded.</li><li>Optional extra hosts: remote connectors, SSPR edge, agents (M3+).</li><li>Not on a DC (rule 9).</li></ul> | <ul><li>Bundled PostgreSQL 18 as its own service.</li><li>Or the customer's PostgreSQL 16 or later (ADR-0001).</li></ul> | <ul><li>**AD:** the service runs as a **gMSA**, with no stored password. A password credential a customer insists on is sealed under the tenant data key.</li><li>**Entra:** a certificate for the customer's own app registration, one per connected Entra tenant. The private key is sealed under the tenant data key in PostgreSQL (rule 3).</li><li>**Held by:** only the `connector` role unseals or uses either credential.</li><li>**Calls originate from** the host running the connector the directory connection is bound to. By default that is the server host. Graph traffic goes out over HTTPS to Microsoft.</li></ul> | <ul><li>**Exactly one tenant row**, a random UUID created by the installer.</li><li>Same RLS code path as every profile.</li><li>Tenant provisioning is not composed in.</li></ul> | <ul><li>ENH-07 release train.</li><li>Online channel or offline signed bundle.</li><li>Same verifier either way (rule 7).</li></ul> | <ul><li>Runs with no UEM component present.</li><li>Agent host is skenzeriq-wide (rule 10).</li></ul> |
| **Linux / OCI** (`linux-oci`) | **v1 GA** (M2 exit) | <ul><li>One signed multi-arch OCI image per role (`linux/amd64`, `linux/arm64`).</li><li>A Compose file for the default layout.</li><li>Same roles and the same binary as Windows.</li></ul> | <ul><li>The customer's PostgreSQL 16 or later.</li><li>Or the upstream PostgreSQL 18 image, referenced by digest. We do not rebuild it.</li></ul> | <ul><li>**AD:** an **AES keytab** for a dedicated service account, mounted as a secret. gMSA retrieval is `[LAB]` (FEAS §4.3).</li><li>**Entra:** as `windows`.</li><li>**Held by** and **calls originate from:** as `windows`.</li></ul> | Same as `windows` | Same as `windows` | Same as `windows` |
| **SaaS** (`saas`) | **Not in v1.** Composed and tested in CI from M1. Launch timing is a CEO fork (roadmap E5.6). | <ul><li>Our cloud, one **cell** per data-residency region.</li><li>N stateless `server` nodes per cell. Each embeds a `connector` role that carries only cloud-directory providers (Entra ID).</li><li>`edge` is hosted by us.</li><li>The customer runs the AD `connector` and agents on-site. They dial out over mTLS.</li></ul> | Managed PostgreSQL per cell | <ul><li>**AD, at the customer site only:** the on-site connector's local gMSA or keytab. The cell holds no AD credential.</li><li>**Entra, in the cell:** the same per-tenant certificate, sealed under the tenant data key, which the KMS wraps.</li><li>**Held by:** the `connector` role embedded in the cell's `server` nodes holds the Entra certificate. The on-site connector holds the AD credential.</li><li>**Calls originate from:** the cell for Graph, and the customer site for LDAP. Rule 3 gives the reason.</li></ul> | <ul><li>Many tenants per cell, in a shared schema with RLS.</li><li>The tenant comes from the authenticated principal.</li><li>Tenant placement (cell and database) is data.</li><li>Per-tenant keys in a KMS.</li><li>MSP parent/child tenants are modelled, not enabled.</li></ul> | <ul><li>We run the rings.</li><li>Connectors and agents use the same channel and verifier.</li></ul> | Same as `windows` |
| *Air-gapped* | Not a profile: a **transport** for both self-hosted profiles | Same artefacts; updates arrive as offline signed bundles | Same | Same for AD. Entra needs outbound HTTPS to Microsoft, so a fully isolated install has no Entra connection. | Same | Same verifier; a different courier | Same |
| *Private cloud / Kubernetes, virtual appliance, native Linux packages* | Not in v1 | Would package the same OCI image or binary. No code change. | Customer's | Keytab via a secret store; Entra as `windows` | Same | Same | Same |

**Tier-0 connector (`t0-connector`).** It is not in v1 (FD-11, `knowledge/business/scoping/v1-scope-options.md`). When it ships, it runs in every profile as its own process, on its own host at the customer site. It never shares a process with any other role, and it never runs in the SaaS cell (rule 2; FEAS §2.1, §4.1).

### Where tenancy lives

The same rows apply to every profile. A self-hosted install simply has one tenant.

| Layer | Rule |
| --- | --- |
| **Data** | <ul><li>Every tenant-scoped table has `tenant_id uuid NOT NULL REFERENCES tenants(id)`, and so does **every partition** of one.</li><li>`tenant_id` is the leading key column of three things:<ul><li>the primary key;</li><li>**every unique index**, whether or not a constraint created it, including partial and expression indexes;</li><li>every exclusion constraint, as `tenant_id WITH =`.</li></ul>"Referential integrity checks, such as unique or primary key constraints and foreign key references, always bypass row security" ([row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)). A global unique index would therefore tell tenant A that tenant B holds a value.</li><li>**Non-unique indexes are not required to lead with `tenant_id`.** Isolation comes from RLS, not from index shape. The ingest benchmark (T-0026) judges them for performance. This deliberately narrows FEAS §4.5's "every … index".</li><li>**Every foreign key that references a tenant table is composite** and pairs `tenant_id` with `tenant_id`: `FOREIGN KEY (tenant_id, x_id) REFERENCES x (tenant_id, id)`. Because FK checks bypass RLS, a single-column FK could link to another tenant's row, or probe whether it exists. No global table references a tenant table.</li><li>RLS is `ENABLE`d and `FORCE`d on every tenant table **and on each of its partitions**. "A child table's policies, if any, are applied only when it is the table explicitly named in the query; and in that case, any policies attached to its parent(s) are ignored" ([inheritance](https://www.postgresql.org/docs/current/ddl-inherit.html)).</li><li>The policy is `USING` and `WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`. With no context set, the comparison is NULL, so reads return nothing and writes are rejected: it **fails closed**.</li><li>Views over tenant tables set `security_invoker = true`. Without it, the view owner's RLS context applies, not the caller's ([CREATE VIEW](https://www.postgresql.org/docs/current/sql-createview.html)).</li><li>**No materialized view reads a tenant table**, and no registry entry can exempt one. A materialized view cannot carry RLS (safe-primitives P5 rule 9).</li><li>The runtime role has no `TRUNCATE` privilege on tenant tables. "Operations that apply to the whole table, such as `TRUNCATE` and `REFERENCES`, are not subject to row security" ([row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)).</li></ul> |
| **Transaction** | <ul><li>Tenant context is set only by `WithTenantTx(ctx, tenant.ID, fn)` in the data-access package (`store` in safe-primitives P5).</li><li>It is the first statement of each transaction: `set_config('app.tenant_id', $1, true)` (safe primitives P5 rule 2).</li><li>The raw pool is unexported.</li><li>Platform-scope work goes through `WithPlatform(ctx, reason, fn)`, and only from call sites listed in the exemption registry. It runs as the same runtime role with no tenant set. RLS therefore still hides every tenant row, and it reaches only registered-global tables.</li><li>**Registered-global tables are readable inside a tenant transaction**, because RLS does not cover them. `tenants` lists every tenant, and the job table `jobs` holds every tenant's job references. Each registry entry therefore names one **owning package**, and only that package's SQL may reference the table (T5).</li></ul> |
| **Request** | <ul><li>The tenant is derived only from an authenticated principal: a console session, an API token, or a connector/agent mTLS certificate whose SAN names the tenant and component (FEAS §4.5).</li><li>Never from a header, a query parameter or a body field.</li><li>Anonymous end-user flows (SSPR) resolve the tenant from a platform-scope **hostname binding**. That binding is a registered platform path and grants only anonymous-flow capabilities.</li></ul> |
| **Jobs** | <ul><li>Every job's arguments carry `tenant_id`.</li><li>One job wrapper establishes the tenant before the job body runs. A kind either runs inside one wrapper transaction (`WithTenantTx`, the default) or declares `ManagedTx` and receives the tenant-bound transaction runner, opening its own short `WithTenantTx` transactions (amended 2026-10-02, ADR-0005 rule 6).</li><li>A job with no tenant must be a registered platform job.</li><li>**The queue is our own table** (amended 2026-10-02, T-0209). `jobs` is global and registered, because claiming must see every tenant's work. Its owning package is the job wrapper (`platform/jobs`). Every access goes through `store.WithTenant`/`WithPlatform`, so no pool or `pgx` type leaves `store`.</li><li>**Enqueue runs in the caller's transaction**, and the database refuses a job whose `tenant_id` differs from that transaction's tenant context: a `SECURITY INVOKER` `BEFORE INSERT OR UPDATE` trigger compares it with `NULLIF(current_setting('app.tenant_id', true), '')::uuid`, so a platform kind needs an empty context. The trigger also refuses any update to `tenant_id`, `kind` or `args`.</li><li>Claim, rescue and clean are the only cross-tenant reads, each a registered `WithPlatform` site. Completion, retry and discard are fenced on `id`, `attempt`, `state = 'running'` and the context's `tenant_id`. For default-mode kinds they commit in the body's own transaction.</li><li>**Arguments are typed references**: integers, booleans, times, `tenant.ID`, registered ID types and declared enums, at most 4 KiB. They never hold personal values, secrets or error text, and a failure is stored as a code (T5 `job-args-reference`).</li></ul> |
| **Connectors and agents** | <ul><li>Each **remote** connector and each agent is enrolled to exactly one tenant.</li><li>The server takes the tenant from the certificate, never from the message.</li><li>Enrollment runs before the tenant is known. It is the first registered platform path (UEM ADR-0001; PatchIQ `enroll.go`).</li><li>The **embedded** connector has no identity of its own. It runs inside the caller's `WithTenantTx` and unseals only that tenant's credentials. This holds for the single self-hosted tenant and for the SaaS cell's Entra connector alike.</li></ul> |
| **Keys and secrets** | <ul><li>Each tenant has a data key, wrapped by the installation KEK. The KEK comes from the profile's key-provider adapter: DPAPI-NG/TPM on `windows`; TPM2, KMS, Vault or a passphrase keystore on `linux-oci`; KMS on `saas` (FEAS §2.5).</li><li>Directory credentials stored by activeDIQ are sealed under the tenant data key. These are the Entra certificate's private key and any AD password fallback.</li><li>Deleting a tenant shreds its key.</li></ul> |
| **Blobs** | Storage keys are prefixed by tenant, through ADR-0001 rule 3's storage interface |
| **Our audit trail** | One hash chain per tenant, so a tenant's chain can be exported and verified on its own |
| **Logs, metrics, caches** | <ul><li>Every log line and metric about tenant work carries the tenant ID.</li><li>In-process caches are keyed by tenant.</li></ul> |
| **Hierarchy** | <ul><li>`tenants.parent_tenant_id` exists from migration 1.</li><li>RLS is **always single-tenant**: no policy admits descendants.</li><li>MSP cross-tenant work iterates tenants, one `WithTenantTx` transaction each, under an explicit MSP grant. Not enabled in v1 (E5.6).</li></ul> |
| **Configuration scope** | <ul><li>**Platform scope** holds installation settings: database connection, KEK source, TLS, listen addresses, nodes, update ring and window, hostname bindings. The installation operator sets them: the customer when self-hosted, skenzeriq operations in SaaS.</li><li>**Tenant scope** holds everything a tenant administrator does. It is set only through the public API.</li><li>Tenant administration never requires host access: no files, registry, shell or database.</li></ul> |

### The boundary with UEM

| Asset | Relationship now | Rule |
| --- | --- | --- |
| Principles, knowledge-base conventions, ADR ladder | **Adopted** | As written in UEM ADR-0001/0002 and `knowledge/README.md` |
| House stack (Go, React/TypeScript, PostgreSQL) | **Adopted** | ADR-0001 |
| skenzeriq design system | **Not shared** (amended 2026-10-02, D-0005) | <ul><li>activeDIQ is a separate brand. Its tokens and brand guidelines live in this repository (T-0043).</li><li>There is no build-time dependency on `../design-system/`. Its craft rules (grid, accessibility, admin patterns) may be followed by reference.</li></ul> |
| **Agent host and module contract** | **Shared by contract** | <ul><li>Protobuf package `skenzeriq.agent.v1` covers the host: enrollment, identity, module lifecycle, update, health, outbox. It carries no AD-specific type.</li><li>activeDIQ modules (`addc`, `fileserver`, `mgmthelper`) use `activediq.<module>.v1`.</li><li>The host is built in our repository, under the extractable platform root.</li><li>UEM's owners review the contract before it is frozen (before M3). The draft starts from PatchIQ's `agent.Module` (postmortem §10) and UEM ADR-0002.</li><li>Whichever product ships first ships the host. The other plugs modules into it.</li></ul> |
| Repository, Go module, build and release train, installer, database, tenancy store, authn/RBAC, licensing | **Not shared** | <ul><li>activeDIQ installs and runs with **no UEM component, service or repository present**.</li><li>It imports no UEM or PatchIQ Go module and makes no runtime call to a UEM service.</li></ul> |
| Common core: tenancy, authn/RBAC core, our audit trail, job-engine wrapper, agent host, update client, key provider | **Converge later** (D-0003) | <ul><li>Lives under one platform root, provisionally `internal/platform/`; T-0004 fixes the path.</li><li>That root imports no directory-domain or module package, so it can be extracted.</li><li>Convergence is a superseding ADR.</li></ul> |
| Cross-product features (one console, shared inventory) | **Out of scope** | If ever, through each product's public API |

### Rules that make this checkable

1. **Profiles by composition.** A profile is a typed manifest in the composition root (`cmd/<role>/` plus a compose package; T-0004 fixes the paths). It lists:
   - the roles each process runs;
   - the adapter chosen for each declared interface: key provider, secret source, blob store, service-host integration, update courier, Kerberos client path (ADR-0001);
   - the enabled capabilities, named for the capability (`tenant-provisioning`), never for the profile.

   **Prohibited:**
   - profile conditionals in domain code;
   - reading the profile, or the environment variables that select it, outside the composition root;
   - build tags that select a profile (ADR-0001 rule 2 already restricts GOOS tags to platform adapters);
   - per-profile migrations or schema;
   - long-lived branches per profile or per customer.

   A capability present on one self-hosted profile and missing on the other is a defect, unless the manifest declares it and cites a ratified ADR. Adapters may differ; capabilities may not.
2. **Roles and planes.** Each component in ADR-0001 tiers S and A is a role. A process runs the roles its profile manifest names. The self-hosted default is one `server` process running `server` + `connector`. FEAS §2.1 says the control plane is "never reachable from lower planes except by signed, typed, allowlisted messages", so the control-plane boundary is a process and host boundary. Between the management and user-access planes, only `edge` is separated by process. The public API, the IdP endpoints and `radius` are served from the management-plane process, as FEAS §4.1–4.2 draws them, and the threat model (T-0007) bounds them.

   | Role | Plane (FEAS §2.1) | Composition rule |
   | --- | --- | --- |
   | `server`, `connector`, `radius`, `fpolicy` | Management; `radius` is user access, drawn inside the server process in FEAS §4.2 | Any combination of these four may share a process |
   | `edge` | User access. It holds no directory credential and is assumed compromised. | **Always alone** in its process, in the DMZ or in our cloud |
   | `t0-connector` | Control plane. **Not in v1** (FD-11). | **Always alone**, on its own host at the customer site, in every profile. Never in the SaaS cell. |
   | `agent` | Control plane on a DC (`addc` module); management plane elsewhere | A separate binary on the host it serves. Reached only through the agent contract (rule 10, T-0040). |
3. **One path to a directory, and credentials only in the connector.** Server-side code reaches LDAP, Kerberos, SMB, MS-RPC and Graph only through the **connector contract**. That contract is a versioned protobuf service of typed operations, with no free-form query or script verb. It has two transports:
   - **embedded**: in-process, used by default in self-hosted;
   - **remote**: the connector dials out to the server over mTLS gRPC. It is used by SaaS, and on-prem for additional forests, DMZ or branch sites, and redundant connectors (ADM-210).

   Both transports run the same conformance suite. Directory protocol and Graph client libraries are imported only under the connector root (extends safe-primitives FF-SP1).

   - **Binding.** Each directory connection (an AD forest or an Entra tenant) is bound to one or more connectors of its tenant. More than one gives redundancy (ADM-210). The binding is tenant data, not configuration, and calls originate wherever the bound connector runs.
   - **Custody.** Only code under the connector root unseals or uses a directory credential. No other role and no API response ever carries one (FEAS §2.5, the CVE-2022-24978 lesson).
   - **Entra credential, every profile.** activeDIQ uses app-only certificate auth (roadmap E1.4(b), FEAS §1.9) with **the customer's own app registration**, one per connected Entra tenant.
     - activeDIQ generates the private key. It is sealed under the tenant data key and stored in PostgreSQL. The admin uploads only the public certificate.
     - **Not the OS key store.** A key in one host's store would have to be provisioned on every node, which breaks rule 6. It would also give the credential path a different shape on each OS. The OS still protects the root, because the KEK comes from the profile's key provider.
     - How onboarding creates the registration is ADM-159's spec. Graph permission scoping belongs to T-0007.
   - **`saas`: AD on-site, Graph from the cell.** AD connections bind only to on-site remote connectors. The cell's embedded connector carries cloud-directory providers only (P1). Entra connections bind to that embedded connector, for three reasons:
     - Graph is a cloud API, and the customers most likely to buy SaaS include Entra-only tenants. Without a cell-side connector they would need an on-site host just to reach a cloud service.
     - Graph availability would otherwise depend on the customer's egress and on an on-site host.
     - The credential model stays the same as self-hosted.

     The cost is that our cell holds each SaaS customer's Entra certificate. One certificate per tenant, keys wrapped by the KMS, and rule 9's permission limit bound the blast radius. Binding is data, so a regulated SaaS tenant can later be bound to its on-site connector by amendment.
   - **Exchange Online** (M5) needs the PowerShell sidecar (FEAS §1.9). The connector role drives it with the same credential.
   - **Console SSO by SPNEGO**, if the PRD offers it, keeps its Kerberos acceptor under the connector root. The server reaches it as a typed connector operation, so no registered exception is needed. The acceptor needs the service's own key, and only the connector holds that.
4. **Tenancy from migration 1.** Migration `0001` creates `tenants` (`id`, `parent_tenant_id`, name, state, timestamps) and nothing else is created before it. Every later table follows the "Where tenancy lives" rules or is listed as global in the **exemption registry**.
   - The registry starts with: `tenants`, migration bookkeeping, the job table `jobs` (owner `platform/jobs`; River's tables until the 2026-10-02 amendment), platform settings, hostname bindings, release metadata.
   - Each entry carries a reason and, for a global table, its **owning package**: the only package whose SQL may reference it.
   - The app role is not the owner, not a superuser and has no `BYPASSRLS` or `TRUNCATE` on tenant tables. Migrations run under a separate owner role.
   - No `SECURITY DEFINER` function exists unless it is registered.
5. **Tenant identity is minted, not parsed.** The type `tenant.ID` can be constructed only by:
   - the authentication package;
   - the job wrapper;
   - registry-listed platform paths;
   - tests.

   No other package converts a string or UUID into a tenant ID. There is no default-tenant constant. A single-tenant install's tenant is a random UUID created at install time.
6. **Stateless nodes; HA by adding nodes.**
   - All state lives in PostgreSQL or the blob store (ADR-0001 rule 3), sessions included.
   - Singleton work, such as the DirSync reader per naming context and schedulers, holds a lease in PostgreSQL.
   - Nodes need no shared subnet or virtual IP. Connectors and agents carry a list of server endpoints. Browsers reach nodes through the customer's load balancer or DNS.
   - **Data-tier HA is PostgreSQL's own.** The server accepts multi-host connection strings with `target_session_attrs=read-write`, which pgx supports ([pgconn](https://pkg.go.dev/github.com/jackc/pgx/v5/pgconn)), so it follows a customer's failover.
   - Bundled PostgreSQL is a single node with automatic scheduled backups (ADM-158).
   - Whether v1 also offers a bundled standby is left to the E2.12 PRD. The constraint: it may not add a new kind of stateful service.
7. **One release train, one verifier, two couriers.**
   - Every artefact (MSI, OCI images, connector, edge, agents) is built from one commit, signed, and listed in one signed release manifest.
   - The online channel and offline bundle import feed **the same** verification and apply code.
   - No core function requires egress to skenzeriq.
   - Design: the ENH-07 spec. Signing: T-0027.
8. **Supported hosts in v1.** These are support commitments, separate from ADR-0001's build matrix.

   | Component | Supported | Why |
   | --- | --- | --- |
   | Server, `windows` | Windows Server 2019, 2022 and 2025, x64, Desktop Experience or Server Core | <ul><li>WS2016 extended support ends 12 Jan 2027, before v1 GA ([lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016)).</li><li>WS2019 is supported until 9 Jan 2029 ([lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019)).</li><li>WS2025 is supported until 14 Nov 2034 ([lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025)).</li><li>Windows Server is x64-only (FEAS §5.3).</li></ul> |
   | Server, `linux-oci` | Docker Engine or Podman on a vendor-supported Linux, `amd64`/`arm64`. Tested on Ubuntu 24.04 LTS and RHEL 9. | <ul><li>A pure-Go static binary (ADR-0001).</li><li>Docker Desktop is a developer tool, not a production target.</li></ul> |
   | Remote connector, SSPR edge | As the server, on either OS | Same binaries |
   | PostgreSQL | Bundled 18, or customer-supplied 16 or later | ADR-0001 |
   | Managed DCs (agentless, M2) | <ul><li>WS2016–WS2025. WS2012 R2 is not supported.</li><li>activeDIQ **works whether or not the DC enforces** LDAP signing and channel binding "Always". The customer is not required to change DC policy.</li><li>It also works with NTLM blocked.</li></ul> | <ul><li>Our client always signs and always sends a channel-binding token (FEAS §2.4).</li><li>Matches the FEAS §6.3 Phase-1 exit.</li><li>Answers FEAS Appendix A Q1 ("Do we need WS2012 R2?"): no. WS2016 matches the FL-2016 floor for new WS2025 forests ([WS2025](https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-windows-server-2025)).</li><li>WS2016 DCs stay supported after Microsoft's 12 Jan 2027 end of support, because customers still run them and agentless management needs only LDAP.</li></ul> |
   | DC and file-server agents (M3+) | WS2016–WS2025, x64 | <ul><li>Go supports Windows 10 / Server 2016 and later ([Go 1.21 notes](https://go.dev/doc/go1.21#windows)).</li><li>Go's porting policy allows a later release to drop old Windows versions ([minimum requirements](https://tip.golang.org/wiki/MinimumRequirements)).</li><li>If Go drops WS2016, agents on WS2016 hosts stay on the last toolchain that supports it. When that happens is `[UNVERIFIED]` (revisit trigger).</li></ul> |

9. **The server is management plane, not Tier 0.** FEAS §2.1 defines Tier 0 as "any system that can write to Tier-0 objects or run code on DCs". The server stays out of Tier 0 only while four conditions hold:
   - **Delegated AD rights only.** The `connector` role's AD identity (gMSA or keytab) holds delegated rights only. It has no write or control right over AdminSDHolder-protected objects or over DCs. A customer who grants more makes activeDIQ Tier 0 by FEAS's own test. v1 makes no Tier-0 writes (FD-11). T-0007 defines exactly which objects count, including GPOs that apply to DCs, and how onboarding and health checks verify the rights.
   - **The same limit in Entra.** The Entra app holds no permission to manage Entra privileged roles. T-0007 scopes the Graph permissions.
   - **Never on a DC.** The installer refuses to install the `server` role on a domain controller. A DC hosts only the agent (`addc` module) and the password filter, which are control plane.
   - **The control plane stays apart.** `t0-connector` and DC-resident components never share a process with a management-plane role (rule 2). The server reaches them only by signed, typed, allowlisted messages (FEAS §2.1; agent contract T-0040).
10. **UEM boundary.**
    - No UEM or PatchIQ Go module appears in any build graph.
    - The `skenzeriq.agent.v1` protos reference no `activediq.*` type.
    - The platform root imports no directory-domain or module package.
    - Freezing the agent contract requires a recorded UEM-owner review.

### Decisions taken inside the CEO's answers (the notice)

These go beyond the literal text of D-0002 and D-0003. The factory takes them, and the CEO can veto them:

1. **Supported hosts and domain controllers.**
   - The Windows server host must be WS2019 or later; WS2016 is not supported as a host.
   - Linux runs on Docker Engine or Podman, on `amd64` and `arm64`.
   - activeDIQ manages domain controllers running WS2016 to WS2025. WS2012 R2 DCs are not supported, which answers FEAS Appendix A Q1.
   - activeDIQ works whether or not the DCs enforce LDAP signing and channel binding, so customers change no DC policy to install it.
2. Air-gapped is a way of delivering updates, not a third product. Both self-hosted profiles work with no internet access to us.
3. v1 ships no Kubernetes/Helm chart, virtual appliance or native Linux packages. Any of them can be added later without code changes.
4. HA covers the application tier: several active servers and redundant connectors. Database HA uses the customer's own PostgreSQL HA. Whether we bundle a database standby is left to the platform PRD.
5. Self-hosted installs have one tenant in v1. Self-hosted multi-tenant and MSP wait for the E5.6 decision.
6. activeDIQ builds the shared agent host, and UEM's owners review its contract.
7. The server cannot be installed on a domain controller. Its AD service account gets delegated rights only, never rights over protected admin accounts or DCs. Its Entra app gets no permission over Entra admin roles, so removing M365 admin roles (ADM-168, a `could`) is out of v1.
8. Entra ID connects through **the customer's own app registration**, with certificate authentication. activeDIQ generates the private key and keeps it encrypted in its database. In a future SaaS offering, our cloud would hold that key and make the Graph calls. AD credentials would still never leave the customer's site.

## Alternatives considered

### Deployment profiles

| Alternative | What it would buy us | Why not (for now) |
| --- | --- | --- |
| **Separate builds or branches per profile** | <ul><li>Each package tuned to its platform with no abstraction cost.</li><li>Teams can release one profile without the other.</li></ul> | <ul><li>Divergence starts at once and compounds.</li><li>Every fix lands N times.</li><li>The strictest profile (air-gapped) gets the least attention (UEM ADR-0001).</li><li>PatchIQ's separate offline pipeline drifted and was never signed (postmortem §7).</li></ul> |
| **Windows-only server** | <ul><li>Closest fit to Windows-centric admin teams (FEAS §4.3 calls it "default for mid-market").</li><li>gMSA and SSPI everywhere, so a single Kerberos path.</li><li>One installer to test.</li></ul> | <ul><li>D-0002 ships Linux/Docker too.</li><li>SaaS needs Linux containers anyway, so the Linux path exists regardless.</li></ul> |
| **Linux/OCI only** (Windows shops run a Linux VM) | <ul><li>One package and one runtime.</li><li>Appliance-style installs are common for security tools.</li></ul> | <ul><li>D-0002.</li><li>Windows-only teams without Linux skills would have to run a Linux host to use a Windows-identity product.</li><li>No native gMSA.</li></ul> |
| **Kubernetes/Helm as a v1 profile** | Enterprise private-cloud buyers; HA by the platform | <ul><li>No pilot evidence of demand.</li><li>The same OCI image serves a later chart with no code change.</li><li>Rule 6 already gives HA without Kubernetes.</li></ul> |
| **Virtual appliance (OVA/VHDX)** | A turnkey install | We would own and patch a guest OS inside a Tier-0 tool. It can be layered on the OCI image later. |

### Tenancy

| Alternative | What it would buy us | Why not (for now) |
| --- | --- | --- |
| **Single-tenant schema now, tenancy at SaaS time** | <ul><li>Simpler queries.</li><li>No RLS overhead.</li><li>The fastest path to the first pilot.</li></ul> | <ul><li>D-0002 rules it out.</li><li>Tenancy retrofits are the most expensive refactor available (UEM ADR-0001), and PatchIQ's was partial (postmortem §3).</li></ul> |
| **Application-layer `WHERE tenant_id = $1` only, no RLS** | <ul><li>Plain SQL, no session settings, easy to reason about in Go.</li><li>No PostgreSQL-specific policy objects.</li></ul> | <ul><li>One missed predicate is a cross-tenant leak.</li><li>RLS makes the database refuse it. PatchIQ's RLS was its strongest salvage item (postmortem §3, §10).</li></ul> |
| **Schema- or database-per-tenant** | <ul><li>Physical isolation: a missed policy cannot leak.</li><li>Per-tenant backup, restore and residency for free.</li><li>No RLS planner cost.</li></ul> | <ul><li>N migration runs and N connection pools.</li><li>MSP fan-out gets heavier.</li><li>It is still available to us: placement is data, so a large or regulated SaaS tenant can live in its own cell or database with the same schema ("pool by default, silo by placement").</li></ul> |
| **Hierarchical RLS** (policy admits descendant tenants) | One query across an MSP's customers | <ul><li>Recursive policies are hard to prove correct and to index.</li><li>MSP is not in v1.</li><li>Iteration under explicit grants is enough.</li></ul> |
| **`tenant_id` leading every index**, unique or not (FEAS §4.5's wording) | <ul><li>One uniform rule.</li><li>Index scans never touch another tenant's entries.</li></ul> | <ul><li>Isolation does not depend on it, because RLS filters every row.</li><li>On GIN and GiST indexes (attribute and text search) it needs the [btree_gin](https://www.postgresql.org/docs/current/btree-gin.html)/[btree_gist](https://www.postgresql.org/docs/current/btree-gist.html) extensions.</li><li>Unique indexes, where a global key leaks, are covered. The rest is a performance question for T-0026.</li></ul> |

### Entra credential and Graph path

| Alternative | What it would buy us | Why not (for now) |
| --- | --- | --- |
| **Certificate in the OS key store** (Windows certificate store; a mounted file on Linux) | <ul><li>Non-exportable keys on Windows.</li><li>A pattern Windows admins already know.</li></ul> | <ul><li>Every node needs the key provisioned, which breaks rule 6: any node runs any job.</li><li>The credential path takes a different shape per OS.</li><li>No such store exists in `saas`.</li><li>The OS already protects the root, because the KEK comes from the key provider.</li></ul> |
| **`saas`: Graph calls from the on-site connector** | <ul><li>The cell holds no directory credential of any kind.</li><li>One trust story for AD and Entra.</li></ul> | <ul><li>Entra-only customers would need an on-site host to reach a cloud API.</li><li>Graph would depend on customer egress and on-site uptime.</li><li>Small security gain: someone who controls the cell can already command on-site connectors through typed operations. Only raw-key theft is avoided.</li><li>Still available per tenant by binding, as an amendment.</li></ul> |
| **A skenzeriq-owned multi-tenant Entra app**, consented in each customer tenant | <ul><li>One-click consent.</li><li>No per-customer certificate.</li></ul> | <ul><li>One skenzeriq key would open every customer's tenant.</li><li>It cannot exist in self-hosted installs, so it would add a credential path specific to one profile.</li></ul> |

### Server-to-directory path

| Alternative | What it would buy us | Why not (for now) |
| --- | --- | --- |
| **Embedded only** (direct calls); split out when SaaS arrives | Less code and no serialization in M2 | <ul><li>This is the extraction that loses to every deadline (UEM ADR-0002).</li><li>On-prem customers also need remote connectors for extra forests, DMZ and branch sites, and for redundancy (ADM-210).</li></ul> |
| **Remote only** (a connector process on every install) | One transport, identical to SaaS | <ul><li>Every mid-market install gains a second component and a certificate to manage, which hurts install time (USP-3).</li><li>The embedded transport gives the same contract in one process.</li></ul> |

### Relationship to UEM (the CEO's D-0003 options)

| Alternative | What it would buy us | Why not (CEO decision) |
| --- | --- | --- |
| **Shared skenzeriq core now** (activeDIQ as the first module on a common platform) | <ul><li>Tenancy, RBAC, audit, jobs and agent built once for both products.</li><li>Cross-sell from day one.</li></ul> | Couples two pre-implementation schedules. D-0003 chose standalone. |
| **Fully independent** (no shared agent or core) | No cross-team coordination at all | <ul><li>Two skenzeriq agents on the same servers.</li><li>Breaks "one agent per endpoint" (product-strategy §7.2 #10).</li><li>D-0003 rejected it.</li></ul> |

### Agent host

| Alternative | What it would buy us | Why not (for now) |
| --- | --- | --- |
| **An activeDIQ-only agent; converge by rewrite later** | Freedom to shape the host around DC needs | Two agents per host until the rewrite. The rewrite then competes with features. |
| **Wait for UEM's platform agent** | One agent from the first day | Ties our M3 to UEM's unscheduled A3/A5. That is the coupling D-0003 avoided. |

### Data-tier HA

| Alternative | What it would buy us | Why not (for now) |
| --- | --- | --- |
| **Bundle a PostgreSQL cluster manager** (e.g. Patroni) | Turnkey database failover | <ul><li>Needs a distributed configuration store (etcd/Consul): more stateful services, which ADR-0001 rule 3 prohibits without an ADR.</li><li>Windows support `[UNVERIFIED]`.</li></ul> |
| **Active-passive nodes behind a virtual IP** (ManageEngine's shape) | Simple failover | The same-subnet limit is exactly what ADM-210 says we leapfrog |

## Consequences

**Positive**
- **SaaS launch becomes a packaging and operations project.** The `saas` composition, remote connectors and multi-tenant isolation run in CI from M1, so the E5.6 decision does not start a rewrite.
- **On-prem gets remote connectors early.** Customers get extra-forest, DMZ, branch and redundant-connector reach (ADM-210) through the same path SaaS uses, which keeps that path exercised.
- **Tenant isolation holds by construction.** The tenant is minted from authentication, set per transaction, fails closed, and every bypass is registered and visible.
- **Both profiles stay at parity.** Adapters differ; capabilities may not differ unless declared.
- **The UEM seam is precise.** One contract is shared now and one root can be extracted later. Nothing else couples the schedules.

**Negative.** This is what the decision costs.
- **Up-front work for a profile we do not sell yet.** We build the remote transport, the `saas` composition, tenant provisioning paths and their CI before any SaaS revenue, and that slows M1–M2. It is the constraint most likely to be argued away under pilot pressure (UEM ADR-0001 says the same).
- **We own a network-facing connector/agent endpoint in every profile.** Agents need it from M3 anyway. The threat model (T-0007) covers it.
- **RLS has costs.**
  - Every transaction pays a `set_config`.
  - Policies add planner work. The ingest benchmark (T-0026) must measure it.
  - "`COPY FROM` is not supported for tables with row-level security" ([COPY](https://www.postgresql.org/docs/current/sql-copy.html)). Bulk ingest uses batched `INSERT`, and T-0026 measures that too.
  - Composite keys and FKs make every tenant table's keys one `uuid` wider.
  - The job table is outside RLS, because claiming is cross-tenant. Job tenancy therefore rests on the enqueue trigger, the fenced tenant-bound completion, the job wrapper and the static checks (T5). The database enforces part of this, which River's tables could not (amended 2026-10-02).
  - **We own the queue's retries, backoff, rescuer and cleaner** (T-0209). That is more code and tests than adopting River. It is bounded because the system of record is the OperationItem, ReportRun or SyncCursor, not the job (ADR-0005 rule 6, DM-43.I1).
  - **Polling, not `LISTEN`**, wakes workers. Starting a job takes up to one poll interval (1 s by default), because a `LISTEN` connection would have to leave `store`.
  - **One tenant can crowd out others in a shared cell.** A per-tenant enqueue quota and a per-tenant cap in the claim must exist before the `saas` profile hosts a second tenant (threat model TM-TB1-T10; T-0214). One self-hosted tenant has no one to crowd out.
- **The SaaS cell will hold customers' Entra certificates** (rule 3). The controls are one certificate per tenant, KMS-wrapped keys, no privileged-role permissions (rule 9) and the threat model (T-0007). AD credentials never reach the cell.
- **WS2016 DCs are supported past Microsoft's end of support**, and a future Go release may drop WS2016 for our agents (rule 8).
- **No bundled database HA in v1.** A customer who wants HA needs PostgreSQL HA skills or a managed PostgreSQL, which may cause sales friction with Windows-only shops. The E2.12 PRD decides whether to close this.
- **Asymmetric AD identity.** gMSA on Windows needs no secret. A keytab on Linux needs rotation unless gMSA retrieval proves out `[LAB]`. That is an operational burden the Linux profile's documentation must own.
- **WS2016 hosts cannot run the server.** Those customers stand up a newer VM. WS2016 DCs remain manageable.
- **Two agents may still share a host** if UEM later chooses a host incompatible with `skenzeriq.agent.v1`. The contract review before freeze is the mitigation, and a revisit trigger covers it.
- **CI cost grows.** The MSI is installed on Windows runners. WS2019 needs a lab VM: GitHub retired its hosted `windows-2019` image on 2025-06-30 ([changelog](https://github.blog/changelog/2025-04-15-upcoming-breaking-changes-and-releases-for-github-actions/)). Both connector transports run against the Samba lab.

**Follow-on work.** All filed in `backlog`, with T-0003 as a dependency:
- **T-0036** `chore` · backend-engineer: **implement `fitness-tenancy`** (checks T1–T5 below). It also implements safe-primitives FF-SP7, so there is one implementation, not two. The rework of T-0003 added items to T2–T5 (noted on T-0036): unique indexes, exclusion constraints, composite FKs, partitions, materialized views, `TRUNCATE`/`CREATE`, owning packages for global tables, and River's import boundary (retired 2026-10-02 by T-0209; replaced by `job-args-reference`, T-0213).
- **T-0037** `build` · backend-engineer: **tenancy foundation**. Migration 0001, `WithTenantTx`/`WithPlatform`, the exemption registry, `tenant.ID` minting and first-run bootstrap, built under `fitness-tenancy` (T-0036). The job wrapper lands with the job-engine ticket.
- **T-0038** `chore` · devops-engineer: **implement `fitness-profiles`** (checks P1–P7 and U1–U4 below). It reuses ADR-0001's manifest mechanism (T-0022). Rework additions (noted on T-0038): plane composition and the SaaS cell's provider set (P1), Graph libraries and credential unsealing (P3), and cross-tenant Entra certificates (P4).
- **T-0039** `spike` · devops-engineer: **installer toolchain and bundled-PostgreSQL redistribution**.
  - WiX v6 requires an Open Source Maintenance Fee from organisations that use it to generate revenue ([OSMF](https://docs.firegiant.com/wix/osmf/)). Its MS-RL terms need checking against the register.
  - Where the Windows PostgreSQL binaries come from.
  - Whether an offline bundle may carry the upstream PostgreSQL image, which contains GPL distribution packages `[UNVERIFIED]`.
  - Output: register rows and a recommendation.
- **T-0040** `spec` · solution-architect: **agent host and module contract (`skenzeriq.agent.v1`)**, drafted in M1 and reviewed with the UEM owners before freeze (roadmap E1.1).
- Architecture map: T-0004 (blueprint v0) fixes the composition-root, platform-root and connector-root paths and draws the per-profile composition. T-0006 (domain model) carries `Tenant`, platform versus tenant scope and the hierarchy. T-0007 (threat model) draws the trust boundaries per profile. It also defines and verifies the connector's delegated-rights limit, scopes the Graph permissions, and covers Entra certificates held in the SaaS cell (rules 3 and 9). T-0031 (M2 plan) carries the E2.12 decisions left open here.
- **Left open on purpose:**
  - the bundled database standby (E2.12 PRD);
  - the ENH-07 update protocol and ring design (its spec);
  - the SaaS cell layout, regions and operating model (E5.6, a CEO fork);
  - the MSP grant model (E5.6);
  - native Linux packages and a Helm chart (added by pilot demand, no code change);
  - Entra-only tenants with no AD connector (the PRD; the model already allows it).

**Revisit when** (a superseding ADR unless noted):
- Discovery shows the warm accounts prefer SaaS. This is D-0002's own switch condition, and it moves `saas` to shipped.
- UEM ratifies an agent-hosting design incompatible with `skenzeriq.agent.v1`.
- The ingest benchmark (T-0026) shows RLS costs more than 15% of sustained event throughput `[EST]` threshold. Partitioning by tenant under the same rules would be an amendment, not a supersession.
- Two qualified deals are lost because there is no bundled database HA.
- The MSP channel is decided (E5.6). The MSP grant model gets its own ADR.
- A pilot requires a new packaging variant. That is an amendment if it packages an existing profile, and a new ADR if it adds a profile.
- Go announces the end of Windows Server 2016 support. The agent row of rule 8 is then amended.
- A SaaS prospect requires that no Entra credential sits in our cloud. Binding that tenant's Entra connection to its on-site connector is then an amendment.

## Fitness function

There are two jobs. Both are Go programs invoked by `make ci` (T-0014) and run by the dispatcher's pre-merge gate (T-0941; first named T-0015, an id that went to the Go upgrade) until hosted CI exists. Paths follow T-0004.

**Job `fitness-tenancy`** (`tools/fitness/tenancy/`). It runs against an ephemeral PostgreSQL 16 and 18, with every migration applied.

| # | Check | Fails when |
| --- | --- | --- |
| T1 | **Migration 1** | <ul><li>The first migration does not create `tenants` with `id` and `parent_tenant_id`.</li><li>Any table is created before it.</li></ul> |
| T2 | **Catalog** | For every table (each partition included), index, constraint, view and function in product schemas, one of these holds and the object is not in the exemption registry:<ul><li>a table or partition lacks `tenant_id uuid NOT NULL` with an FK to `tenants`;</li><li>`tenant_id` is not the first key column (`pg_index.indkey[0]`) of the primary key, of **every unique index** (`pg_index.indisunique`) or of every exclusion constraint (`indisexclusion`). `CREATE UNIQUE INDEX` creates no `pg_constraint` row, so the check reads `pg_index`, which also catches partial and expression indexes;</li><li>a foreign key whose referenced table is tenant-scoped does not pair `tenant_id` with `tenant_id` (`pg_constraint.conkey`/`confkey`);</li><li>`relrowsecurity` or `relforcerowsecurity` is false on the table or on any of its partitions;</li><li>the table or partition has no policy with both `USING` and `WITH CHECK` in the fail-closed shape (safe-primitives P5 rule 10);</li><li>a view over a tenant table lacks `security_invoker`;</li><li>a `SECURITY DEFINER` function exists.</li></ul>It fails **whatever the registry says** when:<ul><li>a materialized view depends on a tenant table;</li><li>a registered-global table has an FK to a tenant table;</li><li>a registry entry has no reason, a global-table entry names no owning package, or an entry names an object that no longer exists.</li></ul>Non-unique indexes are not checked ("Where tenancy lives", Data). |
| T3 | **Roles** | <ul><li>The runtime role owns any object, is a superuser, or has `BYPASSRLS`.</li><li>It holds `TRUNCATE` on a tenant table or `CREATE` on a product schema.</li><li>Migrations and the runtime use the same role.</li></ul> |
| T4 | **Isolation** | With two tenants seeded, a generated probe per tenant table, unique index and foreign key finds that:<ul><li>tenant A sees B's rows;</li><li>A can write a row with B's `tenant_id`;</li><li>A's row can reference B's row through a foreign key;</li><li>A cannot insert a key value that B already holds, which means uniqueness is global rather than per tenant;</li><li>with no context, rows are visible or a write succeeds;</li><li>after commit, the same pooled connection still shows `app.tenant_id` (safe-primitives SQL-13, SQL-14; FF-SP7).</li></ul> |
| T5 | **Static** (`go/analysis`) | <ul><li>pgx pool or connection types are used outside the data-access package.</li><li>A `WithPlatform` call site is missing from the registry, or a registry call site is stale.</li><li>`set_config`/`SET` SQL text appears outside the tenancy package.</li><li>SQL that references a registered-global table appears outside the owning package the registry names. This covers sqlc query files and SQL constants. The report compiler's identifier registry must also not name a registered-global table.</li><li>A job type has a field, at any depth, whose type is outside the argument allow-list (Jobs row): `string`, `[]byte`, maps, interfaces, `any` or `json.RawMessage` fail (`job-args-reference`, added 2026-10-02, built by T-0213). The rule "River is imported outside the job wrapper" is retired: the licence register marks River **Rejected**, so ADR-0001 F4 fails any import.</li><li>A `tenant.ID` is constructed outside the allowed packages (rule 5).</li><li>A job type is neither tenant-carrying nor a registered platform job.</li><li>A tenant-scope OpenAPI operation declares a `tenant_id` or `X-Tenant-*` parameter, header or body field.</li></ul> |

**Job `fitness-profiles`** (`tools/fitness/profiles/`).

| # | Check | Fails when |
| --- | --- | --- |
| P1 | **Composition boundary** | <ul><li>A package outside the composition root imports the profile or compose package.</li><li>Such a package reads the profile-selecting environment variables (`os.Getenv`/`LookupEnv` outside the config loader).</li><li>An identifier matching the profile-name denylist (`saas`, `selfhosted`, `linuxoci`, `windowsprofile`, `isSaaS`, …) appears outside the composition root.</li><li>A capability flag is named after a profile.</li><li>The two self-hosted manifests differ in capabilities without an entry citing a ratified ADR.</li><li>**Planes (rule 2).** Any manifest composes `t0-connector` or `edge` into a process with any other role, or places `t0-connector` in the `saas` cell.</li><li>The `saas` manifest's cell connector carries an AD directory provider (rule 3).</li></ul> |
| P2 | **Every profile composes and boots** | <ul><li>For each manifest, `windows`, `linux-oci` and `saas`, the artefact set fails to build: the MSI on a `windows-2025` runner, the multi-arch OCI images on Linux.</li><li>The boot smoke test fails: install or start, migrations, health, exactly one tenant (self-hosted) or tenant provisioning (`saas`).</li><li>MSI upgrade or uninstall fails on `windows-2022`/`windows-2025`. WS2019 runs nightly in the lab.</li></ul> |
| P3 | **Both connector transports** | <ul><li>The directory-provider conformance suite fails against the Samba lab (T-0012) under either the embedded or the remote transport. The remote run uses a separate connector container dialing out with mTLS.</li><li>A directory protocol, Kerberos or Graph/Entra client library is imported outside the connector root.</li><li>A package outside the connector root unseals a directory-credential type.</li></ul> |
| P4 | **Multi-tenant composition** | In `saas` with two tenants and two remote connectors, one of these holds:<ul><li>tenant A's connector certificate can read or write tenant B's data;</li><li>a message-body tenant overrides the certificate's tenant;</li><li>against a fake Graph endpoint, one of A's jobs authenticates with B's Entra certificate.</li></ul> |
| P5 | **Offline round trip** | A CI release exported as an offline bundle fails to import and apply in a network-isolated container (`--network none`) through the same verifier as the online path. Or a tampered bundle is accepted. |
| P6 | **No mandatory egress** | A self-hosted boot smoke test fails with outbound traffic denied, except to the lab DC and PostgreSQL. It covers boot, sign-in and a directory read. |
| P7 | **No long-lived variant branches** | A branch exists other than `main` and `factory/T-NNNN`. |
| U1 | **UEM independence** | <ul><li>`go list -deps` of any binary contains a module on the UEM/PatchIQ denylist (initially `github.com/herambskanda/patchiq`, plus UEM's module path once it exists). It reuses ADR-0001 F3's denylist mechanism.</li><li>A `go.mod` has a `replace` directive pointing outside the repository.</li></ul> |
| U2 | **Extractable platform root** | A package under the platform root imports a directory-domain or module package. |
| U3 | **Agent contract namespace** | <ul><li>A proto in `skenzeriq.agent.v1` references an `activediq.*` type.</li><li>A breaking change to either namespace lands without a version bump. The protobuf lint and breaking-change tool is chosen and registered by the fitness ticket.</li></ul> |
| U4 | **Contract-freeze gate** | `skenzeriq/agent/v1` is marked frozen while `knowledge/development/architecture/agent-contract-review.md`, recording the UEM owners' review, is absent or not `accepted`. |

**Checks that activate with their subject.** Some checks cannot run before their subject exists:
- P2 needs the MSI and OCI packaging.
- P3 and P4 need the connector.
- P5 needs the updater.
- U3 and U4 need the agent protos.

The job therefore holds an **activation table**: each check lists the path that brings its subject into existence. When that path exists and the check is not implemented and passing, the job **fails**. A subject cannot land without its check.

**Bypasses and how they are closed.**
- **RLS bypassed through a view, a materialized view, a `SECURITY DEFINER` function, a second role or a second DSN.** T2, T3 and T5: one data-access package, one runtime role, catalog checks on views, materialized views and functions.
- **RLS bypassed through integrity checks.** These cover a global unique index, a single-column FK into another tenant's rows, a partition queried directly without its own policy, and `TRUNCATE`. T2 checks `pg_index`, FK column pairs and every partition. T3 denies `TRUNCATE`. T4 probes each FK and unique index.
- **A global table read from tenant code.** Examples are `tenants` read from a feature, or the job table `jobs` read outside `platform/jobs`. T5 restricts SQL to each table's owning package.
- **A job enqueued for another tenant, or job arguments that smuggle personal data into a global table.** The enqueue trigger refuses a tenant that differs from the transaction's context. T5 `job-args-reference` limits arguments to typed references.
- **Tier-0 reach by composition.** Examples are `t0-connector` or `edge` composed beside credential-holding roles, or an AD provider in the SaaS cell. P1 fails the manifest.
- **A directory credential used outside the connector.** P3 restricts the client libraries and unsealing to the connector root.
- **A tenant taken from the request.** Rule 5 restricts who can mint `tenant.ID`. T5 checks the OpenAPI contract.
- **Profile logic smuggled in as a capability flag.** P1 bans profile-named flags and checks capability symmetry. Code review checks that flags describe capabilities.
- **The remote transport left untested** because on-prem uses embedded. P3 runs both, every merge.
- **Copying UEM or PatchIQ code instead of importing it.** U1 cannot see this. Ported salvage must name its source in the commit and live under the platform root. Code review enforces it, and that part is manual.

**Status path.** Ratified at review of T-0003 (notice D-0007). It becomes `accepted` when two conditions hold:
- `fitness-tenancy` (T1–T5) and `fitness-profiles` (P1, P7, U1, U2 and the activation table) run green in `make ci` on `main`;
- the activation table holds an entry for every remaining check: P2-oci, P2-msi, P3 to P6, U3 and U4.

From then on, a subject such as the MSI, the connector, the updater or the agent protos cannot merge without its check.

### Rulings on the 2026-10-30 red run (T-0889)

On 2026-10-30, `make fitness-profiles` on `main` (10ce82fe9, re-run on c773b413b) reported 93 violations, and six activation rows printed `ACTIVE, FAILING`. Each class below has one ruling. Errata E-1 to E-4 amend the checks above. **Where E-1 to E-4 differ from the P1, P2 or P6 rows or from the activation paragraph, the errata prevail.** No other rule changes.

| Class (count) | Ruling | Reason | Ticket |
| --- | --- | --- | --- |
| P1: identifiers that contain a Microsoft Graph name. `OnPremisesSyncEnabled` 17, `OnPremisesSyncRead` 10, `OnPremisesSID` 10, `AttrOnPremisesSyncEnabled` 9, `OnPremisesDomainName` 7, `OnPremisesImmutableID` 5, `SegOnPremisesSync` 1 | **Erratum E-1, plus renames.** The identifiers that already carry the exact Graph name pass under E-1. `OnPremisesSID`, `OnPremisesSyncRead` and `SegOnPremisesSync` are renamed to contain the exact name. | `onPremises*` is Microsoft's schema vocabulary for objects synced from AD ([user resource](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0), [onPremisesSynchronization](https://learn.microsoft.com/en-us/graph/api/onpremisesdirectorysynchronization-get?view=graph-rest-1.0)). It describes a directory object, not our deployment profile. Renaming the identifiers away from Graph's names would make the code harder to trace to the API it reads, and would protect nothing. | E-1: T-0919. Renames: T-0920 |
| P1: `AnchorOnpremSID` (7) | **Erratum E-1, no code change.** | The constant's value is the Entra token claim `onprem_sid` ([optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference)), the anchor DM-30.I5 binds by. The identifier is ours, but the word in it is Microsoft's. | T-0919 |
| P1: `onPremSync` 3, `onPremCloud` 3 (locals in `inventory/objects.go`) | **Fix.** Rename to `syncEnabledArg` and `cloudManagedArg`. | These names are ours and are not Graph names, so E-1 does not cover them. | T-0920 |
| P1: `os.Getenv` with a non-constant name, in three Windows-lab test helpers | **Fix, rule unchanged.** Pass the value, not the name. Merge the two cloned `tier0` helpers. | Reading environment variables by constant name keeps the check decidable. The fix costs three call sites. | T-0921 |
| P1: `os.Environ` in two `prochardening` tests (`cmd.Env = append(os.Environ(), …)`) | **Erratum E-2.** | Handing the environment unchanged to a child process reads no variable and selects nothing. Every other use stays a finding. | T-0919 |
| P1: `internal/modules/connections` test imports `internal/compose/server/entra` | **Fix.** Move the test into the composition root. | It tests composed adapters, so it belongs with the composition. A module never imports `compose`. | T-0922 |
| P4: two `Callback` log lines without `tenant_id` | **Fix.** | TM-TB17-T8 has no exceptions for sign-in. | T-0923 |
| U2: `authn/negotiate` and `httpx/negotiatehttp` import `directory/attr/sid` and `directory/inventory` (6) | **Fix by dependency inversion.** `negotiate` declares a port that takes canonical SID text and returns `authn.DirectoryRef`. The adapter in `compose/server` parses the text with `sid.Parse` and queries the inventory. | The sign-in core is platform. The directory lookup is a port, as `authn` already does for accounts. Moving `negotiate` out of the platform would split AN-9 from the rest of authn. Moving `sid` into the platform would pull a directory codec into the kernel. | T-0924 |
| U2: `fleet/tunnelclient` imports `internal/proto/activediq/fleet/v1` (1) | **Fix.** The generic client stays in the platform over `fleet.Frame`. The `activediq.fleet.v1` binding moves under `internal/compose/`. | Blueprint §5.1 and fleet-contract "Placement" already require this, and the server side already follows it (`compose/server/fleettunnel.go`). | T-0925 |
| Activation rows P2, P3, P4, P6, U3, U4: `ACTIVE, FAILING` | **Erratum E-3:** time-boxed deferrals listed below, plus a path fix. **Erratum E-4:** scope of P6. | The subjects landed before their checks. That is the failure the table exists to prevent. A permanently red job hides new regressions. A deferral with an owner and an expiry keeps the gap visible without hiding new failures. | Mechanism: T-0926 |

**E-1 (registered external vocabulary).**
- **What changes.** A P1 identifier can contain a denylist token only inside a *registered external term*. A registered term is an exact Microsoft Graph property or segment name, or an Entra token-claim name. It is listed in `tools/fitness/profiles/manifest.json` `externalVocabulary` with its kind and the https URL of the page that defines it. The check normalises the identifier, cuts out every registered term, and runs the denylist over what remains.
- **What the rule still catches.** A profile word in any identifier we invent still fails, even when it sits beside a Graph name: `IsOnPremDeployment`, `OnPremisesProfile`, `onPremMode`, `OnPremisesSyncEnabledForSaaS` and `SaaSOnPremisesDomainName` all fail.
- **What an entry cannot do.** It cannot be a stem. Registry validation normalises each term (`normIdent`, hyphens dropped) and refuses it when the result:
  - contains no denylist token, because such a term needs no registration;
  - equals a denylist token, so `onprem`, `onPrem` and `on_prem` are refused;
  - equals an entry of the refused-stem list, which starts as `onpremise` and `onpremises`, so `onPremise` and `onPremises` are refused.

  The refused-stem list is a constant in the tool's source, not in `manifest.json`, so editing the registry cannot loosen it. Adding a stem is a code change, reviewed against this erratum. A term that is an exact external name passes. For example, `onprem_sid` normalises to `onpremsid`, which is neither a token nor a stem. Cutting it out of `AnchorOnpremSID` leaves `anchor`, which contains no profile word. A length threshold cannot do this job: `onpremsid` (token + 3) must pass and `onpremises` (token + 4) must fail. An entry with no https source also fails, and so does an entry that no identifier in the tree uses (stale). The source URL is the only guard against an invented term that is not a stem, so reviewers of any `externalVocabulary` change open the URL.
- **Proof.** The fixtures are in T-0919's acceptance criteria. AC1 covers identifiers. AC2 covers registry validation: registering `onprem_sid` is accepted, and registering `onPremises`, `onPremise` or `onprem` is refused. The literal denylist (`saas`, `linux-oci`) is unchanged.

**E-2 (environment forwarding).**
- **What is allowed.** Outside the config loader, `os.Environ()` may appear only as `X.Env = os.Environ()` or `X.Env = append(os.Environ(), <constant strings>)`. No appended string may name a variable that matches the profile-environment pattern.
- **What still fails.** Every other use is still a finding. `(*exec.Cmd).Environ()` counts as `os.Environ()`.
- **Proof.** The fixtures are in T-0919.

**E-3 (activation table).**
- **P2 split.** P2 becomes two rows: `P2-oci`, which activates on `packaging/linux-oci/`, and `P2-msi`, which activates on `packaging/windows/`. Each artefact then brings its own half into force.
- **P6 path.** P6 activates on `packaging/linux-oci/`.
- **Path fix.** The path `packaging/oci/` in the table was wrong. The tree and the profile are `linux-oci`, and blueprint §1 is corrected with this erratum.
- **Deferral entries.** A row may carry a deferral only if the table below lists it. While deferred, the row prints `ACTIVE, DEFERRED` and passes.
- **When a deferral fails.** A deferral fails the job when it expires, when its row gains a command (stale), or when this table does not list it.
- **Effect on acceptance.** While any deferral stands, this ADR cannot become `accepted`. Status path condition 2 requires the activation table to hold a working entry for every remaining check.

**E-4 (P6 scope).**
- **Per-merge run.** P6 runs on every merge against the `linux-oci` profile: one server binary, one boot path, and the network denied except to the lab DC and PostgreSQL.
- **Windows.** The `windows` profile's egress-denied run is nightly in the Windows lab. It starts once a server MSI exists (T-0928 files it).
- **Why this is enough.** Mandatory egress comes from code, not from the OS. The adapters that differ on Windows (service host, key provider) make no outbound call by design. The nightly run checks that design.

**Activation deferrals** (parsed by `fitness-profiles`, T-0926; columns 1 to 3 are machine-read):

| Check | Ticket | Expires | Evidence the check needs | Producer |
| --- | --- | --- | --- | --- |
| P2-msi | T-0928 | 2027-01-30 | build, install, upgrade and uninstall of every MSI on `main` on WS2025, then WS2022 (WS2019 nightly), against the Windows lab; fails when the host is unreachable | devops-engineer (windows-engineer for MSI content) |

**Amendment (T-1463, 2026-12-02): P3 remote target.** The P3 remote run is the production `connector.Run` path (`tunnelclient.Run`) dialling a real fleet gateway over mTLS, with the connector as an in-process goroutine of the test binary, not a separate container. It proves the transport, the mTLS handshake and the tunnel framing the product ships. It does not prove process or container network isolation, and no current check does: P4 and the OCI/P6 checks compose the connector in-process or run only the embedded connector. Residual gap, tracked as T-2615 (devops-engineer, due 2027-01-15): run the built `cmd/connector` binary or container against this suite. Not a deferral: the check is registered and runs on every change.

All remaining deferrals expire within three months of 2026-10-30, the latest on 2027-01-30. An extension is a new amendment line in this ADR with its reason. Editing the date in the manifest does not extend anything. A deferral may only be extended by a dated amendment line in this ADR, never by the deferral expiry watch (T-2593): the watch warns from 14 days before an expiry (`deferralWarnDays` in the manifest), raises one P0 ticket for the producer named above when the deferral's ticket is not moving, and changes neither this table, the manifest nor any check. P2-oci was delivered by T-1462 on 2026-11-04, P6 by T-1466 on 2026-11-13, U4 by T-2418 on 2026-11-21 (`tools/fitness/contractfreeze`; the deferral T-0934 expired 2026-11-20 and was not extended), P4 by T-1465 (`TestSaaSTwoTenantsTwoRemoteConnectorsCannotCrossTenants` and `TestSaaSEntraJobAuthenticatesWithItsOwnTenantsCertificate`, registered as the P4 `command`), P3 by T-1463 (`make fitness-p3`, registered as the P3 `command`; the deferral expired 2026-11-30 and was not extended) and U3 by T-1467 (`tools/fitness/proto`: rule NS1 for namespace purity and BC1 to BC7 against the committed goldens in `tools/fitness/proto/golden`, no new module; the deferral T-0933 expired 2026-11-30 and was not extended); all six left the table; one remains. P4's Entra thumbprint bullet is proved through the product credential resolver (`internal/connector/credential`, T-1493); a tripwire in that test fails when any other product file references `graph.New` (call, method value or dot-import), so no second path can choose a tenant's certificate unseen. The SQL-backed `credential/sealed` source is still to come (T-1675).

## Amendment 2026-12-09 (M2c-F5 S0): the importer parser process role

**Status:** drafted 2026-12-09 by solution-architect; technical, binding on ratification by factory-director (no CEO decision). `security-architect` review is requested (hostile input, process isolation). It is `accepted` as `fitness-migration-parser` (MP1 to MP4, MZ1; `make fitness-migration-parser`, in `make prescreen` and `make fitness`) goes green with every part active, which happens when S2 and S3 land. Until then the parts without a subject print `pending`, which is not a pass. **Source:** [e2-11](../../product/specs/e2-11-migration-importer.md) §7 ("Precondition": this amendment), §6.4a.6, §6.10, AC-03, AC-05, AC-11, AC-25.

**What is added.** A third kind of process next to the server and the connector: the **parser process**. It reads one uploaded file and returns typed results. It is not a service, has no port, holds no state and is not an extra stateful service for fitness F-stack: the server starts it as a child and owns it.

1. **Roles.** The server never parses bytes of an imported file in its own process (AC-11). The parser binary is `cmd/migration-parser`; its code is `internal/migrationparser/`; the server side, `internal/modules/migration/parserhost`, starts it, frames the protocol and enforces the limits. The server imports only `internal/migrationparser/wire` (the framed protocol types). Both profiles ship the parser binary next to the server binary: one codebase, no profile switch.
2. **One fresh process per job**, never reused, so no byte or memory crosses a tenant boundary. It is started directly with constant arguments, never through a shell, with an empty environment except what the host sets. The server writes plaintext to its stdin and reads framed results from its stdout. Standard error is a bounded diagnostic stream and is never shown to a user. The server holds the per-job key (e2-11 §6.4a.6); the parser never sees it.
3. **No credentials, no database role, no network, no file-system write.** In source (MP2): the parser tree imports no network, `os/exec`, database or `syscall`, and calls no `os` function that writes. In the OS: Linux runs it under a new user and pid namespace with `no_new_privs`, an empty network namespace and a read-only root; Windows runs it under a restricted token with no network access. Neither is a claim the fitness proves; the S2 integration test proves them on each OS (a connect attempt and a write attempt must fail inside the child).
4. **Resource limits, enforced by the OS, both required (neither may lag):**
   - **Linux:** a cgroup v2 group per child with `memory.max`, `memory.swap.max` = 0, `pids.max` and `cpu.max`; the host kills the group (`cgroup.kill`) on breach and removes it. Where cgroup v2 delegation is unavailable the server refuses to enable the importer (`migration.importer.enabled` stays off with a stated reason); it does not fall back to `rlimit` silently.
   - **Windows:** a Job Object with `JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` = 1, a CPU rate cap and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; the child is assigned before it runs its first instruction (created suspended). Lab proof needs a Windows host (S2).
   - **Limits (defaults, configuration ceilings that an operator may only lower; spec §7):** parser peak memory **512 MiB `[EST]`**, an estimate to be set from the lab corpus measurement (spec §11 Q3), not a fixed limit; wall time 30 minutes from first byte handed to the parser to last result, excluding time blocked on client input, then a hard kill; no more than one child per job; a global ceiling on concurrent parsers (default the CPU count) with queueing. A breach kills the process, aborts the job, writes the audit event `migration.job.aborted` with the limit's name and never a value.
5. **Output is hostile input.** The server validates every result against a versioned schema before `Classify` sees it; a violation aborts the job and is audited. A parser death mid-stream aborts the job (a dump needs a new upload, §6.10.3).
6. **Per-job key location (decided here, built in S1).** Generated in the server, stored only wrapped under the tenant DEK in a sealed column of the job row, destroyed in the transaction that ends the job (e2-11 §6.4a.6 states the shape).
7. **Fitness.** `tools/fitness/migrationparser`: **MP1** no in-process parse (the server imports no parser package but `wire`, and `internal/modules/migration` imports no archive, compression, csv, xml or html library); **MP2** the sandbox in source (item 3); **MP3** the AC-11 check, no script-execution route reachable from importer output (no `plugin`, template or script-engine import, `os/exec` only in `parserhost`, no shell word in an `exec` argument); **MP4** `parserhost` has a `_linux.go` file applying a cgroup and a `_windows.go` file applying a Job Object; **MZ1** FF-SP5 for the importer formats (a seeded, unskipped `FuzzParse<CSV|XLSX|HTML>` target each, run by `make fitness-migration-fuzz-nightly` for at least 10 minutes per target from the nightly workflow; the dump format joins with S13). **MS1** keeps e2-11 §9 from saying a dump upload is deleted. Every rule has a failing fixture in `check_test.go` and a throw-away tree in `tools/ci/proof.sh`.
8. **Not decided here.** The wire format of the frames, the exact seccomp or restricted-token profile and the parser's library choices (licence register first, house rule 9) belong to S2 and S3 and need no further amendment unless they change items 1 to 5.

**Note 2026-12-10 (M2c-F5 S2).** The process APIs and both OS sandboxes live in `internal/platform/proc`, the only home safe-primitives §6.3 allows (FF-SP1); `parserhost` keeps the protocol, the limits' values and the verdicts, and starts the parser with `proc.StartParser`. The Linux launcher stage (`proc.Stage`, formerly `internal/platform/confine`) is there too. `proc` executes only an absolute path to the shipped parser's file name. Where items 3, 4 and 7 say `parserhost` applies the isolation or is the only home of `os/exec`: MP3 now allows no process API in the module and only `parserhost` may call `proc.StartParser`; MP4 requires that call and reads the cgroup and Job Object code in `proc`.
