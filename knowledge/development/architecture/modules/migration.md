---
title: "Module: migration (intake)"
date: 2026-11-14
updated: 2026-12-09
status: review
owner: heramb
author: backend-engineer
ticket: T-2060, T-2062, T-2105, M2c-F5 S1
tier: server
---

# Module `migration` — intake

**Purpose.** The base every ManageEngine importer sits on (spec [e2-11](../../../product/specs/e2-11-migration-importer.md) §6.1, §7, §9): the migration project, the import job that starts `quarantined`, the size gate that decides before any byte is read, and the quotas. No format parser or UI yet.
**Capabilities required:** none (importers need no directory access, spec §9). **Permission:** `migration.import` (not control-plane; the tenant may delegate it).

## Owned tables (migration 0082, both tenant tables with forced RLS, `config` write class)

- `migration_projects` (DM-90): name, creator (the real human requester), `closed_at`. No DELETE for the runtime role.
- `migration_jobs` (DM-91): actor, source kind (`csv`, `xlsx`, `html`, `db_dump`), SHA-256, ADMP build, declared size, state, limit hit. A guard trigger fixes identity at insert and makes a finished state final. A `rejected` job has a `limit_hit` and no SHA-256 (CHECKs), because it was never read.

## Actions (the only writers; permission, tenant context and audit come from the operation kernel)

| Action | Audit kind | Refusals |
| --- | --- | --- |
| `migration.project.create` | `migration.project.created` | no `migration.import` → denied attempt, audited, nothing written |
| `migration.job.submit` | `migration.job.submitted` | unknown or closed project (`no_such_project`); tenant quota (`quota_tenant`, Plan and Apply); user quota (Apply) |

`Service` (service.go) runs them and maps outcomes to `ErrSizeLimit`, `ErrQuotaUser`, `ErrQuotaTenant`, `ErrNoSuchProject`.

## Rules

- **Size gate** (`SizeGate`): decided from the declared size (Content-Length or stat) at Plan, before any read, hash or parse. 256 MiB for csv/xlsx/html, 4 GiB for `db_dump`. Over the limit, the job is stored `rejected` with `limit_hit` (`upload_size_256mib`, `upload_size_4gib`) and the caller gets `ErrSizeLimit`. A rejected job holds no quota.
- **Quotas:** at most 3 active (`quarantined`, `running`) jobs per tenant and 1 per actor. Plan refuses early; Apply re-counts under a per-tenant `pg_advisory_xact_lock`, so concurrent submissions cannot exceed them (`migration_quota_concurrent`). Plan does not know the actor, so the user quota is an Apply refusal (audited as a failed step).
- **Quarantine:** every accepted job is `quarantined`. Nothing releases it yet: scan, release and the parsers are later tickets.

## Upload (T-2105)

`Service.Upload` is the streaming intake: it never trusts a caller claim.

- **Hard cap on the stream.** The body is read through `io.LimitReader(limit+1)` whatever Content-Length or `DeclaredSize` says; one byte over aborts, the quarantine object is discarded (`QuarantineWriter.Abort`), and the job is stored `rejected` (size recorded as limit+1; the true size is never read). A declared size over the limit is refused before the first read.
- **Server-side SHA-256 and size.** Both are computed while the bytes stream into quarantine and are the values of record. A caller-declared digest is only compared (`UploadResult.SHA256Matched`), never stored. A job refused afterwards (quota) discards its quarantine object.
- **Admission before the first read.** `Upload` calls `admit` before `sink.Begin`: the actor holds `migration.import` (via `Service.Authz`, nil denies), the project is open in the tenant, and the active-job quotas have headroom, then the rejected bound. Unauthorised or over-quota callers are refused having read zero bytes, with no quarantine object, row or audit event. `SubmitJob` re-checks under the lock for the race. The check is advisory; Plan/Apply stay authoritative.
- **Rejected jobs are bounded per tenant:** at most `MaxRejectedPerWindow` (20) per `RejectedWindow` (1 h). Over it, `ErrRejectedBudget` is returned before any byte is read and no row or audit event is written; the count is re-checked in Apply under the tenant advisory lock. Rows are never deleted, so this is a rate bound; a retention/pruning policy is a follow-up.
- `QuarantineSink` is the port to the quarantine store (no implementation yet; the HTTP handler wires one).
## Fidelity report and proposal store (T-2062, migration 0091)

- `migration_fidelity` (DM-92): one row per parsed item (`exact`, `changed` + diff, `manual`, `not_supported` + reason code). `migration_proposals` (DM-93): one inert proposal per `exact`/`changed` item. Both tenant tables, forced RLS, insert-only for the runtime role. The proposal's class is part of its foreign key to the fidelity row, so the database itself refuses a proposal for a `manual` or `not_supported` item.
- **Action `migration.fidelity.record`** (audit `migration.fidelity.recorded`, permission `migration.import`): takes every item of a *running* job once (`ErrJobNotRunning`, `ErrAlreadyRecorded`, `ErrNoSuchJob`). The importer *describes* items (`Item`); `Classify` decides server-side, in Plan. Precedence: never-imported (§6.4: tenant-owner, `authz.NeverCrosses`/platform-only permissions, tier0 or unresolvable scope, credential, raw SQL, open request → `not_supported`) > script body (`manual`, HTML-escaped bounded text, never audited) > the importer's declared class. An importer cannot declare `manual`.
- **Tier0 fails closed.** `Tier0Resolver` decides whether a scope GUID is or sits under tier0; an error, a malformed GUID or no resolver at all makes the item `not_supported`. `Register` currently passes **no resolver**, so every directory-scoped grant is `not_supported` until the real resolver (tier0 designations, `ad-expert` on the set) is wired: follow-up ticket.
- **Inert:** no authorisation path reads the two tables; test `proposal_is_inert` checks the evaluator's decision and `authz_assignments` are unchanged.
- **CSV export:** `Service.ExportFidelityCSV` (requires `migration.import` via `Service.Authz`, deny by default) writes through the shared `export/csv` encoder, so formula leads are neutralised.

## Importer switch, job key and TTL (M2c-F5 S1, migration 0128)

- **Tables.** `migration_settings` (DM-95): the tenant's importer switch, default off, no row means off; the runtime role only reads it until the settings Action lands (S15). `migration_job_keys` (DM-91): one row per quarantined upload, the job's random 256-bit key wrapped under the tenant DEK (job id and DEK version in the associated data), its TTL and `expires_at`, and the destruction record (`destroyed_at`, `destroy_reason` `user|ttl|job_end`, `blob_deleted_at`). Both are tenant tables with forced RLS; `migration_job_keys` is write-class `system`, insert and shred only (a guard trigger makes destruction final and lets the TTL only shrink).
- **Key custody.** Upload makes the key, seals the stream into frames under it (`sealWriter`: AES-256-GCM via `keys.Seal`, sequence number and a final flag in the associated data), submits the job, and **then** writes the key row in its own tenant transaction. The key is **never** a field of an Action input or payload, so no kernel table (`operations.input`, `operation_steps.plan`), audit event or log can hold it (test `TestActionInputsCarryNoKeyMaterial`, PG `job_key_never_in_kernel_audit_or_logs`). If the key row cannot be written the job is left without a key: its object cannot be decrypted, and Upload ends it. `OpenQuarantine` is the server-internal reader: it refuses a destroyed key (`ErrJobKeyDestroyed`), an expired one (`ErrJobExpired`, at the instant, not at the next sweep), and bytes after the final frame.
- **Header check.** `CheckSecretHeader` reads the first 64 KiB (`HeaderWindow`) in memory before a quarantine object is opened: every cell of every record that may be the header (first non-empty, first widest, or holding a header anchor) and every `th` of HTML; a window that cannot show a complete record or row is refused. A refused secret column becomes a `rejected` job (`limit_hit=secret_column`, label normalised, no file text) with its audit event, and counts against the rejected-upload budget.
- **Action `migration.job.abort`** (audit `migration.job.aborted` with `reason` `user` or `ttl`; stored end state `cancelled`): ends an active job and destroys its key in one transaction. `Service.AbortJob` then deletes the object.
- **TTL sweep.** `Service.AbortExpired(ctx, tenant, actor)` shreds the key and deletes the object of every job past its TTL, ends the job, and retries the object delete of destroyed keys whose `blob_deleted_at` is still null. It needs a composition-root job, which does not exist yet (ticket for S3 wiring): `Service.SweepScheduled` is false until that job is registered, and while false Upload refuses with `ErrImporterDisabled` whatever the switch row says (`Service.importerOn` is the one gate).

## Not here (follow-ups)

The `platform/jobs` kind that runs a released job (no body exists until a parser does), the OpenAPI operations and HTTP handlers (`api-engineer`), closing a project, cancelling a job, the HTTP upload endpoint and a quarantine store implementing `QuarantineSink`, retention of rejected rows, and operator-lowerable limits.

## Parser process (M2c-F5 S2)

`migration/parserhost` starts `cmd/migration-parser` (shipped next to the server) once per job; the process, its OS sandbox and limits are `platform/proc`; frames and record schema are `internal/migrationparser/wire`; `Service.ParseJob` aborts and audits a breach. Linux: cgroup v2 delegated to the server (systemd `Delegate=yes`; no unit ships yet), unprivileged user namespaces allowed (Ubuntu 24.04 needs an AppArmor `userns` rule), and a writable `/proc/sys` for the launcher (it sets its user, mount and cgroup namespace limits to 0, so a read-only `/proc/sys` such as systemd `ProtectKernelTunables=yes` refuses), else refused; a seccomp filter (amd64, arm64; arm64 never run) then denies namespace, mount, tracing, keyring, BPF, io_uring and socket calls. Windows: Job Object and a per-job less privileged AppContainer, never run; M2c-F5 S15 does not enable the importer on a Windows server until the isolation test has passed on a Windows lab host. Not composed in production until S3. The server probes once at start (`parserhost.Admit`): where that fails, and on anything but Linux, the importer is off with a logged reason while the sweep and abort still run. Proof: `make test-parser-sandbox`.
