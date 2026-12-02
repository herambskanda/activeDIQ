---
title: Database channels shared between tenants — LISTEN/NOTIFY, pg_logical_emit_message, session advisory locks
date: 2026-11-30
updated: 2026-11-30
status: review
owner: security-architect
kind: security-ruling
ticket: T-2558
binding_sources: internal/platform/store (guard.go, store.go roleRisk, reset.go); internal/platform/store/preflight; tools/fitness/tenancy (T3 runtime-shared-channel); tenancy-fitness.md
---

# Database channels shared between tenants

Row-level security covers rows. Three PostgreSQL features move information or contention between sessions with no
row at all, so a tenant transaction body (caller code) can reach every other tenant through them. Same class as
the large-object channel closed by T-1352. Tests run on the pinned PG16 and PG18 images
(`channels_test.go`, `TestSharedChannelPremises` records what each channel allows before it is closed).

## Rulings

| Channel | What a body can do (test) | Effect on another tenant | Decision |
| --- | --- | --- | --- |
| `NOTIFY` / `LISTEN` statements | Both need no privilege; a notification is delivered to every session listening on the channel name (`NOTIFY needs no privilege…`) | Forged or spammed messages to any listener; a body that `LISTEN`s receives other sessions' payloads | **Block** in the store guard (`ErrSharedChannel`, same scanner as `ErrServerSettings`). Permissions cannot stop a statement. `UNLISTEN` stays allowed (own session only; the pool reset uses it). Nothing in the product uses LISTEN/NOTIFY. |
| `pg_notify()` | Executable by `PUBLIC` (`pg_notify … reaches every listener`) | Same as above | **Block** by `REVOKE ALL … FROM PUBLIC` as superuser, once per database. `store.Open`, the install preflight and T3 refuse a role that can still execute it. |
| `pg_logical_emit_message()` (text and bytea) | Executable by `PUBLIC`; returns an LSN (`writes into the WAL…`) | Writes into the single WAL stream every logical-decoding consumer (replica, CDC, audit tooling) reads; WAL growth outside any tenant quota | **Block**, same mechanism. |
| Session-level advisory locks: `pg_advisory_lock`, `_shared`, `pg_try_advisory_lock`, `_shared` (both key forms) | Executable by `PUBLIC`; held until the connection is released (`a session advisory lock held by a body blocks…`) | One key namespace for the whole database: a body holds a key that another tenant's `pg_advisory_xact_lock` or the migration runner's key waits on, until the statement timeout (denial of service, including of migrations) | **Block**, same mechanism. The migration role keeps `pg_advisory_lock(bigint)` by an explicit `GRANT`. |
| Transaction-level advisory locks (`pg_advisory_xact_lock*`, `pg_try_advisory_xact_lock*`) | Allowed | Released at COMMIT/ROLLBACK, bounded by the statement timeout; the key namespace is shared but keys are product-defined hashes (tenant id + purpose) | **Accept.** Triggers and ~20 call sites use them. Residual risk: a body that deliberately takes another tenant's key for the length of its own transaction delays that tenant's identical operation by at most the statement timeout. A body is product code reviewed under the safe-primitives rules, not a tenant-authored script. |
| `pg_advisory_unlock*`, `UNLISTEN` | Allowed | Only the caller's own session locks / subscriptions | **Accept.** |

The pool reset (`UNLISTEN *`, `pg_advisory_unlock_all()`) stays: it is the second line if a grant is ever
re-opened, and `TestStorePoolDestroysConnectionWithForeignPreparedStatement` still proves it (it hands the lock
function back after `Open` for that purpose). Nothing is weakened or exempted.

## Indirect forms covered

Schema-qualified, quoted and upper-case function names, calls inside CTEs, `WHERE` clauses, `generate_series`
loops and `EXPLAIN ANALYZE`, both key forms of every lock function, both `pg_logical_emit_message` overloads,
multi-statement strings, comments, dollar quotes and E-strings in front of `NOTIFY`/`LISTEN`, via `Exec`, `Query`
and `QueryRow`, on `WithTenant` and `WithPlatform`. `DO` blocks (the dynamic-SQL route) were already refused.
The database refuses every function form regardless of how it is spelled, because the privilege sits on the
function, not on the text.

## Install and upgrade

- **New installs.** The installer runs, as superuser in the product database, the loop in `storetest`
  (`revokeSharedChannels`), `pgharness` and `lab/e2e/boot-lab-server.sh`, plus
  `GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO activediq_owner`.
- **Upgrades.** Migration 0001 is applied and immutable (`ErrEdited`), so no migration carries the check. The
  server fails closed instead: the install preflight (`CodeSharedChannels`, run by `migrate.Run` before any
  migration) refuses with the exact fix, and `store.Open` (`roleRisk`) refuses a runtime role that can execute any
  of the functions, directly, through `PUBLIC` or through a role it is a member of, INHERIT or not. An upgraded
  customer therefore sees the refusal at the first start of the new version, with the REVOKE/GRANT to run.
- **Fitness.** T3 `runtime-shared-channel` reports the same condition against a provisioned database.

## Residual risk

- A customer DBA who re-grants `PUBLIC` after install is caught at the next server start, not instantly.
- Side effect: logical-replication tooling that emits its own messages must run as a different role.
- Template databases created before the revoke inherit the grants; the installer revokes per product database.
