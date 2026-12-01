---
title: "fitness-tenancy: what it checks, the bootstrap contract and the exemption registry"
date: 2026-10-02
updated: 2026-10-02
status: draft
owner: heramb
ticket: T-0036
sources_last_checked: 2026-10-02
---

# fitness-tenancy

The job that enforces [ADR-0002](../decisions/0002-deployment-model.md) (tenancy from migration 1) and
safe-primitives FF-SP7 ([safe-primitives.md](safe-primitives.md) §8) in `make ci`. One implementation.
Code: `tools/fitness/tenancy/` (checks T1–T4, the CLI) and `tools/fitness/tenancy/static/` (T5). T5 runs once per build-tag set in `static.BuildTagSets` (`""` production, then `lab`), so `//go:build lab` files are judged too and findings and registry observations merge (T-1431); a new product build tag must be added to that list.
The throw-away PostgreSQL harness (image pins, role bootstrap, migration runner) lives in
`tools/fitness/pgharness/`, shared with [fitness-domain-keys](domain-keys-fitness.md) (T-0050); the
bootstrap contract below is defined there.

```
make fitness-tenancy                 # = go run ./tools/fitness/tenancy
go run ./tools/fitness/tenancy -pg 18 -checks T1,T2   # one version, some checks
go test ./tools/fitness/tenancy/...  # a failing fixture per rule
```

It needs **Docker**: T1–T4 start throw-away PostgreSQL 16 and 18 containers (about 15 s for both).
There is no silent skip: with no daemon the job exits 2; the tests skip locally but fail when `CI` is set.
Images are pinned by digest in `pgenv.go`; `FITNESS_TENANCY_IMAGE_16` / `_18` override one (a mirror, an
air-gapped runner). A violation names the table (or file:line) and the rule: `T2 public.items [rls-force]: …`.

## The checks

| Check | What fails the build | Rule names |
| --- | --- | --- |
| T1 | Migration 1 does not create `public.tenants` with uuid `id` and `parent_tenant_id`; an object has a lower OID than `tenants`; files are not `NNNN_<owner>_<what>.sql`; the sequence does not start at 0001; a migration does not apply | `migration-1`, `tenants-first`, `tenants-columns`, `migration-name`, `migrations-apply` |
| T2 | A tenant table (partitions included) lacks `tenant_id uuid NOT NULL` with an FK to `tenants`; RLS not ENABLE and FORCE; policy not exactly `tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid` for USING and WITH CHECK (no coalesce, no OR, no `true`, no extra permissive policy); `tenant_id` not first in the PK, every unique index (`pg_index.indisunique`: partial and expression indexes too) and every exclusion constraint; an FK into a tenant table that does not pair `tenant_id`; a view without `security_invoker`; a materialized view over a tenant table; a SECURITY DEFINER function not in the registry; registry entries that are reasonless, ownerless or stale; a registered-global table with an FK to a tenant table | `tenant-id`, `tenant-fk`, `rls-enable`, `rls-force`, `policy-shape`, `policy-missing`, `key-leading-tenant-id`, `fk-pairs-tenant-id`, `view-security-invoker`, `matview-over-tenant-table`, `security-definer`, `global-references-tenant`, `registry`, `registry-stale` |
| T3 | The runtime role is a superuser, has BYPASSRLS, has REPLICATION (logical decoding streams every tenant's rows from the WAL past RLS) or owns an object (the product database itself included: a database owner can CREATE SCHEMA and `ALTER DATABASE SET search_path` for every session); it has a stored per-role setting (`pg_db_role_setting`: an ordinary role may `ALTER ROLE` itself `SET` any USERSET parameter, and the default then applies to every tenant's new connections and survives restarts and pool resets, T-1333); it has TRUNCATE on a tenant table, CREATE on a product schema, CREATE on the product database or TEMPORARY on the database, or EXECUTE on a `pg_catalog` large-object function (`lo_*`, `loread`, `lowrite`), directly, through `PUBLIC` or through any role it is a member of, with or without INHERIT (`SET ROLE` escapes it); it is a member (any option, `WITH INHERIT FALSE` and indirect included: same rule) of a superuser, a BYPASSRLS role, a REPLICATION role, the owner role, a role that owns objects or the database, or `pg_execute_server_program` / `pg_read_server_files` / `pg_write_server_files`; the owner (migration) role is a superuser, has BYPASSRLS or REPLICATION, or is a member (same reach) of a superuser, BYPASSRLS or REPLICATION role | `role-superuser`, `role-bypassrls`, `role-replication`, `role-membership`, `role-stored-settings`, `runtime-owns-object`, `runtime-truncate`, `runtime-create-schema`, `runtime-create-database`, `runtime-temporary`, `runtime-large-object`, `runtime-shared-channel` |
| T4 | Generated probes with tenants A and B and rows identical except `tenant_id`: cross-tenant read, insert, update and delete as the runtime role; no-context read and write on a fresh connection; B's value blocks A (a global unique key); a cross-tenant foreign key; `app.tenant_id` still set on the same connection after commit or rollback (SQL-14); the data-access package carries a passing `TestPoolRefusesSimpleProtocol` once it has Go files (SQL-20); the blob isolation probe (TM-Q9, TM-TB4-T8, no database needed): with two tenants and the same key on `platform/blob`, B cannot read, overwrite or delete A's object, B's miss is `blob.ErrNotFound`, and every object on disk sits under its own tenant's prefix (`Options.Blob` injects a leaky store in tests) | `blob-read-cross-tenant`, `blob-write-cross-tenant`, `blob-delete-cross-tenant`, `blob-prefix`, `read-cross-tenant`, `write-cross-tenant`, `write-no-context`, `unique-global`, `fk-cross-tenant`, `session-leak`, `sql-20`, `probe-seed`, `probe-error` |
| T5 | pgx imported outside `internal/platform/store`; River outside `internal/platform/jobs` (retired by the ADR-0002 amendment of 2026-10-02: River is **Rejected** in the licence register, so ADR-0001 F4 fails any import; T-0213 deletes this rule and adds `job-args-reference`); `set_config`/`SET` text outside `store`; SQL naming a registered-global table outside its owning package (Go strings and `.sql` query files), or in the report compiler's identifier registry; a `tenant.ID` minted (literal, conversion, a use of a function or method under `internal/platform/tenant/**` whose result carries one — called, or taken as a function/method value — a read of an exported variable there whose type carries one, index, slice; "carries" is an unbounded walk (a visited set over named types ends recursion; a depth cutoff let deep or sibling-shadowed IDs escape, T-1430) through pointer, slice, array, map, chan, struct fields incl. embedded, and the results of a func or interface method, so a func-typed var, `[]ID`, a struct with an ID and a func returning a func are all judged; in function bodies and in package-level `var`/`const` initializers; T-1428, T-1430; and a type assertion or type-switch case whose target type carries one by the same walk — `x.(tenant.ID)`, `x.(*tenant.ID)`, `x.([]tenant.ID)`, `x.(Struct)` with an ID at any depth, which is how an `any`-boxed ID comes out of a context value or an `interface` result; a type parameter counts through its constraint (`[T interface{ tenant.ID | int }]`); and an assertion to a type *parameter* (`func cast[T any](x any) T { return x.(T) }`) is judged at the use of the generic, where the caller picks T: the analyzer exports an object fact per generic function or method naming the type parameters its body asserts to, directly or by passing them to another generic that does (fixed point, across packages), and a use whose type argument carries an ID is the mint, also when the generic lives in an allowed package such as `authn`, a call through an instantiated generic type's method included. A generic *type* whose methods assert to its parameter is treated the same: instantiating it with an ID-carrying type argument (`Box[tenant.ID]{}`, a conversion to `Getter[tenant.ID]`) is the mint at that identifier, and a generic that instantiates such a type with its own parameter (`func New[T any]() Getter[T] { return impl[T]{} }`) inherits the fact, so `New[tenant.ID]().Get(x)` is judged although the call is an interface call (T-1433). Out of scope: a func *parameter* of such a type (it receives an ID, it does not yield one), a value reaching an ID through reflection or `errors.As` (T-1435), and an interface method call on a locally defined interface; T-1433) outside `tenant`, `authn`, `jobs`, registered functions and tests; `WithPlatform` called from an unregistered function; a type with `Kind() string` and no `tenant.ID` field that is not a registered platform job; `tenant.ID` with an Unmarshal/Scan/Set method; a tenant-scope OpenAPI operation with a `tenant_id` or `X-Tenant-*` parameter or body field | `pgx-boundary`, `river-boundary`, `set-config-text`, `global-table-sql`, `tenant-id-minting`, `with-platform-site`, `job-carries-tenant`, `tenant-id-decoder`, `openapi-tenant-param`, `registry-stale` |

Checks that depend on something absent activate when it appears: T1 with the first migration, the SQL-20
test with the first Go file in `store`, the OpenAPI rule with `api/openapi/`. On an empty tree the job
passes. Known limit: T4's foreign-key probe cannot run on a parent whose key is global (the seed already
fails with `unique-global`, which is the finding); it runs on every correctly paired parent.

## Bootstrap contract (what T-0037's installer must reproduce)

The job provisions its databases exactly as production must, so a migration written under the job runs
unchanged there:

- Two roles, both `LOGIN NOSUPERUSER NOBYPASSRLS`: **`activediq_owner`** (runs migrations, owns every
  object) and **`activediq_app`** (the runtime role; owns nothing).
- A third role, **`activediq_catrust`** (T-0734; fleet-contract "Gateway client-CA pool"): `NOLOGIN NOSUPERUSER
  NOBYPASSRLS NOCREATEROLE NOCREATEDB`, no password, created before the first migration. `activediq_owner` is its
  only member (`ALTER FUNCTION ... OWNER TO` needs it); `activediq_app` never is, and the `0001` guard and
  `store.roleRisk` refuse that membership. It owns exactly one object, `fleet_ca_trust_anchors()`, and holds
  `SELECT` on six public columns of `fleet_ca` only. `pgharness`, `storetest` and the installer create it the same way.
  T3 runs F-POOL-1/2/4 against it (`tools/fitness/tenancy/catrust.go`, rules `pool-*`): role attributes, members and
  memberships against `pgharness.CatrustMemberships`, no `CREATE` on a schema, no write privilege, no privilege on
  `sealed_key`/`key_version`/`created_at`, exactly one owned object, the function's `prosecdef`, `proconfig`, owner, ACL
  (never `PUBLIC`) and result columns, the `42501` refusal in a tenant context, and `SET ROLE activediq_catrust` then
  `SELECT sealed_key` failing with permission denied. The function checks activate when the function exists; the
  role checks run from the first migration. The one extra permissive `fleet_ca` policy for this role is the only
  exception to the T2 policy shape. The static scan (T5, rule `pool-function-sql`) refuses the function's name in SQL outside
  `internal/platform/fleet/fleetsql`.
- The owner owns the database and schema `public`; `PUBLIC` has no rights on the schema; the runtime role
  has `USAGE` on it.
- The runtime role does not own the database and holds no `CREATE` on it, directly, through `PUBLIC` or
  through any role it is a member of (the PostgreSQL default; the bootstrap must not widen it).
- No `TEMPORARY`: `PUBLIC` has no `TEMPORARY` on the product database (migration 0001 revokes it with
  `format('%I', current_database())`; an installer runs `REVOKE TEMPORARY ON DATABASE … FROM PUBLIC`), the
  runtime role is granted none, and T3 checks it through every role the runtime role is a member of.
  `pg_temp` is searched first, so a temp table planted by one tenant's transaction would capture another
  tenant's unqualified writes on a reused pooled connection (the same class as SQL-14).
- No client-side large-object API (T-1352): `lo_create`, `lo_creat`, `lo_from_bytea`, `lo_put`, `lo_get`, `lo_open`,
  `lo_unlink`, `loread`, `lowrite` and the rest of the `lo_*` family in `pg_catalog` are executable by `PUBLIC` on a stock
  cluster. A tenant body that called one would leave a large object the runtime role owns (the next `store.Open` finds an
  owner of objects and refuses to start, for every tenant) and that has no `tenant_id` and no RLS (a storage channel and a
  quota bypass shared by all tenants). The migration role cannot revoke them (it does not own `pg_catalog`), so the
  **installer, as superuser, runs `REVOKE ALL ON FUNCTION pg_catalog.<fn>(<args>) FROM PUBLIC` for each, once per product
  database** (`pgharness`, `storetest` and `lab/e2e/boot-lab-server.sh` show the loop); a database created from `template1`
  after the same revoke inherits it. Migration 0001, `store.Open` (`roleRisk`) and T3 (`runtime-large-object`) refuse a
  runtime role, or a role it is a member of, that can still EXECUTE any of them. Side effect: `pg_dump`/`pg_restore` of
  large objects need a superuser (the product stores none).
- No cross-tenant channel functions (T-2558, ruling `../decisions/shared-database-channels-ruling.md`): `pg_notify`,
  `pg_logical_emit_message` and the session-level advisory locks (`pg_advisory_lock`, `_shared`, `pg_try_…`, every
  overload) are executable by `PUBLIC`. The installer, as superuser, revokes them from `PUBLIC` once per product
  database and grants `activediq_owner` `pg_advisory_lock(bigint)` (the migration runner's session lock); transaction-level
  `pg_advisory_xact_lock*` stays. The `NOTIFY`/`LISTEN` statements need no privilege, so the store guard refuses them
  (`ErrSharedChannel`). The install preflight (`CodeSharedChannels`), `store.Open` (`roleRisk`) and T3
  (`runtime-shared-channel`) refuse a runtime role that can still execute any of them; this is how an upgraded install is caught.
- `ALTER DEFAULT PRIVILEGES FOR ROLE activediq_owner IN SCHEMA public` grants the runtime role
  `SELECT, INSERT, UPDATE, DELETE` on tables (never `TRUNCATE`) and `USAGE, SELECT` on sequences.
- Any other schema, and any non-default grant (a function, `EXECUTE`), is explicit SQL in a migration.
- **Third role (migration 0055, T-0733).** The installer also creates `activediq_catrust` (`NOLOGIN NOSUPERUSER
  NOBYPASSRLS`) and makes `activediq_owner` a member of it; 0054 fails loudly if the role is missing, is not
  `NOLOGIN`/`NOBYPASSRLS`, the migration role is not a member, or `activediq_app` is. `storetest` and `pgharness`
  provision it the same way. T2 accepts exactly one non-tenant-shaped permissive policy: `FOR SELECT TO
  activediq_catrust` (`fleet_ca_trust_read`).
- `tenants` lives in `public`. Migration 0001 itself re-states the default privileges and the schema
  grant, so an installer that created only the two roles and a database the owner owns is enough: the
  script fails loudly if the split is missing or broken (roles absent, either one a superuser or
  `BYPASSRLS`, the runtime role a *member* of the owner, a superuser, a `BYPASSRLS` role or one of
  `pg_execute_server_program`, `pg_read_server_files`, `pg_write_server_files` (each "could be used to gain
  superuser-level access", https://www.postgresql.org/docs/16/predefined-roles.html), with or without
  `INHERIT`, since `SET ROLE` escapes RLS either way; the runtime role or a role it is a member of owning the
  database, a schema or any object, or able to `CREATE` in a schema, or holding `TEMPORARY` on the database). `store.Open` repeats the same refusal
  at startup (`roleRisk`), walking the memberships of the *login* (`session_user`), and also refuses a session
  that logged in as one role and runs as another (a `-c role=` startup option or `ALTER ROLE ... SET role`),
  because the login can `SET ROLE` back. Roles are cluster-level and the owner has no
  `CREATEROLE`, so the installer creates them; no migration does.
- The migration bookkeeping table is **not** created by any migration, so the job never sees it, and the
  registry does not list it (a registry entry for a table the job's database lacks fails `registry-stale`).
  The migrator (a follow-up ticket) creates and registers it. T-0037 ships no migrator.

## Migration naming

`migrations/NNNN_<owner>_<what>.sql`, four digits, one forward-only sequence starting at `0001`, lower
case. The `<owner>` segment is the **owner key**: the directory name of the owning top-level package
under an owner root ([ADR-0003](../decisions/0003-module-system-extension-points-only-on-ramp.md) rule 6), so
`0001_tenant_tenants.sql` is owned by `internal/platform/tenant`. It creates `tenants` and nothing
precedes it. Files are applied in order as the owner role, each as a multi-statement simple-protocol
execution.

## Exemption registry

`internal/platform/store/exempt/registry.json` (path overridable with `-registry`). JSON, strict (an
unknown key is an error). A missing file is an empty registry. Every entry has a `reason`.

```json
{
  "globalTables":    [{"table": "public.tenants", "reason": "…", "owner": "internal/platform/tenant"}],
  "securityDefiner": [{"function": "public.f(uuid)", "reason": "…"}],
  "platformPaths":   [{"package": "internal/modules/enroll", "function": "Service.Enroll", "reason": "…",
                       "withPlatform": true, "mintsTenantID": false}],
  "platformJobs":    [{"type": "internal/modules/sweep.Sweep", "reason": "…"}],
  "probeValues":     [{"column": "public.t.c", "value": "…", "reason": "…"}] (or `"null": true` instead of `value` for a column whose insert guard demands NULL; a foreign key through such a column is left to T2)
}
```

A global table names the one package whose SQL may reference it. An entry that names something that does
not exist (table, function, package, type) or that no longer needs the exemption fails as `registry-stale`;
an entry without a reason or owner fails as `registry`. `probeValues` gives T4 a bound text value for a
column whose CHECK or domain the generated value cannot satisfy.

## Contract with T-0037 (tenancy foundation): built

| Contract | Where |
| --- | --- |
| `tenant.ID`: unexported 16-byte value, `New()` and `Parse()` (canonical UUID text only, nil UUID rejected), `String`, `MarshalText`; no Unmarshal/Scan/Set method; no default-tenant constant | `internal/platform/tenant` |
| `store.DB` with `WithTenant(ctx, tenant.ID, fn)` and `WithPlatform(ctx, reason, fn)` (methods on the handle, so there is no package-level pool). Both open one transaction whose first statement is `set_config('app.tenant_id', $1, true), set_config('statement_timeout', $2, true)`; `WithPlatform` sets the tenant to empty. The pool is unexported; `fn` gets a `store.Tx` (the sqlc `DBTX` shape: `Exec`, `Query`, `QueryRow`) that cannot commit or reach the connection | `internal/platform/store` |
| `store.Open` refuses `default_query_exec_mode=simple_protocol` (`TestPoolRefusesSimpleProtocol`, SQL-20), a DSN that presets `app.tenant_id`, and a role that is a superuser, has `BYPASSRLS` or owns objects, and a login that runs as another role | `internal/platform/store` |
| The exemption registry, embedded (`exempt.JSON`) from the one file the job reads. Seeded with what exists today: `public.tenants` (owner `internal/platform/tenant`), the bootstrap site, and (T-0002) `public.jobs` (owner `internal/platform/jobs`) with its three `WithPlatform` sites `Claim`, `Rescue` and `Clean`. The ADR's other starting entries (migration bookkeeping, platform settings, hostname bindings, release metadata) are added by the ticket that creates each table, because an entry for a missing object is `registry-stale` | `internal/platform/store/exempt/registry.json` |
| First-run bootstrap `provision.FirstRun(ctx, db, name, initialisers...)`: under `WithPlatform` and an advisory lock it creates one tenant with `tenant.New()` if none exists; more than one is `ErrNotSingleTenant`. The row commits first; then the idempotent initialisers (`audit.InitTenant` is one, ADR-0005 rule 11) run in the tenant's own `WithTenant` transaction, on every call, so a tenant left half-initialised is completed | `internal/platform/tenant/provision` |
| Migration 0001, `0001_tenant_tenants.sql`: the role-split guard, default privileges, `tenants`; nothing else | `migrations/` (embedded by `migrations.FS`) |
| Test support: PostgreSQL 16 and 18 containers with the two roles (`storetest`, pins match `tools/fitness/tenancy/pgenv.go`: bump both); tenant seeding without naming the table (`tenanttest`) | `internal/platform/store/storetest`, `internal/platform/tenant/tenanttest` |

Still to come from other tickets: job argument types expose `Kind() string` and the job wrapper (T-0084);
platform-scope OpenAPI operations carry `x-activediq-scope: platform` (API tickets).

## Reading a tenant back from authenticated text (T-0504, ADR-0002 rule 5)

`internal/platform/authn/tenantref` is the one sanctioned way for code outside `authn`, `jobs` and `tenant` to
turn tenant text into a `tenant.ID`. It sits under `authn` (so T5 admits it) and imports no authn code (no
cycle). Contract: callers pass only text that authentication or the runner already put on the principal
(`p.Tenant`), the authority context (`authority.TenantFrom`), the runner payload, or the transaction's
`app.tenant_id`, never text from a request body, path or query. The zero tenant is refused.
`tenantref/callers_test.go` pins the permitted callers by file (it parses import paths, so aliased, dot and blank imports are caught, and a new file in a permitted package is flagged); adding one is a security review item.

Unauthenticated input is not routed through it. The only such site, `connections.StateTenant` (the Entra
attestation callback, which has no principal), is a registry-listed `mintsTenantID` platform path with a written
reason: the parsed ID only chooses whose RLS-scoped attempt table is read, by the hash of the whole state.
