---
title: "Module: reports — contract for the definition AST, dataset registry, compiler and run record"
date: 2026-10-30
updated: 2026-11-15
status: draft
owner: heramb
author: solution-architect
ticket: T-0865
tier: server
binding_sources: ADR-0002, ADR-0003, ADR-0005 rule 10, ADR-0010 (accepted), safe-primitives P5 and P7, reports-2a spec (scope locked)
---

# Module `reports`: definition AST, dataset registry, compiler and run record

**Purpose.** An admin opens a canned report, sees results already trimmed to what they may read,
and exports or schedules exactly what they saw.
**Owner:** reporting-engineer (blueprint §5.4). **Epic:** E-002. **Spec:**
[reports-2a](../../../product/specs/reports-2a.md) (scope locked; this page changes no report and
no acceptance criterion).
**Parity:** ADM-083, ADM-084, ADM-085, ADM-086, ADM-087, ADM-089, ADM-099, ADM-100, ADM-101.
**Capabilities required (`Requires()`):** none at 2a, so the module loads in every profile.
**Platform matrix:** `windows` and `linux-oci` behave the same. Reports are server-side, read
PostgreSQL, and reach DCs only through the connector's `ReadPerDC` over the same transport in both
profiles (spec §10; ADR-0002 rule 1). Entra datasets are absent at 2a (spec §11), and that is a
scope decision, not a platform asymmetry.

> **This page is the build contract, and the module page.** `internal/modules/reports/` exists since
> row B4 (T-0959): the run path is built; since row B9 (T-0963) so are CSV and XLSX exports and since row
> B10 (T-0964) PDF and HTML (see the changelog for what differs from the text below).
> Every Go name below is the name the build tickets use. A ticket that needs a different name changes
> this page in the same change.

## 0. What exists today (grep, 2026-10-30) and what this page fixes

| Piece | State today | Where this page fixes it |
| --- | --- | --- |
| `internal/platform/report` (EP-8 host), `Registrar.Dataset` | **Built (T-0956, row B1).** Pure types and `Resolve` (no SQL driver), `Registrar.Dataset`, `Contributions.Datasets()`, `platform.Deps.Report`, and the Boot table-ownership check (`report.CheckTables`). Deviations below | §2, §3, row B1 |
| `internal/platform/store/reportsql` | **Built (T-0957, row B2).** `NewRegistry`, `Compile`, `CompileCount`, `Exec`, `Count`, the scope and narrowing renderers, SQL vectors (FF-SP4) and RP6. `sqlconst` (FF-SP2) lets a value of type `reportsql.CompiledSQL` reach `Exec` and `string(x)` of one is a constant for it. Deviations in §5 | §5, row B2, RP1, RP6 |
| Directory read-scope producer | **Built (T-0880, T-0881, T-0882).** `authz.ReadScope` and the EP-6 `ScopeEvaluator` host (T-0880), the `ou_one_level` root kind (T-0881), and the one producer `rbac.ReadScopes.For` with the read oracle `authz.Evaluator.AuthorizeRead` (T-0882). The old per-object post-filter over candidates, which had no callers, is deleted. **Wired in `compose/server` (T-0916, `readscopes.go`):** `rbac.OwnerStatus` over `authn_accounts` (active only), `rbac.ObjectConnections` over `directory_objects` (one connection, else ok=false), `buildReadScopes(authorizer, module.Contributions)`, and the directory module's `txScopes` adapter (opens the tenant tx) for `directory.ReadScopes`, over `platform.Deps.ReadScopes`; search and report runs both receive it | §4 |
| Inventory rows | `directory_objects` (migration 0033) holds `connection_id`, `object_guid`, `nc_guid`, `parent_guid`, `ancestry uuid[]`, `kind`, `state`, `lockout_time`, `pwd_last_set`, `account_expires`, `attributes jsonb`, `observed_at`. Links are in `links` (0012). **Row B3 (T-0958, migration 0061) added** the GIN index `directory_objects_by_ancestry`, the D7 inputs (`user_account_control`, `primary_group_id`, `last_logon_timestamp`, `spn_present`, `inputs_read`) and the D4 tables `inventory_domain_policies`, `inventory_psos`, `inventory_pso_applies`. **Row B6 (T-0961, migration 0068) added** the group closure `inventory_group_members` and its dirty set `inventory_group_closure_dirty`. Row P2 (T-0948, migration 0059) is built: `Populate` takes a per-(tenant, connection) advisory lock and refuses non-READ COMMITTED transactions (DM-16.I10); `ancestry_complete` is derived by the writer on every upsert (`objects.go`, `upsertObjectSQL`), a move rewrites every descendant's `ancestry` in the same transaction (`rewriteDescendants`, found by `ancestry @>` until B3's GIN index) and `repairCompleteness` walks `parent_guid` to set or clear the flag below a row that arrived or changed Row P1 (T-0949, migration 0063) is built: `nc_sync_passes` (one row per tenant, connection, NC) holds `last_pass_at` and `state` (`ok`, `resync_required`, `paused`). `Writer.RecordPass` sets the pass as-of (start of the read) in the cycle's transaction and `Ingest` calls it on the last batch for each `Cycle.PassNCs`, so a quiet domain is fresh; `Writer.MarkNC` records resync or pause; `Reader.Freshness` returns `[]report.NCWatermark` and the `report.Label` result, with `DefaultStalenessThreshold` = 60 min | §3.4, §4.5, rows P1, **P2**, B3, B6 |
| Run path (`modules/reports`, `modules/reports/run`) | **Built (T-0959, row B4).** Migration 0064 (`report_runs`, `report_run_rows`, both guard triggers) and 0065 (`report_runs_insert_guard`: a run is born queued, attempt 0, no result; T-1061), `run.Service` (`Create`, `Cancel`, `Retry`, `Read`/`ReadAccess`, `Page`, `List`), the `reports.run` and retention job kinds, the six run operations of the API, RP4 and RP9 landed. **T-1105 added the two library reads** (`listReportDefinitions`, `getReportDefinition`, `modules/reports/definitions.go`, §3.6). The export operations are built in row B9 (T-0963); the schedule operations are built in row B11 (T-0965, §8.1); only `listReportRunPolicyTargets` answers 501 | §6, §9, row B4 |
| Console screens (`web/src/modules/reports`) | **Built (T-0966, row B12 part 1; export and schedule are B12b, T-0967: built, see the next sentence).** **T-0967 adds:** routes `/reports/schedules`, `/reports/schedules/<id>` (list, filters, detail sheet, bulk Pause/Resume with external-recipient confirmation and TOTP step-up) and `/reports/<id>/runs/<runId>?export=<id>` (run details, file delete); `ReportRoute` dispatches the three shapes; Export menu is built from `definition.exportFormats`; downloads use `reportExportFileLink()` in `web/src/api/client.ts`; permissions come from `GET /auth/session` (if it fails the controls show and the API decides); the schedule sheet runs the on-screen `View` pinned to `definition.version`, previews the Action server-side (debounced) and requires confirmation when the external set changes. Routes `/reports` (library) and `/reports/<id>`; the run starts when the report opens and the grid reads `listReportRunRows` (500 a page, server sort, windowed DataGrid). Client state is the URL plus `use-definitions.ts` and `use-report-run.ts` (start, poll `getReportRun`, cancel, retry). The stale banner and header chip render `ReportFreshness.stale[]` (connection name, cause, age) and the hidden-group banner renders `ReportRun.hiddenGroups[]` (count, `locked` removes Show), all from the API (T-1074); the console derives neither. Open gaps: no report+object composite hit (T-1075), subject reports use the ds `ObjectPicker` (`subjects.tsx`; GUIDs in the URL as `s=`; T-1076) and the ds `Link`, live-stack check (T-1077) | §6, row B12 |
| `platform/export` | CSV, XLSX and PDF encoders (HTML is `platform/htmlx`), `export.Cell`, `Source`, `Run`, `RunToBlob` (T-0150), the canonical `Digest`/`Digester` and `Unknown()`. **Built (T-0963, row B9):** `modules/reports/export` (service, `reports.export` job, About block), migration 0065, RP5 landed. **PDF and HTML built (T-0964, row B10)**, §7.1b | §7, rows B9, B10 |
| `platform/chartimg` | **Decided, not built (ADR-0014, ratified 2026-11-15; build T-2135, fitness `fitness-chartimg` CI1–CI5 T-2134).** The one chart-image renderer: typed chart spec + stored run rows → `Scene` → PNG (`x/image/vector`, embedded Plex TTF, integer layout) and SVG. PDF embeds the PNG as a Flate image XObject, PNG export and inline mail image (`Content-ID`, no attachment fallback) use the same pixels, HTML export uses the SVG. Limits 2,400×1,600 px, 4 MiB, 5 s deadline, `GOMAXPROCS/2` concurrent; no network or filesystem | EB-5 §4.2, §6.3, §6.4, FR-GC-19, AC-GC-13 |
| `platform/jobs` | Kinds, `ModeDefault` and `ModeManagedTx`, queue, leases, and the DM-44 `Schedule` value (T-0951: recurrence, IANA zone, DST rules, `Check` fires a missed run once). **The stored schedule table (`job_schedules`, `jobs.Schedules`: Create/Replace/Pause/Resume/Delete/Tick) and the worker tick are built (T-1877)**; owners such as `reports.schedule.update` (T-0965) store through it and keep their own rules | §8, row P4 |
| `platform/notify` | **Built (T-0950).** `notify/mailaddr` (strict address parser), `notify/settings` (allowed recipient domains, SMTP relay; migration 0062), `notify/mail` (SMTP over egress), `notify/mailtest`, `notify/delivery` (DM-84 `Deliveries.Enqueue/ForSource/Get`, `Dispatcher.DispatchDue`), the `notify.settings.update` Action in `modules/notify`. **T-1004:** `notify/dispatchjob` (`notify.dispatch` job) runs `DispatchDue` per tenant; `compose/server` does not register it yet. **Not yet wired:** no `Renderer` per purpose (B11), no SMTP AUTH credentials. Terminal failure state is `given_up` | §7.2, §8, row P3 |
| Per-DC read | **Built (T-0970, row P5).** `client.ConnectorPerDC` (`directory/client/perdc.go`) implements `report.PerDCReader` over the connector's `ReadPerDC` (`GRPCPerDCTransport`): one call per object, at most `PerDCConfig.InFlight` (default 8, max 64) in flight **per tenant** across every `Read`, `FanOut` (default 4) as `max_concurrency`, `Reads()` counter. Attributes and scope are the closed enums (an undefined value is refused before any RPC). The batch summary is the weakest object's (largest `DCsInScope`, smallest `DCsAnswered`, COMPLETE only if all were). Coverage is derived from the answers accepted: a DC whose values are missing, mistyped or out of range becomes an errored result (`incomplete_values`, `invalid_value`), and a stream that deviates from results-then-one-summary is `ErrReadProtocol`. Per-DC `Err` is the lower-case connector code, never its message. A stream-level `OBJECT_NOT_FOUND` is an object with no answers and PARTIAL. **The connector has no `ReadPerDC` handler yet** (`internal/connector/read` serves `Read` and `ScopedSearch` only), so the client is proved over a real gRPC hop against a scripted server, not Samba | §6.5, row P5 |
| `platform/store` | Entry points `WithTenant`, `WithTenantSeparate` and `WithPlatform`. `store.Tx` exposes `Exec`, `Query` and `QueryRow` | §6.3 uses them as they are |

The ticket numbers in the spec's traceability table (T-0075, T-0089, T-0094, T-0099…T-0104,
T-0181, T-0182) were plan placeholders and now name unrelated tickets. **§12 replaces them.**
T-0874 carries the spec and blueprint edits.

## 1. Rules this module obeys (summary)

1. **A report is data.** It is a `report.Definition` (an AST over one registered dataset). No report
   accepts LDAP filter text or any text that is executed (FR-05, DM-71.I3).
2. **One compiler.** `reportsql.Compile` is the only producer of dynamic SQL. Identifiers come only
   from the pre-quoted registry. Operators, sort directions and value types are enums. Every value
   is a bind parameter (P5 rules 3 and 13).
3. **Authority is in the query.** The runner's `authz.ReadScope` is rendered into the `WHERE` by the
   compiler, so counts and pages come after trimming (LF-39, FR-07). An empty scope, an unknown
   kind, a zero root or a row whose ancestry is not known to be complete compiles to `FALSE`: zero
   rows, with the reason recorded. Every directory relation a column reads goes through a
   compiler-scoped anchor, so no count, name or GUID outside the scope reaches a cell (§3.3).
4. **A run is frozen.** Rows are stored once per run (ADR-0010). Pages, sorts, exports, digests
   and deliveries read the stored rows and never re-query a dataset.
5. **Derived states are SQL columns.** `locked_out`, `password_state` and the other derived states
   are dataset columns evaluated in the compiled query, with `now` bound once per run (FR-09). They
   are never computed by a loop after the query.
6. **A run is readable only by its runner under the scope it was computed with** (§6.6). Another
   account gets 404; the runner whose scope has changed gets 409 and re-runs. A delivered file is
   readable only through its DM-84 Delivery row (§7.2).

## 2. Packages and ownership

| Package | Owner | Holds | May import |
| --- | --- | --- | --- |
| `internal/platform/report` | reporting-engineer | EP-8 host: `Dataset`, `Column`, `Definition`, `Query` (the AST), `Cell`, `Narrowing`, `Freshness`, `PerDCReader` port, `Host`. Pure types and validation, with **no SQL driver** (FF-SP1) | `authz` (types), `tenant`, stdlib |
| `internal/platform/store/reportsql` | reporting-engineer. security-architect reviews every change (P5 rule 3) | `Registry` (pre-quoted, built once), `Compile`, `CompileCount`, `Exec`, `Count`, `CatalogSchema`, `Query`, `CompiledSQL`, term rendering | `report`, `authz`, `store`, pgx (it sits under `store`) |
| `internal/platform/searchkey` | directory-engineer | the search-key normaliser and query classifier (leaf, no I/O); fuzzed and vector-tested | stdlib, `x/text` |
| `internal/directory/inventory` | directory-engineer | the search keys, their backfill and the `Searcher` port (§4.7a); descendant ancestry rewrite on move and `ancestry_complete` (row P2); the datasets `inventory.users`, `.computers`, `.groups`, `.group_members`, `.ous` and `.contacts` through `inventory.Datasets() []report.Dataset`; the D4 policy-input tables; the D6 watermarks through `Reader.Freshness` (built, row P1) | `report` (types only) |
| `internal/platform/authz` + `internal/platform/rbac` + `modules/delegation` | backend-engineer | `authz.ReadScope` (**T-0880**), the `ou_one_level` root kind (**T-0881**) and the producer `rbac.ReadScopes` (**T-0882**), fed by the EP-6 `ScopeEvaluator`s that `delegation` registers (T-0880) | as today |
| `internal/modules/reports` (+ `run`, `library`, `export`, `schedule` subpackages) | reporting-engineer | DM-71 to DM-73 tables, the library, the run path, export jobs, schedules, API handlers | `platform/...`, `directory` via `directory.Services` (ADR-0003) |

`compose/server` hands `inventory.Datasets()` to `report.NewHost` with the owner key `inventory`.
`module.Boot` runs the dataset-table ownership check on those datasets and on any registered
through `Registrar.Dataset` (blueprint §4.1). The reports module **registers no dataset** at 2a:
it consumes them.

## 3. Report definition AST and dataset registry (EP-8)

### 3.1 Dataset

```go
// package report (internal/platform/report)

type DatasetID string   // "<owner>.<name>", e.g. "inventory.users"; ^[a-z][a-z0-9]{1,30}\.[a-z][a-z0-9_]{1,40}$
type ColumnID string    // ^[a-z][a-z0-9_]{0,62}$; stable, appears in the API, definitions and digests
type AnchorID string    // ^[a-z][a-z0-9_]{0,30}$; also the SQL alias of the anchor's relation

type Dataset struct {
    ID        DatasetID
    Base      Relation       // the FROM: one owned table plus a fixed row predicate; the base anchor "t"
    RowKey    Expr           // unique per row within a run: object GUID, or an edge key for edge datasets
    Anchors   []Anchor       // >= 1 RowAnchor. Every RowAnchor must be in scope for the row to exist (§4.3)
    Rels      []Rel          // every other relation a fragment may read, each through {rel.<id>} (§3.3)
    Columns   []Column
    Freshness FreshnessSource
    // T-2129 (R3, audit-dataset-history §5.3, §6): RequiresPermission gates the dataset (Registry.Visible hides
    // it from a runner without it; Compile refuses a ReadScope not produced for it). ScopeClass names the
    // base-table column trimming rows: directory rows follow the delegation scope, store and tenant rows need
    // ReadScope.TenantWide (the permission held through a tenant root, no token layer).
    RequiresPermission authz.Permission
    ScopeClass         Ident
    Tables    []string       // every table any anchor or rel names; Boot checks owners.gen.tsv (ADR-0003 rule 6)
}

type Relation struct {
    Table Ident              // e.g. Ident("directory_objects"); aliased "t" by the compiler
    Where Fragment           // fixed predicate, e.g. kind IN ('user','inetorgperson') AND state = 'live'
    Joins []RowJoin          // edge datasets: the endpoint objects, e.g. "grp" and "mbr" for group_members
}

// RowJoin joins a RowAnchor into the FROM. The compiler renders JOIN <table> AS "<anchor>" ON <On>
// and adds scope(<anchor>) to the WHERE. When the base table holds directory objects, "t" is
// itself a RowAnchor.
type RowJoin struct{ Anchor AnchorID; On Fragment }

// Anchor is a relation over a table whose rows are directory objects (they carry the scope
// columns). The compiler, never a fragment, decides what an anchor's rows show (§3.3, §4.3).
type Anchor struct {
    ID         AnchorID     // also the SQL alias; "t" when the base table holds directory objects
    Table      Ident        // directory_objects, or another table that carries the six scope columns
    Mode       AnchorMode   // RowAnchor | FilterAnchor | MaskAnchor (§3.3)
    Project    []Ident      // the columns the compiler's subselect exposes to fragments
    Identity   []Ident      // MaskAnchor only: columns exposed as NULL when the row is out of scope
    Connection Ident        // connection_id
    NC         Ident        // nc_guid
    Object     Ident        // object_guid
    Parent     Ident        // parent_guid
    Ancestry   Ident        // ancestry (uuid[], nearest parent first; GIN-indexed, row B3)
    Complete   Ident        // ancestry_complete (bool NOT NULL, row P2; §4.5)
}

type AnchorMode uint8 // RowAnchor (the row is visible only if in scope), FilterAnchor, MaskAnchor

// Rel is a relation that holds no directory-object identity of its own: an edge table (links,
// the group closure) or a policy-input table (D4). Its projection may hold only GUID, int, bool,
// time and enum columns, never text; NewRegistry refuses a text column.
type Rel struct {
    ID      AnchorID
    Kind    RelKind          // RelEdge | RelInput
    Table   Ident
    Project []Ident
    Where   Fragment         // fixed predicate (constant SQL, §3.3 slots allowed)
}

type Column struct {
    ID       ColumnID
    Label    string          // English at 2a; i18n keys arrive with the i18n spec
    Type     ValueType
    Enum     []EnumValue     // TypeEnum only: {ID, Label, SortRank}
    Source   ColumnSource    // exactly one of the four kinds below
    Filter   []Op            // the operators this column accepts; empty = not filterable
    Sortable bool
    Default  bool            // shown when a definition names no columns (definitions normally do)
    Count    bool            // Derived only: counts other objects (member, subtree counts); RP11 compares it
    Groupable, Numeric, Multi bool // grouping registry flags, rules in §3.2
    UnknownWhen ColumnID     // Derived non-enum only: the state column whose unknown_input_missing makes this cell "u" (§3.3, §6.2)
}

type ValueType uint8 // TypeText, TypeInt, TypeBool, TypeTime, TypeEnum, TypeGUID, TypeTextList

type ColumnSource interface{ columnSource() } // sealed:
type Attr     struct{ Col Ident }                                // t."col"
type JSONAttr struct{ Col Ident; Key string; As ValueType }      // t."attributes" ->> $n (key bound, SQL-16)
type Derived  struct{ SQL Fragment }                             // §3.3: constant SQL with slots
type PerDC    struct{ Attr PerDCAttr; Agg PerDCAgg }             // §6.5: filled after the query, never SQL

type FreshnessSource uint8 // FreshNCWatermark | FreshPolicyRead | FreshPerDC | FreshProjection (T-2129)
```

**Identifiers (P5 rule 3).** `Ident` is a string that `report` validates against
`^[a-z_][a-z0-9_]{0,62}$`. `report` does not quote it, because it cannot import pgx (FF-SP1).
**Pre-quoting happens once, at registry build**:
`reportsql.NewRegistry(opt Options, ds ...report.Dataset) (*Registry, error)` runs `pgx.Identifier{name}.Sanitize()`
on every `Ident` and stores the quoted text inside an unexported `reportsql.Dataset`. `Compile`
only concatenates those pre-quoted strings, fixed keywords, and `$n` placeholders it numbers
itself. A column ID from a request or a definition is a **map key into the registry**, never text
in SQL (SQL-04, SQL-05: an unknown, quoted, case-varied or padded key is `ErrUnknownColumn`).

**Registry build refuses** (start-up fails, `compose/server` boot test):
- a fragment that contains the name of any table in `owners.gen.tsv` (tables enter only through
  `{rel.<id>}`, §3.3), or a `{rel.<id>}` the dataset does not declare;
- an anchor or rel whose `Project` names a column the table does not have (checked against the
  migration schema snapshot), or a `Rel` that projects a text column;
- a duplicate dataset or column ID;
- a column whose type does not fit its operators;
- a `JSONAttr` key in the secret-attribute set (D8, TM-TB15-T3; row B3 exports the predicate
  `inventory` already uses, `secretKey`);
- a `Fragment` that fails §3.3 validation;
- a dataset with no anchor, or a dataset that names a table its owner does not own.

### 3.2 Operators and values (closed vocabulary, P5 rule 13)

```go
type Op uint8      // OpEq, OpNe, OpLt, OpLe, OpGt, OpGe, OpIn, OpPresent, OpAbsent,
                   // OpContains, OpPrefix (text: LikePattern, P5 rule 4), OpWithinLastDays,
                   // OpOlderThanDays, OpWithinNextDays (time: compared with the bound now)
type SortDir uint8 // Asc, Desc; anything else is ErrBadSortDirection (SQL-06)
type Value struct{ /* unexported: one typed value; constructors TextV, IntV, BoolV, TimeV, EnumV, GUIDV */ }
```

- `OpIn` renders `= ANY($n)` with a typed array, capped at 1,000 values (`ErrTooManyValues`).
- Text values are refused when they contain NUL or invalid UTF-8 (SQL-10, SQL-11).
- `Enum` values are checked against the column's `EnumValue` IDs.
- Relative-time operators take whole days. A definition parameter can set a floor (§3.5), for
  example 30 days on replicated logon.

There is **no function, aggregate or free-expression node**. Top N is a sort plus `Query.Top`. The one
grouping construct is the closed `Group` node below (amended 2026-11-15, T-2107, for EB-5; spec
[reports-eb5-grouping-charts](../../../product/specs/reports-eb5-grouping-charts.md) §3, Q1 confirmed).

**The `Group` node (closed).** A `Query` carries at most one `*Group`, applied after `Where` and scope
trimming (§4.3) and before sort. Everything in it is a registered ID or a typed constant; no field is text
that reaches SQL.

```go
type Group struct {
    Keys     []GroupKey     // 1..2 (ErrTooManyGroupKeys)
    Measures []Measure      // 0..4 beyond the implicit count (ErrTooManyMeasures); count is always present
    Having   *GroupFilter   // optional: one measure, Op in Eq/Ne/Lt/Le/Gt/Ge, typed Value
    Sort     SortKey        // a key or a measure ID; the compiler appends the key tuple as tie-break
}
type GroupKey struct{ Column ColumnID; Bucket Bucket }   // Bucket only for TypeTime: BucketDay|Week|Month|Quarter|Year; else BucketNone
type Measure  struct{ ID string; Fn MeasureFn; Column ColumnID } // Fn: FnCount (no Column), FnCountDistinct, FnMin, FnMax, FnSum, FnAvg
type GroupFilter struct{ Measure string; Op Op; Value Value }
```

- **Key rules.** A key column must have `Groupable` (below), type enum, bool, text, GUID or time, and must not be
  `Multi`. A `PerDC` column or a secret `JSONAttr` is never groupable (registry build refuses it). Bucketing
  is `date_trunc(<keyword>, <column>, 'UTC')` over a fixed enum keyword; the bucket never comes from text.
- **Measure rules.** `FnMin`/`FnMax` accept `Numeric` or time columns; `FnSum`/`FnAvg` accept `Numeric` only;
  `FnCountDistinct` accepts any `Groupable` column. `Measure.ID` is a generated `m1..m4`, never admin text.
- **`(none)` key.** A NULL key value forms its own group; it is never dropped or merged. The compiler groups by
  the raw key (so NULL is one group) and the group's cell is `Absent` and `Row.KeyNone[i]` is true (no new cell kind); the label
  "(none)" is presentation, not a stored value, so a real value spelled "(none)" cannot collide.
- **1,000-group cut-off, N by window.** The compiler emits `count(*) OVER () AS group_total` over the grouped
  relation, orders by `Group.Sort`, and applies `LIMIT 1000` (the run path passes the cap through
  `Inputs.Limit`). `N` is read from `group_total` of the first row, and **N is 0 when the run has no groups** (no first row, so no window count to read);
  the run header records `group_count = N` and `groups_shown = min(N, 1000)`. `Row.GroupTotal` carries it. The cut-off is never silent (spec FR-GC-05). `group_total` is computed
  after `Having`, so N equals the groups the admin would see uncut.
- **Output.** A grouped run's columns are the key columns, the measures, `_group_size`, in that order. `count`,
  `count_distinct`, `sum` are int cells, `min`/`max` have the column's type, and `avg` is a text cell rounded to two
  decimals (there is no decimal cell kind; the SQL sorts on the number). The row key is the md5 of the key tuple.
  `RunParams.Group` carries the node; `Query.Hash` includes it. `Query.Top` and `Inputs.Limit` both cap the groups, never above 1,000. Rows are
  groups, not objects; digest, export and paging use the stored run as for any run (§6).
- **Registry flags on `Column`** (added to the struct above):

```go
    Groupable bool   // may be a Group key or count_distinct target; false by default
    Numeric   bool   // TypeInt (or a registered numeric derived/JSON column) usable by sum/avg/min/max
    Multi     bool   // multi-valued: TypeTextList only (one cell holds many values); never Groupable
```

  `NewRegistry` additionally refuses: `Groupable` with `Multi`; `Groupable` on `PerDC`, on a secret key, or on
  a `Derived` column that carries `UnknownWhen` (an unknown cell cannot be a group value; revisit if the
  spec needs it); `Groupable` on a `TypeInt` column (an int is `Numeric`, not a key) or a `Count` column; `Groupable`
  without the operators a drill-through needs (`OpEq` and `OpAbsent`; for a time column `OpGe`, `OpLt` and `OpAbsent`);
  `Numeric` on a type other than `TypeInt` or on a column with `UnknownWhen` (a sum would include cells that read
  Unknown); `Multi` on a non-`TypeTextList` column. A `Count` column may be `Numeric` and is never `Groupable`.
  A JSON attribute whose key is secret is already refused whole by `NewRegistry`, so it cannot be a key either.
  The rules live in `report.Dataset.Validate` (`Column.checkGrouping`), which `NewRegistry` calls. Built (T-2130):
  `inventory.flagGrouping` sets the flags for the inventory datasets in one place: bool, enum and time columns
  are `Groupable`, int columns `Numeric`, text only for `policy_source`, `operating_system`,
  `operating_system_version` and `company` (never an object name), and none of it on per-DC, `UnknownWhen` or `Count` columns.
- **Compile-time checks** (`report.Code*`, from `Group.Validate`, which `Resolve`, `Query.Validate` and so the compiler run:
  `too_many_group_keys`, `too_many_measures`, `bad_group_key`, `bad_group_bucket`, `bad_measure`, `bad_group_having`,
  `group_per_dc`, `unknown_column`, `bad_sort`; none echoes a value): unknown column, non-`Groupable` key, `Bucket` on a non-time key, a
  measure function the column's flags do not allow, a measure ID that is not the generated `m<i>`, a time key without a
  bucket (a time key is always bucketed, so a group is a range and drill-through is a `>=`/`<` pair), `Having` naming an
  absent measure (or `avg`, a decimal no typed `Value` compares with), and a `Group` on a
  dataset whose preset has `PerDCWhere` (per-DC columns are filled after the query, §6.5, so they cannot be
  grouped).
- **Drill-through (spec §3.4).** `report.DrillFilter(g Group, keys []KeyValue)` returns a `Where` extension (`KeyValue{None, Value}`; a bucketed key
  holds the bucket start), never query
  text: for each key, a non-NULL value yields `Cmp{Column, OpEq, Value}` (for a bucketed time key, a `>=`
  and `<` pair over the bucket bounds); a **`(none)` key yields `Cmp{Column, OpAbsent}`, which compiles to
  `IS NULL`** (and to the empty-string/zero sentinel check only where the registry declares one for that
  column). The extension is ANDed to the definition's `Where` and run as a new ungrouped run under the same
  scope.

### 3.3 Derived columns and fragments (spec §6.4, FR-09)

Derived columns are where SQL that is more than an identifier is written. The rule that keeps it
safe:

- A `Fragment` is built only by `report.SQL(text)`, and `text` **must be a compile-time constant**.
  This is RP1, the FF-SP2 `sqlconst` amendment in T-0873, the same rule sqlc queries already obey.
  Fragments live in the dataset owner's package and are reviewed with it.
- A fragment may contain only constant SQL and these **slots**, which `reportsql` fills:
  - `{t}` is the base alias.
  - `{now}` is the run's single bound `now` (`$n`, `timestamptz`).
  - `{rel.<id>}` is a relation the dataset declared (an anchor other than `t`, or a `Rel`). The
    compiler expands it into a subselect it builds itself (below). **A fragment never names a
    table.**
  - `{in_scope.<anchor>}` (expands to `"<anchor>".in_scope`) is the boolean "this anchor's row is
    in scope", for `MaskAnchor`s only.
    Fragments use it to choose a label such as "(group outside your scope)".
- `NewRegistry` rejects a fragment that contains `;`, `--`, `/*`, `$`, an unknown slot or a table
  name, or whose parentheses are unbalanced.
- **A fragment's words come from an allowlist** (`reportsql/fragcheck.go`, T-1033), not a denylist.
  A denylist cannot work: `query_to_xml('select * from directory_objects', …)`, `table_to_xml`,
  `cursor_to_xml`, `xpath`, `ts_stat`, `to_regclass` and `information_schema.*` all read data
  with a string the old check stripped before looking. The registry tokenizes the fragment and
  refuses any word that is not one of: the expression keywords (`CASE/WHEN/THEN/ELSE/END`,
  `AND/OR/NOT`, `IS [NOT] NULL/DISTINCT FROM`, `IN`, `BETWEEN`, `LIKE/ILIKE`, `EXISTS`, `ANY/ALL`,
  `ARRAY`, `CAST … AS`, `EXTRACT`, `SELECT/FROM/WHERE`), the pure functions (`COALESCE`, `NULLIF`,
  `GREATEST`, `LEAST`, `COUNT/MIN/MAX/SUM`, `LOWER`, `UPPER`, `LENGTH`, `ABS`, `CARDINALITY`), the
  cast types (`text`, `int`, `bigint`, `smallint`, `integer`, `boolean`, `uuid`, `timestamptz`,
  `date`, `interval`, `numeric`; never `regclass` or `xml`), or a column name after `{t}.` or
  `{rel.<id>}.`. Also refused: a `.` anywhere else (no schema-qualified name), a `FROM` not
  followed by a `{rel.<id>}` slot (exactly `IS [NOT] DISTINCT FROM` and the first `FROM` inside
  `EXTRACT(` excepted, so `AS distinct FROM` is not; the slot of a joined `RowAnchor` is refused too,
  see below), a `,` after a FROM item at the same bracket depth (the list is one slot), a `.` after
  the FROM slot, `now`
  and `current_timestamp` (the clock is `{now}`), a slot inside a string literal, any character
  outside ASCII SQL punctuation, and every unlisted function. The error names the word. A dataset
  that needs another function amends the lists in `fragcheck.go` with a test, in review.
  **Query shape (T-1033, third security review).** A fragment may use `WITH [RECURSIVE] name
  [(cols)] AS (…)`, `JOIN`/`LEFT JOIN`/`INNER JOIN … ON`, `UNION [ALL]`, `ORDER BY … [NULLS FIRST|LAST]
  LIMIT`, `substring(x FROM n FOR m)`, and the pure functions `substring`, `position`, `decode`,
  `uuid_send`, `left`, `floor`, `jsonb_typeof`, `jsonb_array_length`. The rules that keep a table read
  out: `FROM` and `JOIN` take exactly one of a `{rel.<id>}` slot (not a `RowAnchor`, not dotted), a CTE
  **this fragment declared** (never dotted), or a derived table `( SELECT|WITH … )`; no `,` follows a
  FROM or JOIN item before the next `SELECT`/`UNION`/`ORDER`/`LIMIT`; `NATURAL`, `LATERAL`, `ONLY`,
  `USING`, `MATERIALIZED` and a FROM function are not on the list. Without `RECURSIVE`, a CTE body may not
  name its own CTE or one declared after it (T-1087): the name would resolve to a relation of
  `public`, read with no `{rel.x}` scope. A declared name (CTE, derived-table
  alias) may not be a schema relation of any kind (`Schema.Tables()` lists tables, views, materialized
  views, sequences and foreign tables; `Column()` answers for tables only), `pg_*`, `public`, `information_schema`, a reserved word or an
  anchor/relation ID. A `.` follows `{t}`, `{rel.<id>}` or a declared alias, so `public.x`,
  `pg_catalog.x` and `information_schema.x` stay refused. A bare word is a column of a table the
  dataset uses (a `Rel`'s `Where` reads its table unqualified), or a name the fragment declares with
  `AS`/a CTE column list. `current_user`, `session_user`, `user`, `current_role`, `current_schema`,
  `current_catalog`, `current_timestamp`, `current_date`, `current_time`, `localtime`,
  `localtimestamp` and `system_user` are refused wherever they stand. A cast or a typed literal names
  only a listed type, even when the fragment declares an alias with a type's name.
- **Enum means the whole constraint** (`reportsql/schema.go`, T-1033). `CatalogSchema` classifies a
  text column as `KindEnum` (projectable through a `Rel` or `MaskAnchor`) only when one of its
  single-column CHECKs, as PostgreSQL prints it, is exactly `col = ANY (ARRAY[<literals>])` (the
  printed form of `col IN ('a','b')`, with the `varchar` cast variant). An `OR`/`AND` with another
  condition, an expression in the list, `NOT IN`, a pattern check or a one-element `IN` leaves the
  column `KindText`.

**Every alias over a directory table is a declared anchor, scoped by the compiler.** A
fragment reads directory data only through `{rel.<id>}`, and the compiler builds that relation:

| Declared as | `{rel.<id>}` expands to | Used for |
| --- | --- | --- |
| `FilterAnchor` | `(SELECT <Project> FROM <table> WHERE <scope(alias)>) AS "<id>"` | counts and lists of other objects: GRP-01 member counts, OU-01 subtree counts, a member's groups. Out-of-scope rows do not exist for the fragment |
| `MaskAnchor` | `(SELECT <Project minus Identity>, CASE WHEN <scope> THEN <identity col> END AS <identity col>…, <scope> AS in_scope FROM <table>) AS "<id>"` | inputs that must be read whatever the scope, whose identity must not show: the PSO that sets a user's policy (`policy_source`), the `Via` hop of an effective membership |
| joined `RowAnchor` | its quoted alias `"<id>"` (no subselect: the row is already in FROM, scope in WHERE) | reading a column of a joined endpoint object, `{rel.<id>}.col`. **It may not follow `FROM`**: there a bare name resolves as a relation on the search_path, so `FROM {rel.pg_class}` would read a catalog. The registry refuses it (T-1033), and refuses any anchor or `Rel` ID starting `pg_` or equal to `public` or `information_schema` (a schema name followed by `.table` would read it) |
| `RelEdge`, `RelInput` | `(SELECT <Project> FROM <table> WHERE <Rel.Where>) AS "<id>"` | links, closure edges, D4 policy values. No text columns (enforced), so no name can come from them |
| `Rollup` (not an anchor) | `LEFT JOIN (SELECT conn, <anc.g or parent> AS object_guid, count(*) FILTER (WHERE kind = ANY($n)) … GROUP BY …) AS "roll_<id>"`, read as `{roll.<id>.<count>}` (0 when the row has none) | OU-01 subtree and child counts (T-1181). One grouped pass over a `FilterAnchor` (unnest of `ancestry`, or `parent_guid`) replaces a correlated count per OU, which seq-scanned `directory_objects` per row (2.3-5 s -> 20-30 ms at 4,000 users). Joined only when a selected, filtered or sorted column reads a count; the anchor's scope applies, so counts hold in-scope rows only; kinds are bound arrays, never text. Fragments still cannot use `GROUP BY`, `unnest` or `LATERAL` |

`<scope(alias)>` is the full rendered scope of §4.3 over that alias, including the token layer
and the ancestry-complete requirement. So:
- `policy_source` shows the PSO's name only when the PSO is in scope, and "(policy outside your
  scope)" otherwise. The password state itself still uses the PSO's values: reading an in-scope
  user's expiry is the read being granted; the PSO's identity is not.
- A `Via` hop outside scope shows as "(group outside your scope)".
- A foreign security principal member (`group_members`) resolves by SID to the object of another
  connection (DM-17.I4) through a `MaskAnchor`: the name shows only when that object is in scope,
  otherwise the "External principal (unresolved)" label stays, and `member_unresolved` is true. The
  join key is `directory_objects.sid_key` (a uuid digest of the SID, migration 0072), because a
  relation may project no text. `groups.includes_members_outside_inventory` is also true when an FSP
  member's SID matches an out-of-scope object of another connection; neither says which.
- Counts over a `FilterAnchor` count in-scope objects only (post-trim, LF-39).
- A count of an edge `Rel` alone, with no anchor joined, would count out-of-scope objects, and a
  GUID output straight from a `Rel` would name one. Review rule for dataset fragments: counts join
  a `FilterAnchor`; a GUID or name in a cell comes from a `RowAnchor` or a `MaskAnchor` identity
  column. RP11 catches a breach per dataset.

**DN disclosure rule** (security-architect decision, T-0958 review; filed as T-1063). An
in-scope object's own `dn` cell may name the OUs and containers above the scope root. Those
parent RDNs are not an exception to the masking rules; they are part of the object's name.
- **Reason (AD semantics).** A DN is the object's name and its path from the naming context head.
  AD returns the same string, parent RDNs included, to any principal who can read the object, so
  the `dn` cell tells a reader with the grant nothing the directory would not.
- **Where it applies.** Only a column that renders the row's own `dn`, and only for the row's own
  object: `dn` on `inventory.users`, `.computers`, `.groups`, `.ous` and `.contacts`; `group_dn` and
  `member_dn` on `inventory.group_members` (each the own DN of an in-scope object the row is about);
  and `managed_by` on `inventory.groups`, but only once the manager resolves to a live, in-scope
  object **of the same connection** (a DN is unique within a forest, not across connections; the
  match is on connection and DN, and a later GUID link, T-1071, replaces the DN string).
- **Named exception: `in_other_groups`.** On `inventory.users` and `.computers` this boolean is
  true when the object has a `member` link to any group, in scope or not. It is one bit about the
  in-scope object's own `memberOf`, which AD returns to anyone who can read the object; counting only
  in-scope groups would mislead a help-desk runner on "users in no other group" clean-ups. It must
  never widen into a group name or a count. RP11 (`rpUsers`) pins the value: true when the only other
  group is out of scope.
- **Named exceptions: `nesting_cut` and `membership_listing`.** On `inventory.groups`, `nesting_cut` is true when the walk
  stopped at the depth cap below the group, and `membership_listing` is `unknown_input_missing` when the group is over the closure
  row budget (below). Each is one bit about the in-scope group's own listing ("the members shown for this group are incomplete"):
  it names no object and carries no count, and it cannot be scoped without turning a true "incomplete" into a misleading "complete".
  The group's member counts and `has_members` read Unknown (`UnknownWhen`) in that case, never a number. RP11 pins both
  (`rpGroups`, `rpOverBudget`). They must never widen into a name, a GUID or a size.
- **Where it does not.** No other column may carry an out-of-scope ancestor's name or GUID:
  not a second copy of the DN, not a parent-DN or OU-path column (T-1041 must mask it or scope
  it to the in-scope part), not another row's DN, and not a name or GUID of an out-of-scope
  object that is not an ancestor. An ancestor name outside the `dn` cell comes from a
  `MaskAnchor` identity column and shows as NULL or a "(… outside your scope)" label.
- **Test.** RP11 keeps real DNs whose parent OUs carry the sentinel (below). It allows that
  sentinel only inside the `dn` cell of the row's own object, and no sentinel at all anywhere
  else. A column that adds the parent name fails the test.

**Test RP11** (rows B3 and B6, listed by T-0873):
`Test_dataset_reveals_nothing_outside_scope`. For **every registered dataset** and every column:
1. Write an inventory through the inventory writer. One base object is in scope; every other
   object (members, groups, `Via` hops, PSOs, sibling and child OUs, contacts) is outside it and
   carries a sentinel name and GUID.
   An in-scope object keeps a real DN whose parent OUs are outside the scope and carry the
   sentinel (`CN=<name>,OU=SENTINEL-OU-child,OU=SENTINEL-OU-parent,DC=example,DC=test`).
2. Run the dataset's full column set under a `ReadScope` whose single grant includes the base
   objects and excludes everything else.
3. Fail when any cell holds a sentinel name or GUID (except the `dn` cell of the row's own
   object, which may hold the sentinel parent OUs and nothing else of the sentinel, see the DN
   disclosure rule above), or when any numeric aggregate column differs
   from the same aggregate computed with the out-of-scope objects deleted. Aggregate columns are
   those declared `Column.Count`.
4. **Grouped runs (T-2107).** For every `Groupable` column and every `Numeric` column (and each bucket for a
   time key), run the grouped query under the same `ReadScope`: a count, `count_distinct`, `min`, `max`, `sum`
   and `avg` measure over each, with that column as a key (and one 2-key run per dataset). Fail when any
   group key value or label holds a sentinel; when the set of groups, any group's `_group_size`, any measure,
   or `group_total` (N) differs from the oracle; or when the `(none)` group's count differs. The oracle (T-2130) is the
   ungrouped run of the same dataset under the same scope, grouped in Go: that run is already proven leak-free by items
   1-3, so a grouped run that equals it cannot have counted an out-of-scope object (a second world with those
   objects deleted adds nothing the ungrouped oracle does not). A key cell that holds the sentinel also fails. A drill-through of every shown group
   (including `(none)`, as `IS NULL`) must return exactly `_group_size` rows. Subtest name:
   `<dataset>/grouped`.

**The derived columns of `inventory.users` (row B3).** Each one is evaluated in the query. Each
state column has a companion `<column>_reason` enum, which the UI shows on hover:

| Column | Type | Values / rule |
| --- | --- | --- |
| `locked_out` | enum | `locked`, `not_locked`, `not_applicable` (trust accounts), `unknown_input_missing`. The rule is spec §6.4: `lockoutTime ≠ 0` and (duration = until-unlock, or `{now}` < `lockoutTime` + duration) |
| `lockout_ends_at` | time | absent when not locked or the lockout lasts until an admin unlocks |
| `password_state` | enum | `not_applicable`, `never_account_flag`, `not_applicable_smartcard`, `must_change`, `never_policy`, `expired`, `expires`, `unknown_input_missing`, in the order of the spec §6.4 table |
| `password_expires_at`, `days_to_password_expiry` | time, int | absent unless the state is `expires` or `expired` |
| `account_expired` | enum | `expired`, `not_expired`, `never`, `unknown_input_missing` (`accountExpires` 0 or max means `never`, DM-16 codec) |
| `policy_source` | text | "Domain policy", the PSO's name when the PSO is in scope, or "(policy outside your scope)" (PSO read through a `MaskAnchor`, §3.3) |
| `probable_service_account`, `probable_service_account_reason` | bool, enum | spec §6.7 (SPN, `DONT_EXPIRE_PASSWORD`, or the tenant name-pattern list; three independent legs, T-1476) |
| `logon_floor_days` (`inventory.users`) | int | `max(30, msDS-LogonTimeSyncInterval)` of the user's domain; 30 when the interval was not read (T-1485). A relative-time comparison names it as `floor_col` (`report.Cmp.FloorColumn`) and compiles to `GREATEST(<bound days>, COALESCE(<floor>, 0))`: the per-domain floor is a column reference, never text. Preset `HiddenGroup`s marked `listed` count rows for the header (floor raised, interval not read) and keep the rows in the result |
| `last_activity`, `activity_source` (`inventory.computers`) | time, enum | later of `lastLogonTimestamp` and `pwdLastSet`, with a fallback to `whenCreated` (spec §6.4 CMP-02) |

**Effective policy is resolved inside the query** from the D4 policy-input tables, which
`inventory` owns (row B3): the domain policy per NC, the PSOs and the PSO-applies-to links resolved
by precedence through a lateral join over `{rel.pso}` (a `MaskAnchor`) and `{rel.pso_applies}`
(a `RelEdge`). It is in the same snapshot as the user row. This meets
"resolved at run time from the synced policy objects" (spec §6.4, AC-14). Binding per-user policy
as arguments is not possible for PSOs. A PSO that cannot be resolved gives
`unknown_input_missing`, never a fallback to the domain policy.

**Unknown cells (FR-09; the API's `unknown` cell kind).** A derived value whose input is missing is
stored as the cell `["u"]` (§6.2), never as an inferred or absent value:
- A derived **state** column (`TypeEnum` whose `Enum` holds the reserved ID
  `unknown_input_missing`) is stored as `u` when its value is that ID. The enum value stays in
  `Enum`, so a filter `locked_out = unknown_input_missing` still works in SQL.
- A derived **non-enum** column that depends on a state names it in `Column.UnknownWhen`, and is
  stored as `u` when that state is `unknown_input_missing`. At 2a: `lockout_ends_at` →
  `locked_out`; `password_expires_at` and `days_to_password_expiry` → `password_state`. Absent
  still means "the rule gives no value" (not locked, or the state is not `expires` or `expired`).
- `NewRegistry` refuses an `UnknownWhen` that is not a `Derived` `TypeEnum` column of the same
  dataset holding `unknown_input_missing`, and an enum column that is not `Derived` but holds that ID.
- **The compiler never lets a filter infer.** When an `UnknownWhen` column is requested, it selects
  the state column as well. Every predicate on that column renders as
  `CASE WHEN <state> = 'unknown_input_missing' THEN NULL ELSE (<predicate>) END`, so an unknown row
  is selected by neither the predicate nor its negation (`OpNe`, `OpAbsent` included). RP8 covers the
  encoding and these filters.

**Test RP8** (row B3, listed by T-0873): `Test_derived_columns_match_reference`. It is a
table-driven test over the spec §6.4 rows. For every row, the column the compiled query returns
equals a pure-Go reference function `inventory.DeriveUserState(inputs, now)`. The Go function is a
**test oracle only**, and RP3 keeps it out of the run path.

**As built (T-0958, row B3): `inventory.users` and `inventory.computers`** (`internal/directory/inventory/datasets.go`,
`datasets_sql.go`; tests `datasets_test.go`, `datasets_ac_test.go`, `rp8_derived_test.go`, `rp11_inventory_test.go`).

- **Inputs.** `directory_objects` gains the D7 columns. A time input (`lockout_time`, `pwd_last_set`,
  `account_expires`, `last_logon_timestamp`) is NULL both for "absent or 0" and for "not read"; the smallint
  `inputs_read` bitmask (1 lockoutTime, 2 pwdLastSet, 4 accountExpires, 8 lastLogonTimestamp) tells them
  apart, so a row written before this change is Unknown, not "not locked". `Observation.checkInputs`
  refuses a time that is set without its bit. The D4 tables hold whole seconds: NULL is "not read", 0 is
  forever (the lockout "until an admin unlocks", max age "never"). `PolicyWriter` (policy.go) takes
  `*filetime.Interval` from the one codec and ignores an observation older than the stored one.
- **Policy resolution is in SQL**, per row (`resInner`, no recursion): direct `msDS-PSOAppliesTo` edges
  win over every group-linked PSO, whose groups are read from the materialised closure
  `inventory_group_members` (one indexed lookup by member; direct, primary-group and nested edges). If the
  closure is behind the links (a row in `inventory_group_closure_dirty`) or a PSO-linked group is
  `over_budget`, or any closure row of the connection is flagged `cut` (nesting beyond 128 levels hides members), and no direct PSO exists, the policy is unresolved with reason `group_closure_incomplete`; the lowest
  precedence wins, then the lowest GUID compared as the 16 raw wire bytes (not the text); only
  NORMAL_ACCOUNT users that are not krbtgt resolve a PSO. A candidate with no stored PSO row or no
  precedence, or a domain whose PSO set was never read (`psos_read_at` NULL) leaves the policy
  unresolved: the dependent states are `unknown_input_missing`, never the domain policy. This is not the
  lateral join over `{rel.pso}` sketched above: the PSO values come from `inventory_psos` through the
  `psoval` input Rel and only the PSO's name goes through the `pso` MaskAnchor (identity `rdn`).
- **PSO fast path and JIT (T-1181).** When no row of `inventory_pso_applies` exists in the user's
  connection (`hasPSOs`), a CASE per policy column takes the PSO-less resolution (`resFast`) and skips the
  recursive walk; a domain with PSOs still walks per user (about 1 ms/user, follow-up ticket). The larger
  cost was JIT: the compiled report query's many correlated subselects put its estimated cost far over
  `jit_above_cost`, and compiling took 1.5-6 s (PWD-01 6.2 s -> 30 ms, GRP-02 1.8 s -> 50 ms, GRP-01
  2 s -> 31 ms). `reportsql.Exec`, `Count` and `ExecAll` therefore `SET LOCAL jit = off` (per transaction,
  nothing to deploy). Always check `JIT:` in EXPLAIN ANALYZE before blaming a plan.
- **ad-expert corrections to spec §6.4** (T-0958 consult): the lockout test is inclusive
  (`now <= lockoutTime + duration`); the stored *lockout* duration 0 and MinInt64 both mean "until unlocked" (for a *max age* only MinInt64 means never; a raw 0 is Unknown, T-1549); expired is
  strictly `now > pwdLastSet + max age`; a negative `pwdLastSet` or `accountExpires` is Unknown; PSOs do not
  apply to computers or krbtgt.
- **Deviations to know.** (1) The test oracle is the test function `world8.derive`, not an exported
  `inventory.DeriveUserState`: a function in the package would be callable from the run path. (2) The
  reason companions are built for the state columns (`locked_out_reason`, `password_state_reason`,
  `account_expired_reason`, `activity_source_reason`); `probable_service_account_reason` was already there.
  Each is `none` when the state is known, else the cause: `uac_not_read`, `lockout_time_not_read`,
  `pwd_last_set_not_read`, `last_logon_not_read`, `activity_inputs_not_read`, `account_expires_not_read`,
  `domain_level_not_read` (functional level unread), `pso_set_not_read` (PSO set never read), `pso_not_read` (an applying PSO has no stored row),
  `pso_precedence_not_read`, `pso_interval_not_read`, `domain_policy_not_read` (domain row or interval
  missing), `account_inputs_not_read` (uac, SID or logon name missing: the policy cannot be chosen, so it
  fails closed). They are evaluated in the same query from the same CTE row as the state. (3) The codec refuses a stored max age of 0 (`UnverifiedValue`), so
  that value stays "not read" and shows Unknown. LAB-PW-11 (T-1549) confirmed Windows never stores 0 for a max age ("never" is `MinInt64`), so Unknown is right; the earlier note that the expert said 0 means never was wrong. (4) The
  global-security-group filter on group-linked PSOs is not applied (`groupType` is jsonb and a Rel cannot
  project it); the Windows lab decides. (5) `probable_service_account` is the SPN leg only; the
  DONT_EXPIRE plus tenant pattern list leg needs a text bind route. (6) `Datasets()` is not wired to
  `compose/server`: the table-owner map is empty (T-0997), so boot would refuse it.
- **Cost.** The CTE runs per row and per derived column that needs it, only in the branches that reach it.
  It is O(users x group depth) and unmeasured at 200,000 users. Row B6 built the materialised closure for the group datasets, but this CTE in the users policy resolution was **not** moved onto it (it still walks `links`); that is a follow-up.
- **Secret keys.** `inventory.SecretKey` is the writer's refusal predicate, passed as
  `reportsql.Options.SecretKey`; a column reading any `secretattr.Static()` name is refused at
  registration (`Test_secret_attribute_keys_are_refused`).
- **Tests.** RP8 `Test_derived_columns_match_reference` (one explicit case per spec §6.4 row, lockout,
  PSO tie-break by wire bytes, direct over group, nested and primary group, krbtgt, unread inputs, eight
  clocks, four domain-policy states, both PostgreSQL versions); RP11
  `Test_dataset_reveals_nothing_outside_scope/<dataset>` for both datasets; AC-14, AC-15, AC-49 in
  `datasets_ac_test.go`. `reportsql.Query.Statement()` exposes the compiled text for the AC-49 assertion.
  Samba AD cannot prove PSO group-membership semantics, GUID byte order on a real DC or
  `msDS-UserPasswordExpiryTimeComputed` as an oracle: a Windows-lab ticket is filed.

**As built (T-0961, row B6): `inventory.groups`, `.group_members`, `.ous`, `.contacts`** (`internal/directory/inventory/closure.go`,
`datasets_groups.go`, migration 0068; tests `closure_test.go`, `datasets_groups_test.go`, `rp11_inventory_test.go`).

- **Fragment allowlist (T-1033).** A report fragment may not call `unnest`, `string_agg`, `get_byte` or `generate_series`. `Via` is built
  by a recursive CTE that walks `parent_guid` up through the group's own rows (the `clo` relation) and names each hop through the `via` `MaskAnchor`; `member_sid` reads the generated column
  `directory_objects.sid_text` (`directory_sid_text(sid)`, migration 0068; stored, so adding it rewrites the table once).
- **Closure table.** `inventory_group_members (tenant_id, connection_id, group_guid, member_guid, edge_kind, depth, parent_guid uuid)`,
  one row per (group, effective member). `edge_kind` is `direct`, `primary_group`, `nested`, `cycle` or `over_budget` (plus the flag `cut`); `parent_guid` is the
  group that holds the member on the shortest path (lowest GUID as tie-break; NULL at depth 1), one hop, never the whole path (T-1176, migration 0110): the path is rebuilt at read time by walking `parent_guid` through the same group's rows, so a 127-deep chain costs what a flat fan of the same rows costs. A cycle is a
  row with `group_guid = member_guid`, `edge_kind = 'cycle'` and `parent_guid` = the last group of the loop. `inventory_group_closure_dirty` holds the
  groups whose own edges or state changed. It is derived data: the runtime role keeps DELETE (the links table does not).
- **Refresh seam.** `Writer.RefreshClosure` runs at the end of `Populate`, in the same transaction and under the connection
  advisory lock. It recomputes the dirty groups and every live group above them by a Go breadth-first walk, replaces their
  rows with one `INSERT … SELECT`, and clears the set. The dirty marks are written by the statements that change an edge
  (`setEdge`, `removeEdge`, `removeUnseen`, `removeOtherPrimaryGroups`) and by each group observation. Depth is capped at 128:
  the walk stops there, the nested row of a group at the cap that still has members is flagged `cut`, and the refresh
  succeeds. `inventory.group_members.finding` then reads "Nesting deeper than 128 levels: members of X and below are not
  listed" and `inventory.groups.nesting_cut` is true. Failing the refresh instead (the first design) let anyone who can
  create a 129-deep chain of groups roll back every sync cycle of the connection. The primary-group edge is a closure row of depth 1, so a group whose only members are
  primary-group users is not empty. Entra groups produce no closure (the walk needs state `live` AD groups).
- **Closure row budget (security review of T-0961).** Depth is not the only way to freeze a sync: breadth does it too. Whoever can
  write the `member` attribute of K groups (a group delegate, a managedBy owner with "can update membership", anyone who can create a
  group) adds one big group to each, and the closure grows to K x N rows; every later change to the big group rewrites all of them
  inside the sync transaction (measured by the reviewer: 50 one-value writes, N = 6,000, 306,050 rows, 13-15 s per batch; with
  BUILTIN\Users containing Domain Users it also happens without an attacker). The refresh therefore has a declared budget
  (`closure.go`): **250,000 rows per group and 500,000 per connection** (a 200,000-user Domain Users, and BUILTIN\Users which contains it,
  fit). Before writing anything, `splitByBudget` estimates each live group as an upper bound of its rows: its own member and
  primary-group links plus the bound of each group it holds, computed **once per group over the strongly connected components** of
  the nesting graph (iterative Tarjan; a cycle is one component, counted once; saturating arithmetic). **The decision's work is
  O(groups + nesting edges)**: no group's reach set is built to estimate (third security review: building each reach set cost
  K x W, 18.6 s and 9.3 GB per refresh from about 16,000 attacker writes), and only a group that is admitted and rewritten is
  walked, bounded by its estimate. A nested group reachable by several paths (a diamond) is counted once per path, so the bound can
  exceed the exact row count: that can only turn a group Unknown, never give it a wrong count. **Which groups are expanded is a function of the
  current links alone** (second security review: an outcome that depended on what earlier refreshes held let someone fill the budget
  first and then blank Domain Admins' membership at the moment they joined it). Every refresh decides over *all* live groups of the
  connection: well-known privileged groups first (domain RIDs 512 Domain Admins, 516 Domain Controllers, 518 Schema Admins, 519 Enterprise Admins, 521 Read-only Domain
  Controllers, 526 Key Admins, 527 Enterprise Key Admins (the last two write msDS-KeyCredentialLink); BUILTIN 544, 548-551; an
  attacker cannot create a group with such a SID. RIDs 520 Group Policy Creator Owners and BUILTIN 552 Replicator stay out on purpose), then smallest estimate, then lowest GUID, so a container never displaces the group it contains and arrival
  order never matters. A group whose estimate exceeds the per-group limit, or what is left of the connection budget at its turn, gets
  one `over_budget` marker row (`group_guid = member_guid`) and no member rows. A group already expanded is **evicted** to a marker
  when the decision no longer admits it (a smaller or privileged group pre-empts it); a group that was left out is expanded when it
  now fits; groups the decision leaves as they were keep their rows. Its counts, `has_members` and `nesting_cut` read Unknown,
  `membership_listing` is `unknown_input_missing`, and `inventory.group_members` shows one row "Membership too large to list: the
  members of X are not expanded" (it names only the group itself). The refresh succeeds. **Bounds:** a refresh deletes and inserts at most 500,000 rows plus one marker per
  group, whatever fan-out the directory has (the stored rows always total at most the connection budget). **Measured** (PG16 and PG18, in-process, one-member change to the big group): at a
  scaled-down budget (600-member group, 10 containers, 2,500 rows) 1.0-1.3 s per batch; **at the declared budget** (30,000-user
  group, 15 admitted containers, 480,025 rows, 10 groups left unexpanded) a user added through the primary group, which makes the
  refresh rewrite every row: **14-16 s per batch** (PG16 and PG18), with every statement far under the store's 30 s timeout because
  an INSERT carries at most about 25,000 estimated rows (`closureChunkRows`; the first version put whole roots in one statement and
  timed out on PG16 at this size). Re-reading a 30,000-member group's links in the same batch adds 20-25 s. Building the 25
  containers took 12-38 s once. **Residual risk:** (1) the decision reads every live group, its
  nesting edges and its own link count on every refresh with a dirty group: that work is linear in the groups and nesting links, not
  in the budget (measured: a hub of 4,000 groups held by 4,000 groups, 8,001 groups and 12,000 edges, decides in about 10 ms and
  2 MB; the same graph was 18.6 s and 9.3 GB with per-group reach sets), filed with the threat model row (T-1142); (1a) path amplification (T-1176) is closed: the rows were budgeted by count but each stored its full Via path (254k Via elements flat, 16.6M deep at the same ~260k rows: 59 MB against 312 MB, about 1 GB worst case rewritten on every refresh); a row now stores one hop, so the row budget is again the byte budget (`Test_group_closure_deep_chain_costs_what_a_flat_fan_costs`: deep within 2x of flat, nothing Unknown); (1b) diamonds over-count
  as above, so a legitimately diamond-shaped big group can read Unknown while its exact count would have fitted; (2) an attacker can still
  push an ordinary *legitimate* big group out of the budget by creating enough smaller groups to fill it (500,000 rows of them);
  privileged groups cannot be pushed out, and a group out of the budget shows Unknown, never a wrong number; (3) over-budget groups
  show Unknown until the budget has room, and there is no setting to raise it per tenant yet. `nesting_cut` and `membership_listing`
  are named one-bit exceptions (see above). Tests: `Test_group_closure_fanout_is_bounded`, `Test_group_closure_no_displacement` (the displacement probe as a regression, with the
  stored decision compared to a from-scratch one after every refresh), `Test_splitByBudget`, `Test_splitByBudget_privileged_and_small_first`, `Test_splitByBudget_work_is_linear_in_the_graph` (4,000 + 4,000 hub fan under 1 s and 64 MB), `Test_estimates_are_an_upper_bound_of_the_reach_set`, `Test_splitByBudget_diamond_turns_a_group_unknown`, `Test_group_closure_hub_fan_is_bounded` (database level, from-scratch invariant, Domain Admins listed), `Test_live_groups_privileged_classification`, `Test_closure_budget_is_the_declared_one`, `Test_group_closure_deep_chain_costs_what_a_flat_fan_costs`,
  RP11 `rpOverBudget`.
- **Datasets.** `inventory.groups` counts `direct_members` (depth 1: member values and primary group), `effective_members`
  (every non-cycle closure row), `primary_group_members`; `has_members` is the Groups Without Members test; `managed_by` shows the
  manager DN only when it resolves to a live, in-scope object of the same connection (`FilterAnchor mgr`, matched on connection and DN), else "(manager outside your scope)".
  `inventory.group_members` is keyed `group|member` with the `grp` and `mbr` row anchors, the `via` hop as `MaskAnchor`
  ("(group outside your scope)"), `finding` ("Circular nesting: A → B → A") for cycle rows, and "External principal (unresolved)"
  for an FSP member. `inventory.ous` counts the subtree per kind over the `sub` `FilterAnchor` (in-scope objects only).
  `inventory.contacts` is a plain dataset. `inventory.users` and `.computers` gained `primary_group` and `in_other_groups`.
  **Added for library batch 2 (T-0962, B7).** `inventory.principals` is users and computers in one dataset (GRP-04 is one report with a Users and a
  Computers preset, and a preset cannot switch dataset); it carries the primary group and the in-another-group test. New columns: `name` (the RDN value) on
  users, computers, groups, OUs and contacts; users `pwd_set_recorded` and `days_since_password_set`; computers `computer_type` (gMSA by class, RODC by
  0x4000000, DC by 0x2000, then an OS name containing "server"; no OS and no flag is Unknown, never "workstation"), `delegation`, `days_since_activity`;
  OUs `subtree_other`; `group_members` `member_domain`, `group_type`, `group_scope`.
  Every count joins a `FilterAnchor`, so it counts in-scope objects only (RP11).
- **DN disclosure rule applied to `group_members`.** A row is about two in-scope objects (both anchors are row anchors), so
  `group_dn` and `member_dn` each render one own-object DN. The RP11 world allows exactly that (`leaksWhere`) and proves a
  swapped or foreign DN is caught.
- **Deviations to know.** (1) `includes_members_outside_inventory` is true when a member edge's target has no
  `directory_objects` row at all; a member in a covered domain that is out of the runner's scope is counted nowhere and not
  flagged. (2) FSP resolution to a connection in the inventory (DM-17.I4) is not done: the FSP row shows the unresolved label.
  (3) `groupType` and `managedBy` come from `attributes`; a sync that does not write them leaves `group_type` Unknown and
  `has_manager` false. (4) The B3 policy-resolution CTE still walks `links` (see its cost note). (5) `Datasets()` is still not
  wired to `compose/server` (T-0997).
- **Cost, measured** (7,501 objects; groups of 1,501 and 6,000 direct members; PostgreSQL 16 and 18, in-process): populate of both
  groups including edges and closure refresh 6-7 s; `inventory.groups` with `direct_members` and `effective_members` 60-95 ms;
  first page of `group_members` for the 6,000-member group 55-70 ms. **These need table statistics.** Measured on tables
  that had never been analysed (a fresh bulk load, before autovacuum) the same populate took 40-45 s and the two counts
  8-14 s: the planner assumed empty tables and chose a nested loop that probed every object per closure row. The scale test
  runs `ANALYZE` as the table owner to stand in for autovacuum; the runtime role cannot. After a first sync of a large
  domain, reads are slow until autovacuum has analysed `inventory_group_members` and `directory_objects`. A 200,000-object
  initial sync is not measured.
- **Tests.** `Test_group_closure*` (closure rows, self loop, depth cap), `Test_group_members_nested_cycle_fsp` (AC-20 against a
  Go-model oracle), `Test_primary_group_user_and_group_without_member_values` (AC-19), `Test_group_member_counts_at_scale` (AC-21),
  `Test_ou_subtree_counts_in_scope_only` (AC-5), RP11 subtests for all six inventory datasets. All run on PostgreSQL only.
  The `tokenGroups` oracle, real LDAP ground truth and Windows behaviour (FSP, primary group via `tokenGroups`) need the lab:
  a lab ticket is filed.

### 3.3a Second-slice fragments (T-1124, spec reports-2-second-slice)

**Result: every report of the second slice is expressible in the AST of §3.2. No node, operator, value
constructor or `Query` field is added.** What the slice needs is built from three things that already
exist: derived columns whose fragments aggregate over a compiler-scoped anchor (`COUNT`, `MIN`, `MAX`
are on the allowlist, and a correlated `SELECT … FROM {rel.x} WHERE …` is the GRP-01 and OU-01
pattern), `Preset.Where` over a derived column, and `Preset.Hidden`. "No aggregate node" holds
because the aggregates live inside constant fragments, never in the AST. Three small, named changes
to the **fragment** layer (not the AST) are needed and are the only ones. **F-1, F-2 and F-3 are built (T-1882):** args are declared on `Dataset.Args` (name = the definition's `ParamSpec` name, same kind), carried in `reportsql.Inputs.Args`, `HourMask` is `report.HourMask` (bit 0 = the high bit of byte 0, the PG bit-string order), and RP12 to RP16 are in `second_slice_pg_test.go` and `fragments2_test.go`. Preset IDs cannot contain a hyphen, so the duplicate presets are `dup_mail` and so on, not `dup-<attr>`. A correlated fragment over a scoped `Rel` wraps the scope in `COALESCE`, so an index on the compared column must lead with the norm column, not `connection_id` (follow-up for the inventory index ticket).


| # | Change | Where | Why |
| --- | --- | --- | --- |
| F-1 | New slot `{arg.<id>}`: a value the run resolved from a declared `ParamSpec`, rendered as a bound `$n` with its declared type. Never text in SQL; `NewRegistry` refuses an `{arg.x}` the dataset's definitions do not declare, a slot inside a string literal, and an arg of a kind not in `Days`, `HourMask` | `fragcheck.go`, `reportsql` | logon-hours window and the change period are run inputs that a constant fragment cannot hold otherwise |
| F-2 | Allowlist additions, each with a test in `fragcheck_test.go`: cast type `bit` (`bit(168)` only), operators `&`, `&&`, `<@` and `@>`, the cast type `text[]`/`smallint[]`. Still refused: `unnest`, `generate_series`, `string_agg`, `get_byte` (T-1033) | `fragcheck.go` | bit and array tests without a set-returning function |
| F-3 | `ParamSpec.Kind` gains `HourMask` (§3.5) | `report`, `Resolve` | the weekly hour set is built in Go from zone, days and hours, validated, then bound |

Each is in review under §3.3's own rule ("a dataset that needs another function amends the lists in
`fragcheck.go` with a test"). RP12 and RP13 (below) cover them.

**(a) Scope-only duplicate counts: USR-11 (Users With Duplicate Attributes) and CMP-04.**

- The dataset declares one `FilterAnchor` `peers` over `directory_objects` with the **same kind
  predicate as the base** and a `Project` of the normalised duplicate columns. The compiler renders
  `scope(peers)` (§4.3), so an out-of-scope twin does not exist for the fragment. The count is
  therefore "duplicates the runner may read", which is what spec §5.5 and LF-39 require; the header
  says "Duplicates are counted within your scope".
- **The attribute is chosen by preset, not by a parameter.** The closed list is the list of the spec
  (users: mail, employeeID, department, title, company, telephoneNumber, mobile, description,
  displayName; computers: dNSHostName, servicePrincipalName). Each has one derived column
  `dup_<attr>` (an int) and one preset `dup-<attr>` whose `Where` is `dup_<attr> OpGe 2` and whose
  `Columns` show the value and the count. Presets[0] is `dup-mail` (spec default). The picker the
  admin sees is the preset list; the attribute name is never typed and never reaches SQL. The library
  JSON is generated from the closed list once and committed (FR-03).
- **Fragment shape** (one constant per attribute, in the dataset owner's package; the slot syntax is
  the one GRP-01 already uses):
  `CASE WHEN {t}.<attr>_norm IS NULL THEN NULL ELSE (SELECT COUNT(*) FROM {rel.peers} WHERE {rel.peers}.<attr>_norm = {t}.<attr>_norm) END`.
  The count includes the row itself, so a unique value is 1, which is why the preset says `>= 2`.
  An absent or empty value is NULL (never a duplicate of every other absent value).
- **Normalisation is stored, not computed in the fragment:** `<attr>_norm` is a stored generated column
  on `directory_objects` (`lower(btrim(attributes ->> 'mail'))`, the migration-0068 `sid_text`
  precedent), indexed `(tenant_id, connection_id, <attr>_norm)` where not null. T-1111 (D11) adds
  them. A generated column follows the source attribute, so erasure under X11 clears it with no extra
  step. `Project` is a column list, so a JSON key cannot be used directly.
- **SPN (CMP-04 second preset).** `servicePrincipalName_norm` is a `text[]` generated column and the
  fragment tests overlap: `… WHERE {rel.peers}.spn_norm && {t}.spn_norm AND {rel.peers}.object_guid <> {t}.object_guid`
  (needs F-2). The count is "other in-scope computers sharing at least one SPN". The column the spec
  calls "the chosen value" is shown as the computer's own SPN list; **which** SPN collides cannot be
  produced without `unnest`, which T-1033 bans. This is a stated parity gap for the product-manager
  (ticket filed). Option rejected: a per-SPN edge dataset (one row per computer and SPN), which gives the
  value but costs a new table with scope columns; revisit if ADMP shows it matters.
- **Cost.** A correlated count is O(n) per row against an indexed column; RP12 measures the 200,000-user
  case and fails above the calibrated bound (5 s for the first page, row B13). **Calibrated (T-0972):** the first 50 rows and the count of a 100,000-object run return in 0.09 s on PG16 and PG18; the 5 s bound stays (it is a ceiling for the synthetic harness dataset, not a prediction for the correlated count, which RP12 still has to measure on the lab).

**(b) Direct-report count and manager filter: USR-12.**

- `direct_report_count` (int, `Count: true`) on `inventory.users`: the GRP-01 pattern.
  `(SELECT COUNT(*) FROM {rel.mgr_edge} JOIN {rel.reporter} ON {rel.reporter}.object_guid = {rel.mgr_edge}.source_guid WHERE {rel.mgr_edge}.target_guid = {t}.object_guid)`,
  where `mgr_edge` is a `RelEdge` over `links` with kind `manager` and `reporter` a `FilterAnchor` over
  users. It counts in-scope reporters only. `UnknownWhen` names `manager_state`
  (`known`, `unknown_input_missing`), which is Unknown until T-1041 has synced `manager` for the
  connection (an inputs_read bit), so "All Managers" never shows an empty list that means "not read".
- **`manager` is a link edge keyed by GUID, not a DN string on the row** (domain keys: never a DN).
  `directReports` is not synced; the back-link is derived from the forward edge.
- `manager_guid` (GUID, filterable `OpEq`/`OpIn`) is the `Requires` column of "Manager Based Users"
  (like GRP-02). It is derived through `mgr_edge` joined to a `FilterAnchor` `mgr` and returns
  `{rel.mgr}.object_guid`, so a manager outside scope yields NULL and can never be matched or named;
  `Resolve` already refuses a chosen subject that is out of scope.
- Presets: "All Managers" is `Where direct_report_count OpGe 1`. RP11 covers both columns (a reporter
  or manager outside scope changes neither the count nor any cell).

**(c) Logon hours in a zone: USR-07 "Logon Hour Based Report".**

- Storage (T-1111): `logon_hours bit(168) NULL`, bit 0 = Sunday 00:00 UTC, one bit per hour, with a
  `logon_hours_state` enum (`unrestricted` = attribute absent, `restricted`, `unknown_input_missing`
  = not read) from an `inputs_read` bit. Bit order inside the 21 bytes is the codec's and is pinned by a
  Windows-lab case (`[UNVERIFIED]` until then, [attribute](https://learn.microsoft.com/en-us/windows/win32/adschema/a-logonhours)).
- Input: `RunParams.logon_window = {zone (IANA id, from the embedded tz list), days (subset of 7), start_hour, end_hour}`.
  `Resolve` calls the pure function `report.HourMask(zone, days, start, end, now) (Mask168, ValidationError)`:
  it converts each local hour of the window, **for the week containing `now`**, to a UTC hour index, and
  handles a window that wraps midnight. A zone whose offset at that time is not a whole hour is refused
  (`zone_not_hour_aligned`) because one local hour then overlaps two stored hours; the picker disables
  such zones with the reason. The chosen zone, its offset at the run time and the week are written into the
  header; the mask, not the zone, is what the query binds (so the run hash and reuse are exact).
- Derived columns (constants; `{arg.hours}` is the bound mask, F-1/F-3):
  - `permitted_all_in_window` (bool): `CASE WHEN {t}.logon_hours_state = 'unknown_input_missing' THEN NULL WHEN {t}.logon_hours IS NULL THEN true ELSE ({t}.logon_hours & {arg.hours}) = {arg.hours} END`
  - `permitted_any_in_window` (bool): the same with `<> CAST(0 AS bit(168))` for the restricted branch.
  - `logon_hours` (168 bits, an `Attr` column) feeds the "Permitted hours" summary; the console composes "Mon–Fri 08:00–18:00" in the viewer's zone from the typed bits, so no text is built in SQL.
  Both bools have `UnknownWhen: logon_hours_state`.
- Presets: "Permitted" is `permitted_all_in_window OpEq true`; "Restricted" is `permitted_all_in_window OpEq false`
  (a user with any denied hour in the window). Default (no parameters, spec §5.1): `logon_hours_state OpEq restricted`.
  "Any" versus "all" hours is `[UNVERIFIED]` in ME; ship "all" and expose `permitted_any_in_window` for the later toggle.
- RP13 compares the mask and both columns with an independent Go reference over UTC, a DST zone,
  a southern-hemisphere zone and a midnight wrap, and pins `zone_not_hour_aligned` for Asia/Kolkata.
- `security-sensitive` (spec §5.4): trimming is the 2a scope unchanged; no new disclosure beyond the
  object's own attribute.

**(d) Noise-filtered change aggregation: USR-06, GRP-05, CMP-03, CTC-02, OU-02 over `inventory.object_changes` (D10).**

- **Grain: one row per object**, not per change. Base is `directory_objects` with the fixed predicate
  `kind IN (…) AND state IN ('live','deleted','purged')`; this dataset and the Deleted presets are the
  only place lifecycle states `deleted` and `purged` are listed (spec A1; the 2a rule stands everywhere
  else; RP11 lists the dataset set and fails if another dataset's predicate admits those states). `t` is the
  `RowAnchor`; a deleted object's scope is its stored last-known ancestry (spec §4.1.8, fail closed).
- The history table `inventory_object_changes` (T-1109) carries the six scope columns as of the change
  (ancestry as at that change, last-known ancestry after deletion) so it can be a `FilterAnchor`
  `chg`. A change is visible to a runner only when **its own recorded ancestry** is in scope; an object
  that was moved into scope shows only changes recorded in scope. That is fail-closed and the header says
  "history is shown for the places you can read" (decision logged in §14).
- Row fields projected: `object_guid`, `class` (enum: `created`, `edited`, `moved`, `renamed`,
  `membership`, `credential`, `permissions`, `deleted`), `attr_ids smallint[]`, `attr_names text[]`,
  `origin_at`, `observed_at`, `origin_known bool`, `members_added int`, `members_removed int`.
  `attr_names` may be text because it is a `FilterAnchor` column (scoped), and it names attributes,
  never objects or values (spec rule 3).
- **The noise set is data, versioned with the definition.** `RelInput` `noise_v1` over
  `inventory_change_noise (attr_id smallint, set_version smallint)` with fixed `Where set_version = 1`.
  A new set is a new `Rel` `noise_v2` and new columns suffixed `_v2`; the old definition and its
  columns stay (FR-03, X7). A change is noise iff **every** attribute it touched is in the set:
  `{rel.chg}.class = 'edited' AND {rel.chg}.attr_ids <@ ARRAY(SELECT attr_id FROM {rel.noise_v1})` (F-2).
- Derived columns (all constants; `{arg.days}` is the period, F-1; `P` = `{now} - ({arg.days} * CAST('1 day' AS interval))`):
  `last_change_at_v1` = `MAX(COALESCE(origin_at, observed_at))` over visible non-noise `edited`/`created`/`moved`/`renamed`/`membership`
  changes since `P`, `last_change_basis` (enum `origin` or `observed`, from `origin_known` of that same
  row via the `ORDER BY … LIMIT 1` form), `attrs_changed` (the names of the latest such change, `text[]`),
  `edit_changes_in_period`, `noise_changes_in_period`, `credential_changes_in_period`,
  `permission_changes_in_period` (ints, `Count: true`), `members_added`, `members_removed` (ints, from
  `chg` rows of class `membership`). `deleted_observed_at` is `MIN(observed_at)` of the `deleted` row.
- **Kind switches are `Preset.Where` and `Hidden`, not new machinery.** Modified preset: `Where
  edit_changes_in_period OpGe 1`. Hidden groups, each `Locked: false` and counted in the header:
  `noise` (`edit_changes_in_period = 0 AND noise_changes_in_period >= 1`), `credential`
  (`credential_changes_in_period >= 1 AND edit_changes_in_period = 0`), `permissions` likewise. "Show"
  starts a new run with the group's ID (existing §14 item 5). **Spec consequence, ticket filed:** a
  `HiddenGroup` counts rows, so the header reads "n objects with only automatic updates hidden", not
  "3,412 automatic updates" (a change count). The product-manager picks the wording.
- The Deleted presets filter `state OpIn (deleted, purged)` and show `deleted_observed_at` as "on or
  before" (spec §4.1.7). Mode 7b (tombstone read) adds columns, not nodes, if T-1125 permits it.
- Unknown: `history_start_at` per connection is a `FilterAnchor`-free `RelInput` value; rows before it
  show the `when_changed` fallback with Basis "whenChanged read from <DC>" (spec §4.1.5) through a
  separate derived `fallback_changed_at`, so the two bases are never mixed in a cell.
- RP11 world gains an out-of-scope object with changes, a moved object and a deleted object whose last-known OU
  is out of scope; RP14 pins the grain, the noise rule (every attribute) and the version isolation.

**(d2) Published printers: SYS-02 over `inventory.printers` (D13, T-1719).**

- A dataset over `directory_objects`, not a new table: kind `printqueue` (migration 0082 widens the two kind
  CHECKs and sends incremental cursors to a resync, so rows stored as `other` are reclassified by one full
  read), `state = 'live'`, `t` the `RowAnchor`. A printQueue is a child of its server's computer object, so its
  stored ancestry runs through the server and the server's OUs: scope is the server's ancestry, and a printer
  whose server is not in the inventory has incomplete ancestry and grants nothing (2a §8.1).
- The attributes are read for printQueue objects only (a computer's own `location` never enters the bag) and live
  in the JSONB bag; `description` was already on the closed list. "OU path of the server" is the `dn` column
  (`ou_path_is_dn`): a second column derived from the DN would name parent OUs outside the dn cell, which RP11 refuses.
- Published is not installed: the row is the directory's record, `observed_at` is the as-of, and an empty
  directory is zero rows with the sync's freshness label.

**(d2) Grouping-logic reports: USR-12, USR-13, GRP-06, CMP-04 (T-1113).** Four library definitions, no new handler:

- `inventory.users` gains the Count columns `group_count` (explicit groups, primary group left out),
  `group_count_with_primary` and `group_count_effective` (closure: nested groups and the primary group; empty while
  the connection's closure is dirty, cut or over budget). They read the `mgrp` `FilterAnchor` (in-scope live groups),
  so an out-of-scope group is never counted (RP11). `only_primary_group` is a bit about the user's own edges: the one
  group it is linked to is its primary group, in or out of scope; GRP-06 reads it with `primary_group_id = 513`.
- `inventory.computers` gains `dns_host_name_count` (computers in scope with the same DNS host name, case-insensitive,
  the row itself included) over the `twin` `FilterAnchor`, served by `directory_objects_by_dns_key` (0116).
- The SPN choice of CMP-04 is not shipped: the sync stores only whether an SPN exists (T-2474). The `Member of` list
  of USR-13 is not shipped (T-2475). Manager Based Users is the one preset with `requires` (`manager_guid`, user).

**(e) Policy rows: SYS-01 over `inventory.policies` (D12).**

- **Grain: one row per policy**: the domain policy of each NC, each `msDS-PasswordSettings`, and, when
  PSOs could not be read, one row of `kind = pso_unreadable` with a `reason` enum
  (`permission_denied`, `container_absent`, `not_read`). That row is a real stored fact; the console
  renders it as the banner of spec §7.1.3 and the report never shows "no fine-grained policies" for an
  unreadable container. No synthetic row exists for a readable, empty container.
- Base table `inventory_policy_rows` (T-1114, D12; written by the policy sync, one row per policy with
  numeric columns only: min length, history, max age, min age, properties, lockout threshold, duration,
  window, precedence, `nc_guid`, `policy_guid`). Name is projected through the `dom` row anchor.
- **Scope decision (security-architect to confirm in the T-1114 review).** A policy row exists for a
  runner only when the **domain head object of its NC is in scope** (`RowJoin` `dom` ON
  `dom.object_guid = t.nc_head_guid`, a `RowAnchor`). An OU-scoped administrator therefore sees no
  policy rows, because a domain-wide setting is not owned by an OU. The "Applies to" targets are a
  `FilterAnchor` over users and groups through the `RelEdge` `pso_applies`: count and list name in-scope
  targets only, and the column is labelled "in your scope".
- Deltas (spec E-S2): derived enums `min_length_vs_domain`, `history_vs_domain`, `max_age_vs_domain`,
  `min_age_vs_domain`, `complexity_vs_domain`, `reversible_vs_domain`, `threshold_vs_domain`,
  `duration_vs_domain`, `window_vs_domain`, each `stricter`, `same`, `weaker` or `unknown_input_missing`,
  from a `RelInput` `domrow` (the domain row of the same NC) that supplies the comparison value, with the
  direction of "stricter" per field written once in the fragment (ad-expert confirms the direction
  table). A value that was not read, or a `0` that means "never" (max age) or "until unlocked"
  (duration) is handled through the 2a codec states, never as a number.
- **API surface (T-1718, `api/openapi/modules/reports.yaml`, additive within `/api/v1`).** Columns `policy_name`,
  `policy_kind` (`domain`|`pso`), `precedence`, `applies_to_count`, `applies_to_first`, `min_length`, `history_length`,
  `max_age`, `min_age`, `complexity`, `reversible_encryption`, `lockout_threshold`, `lockout_duration`,
  `lockout_window` are in `ReportColumnId`; numbers are `integer` cells and `ReportColumnInfo.unit` (`count`|`seconds`)
  says what they count, so the console computes deltas from typed cells and the server sends no delta text (the
  `*_vs_domain` enums above stay a dataset option for exports, not a contract member). The 2a codec's no-limit values
  (max age 0, threshold 0, duration "until unlocked") arrive as a `never` cell and are the loosest value of their
  column. The stored `pso_unreadable` fact and the container reads surface as `ReportRun.policyReads`: one entry
  per domain in scope, `kind` = `readable` (psoCount, readAt) | `none_exist` (a real zero, readAt) | `unreadable`
  (containerName, reason, optional readAt), each with `domainPolicyRowKey` (its baseline row); `complete` is false
  and `domainsReadable < domainsInScope` for partial coverage. `GET /reports/runs/{runId}/policies/{policyId}/targets`
  pages one policy row's direct targets (`basis: direct_targets`, `count` in scope, name order) behind the
  `listReportRunRows` run-read gate. Until T-1114 lands the dataset it answers 501 (`pending.go`).
- **Change-history row detail (T-1717, additive within `/api/v1`).** `GET /reports/runs/{runId}/rows/{rowKey}/detail`
  (`getReportRunRowDetail`, `reports.run`, the `listReportRunRows` run-read gate) answers `ReportRowDetail`, one of
  `edited` (attributes: name, originating time, version; `valuesRecorded` false), `membership` (added/removed counts,
  out-of-scope counts, one page of in-scope names per `side`), `credential`, `permissions` (`descriptorRead` false) and
  `removed` (Deleted presets: `deletedAt` on or before, `state` `removed_restore_unknown`, `restorableUntil` always
  typed unknown with its reason). Every kind carries `when`, `object` (logon name, domain, OU path, DN as attributes)
  and `actor` (`notRecorded`, or `activediq` with principal and `operationId`). Unknowns are typed cells, never
  empty or zero. The read behind it is implemented (T-2551; data: T-2591, §3.3b): `run.Service.RowDetail`, gated like `listReportRunRows` (`OpRowDetail`); an unknown row or a non-change-history run answers 404 `row_not_found`.
  Detail is frozen with the run in `report_run_rows.detail`; in-scope membership names in `report_run_row_members` (migration 0119, purged with the run). The names are a stored snapshot (a deviation from "never cell text": inventory has no personal-value producer for directory names; same treatment as names in cells). `gapMinutes` is always typed unknown (no previous-observation source); change kind `unknown` renders as `edited`.
- A PSO row's own name is its own identity (row anchor `dom` makes the row visible); a PSO is **not** a
  `MaskAnchor` identity here because the row is the PSO. The `policy_source` masking of `inventory.users`
  (§3.3) is unchanged.

**Fitness for these fragments** (added to §9; job `fitness-reports`, owner reporting-engineer in the
build ticket, `devops-engineer` wires it):

| ID | Kind | Fails when | Enforces |
| --- | --- | --- | --- |
| RP12 | test | `Test_scope_only_duplicates`: for every duplicate column an out-of-scope twin is neither counted nor shown (RP11 world), a unique value is 1, an absent value is NULL, case differences collapse, and the 200,000-row timing bound holds | §3.3a (a); LF-39 |
| RP13 | test | `Test_hour_mask_and_logon_columns`: `HourMask` equals the independent reference for UTC, a DST zone, a southern zone, a midnight wrap and refuses a half-hour zone; the compiled `permitted_*` columns equal the reference over random `logon_hours`; `unknown_input_missing` yields `u`, never true or false | §3.3a (c); FR-09 |
| RP14 | test | `Test_object_changes_grain_noise_and_versions`: one row per object; a change touching one non-noise attribute is an edit; adding `noise_v2` leaves every `_v1` column unchanged; deleted and purged objects appear in this dataset only; a change recorded out of scope is not counted | §3.3a (d) |
| RP15 | test | `Test_policy_rows_scope_and_unreadable`: OU-scoped runner sees no policy rows; targets and counts are in-scope only; an unreadable container yields the `pso_unreadable` row and never a clean empty list; deltas equal the Go reference | §3.3a (e) |
| RP16 | static | `fragcheck` accepts F-1/F-2 words only as listed (table-driven accept/refuse cases incl. `unnest`, `{arg.x}` undeclared, `{arg}` in a literal); `Query` and `Expr` types in `report` gain no new exported kind (a test pins the sealed-interface implementers and the `Op` list of §3.2) | F-1 to F-3; the "no AST node" result |

RP11 runs for the three affected datasets with the worlds named above. RP16 is what makes "no AST
node outside §3.2" a check and not a sentence.

### 3.3b Change-history runs: row key, what a run freezes, and the data behind the row detail (T-2591, for T-2551)

**Row key.** A run of `inventory.object_changes` has one row per *change*, so its `report_run_rows.row_key` is
`change_id` (canonical lower-case UUID, from `directory_object_changes`), not the object GUID: an object
changed ten times is ten rows, and the key must be unique per run (PK `(tenant_id, run_id, row_key)`). The
contract's `rowKey` (`format: uuid`) therefore carries the change id for change-history runs; the object is
addressed inside the detail by `object.objectGuid`. A client never derives anything from `rowKey` beyond
passing it back. The member dataset `inventory.object_change_members` (rows are `(change, member, side)`) is
not a run dataset of its own: a run reads it, under its scope, to freeze member references (below).

**Earlier DNs (M2a-RDN).** A change row keeps the DN of that observation, which can name an OU the caller
may not see. `dn` is read only by a domain-wide caller, or when it equals the object's current DN; otherwise it
is empty in cells, filters, sort, groups and the frozen detail, where DN, OU path and domain read unknown. A
scheduled e-mail attachment or link file has the `dn` column empty for every owner and recipient, because
recipients are not scope-checked. Historical names are shown. So a scoped caller's "deleted" and moved-OU rows
may not say where the object was, although the shipped descriptions promise a last known path.

**What a run freezes (ADR-0010 rule 3).** The detail of every kind except the names of a membership change
is served from the stored row cells alone, so it never re-queries a dataset: `change_kind`, `observed_at`,
`object_guid`, `name`/`sam_account_name`/`dn` (snapshots at the change), `attributes_changed` (names only),
`actor` (`not_recorded` | `activediq`), `operation_id`, `operation_principal`, and the four member counts
`members_added`, `members_removed`, `members_added_out_of_scope`, `members_removed_out_of_scope`, all computed
once under the run's scope at run time. A member outside the scope is **counted, never named**.
The names of a membership change are **not** in the stored row. A page that compiled a query over
`inventory.object_change_members` would break ADR-0010 rules 3 and 4 and would bypass the personal-value
rule (amendment 1: names are `PersonalRef`s resolved by `personal.Resolve`). So the decision is: T-2551
freezes the in-scope member GUIDs of each membership change at run time as stored references (never cell
text), and the names page pages those and resolves names through `personal.Resolve`, never through a
dataset query; exports carry no member names. The dataset `inventory.object_change_members` is what the run
reads while it is `running` to build those references. Counts stay as frozen. Review (reporting-engineer,
T-2591): row key agreed; the live names read refused, hence this rule.

**Kinds.** `change_kind` is `created | edited | moved | renamed | deleted | credential | permissions | unknown`.
`credential` is a change to `pwdLastSet` (a password change or reset; no value is ever stored) or another
credential attribute, `permissions` a change to the security descriptor, `unknown` a change the history
cannot classify (for example `pwdLastSet` when the earlier or the later read never read it). One observation
of one object is one row per class: the ordinary row (kind of the change, ordinary attributes) plus a
credential, permissions or unknown row when such an attribute changed. Membership is not a kind: member
changes are always the group's own `edited` row with the attribute `member` (one per observation), never
attached to another row of the observation, so its operation link is decided from `member` alone (a native
member change beside an activeDIQ attribute edit is not credited to the operation, and the reverse); and the detail kind `membership` is chosen by the read when the
change has member rows. No security descriptor is stored today, so `permissions` rows start when the sync
stores one; until then the detail's `descriptorRead` is `false` (contract).

**Actor.** `operation_id` and `operation_principal` are set only when activeDIQ wrote the change: the
operation runner's `OnApplied` hook records what each applied directory step wrote
(`inventory_operation_effects`: attribute names, the non-secret values written, the member GUIDs added or
removed, and the step's write window) and the sync links an observed change to an effect on the same object,
written inside the observation interval, only when **what was observed matches what the operation wrote**
(T-2591, security review): every attribute of the change is named by the effect and its observed value equals
the written value; a password reset (`pwdLastSet`, no value stored) matches only when the observed time lies
in the step's write window plus 60 s of clock skew; a member change matches only for a member GUID the effect
added or removed, on the same side, and each member is linked on its own, so one observation can yield an
activeDIQ `[member]` row and a native one. Attributes the sync does not store as comparable values
(`lockoutTime`, `accountExpires`, `lastLogonTimestamp`, SPN presence) are never linked by value. A change not so matched,
a native change, a create (no GUID until the sync sees it) and any change before this ticket have both NULL:
the actor is `notRecorded`, never a guessed user. This is a heuristic with a fail-safe direction (a native
overwrite is never credited to activeDIQ; an activeDIQ change may stay `notRecorded`); a native change that
writes the same value as the operation inside the interval is indistinguishable and is linked. Origin time and replication version are not recorded in
v1 (no replication metadata is delivered): `when.basis` is `observed` and attribute `originAt` / `version`
are typed unknown until a source exists.

**Scope of member rows.** `inventory.object_change_members` carries the changed group's GUID and anchors on
both the group and the member: a row exists only when the group AND the member are in the viewer's scope.

### 3.4 Definitions, presets and the AST a run executes

```go
type DefinitionID string // "usr-01" … "ctc-01" (spec §6.2 IDs, lower case)

type Definition struct {            // shipped as JSON under internal/modules/reports/library/
    ID       DefinitionID
    Version  int                    // a change is a new file usr-01.v2.json; the old one stays (FR-03)
    Category Category               // Users, Passwords, Groups, Computers, Contacts, OUs
    Title, Description string
    Dataset  DatasetID
    Columns  []ColumnID             // default column set, in order
    Sort     []SortKey              // default sort (<= 4 keys)
    Presets  []Preset               // >= 1; Presets[0] is the default opened without Generate (FR-04)
    Params   []ParamSpec            // what a run may set (§3.5)
    PerDC    *PerDCSpec             // USR-04 and PWD-03 only (§6.5)
    Caveats  []CaveatID             // header texts such as "accurate to the sync interval"
}

type Preset struct {
    ID      string                  // "inactive", "enabled", …
    Names   []string                // the ME names it answers (FR-02 "Also known as")
    Where   Expr                    // nil = all rows
    Hidden  []HiddenGroup           // rows counted in the header, not stored (E2, CMP-02 gMSA/cluster)
    Columns []ColumnID              // nil = the definition's
    Sort    []SortKey
    Top     int                     // 0 = no top-N; GRP-01 "Top N Big Groups" = 25
    Requires *Subjects              // GRP-02, GRP-03: 1..100 group / user GUIDs required; Column names the GUID column they bind to, Kind ("group"|"user") what the console asks for
}

type HiddenGroup struct{ ID string; Label string; Where Expr; Locked bool } // Locked: counted, and ShowHidden may not include it (T-0960)

// Expr is a sealed tagged union. JSON: {"and":[…]}, {"or":[…]}, {"not":…},
// {"cmp":{"col":"status","op":"eq","value":{"enum":"enabled"}}}, {"param":"days"} as a value.
type Expr interface{ expr() }
type And struct{ Terms []Expr }    // <= 32 terms, depth <= 8
type Or  struct{ Terms []Expr }
type Not struct{ Term Expr }
type Cmp struct{ Column ColumnID; Op Op; Value Value; Param string }  // Value xor Param
type SortKey struct{ Column ColumnID; Dir SortDir }

// Query is the fully resolved AST one run executes. Only report.Resolve builds it.
type Query struct {
    Dataset    DatasetID
    Columns    []ColumnID   // 1..64, output order = export order = digest order
    Where      Expr         // SQL part: no PerDC column may appear
    PerDCWhere Expr         // per-DC part: only PerDC columns (§6.5)
    Hidden     []HiddenGroup
    Sort       []SortKey    // the compiler appends the row key as the final tie-break
    Top        int
    Narrowing  Narrowing    // what the admin picked; narrows only (§4.4)
    Subjects   []authz.ObjectID
}

func Resolve(def Definition, preset string, p RunParams, ds Dataset) (Query, error)
func (q Query) Hash() [32]byte  // canonical JSON → SHA-256; run reuse (§6.1) and the filters hash in audit
```

- **`RunParams`** is the decoded body of the run request (ADR-0004: the OpenAPI `ReportAst` and
  `RunParams` schemas generate it). Row B1 flips the pending `tools/gen/api` binding from
  `reportsql.Report` to `report.Query`. It carries:
  - the preset;
  - connections and OU include/exclude roots, each with depth `subtree` or `one_level`;
  - the period, as a preset of 7, 30, 90, 180 or 365 days, or a custom range;
  - extra column filters (`Cmp` only);
  - columns, sort, show-hidden group IDs and subjects.
- **`Resolve` refuses:**
  - a column that is not in the dataset;
  - an operator the column does not accept;
  - a missing required parameter (`Requires`);
  - a value below a parameter floor;
  - a `PerDC` column in `Where`, or a non-`PerDC` column in `PerDCWhere`;
  - more than 64 columns.

  Errors are `report.ValidationError{Code, Path}` and never echo values.

### 3.5 Parameters

`ParamSpec{Name, Kind (Days | GUIDList | Enum | HourMask), Default, Min, Max, Required}`. `HourMask` (T-1124, §3.3a c) is built only by `report.HourMask` from `RunParams.logon_window` and is bound as a `bit(168)`; the zone and window are validated, never text in SQL. The 30-day floor on
replicated-logon thresholds (spec §6.4) is `Min: 30` on USR-03's `days` parameter. A domain whose
`msDS-LogonTimeSyncInterval` is 0 is narrowed out of USR-03 by the run path and named in the header
(row B5, AC-16).

### 3.6 Library immutability (FR-03)

- Shipped definitions are embedded JSON files under `internal/modules/reports/library/`, one
  file per (ID, version).
- `library/LOCK` lists the SHA-256 of every shipped file. **RP7** (T-0873) fails when a listed file
  changes.
- A run records `definition_id`, `definition_version` and `definition_sha256`.
- The library loads at boot with strict decoding: unknown fields are refused, and every definition
  is `Resolve`d against its dataset with its default preset, so a broken definition stops
  start-up.

**As built (T-0960, row B5): `internal/modules/reports/library`.**
- **Files.** `usr-01.v1.json`, `usr-02.v1.json`, `usr-03.v1.json`, `usr-05.v1.json`, plus the T-1478 v2 files (usr-03 is v3: main's v2 from T-1485 is immutable and keeps dn) (lower case, one file per
  (ID, version)); `LOCK` (sha256sum lines, RP7 checks it in CI); `crosswalk.tsv` (all 54 ME names of spec §6.2:
  name, report ID, title, preset, pending note). `Load(fsys, Options{Datasets, Registry})` is strict (unknown
  member, bad operator, file name not `<id>.v<n>.json`, a hash that differs, a file not in `LOCK`, a listed file
  missing, a version gap) and runs `ValidateAgainst`, so any broken definition stops start-up. `Library`
  implements `run.Catalog` (`Definition(id, 0)` is the newest; the entry carries the file SHA-256). It has no
  method that changes a definition.
- **Search.** `Resolve(name)` is an exact ME name (case, hyphen and spacing do not matter: "Locked-Out Users");
  `Search(q, n)` ranks exact name, name prefix, every word in a name, then report title or ID. A name whose
  report or preset is not shipped answers with `Available=false`; "Users Without Managers" ships as USR-01 v2
  preset `without_manager` (T-1478). The crosswalk and the presets must agree both ways at load.
- **Locked hidden groups.** `HiddenGroup.Locked` is a narrowing the admin cannot undo: the rows are counted in the
  run header and `ShowHidden` naming it is refused (`unknown_parameter`). USR-03 uses it for `sync_off`
  (AC-16): rows of a domain with `msDS-LogonTimeSyncInterval = 0` (dataset column `logon_sync_interval_days`) are
  counted and never listed. The threshold floor is `Min: 30` on `days` (and `recent_days`) of USR-03.
- **Rules from the ad-expert consult** (domain-model.md, "Consult 2026-10-31"): Inactive N = enabled and (replicated
  logon older than N, or no logon recorded and created more than N days ago); an unread logon input is in neither
  list; expiry reports include disabled accounts except "Soon-to-expire", which hides them behind a counted,
  showable group; Locked-out Users has no extra exclusion. USR-03 hides probable service accounts
  (`service_accounts`, showable, reason column in the grid).
- **Dataset columns added to `inventory.users`** (`logon_recorded`, `days_since_logon`, `days_to_account_expiry`,
  `logon_sync_interval_days`; `directory/inventory/datasets*.go`): RP11 still passes, they hold ints and enums only.
- **v2 (T-1478).** `usr-01/02/03/05.v2.json` swap `dn` for the scope-masked `ou_path` column (the `ou_path_is_dn`
  caveat is gone from them); USR-01 v2 adds `manager_name` and the `without_manager` preset (`has_manager = false`
  and `manager_read_state = not_observed`, so a user whose manager was never read is not listed as lacking one).
  The v1 files stay and are in `LOCK`. Remaining deviation from spec §6.2: USR-03 shows one more
  column (`probable_service_account_reason`). Not done: the per-domain threshold floor
  `max(30, interval)` (the floor is 30 for every domain).
- **Served by the API (T-1105): `modules/reports/definitions.go`.** `Handlers.Library` (an interface over `List`, `Search`,
  `Definition`; compose passes the loaded `*library.Library`) answers both reads under `reports.run` and nothing else: the
  library holds no tenant data and a caller's scope narrows run rows, never which reports exist, so there is no read-scope
  check. With no library the two operations answer 503 not-ready, never an empty library.
  - `listReportDefinitions`: the newest version of each report, ordered category (spec 6.1 order), then name, then ID. `q` is
    plain text over ME names, report title/ID (`library.Search`; a pending ME name finds nothing, because a report that does
    not hold the preset must not answer for it) and every word of title+description; the preset whose ME name matched is
    first in `alsoKnownAs`. `category` is the API name (`organizational_units`, engine `ous`). The cursor is opaque and names
    the last report returned; the next page is every report that sorts after it. Default page 50.
  - `getReportDefinition`: `version` absent is the newest; an unknown ID or version is 404 `definition_not_found` (path
    `definitionId`). `columns` are every column of the dataset a run may use (a per-DC column only on a per-DC report), the
    definition's default columns first with `defaultVisible`; presets render `Where` as the condition/group tree with a
    parameter shown as its default, and `periodDays` is the default of the first days parameter the filter reads.
    `exportFormats` is `[]` until B9 lands; `subjectKind` is `none`, `group` or `user` when a preset requires subjects and names their kind (GRP-02, GRP-03), or `object` when it names none; `freshnessKind` is `nc_watermark`, `policy_read` or `per_dc` from the dataset.
  - Test: `definitions_pg_test.go` (whole HTTP stack, response conformance on, both PostgreSQL versions).
- **Wired in production (T-1104):** `compose/server.bootReport` adds `inventory.Datasets()` to the host under owner key
  `inventory` (checked by `report.CheckTables` against `store/owners`); the reports module (`wiring.go`, ready hook after the host is sealed) compiles the host's datasets with
  `reportsql.NewRegistry` over the live schema catalogue (`schema` in the reports module; the directory module's `catalogSchema` is the other, a registered platform path: it runs before the
  install tenant exists) and passes `library.Load(library.Shipped(), …)` as `run.Catalog`. The placeholder catalogue that knew no definition is deleted.
- **Tests.** `library/library_test.go` (`Test_reports_library_matches_spec`, `Test_reports_search_by_me_name`,
  immutability, broken definitions, crosswalk agreement); `directory/inventory/reports_library_test.go` (every
  preset's rows equal a ground truth computed in Go from the seed, the six hidden service accounts and their
  reasons, sync interval 0), both PostgreSQL versions.

## 4. Scope: the `authz.ReadScope` input (EP-6, spec §8.1)

### 4.1 Who produces it today: nobody

Plainly: **no package produces a directory read-scope predicate today**. `modules/delegation` has
no scope evaluator. A per-object post-filter over candidates, with no callers, was the opposite of
"in the query"; T-0882 deleted it. Three tickets built the producer (split from T-0872 by T-0877):

| Ticket | Delivers | Unblocks |
| --- | --- | --- |
| **T-0880** | `authz.ReadScope` types (§4.2), `authztest.ReadScope`, EP-6 `ScopeEvaluator` host, `delegation` evaluators | B2 (compiler) |
| **T-0881** | the `ou_one_level` assignment root kind (migration, per-target `Authorize`) | T-0882 |
| **T-0882** | the producer `rbac.ReadScopes.For`, the read oracle `authz.Evaluator.AuthorizeRead` (§4.6), deletion of the old per-object post-filter | B4 (run path), T-0875 (search) |

### 4.2 The type (built in T-0880; the fields are fixed here)

*Landed (T-0880):* `internal/platform/authz/readscope.go` (types, `Fingerprint`), `authz/authztest`
(`ReadScope`, `ReadScopeWithToken`, `ReadScopeWithReasons`), `module.Registrar.ScopeEvaluator` with
`Contributions.ScopeEvaluator(kind)` and `ScopeKinds()` (one evaluator per root kind; Boot fails on a
duplicate and names the kind), and `modules/delegation/scope.go`, which registers `naming_context`,
`ou_subtree` and `ou_one_level`. `authz.ScopeEvaluator` is `RootKind() string` plus
`Term(connection, root ObjectID) (ScopeTerm, error)`; a zero connection or root is
`ErrInvalidObjectID`. `TermKind`'s zero value is unknown, so a forgotten kind never matches.
fitness-reports RP2 (`tools/fitness/reports`, type-aware) enforces that only `authz`, `rbac` and `authztest` call
`NewReadScope`. `ou_one_level` is evaluated here but not yet assignable: that is T-0881.

A read scope has **three layers**: the union of the account's grants, an optional token layer,
and an optional policy layer (T-0917), each **AND-ed** with the first. This mirrors per-target
`Authorize`, which checks `tok.Scope.covers` separately from the assignments and, for an automation
hop, evaluates the policy as a second principal that must also be allowed (`authorizer.go`,
DM-60.I2). A token's narrowing can't be merged into the grants: "(A ∪ B) ∩ T" is not a union of
grants. The policy is a second union, not an intersection per grant: that would need
|requester| × |policy| grants and the 512-term cap.

```go
// package authz
type ReadScope struct{ /* unexported: grants []ScopeGrant, token *TokenLayer, reasons []ScopeReason, summary string */ }
func (s ReadScope) Empty() bool                 // no grants, or a token layer with no include: grants nothing
func (s ReadScope) Terms() []ScopeGrant         // callers: reportsql and authz only (RP2)
func (s ReadScope) Token() (TokenLayer, bool)   // false = no token narrowing (a session, or a token with nil Scope)
func (s ReadScope) Policy() (PolicyLayer, bool) // false = no automation hop in the chain (callers: reportsql and authz only, RP2)
func (s ReadScope) Reasons() []ScopeReason      // e.g. "scope_kind_unsupported:group_members"
func (s ReadScope) Summary() string             // human text for scope_applied
func (s ReadScope) Fingerprint() [32]byte       // SHA-256 of the canonical form of grants AND token layer (§6.1, §6.6)

type ScopeGrant struct{ Include, Exclude []ScopeTerm }  // one per assignment
type TokenLayer struct{ Include, Exclude []ScopeTerm }  // the token's DM-32 scope_narrowing; required when present
type PolicyLayer struct{ Grants []ScopeGrant }           // the automation policy's own grants, one per assignment; present with no grants = grants nothing
type ScopeTerm  struct{ Kind TermKind; Connection, Root ObjectID }
type TermKind uint8 // TermNamingContext, TermSubtree, TermOneLevel (2a); any other value is unknown

// package rbac: the only producer (RP2: NewReadScope callable only from rbac and authz)
func (r ReadScopes) For(ctx context.Context, tx store.Tx, t tenant.ID, chain authority.Chain,
    perm authz.Permission) (authz.ReadScope, error) // ErrOwnerDead for a disabled or deleted owner
```

- **Canonical form** for `Fingerprint`: grants sorted, terms sorted within each list by
  (kind, connection, root), the token layer encoded after the grants with a presence byte, and
  the policy layer, only when there is one, after that as the marker byte `0x02` and its grants
  in the same form. A scope without a policy therefore keeps the fingerprint it had before
  T-0917, so runs stored before the upgrade are still readable (§6.6 check 4). Two
  scopes that grant the same rows by different routes may have different fingerprints. That only
  costs a re-run, never a leak.
- **Token layer.** A token's `Scope` roots carry no kind. `authz.Scope.covers` treats a root as
  "this object or any ancestor", which is `TermSubtree`. The producer resolves each root's
  connection from inventory. A root it cannot resolve, or a zero root, makes the layer grant
  nothing.
  - A token whose `Scope` is nil adds no layer.
  - A token with a non-nil empty `Scope` adds a layer with no include, so the scope is `Empty`.
  - A token that is expired, or does not list `perm`, gives `ErrTokenRefused` (the same reasons
    as `tokenOK`).
- **Policy layer (T-0917).** A chain `requester → Automation(policy)` (optionally also one API
  token, in either order; any other hop or a second of the same kind is `ErrUnsupportedChain`)
  yields the requester's grants plus a policy layer. The layer is built from the policy's own
  assignments only (`Authorizer.automation`: no groups, no tenant-owner or control-plane
  permissions, DM-60.I2), by the same `grantOf` rules as the requester's.
  - The layer is always present for an automation hop. A policy that holds `perm` through no
    renderable assignment gives a layer with no grants, so the scope is `Empty`; reason
    `scope_policy_grants_nothing`.
  - An unusable exclude drops only its own policy grant (the layer is a union of whole
    assignments), unlike the token layer, where it empties the scope.
  - `Connections()` returns only connections some policy grant also reaches, and
    `SearchRoots(conn)` returns nothing for a connection no policy grant reaches, so the
    freshness label (§6.4) never names a naming context the intersection cannot read.
  - A scheduled run executes as the requester via the policy, so its `scope_fingerprint` carries
    the policy layer: editing the policy's grants changes it (stored runs read as
    `scope_changed_rerun`).

The producer's rules are in T-0882:
- grants from the account and its groups;
- the token as a separate layer (above), never merged into grants;
- excludes per assignment;
- an unknown kind contributes nothing, and the reason is recorded;
- an assignment with an exclude of unknown kind is dropped whole;
- correlation-derived (`Via`) grants contribute nothing at 2a;
- the tenant root contributes nothing to directory datasets;
- Tier-0 does not narrow reads (DM-35.I5).

### 4.3 How the compiler renders it

Every part is parenthesised, and every place where SQL could yield `NULL` is closed explicitly.
For an anchor `a`:

```
scope(a)   = COALESCE( ( a.complete ) AND ( G(a) ) [AND ( P(a) )] [AND ( K(a) )] , false )

G(a)       = ( grant(a, g1) ) OR ( grant(a, g2) ) OR …               -- no grants: FALSE
grant(a,g) = ( inc(a, g.Include) ) [AND NOT ( exc(a, g.Exclude) )]   -- clause omitted when Exclude is empty
K(a)       = ( inc(a, k.Include) ) [AND NOT ( exc(a, k.Exclude) )]   -- token layer k, only when present
P(a)       = ( grant(a, p1) ) OR ( grant(a, p2) ) OR …               -- policy layer, only when present; no usable grant: FALSE
inc(a, L)  = ( COALESCE(term(a, l1), false) ) OR ( COALESCE(term(a, l2), false) ) OR …   -- empty L: FALSE
exc(a, L)  = ( COALESCE(term(a, l1), true) )  OR ( COALESCE(term(a, l2), true) )  OR …   -- unknown counts as excluded

term(a, NamingContext{c, r}) = ( a.connection = $c AND a.nc = $r )
term(a, Subtree{c, r})       = ( a.connection = $c AND ( a.object = $r OR a.ancestry @> ARRAY[$r]::uuid[] ) )
term(a, OneLevel{c, r})      = ( a.connection = $c AND a.parent = $r )      -- direct children only
```

- **2a kinds are exactly `naming_context`, `ou_subtree` and `ou_one_level`** (spec §8.1).
- **Fail closed, at every level.**
  - The zero or empty `ReadScope` compiles to `FALSE`. There is no "empty means everything"
    path in the scope renderer.
  - In the policy layer a grant that cannot be bound drops alone, as in `G(a)`; a layer left with
    no grant renders the whole scope `FALSE`. The 512-term cap counts all three layers.
  - A term with a zero `Connection` or a zero `Root` is invalid. The compiler renders its whole
    grant `FALSE` (an exclude we cannot bind must never widen), or, in the token layer, the whole
    scope `FALSE`. Reason: `scope_term_invalid`.
  - An include term of an unknown `TermKind` renders `FALSE`. A grant with an exclude term of an
    unknown kind renders `FALSE` for the whole grant. In the token layer, an unknown kind anywhere
    renders the whole scope `FALSE`. Reason: `scope_term_unsupported:<kind>`.
  - The outer `COALESCE(…, false)` means a `NULL` column can't make a row visible, including
    inside a `CASE` in a fragment. Excludes treat `NULL` as excluded.
  - A row with `ancestry_complete = false` is out of scope (§4.5).
  - The run **succeeds with zero rows** when the scope renders `FALSE`. Its `scope_applied`
    carries `ReadScope.Reasons()` plus the compiler's reasons, and the empty state names the
    reason (AC-07).
- **Every `RowAnchor` must pass.** A row is visible only when `scope(a)` holds for each one. For
  `inventory.group_members`, a member row needs both `grp` and `mbr` in scope. `FilterAnchor`s and
  `MaskAnchor`s use the same `scope(a)` (§3.3).
- Root and connection GUIDs are bound `uuid` parameters. The number of terms is capped at 512. Above
  that, `ErrScopeTooLarge` fails the run with `scope_too_large`, never a partial scope.

### 4.4 Narrowing the admin picks (ADM-099)

`report.Narrowing{Connections []ObjectID; Include, Exclude []NarrowRoot{Connection, Root ObjectID, Depth}}`
narrows only. It is AND-ed with the scope, and it has **its own renderer**, `narrowing(t)`, which
shares the `term` function but not the scope's empty handling:

```
narrowing(t) = [ ( t.connection = ANY($conns) ) ]                      -- omitted when Connections is empty
               [ AND ( inc(t, Include) ) ]                              -- omitted when Include is empty
               [ AND NOT ( exc(t, Exclude) ) ]                          -- omitted when Exclude is empty
```

- An empty narrowing renders nothing: "default all permitted domains" means the scope alone
  decides. It never renders `TRUE` into the scope's position, and the scope renderer never
  renders an empty part as `TRUE`.
- A narrowing root with a zero GUID is a `report.ValidationError` (400), not a silently dropped
  clause.

### 4.5 Ancestry must be current: inventory requirement (row P2)

Terms trust the stored `ancestry`. Today the inventory writer upserts `ancestry` as given and never
rewrites descendants. When an OU moves, every object under it keeps its old chain. It stays under
an include it has left and misses an exclude it has entered. Per-target `Authorize` refuses a target
whose chain is not `Complete`; the SQL must refuse the same. So row **P2** (directory-engineer)
delivers:

1. **Descendant rewrite in the move transaction.** When the writer changes an object's
   `parent_guid` or `ancestry`, it rewrites, in the same transaction, the `ancestry` of every row
   with `ancestry @> ARRAY[<moved>]` in that connection. The rewrite is static SQL: the new prefix,
   then the old suffix after the moved object.
2. **`ancestry_complete bool NOT NULL DEFAULT false`** on `directory_objects`. It is true only
   when the row's parent is its NC head, or the parent row exists with `ancestry_complete = true`
   and the stored chain equals the parent's chain plus the parent. A child synced before its
   parent stays `false` until the parent arrives, and the writer then completes the waiting
   descendants in the same transaction.
3. **A term renders `FALSE` without it**: `scope(a)` requires `a.complete` (§4.3).
4. A test that moves an OU between an include and an exclude through the writer and checks every
   descendant's `ancestry` and `ancestry_complete`.

B2 (RP6 generates trees with moves) and B4 (first real run) depend on P2. Both are built: RP6 (§4.6)
writes trees through `Populate`, moves OUs, then marks random rows `ancestry_complete = false` and
asserts they leave every scope.

### 4.6 Fitness RP6: compiled scope equals the per-target decision

`Test_compiled_scope_matches_read_oracle` (row B2) is a property test. **As built it lives in
`internal/directory/inventory/rp6_scope_test.go`, not in `store/reportsql`:** it needs the inventory
writer, and a platform test may not import `internal/directory` (fitness-modules rule 2.1).
`tools/fitness/reports` binds it there (`Landed`). 80 random worlds per PostgreSQL version (about
13 s), each with two connections, 6 random scopes, 0 to 5 OU moves and 15 % of worlds with up to
three rows marked incomplete; both datasets below run, and `CompileCount` must equal the row count. **The oracle is not new
code.** It is `authz.Evaluator.AuthorizeRead(p, tok, perm, target)` (built in T-0882): the existing
`Authorize` path, including `Scope.covers`, `tokenOK` and the separate `tok.Scope.covers` check,
with two differences. The Tier-0 deny is skipped, because Tier-0 does not narrow reads (DM-35.I5),
and `Via` grants contribute nothing. A target is built from the inventory row with
`Complete = ancestry_complete`.

- **Trees** are written through the inventory writer, never inserted directly. They include OU
  moves (into and out of includes and excludes), children synced before their parents, and objects
  in two connections.
- **Scopes** cover:
  - grants with several includes and several excludes;
  - several grants, where one grant excludes what another includes;
  - `ou_one_level`, `ou_subtree` and `naming_context` terms;
  - zero roots and unknown kinds in includes, excludes and the token layer;
  - a token layer that narrows, one that is empty, and none.
- **Datasets:** a test dataset over `directory_objects` (anchor `t`; it needs no B3 dataset), and an
  edge-shaped one that joins a second row anchor `p` on `{rel.p}.object_guid = {t}.parent_guid` (the
  `group_members` shape), so a row appears only when the oracle admits both ends.
- **Oracle facts** are the stored `ancestry` and `ancestry_complete` read back after the moves, and
  the test first asserts the stored chain equals its own model's, so RP6 cannot agree with the
  compiler about a wrong tree. Flawed terms are modelled as the compiler treats them (§4.3): an
  unknown or invalid exclude, or an invalid include, drops the grant; an unknown include drops the
  term; any flaw in the token layer matches nothing; a term naming the other connection matches nothing.
- **Mutation check (done once, by hand):** widening `ou_one_level` to include the root, or removing
  the `ancestry_complete` guard from the renderer, fails RP6 on the first seeds.
- **Assertion:** the rows the compiled SQL returns equal the objects the oracle admits. A scope
  that renders `FALSE` yields zero rows and the expected reason.

### 4.7 Search consumes the same scope (T-0875, m2-plan decision 4)

> **ADR-0011, T-1474:** universal search is one statement compiled by `reportsql.CompileSearch` and trimmed by
> the `scopeSQL` of §4.3 in that statement. The live-LDAP user search (`GET /directory/users`, `client.UserSearch`)
> and its in-memory scope decision (`ReadScope.SearchRoots` and `ReadScope.Admits`, with `ObjectView`) were
> deleted by T-1474; `reportsql` is the only package that renders a scope (RP2, SE1).

### 4.7a As built (T-1095): the search index, the statement and the port

- **Keys.** `platform/searchkey` (leaf: `NormName`, `NormIdent`, `Classify`, `PrefixUpper`, `Version`) turns a
  name or identifier into the normalised key and a query into probes. `inventory.Populate` writes the keys
  of every written object with it (`searchkeys.go`: one statement per batch, delete-unwanted plus upsert),
  inside the sync transaction and before `RefreshClosure`, so a rollback takes them with it. The allow-list
  of sources is `searchKeys` (display name and its words, RDN, sAMAccountName, UPN, DN, SID, objectGUID,
  consistency GUID; `mail` for contacts and `dNSHostName` for computers, only when they are JSON strings):
  keys are built from named columns, never from the attribute bag, so a secret attribute cannot reach the
  index. Purged objects have no keys; deleted and out-of-scope objects keep theirs and rank after live ones.
  Table `inventory_search_keys` (migration 0069): B-tree `(tenant_id, key_kind, key)`, RLS + FORCE; migration 0074
  (T-1335) adds `key_id` (identity, `UNIQUE (tenant_id, key_id)`, never leaves a statement) and drops the GIN.
  Table `inventory_search_trigrams` (migration 0074, `-- write-class: system`): `(tenant_id, trgm, key_id)`,
  primary key in that order, RLS + FORCE, no UPDATE or TRUNCATE for the runtime role. It holds the `show_trgm`
  postings of the name (1) and sam (3) keys only (`searchkey.Kind.FuzzyEligible`), kept equal to the keys by
  `inventory_search_trigrams_sync()` through three statement-level triggers (AFTER INSERT, DELETE, UPDATE with
  transition tables), so every writer of the keys is covered. The runner runs the `-- after:` line of a
  migration (`VACUUM (ANALYZE)` of the postings) outside the migration transaction (`migrations.After`).
- **Backfill.** `Reader.Backfill(ctx, tenant, progress)` walks `directory_objects` in `(connection, object)`
  pages of 500 and never reads the key table; it rewrites rows of an older `norm_version`, and a second run
  changes nothing. Entra objects are indexed but admitted by no 2a scope kind (T-1131), so they are
  unfindable. The `dn` keys of descendants of a moved OU stay stale until T-0988 (it rewrites ancestry
  only). The `Domain` part of `DOMAIN\sam` and `sam@dns` is dropped from queries: the connection record
  holds no NetBIOS or DNS name.
- **Statement.** `reportsql.CompileSearch(src, SearchQuery, SearchScopes)` and `ExecSearch`: `m_exact`,
  `m_prefix`, `m_fuzzy` (MATERIALIZED, `LIMIT W+1`), `ceil`, `cand`, `hits` (scope by `scopeSQL` per
  permission, `DISTINCT ON` object), `visible`, `paged`. `m_fuzzy` (queries of 3 to 32 runes) reads the
  tenant's postings for the query's trigrams, keeps the `key_id`s whose count `c` satisfies
  `c::real / n::real >= t` (pg_trgm's own float4 rule, so nothing a `<%` would accept is lost), then rechecks each
  candidate through `CROSS JOIN LATERAL` over `(tenant_id, key_id)` with `$q <% key`. `inventory.Searcher.Search(ctx, tx, tenant, scopes, SearchRequest)` is the
  port; counts only from three characters and never in the refine state. The fuzzy threshold is
  transaction-local, 0.3 (0.5 cannot find the 'Pryia Ramn' vector, whose word similarity is 0.333).
- **Fuzzy under row security (T-1335).** pg_trgm's operators are not leakproof, so under FORCE RLS the planner
  never uses a trigram GIN; that is why the fuzzy probe reads a tenant-led B-tree of postings instead (ADR-0011
  rule 5a). `Test_search_plan_uses_the_indexes` and SE5 assert the plan, and
  `Test_search_fuzzy_reads_only_the_tenants_own_postings` proves that another tenant's size changes no row
  examined. The hits join probes `directory_objects` once per candidate (`cand c CROSS JOIN LATERAL (… WHERE tenant_id, connection_id, object_guid … LIMIT 1)`, T-1345), so at the default W (`inventory.DefaultSearchCeiling`) it is a nested loop of primary-key probes, not a hash join over a Seq Scan of every tenant's rows (PostgreSQL 18 chose that before); the plan tests and the isolation test run at both W=100 and the default, with tenant B ten times A. The per-script vectors (Latin with diacritics, Cyrillic, Greek, CJK) all
  match fuzzily on the bundled pg16 and pg18 images.

## 5. The compiler: `store/reportsql`

```go
// package reportsql (internal/platform/store/reportsql)

type CompiledSQL string                 // RP1: only this package may convert to it or build a Query
type Query struct {                     // unexported fields
    sql      CompiledSQL
    args     []any
    columns  []report.Column            // output layout: row key, columns…, hidden-group flags
    reasons  []string                   // compiler scope reasons (§4.3)
}
func (q Query) ScopeReasons() []string

type Inputs struct {
    Now   time.Time                     // required, bound once per run; the only time any column sees
    Limit int                           // > 0 caps the rows read (the run path passes cap+1); min(Limit, Top) applies
}

type Options struct {
    Schema    Schema                    // checked against every identifier; CatalogSchema(ctx, tx) reads it from the database
    SecretKey func(key string) bool     // JSONAttr keys in this set are refused
}

func NewRegistry(opt Options, ds ...report.Dataset) (*Registry, error)
func (r *Registry) Dataset(id report.DatasetID) (Dataset, bool)   // Dataset: pre-quoted, unexported fields

func Compile(q report.Query, ds Dataset, scope authz.ReadScope, in Inputs) (Query, error)
func CompileCount(q report.Query, ds Dataset, scope authz.ReadScope, in Inputs) (Query, error)

// Exec runs q as a server-side cursor inside tx (DECLARE … NO SCROLL CURSOR FOR <compiled>, then
// constant FETCH n). Between batches, fn may use tx: the run path inserts each batch into its own
// tables. One cursor = one snapshot, so every row and every hidden count come from the same data.
func Exec(ctx context.Context, tx store.Tx, q Query, batch int,
    fn func(ctx context.Context, rows []report.Row) error) (int64, error)

// Count runs a CompileCount query and returns its single number.
func Count(ctx context.Context, tx store.Tx, q Query) (int64, error)
```

- **Shape of the compiled SQL.**
  `SELECT <rowkey>, <cols…>, <hidden flags…> FROM <base> t <row joins…> WHERE (<base.where>) AND (<scope(a)> for each RowAnchor a) [AND (<narrowing>)] [AND (<subjects>)] [AND (<Where>)] ORDER BY <sort…>, <rowkey> LIMIT $n`.
  Every operand of the top-level `AND` is parenthesised; optional operands are omitted when empty,
  never rendered as `TRUE`.
  - Hidden groups are **not** in the `WHERE`. They are output booleans, so the run counts them
    while streaming and stores only the rows not hidden (E2 "7 hidden · Show").
  - `LIMIT` is bound: `min(Top, cap + 1)`.
- `CompileCount` produces `SELECT count(*)` over the same `FROM` and `WHERE`. The run uses it only
  for the "this run would hold 1.4 million rows" message after the cap trips (§6.3), and the
  per-DC path uses it for its estimate. Totals shown to users are never `COUNT(*)` (ADR-0010
  rule 3).
- `Exec` sets nothing: `WithTenant` already set `app.tenant_id` and `statement_timeout` (P5 rule 11).
  The run job's `statement_timeout` is the `[PROPOSED]` 15 minutes (T-0972: the longest measured run, 1M stored rows, copies in 7 to 18 s per 100k objects on PG16/PG18; 15 minutes keeps ample headroom; still `[PROPOSED]` until the lab run with real data); on expiry the run fails with
  `query_timeout` (SQL-22).
- **Errors** are typed and carry no SQL or values: `ErrUnknownColumn`, `ErrBadOperator`,
  `ErrBadSortDirection`, `ErrTooManyValues`, `ErrScopeTooLarge`, `ErrNulInText`,
  `ErrInvalidUTF8`, `ErrQueryTimeout`. A scope that renders `FALSE` is **not** an error: `Compile`
  succeeds and `Query.ScopeReasons()` names why.
- **Vectors.** SQL-01, 02, 04, 05, 06, 12, 15, 16, 21 and 22 run against `Compile` and `Exec` as
  `kind:"e2e"` records in `testdata/safe-primitives/sql.jsonl` (row B2, FF-SP4); the other SQL
  vectors are unit-level (`vectors_test.go`, `compile_test.go`).

**As built (T-0957), where it adds to or differs from the text above.**

- `ScopeReasons()` lists the producer's reasons (`ReadScope.Reasons`, in order) first, then the
  compiler's: `scope_empty`, `scope_term_invalid`, `scope_term_unsupported:<kind>`, each once.
- **Scope plan (§4.3)** as the test pins it: a grant with an invalid or unknown-kind exclude, or an
  invalid include, is dropped; an unknown-kind include drops only that term; a grant left with no
  include is dropped; no grant left renders `FALSE` (`scope_empty`). In the token layer any invalid or
  unknown term empties the whole scope. More than `MaxScopeTerms` (512) terms is `ErrScopeTooLarge`.
  Every term is wrapped `COALESCE(term, false)` (include) or `COALESCE(term, true)` (exclude), and the
  anchor's `ancestry_complete` is ANDed in front of the grants, so a NULL anywhere is "out".
- **`Subjects`** apply to the object column of anchor `t`; a dataset whose base anchor has no such
  column answers `ErrNoSubjects`. An edge dataset names the column instead (`Subjects.Column`, with `Kind`): `Resolve` then turns the
  GUIDs into an `in` term on that column (GRP-02 `group_guid`, GRP-03 `member_guid`). The row anchors still apply scope, so a subject
  outside the reader's scope returns no row.
- **Filters.** Absent is SQL `NULL`; `ne` matches absent rows (two-valued comparison). `contains` and
  `prefix` are `ILIKE` with the pattern escaped by `store.LikePattern`. A `JSONAttr` read as time is
  refused at registry build (JSON has no time type).
- **Registry.** A MaskAnchor's non-identity projection gets the same type allowlist as a Rel
  projection (GUID, int, bool, time, enum; no text, no jsonb; T-0865 re-review). An anchor or rel ID
  that equals a schema table name is refused (a fragment names no table, not even by alias).
  `{rel.<id>}` on a **joined RowAnchor** expands to its quoted alias (no subselect); on a Rel or a
  MaskAnchor it expands to the scoped subselect, but only directly after `FROM` or `JOIN`; anywhere else (`{rel.x}.col`) it is the bare alias, otherwise the whole subselect would be embedded in the expression.
- **Cursor.** `FETCH FORWARD n` runs with `pgx.QueryExecModeExec`: pgx's statement cache is keyed by
  SQL text, and a cursor's `FETCH` text is the same for every cursor, so a cached description would
  misdescribe the columns of the next query. SQLSTATE 57014 maps to `ErrQueryTimeout`.
- **Analyzer.** `sqlconst` accepts `string(x)` where `x` is a `reportsql.CompiledSQL` (the cursor
  statement is built from compiled text). Minting a `CompiledSQL` stays banned outside the package (RP1).
- **Not covered here:** the AC-06 lab count (ingest the Samba lab, compare with an LDAP subtree count)
  is T-1030. The fixture-count integration test (`exec_test.go`) and RP6 prove the same scope logic
  against known counts and the read oracle.

## 6. Run record, run path and freshness (DM-72)

### 6.1 Creating a run

`POST /reports/runs` (operation in T-0866; permission `reports.run`) creates a run:

1. Resolve the `report.Query`.
2. Compute the caller's `ReadScope` for `reports.run` (`rbac.ReadScopes.For`, T-0882).
3. If a run with the same `runner_account`, `Query.Hash()` and `scope_fingerprint` (equal to this
   `ReadScope.Fingerprint()`) was created in the last **60 s** and is `queued`, `running` or
   `succeeded`, return that run (reuse window, ADR-0010). Reuse is a read, so it obeys §6.6; the
   key already makes it so.
4. Otherwise insert `report_runs` in state `queued` with `scope_fingerprint` set to this
   fingerprint, and enqueue the `reports.run` job, in one transaction.
5. Refuse with 429 `too_many_report_jobs` when the tenant already has 4 non-terminal runs and
   exports (spec §8.3). The count is taken under the tenant's advisory transaction lock.

Any change to the preset, filters, period, scope narrowing or columns is a new `Query.Hash()`,
hence a new run (FR-11).

### 6.2 Tables and Go types (owned by `reports`; RLS + `FORCE`, tenant-led keys; ADR-0002)

```
report_runs (DM-72)
  tenant_id, id uuid                                 PK (tenant_id, id)
  definition_id text, definition_version int, definition_sha256 bytea
  preset text, params jsonb (RunParams, typed), query_hash bytea
  scope_fingerprint bytea NOT NULL                   -- set at create; overwritten in T2 with the scope APPLIED (§6.3)
  runner_account uuid NOT NULL                       -- chain.Requester: the account whose authority the run uses
  chain jsonb NOT NULL                               -- the full authority.Chain (typed refs: token id, schedule id)
  schedule_id uuid NULL
  rerun_of uuid NULL                                 -- the run a retry or an expired-export re-run was made from (API rerunOf)
  state text NOT NULL CHECK (state IN run.State values)
  failure_reason text NULL CHECK (failure_reason IN run.FailureReason values)
  attempt int NOT NULL DEFAULT 0                     -- the job attempt that owns the run (§6.3)
  scope_applied jsonb   -- {summary, reasons[], narrowing summary}
  freshness jsonb       -- {label, per_nc[{connection, nc, last_pass_at, state}], computed_at}
  per_dc jsonb NULL     -- PerDcSummary{dcs_in_scope, dcs_answered, coverage, unreachable[{dc, error_code}]}
  as_of timestamptz NULL, row_count bigint NULL, hidden_counts jsonb NULL, digest bytea NULL
  columns jsonb         -- the stored column IDs in order (= export order = digest order)
  created_at, started_at, finished_at, expires_at timestamptz
  CHECK (state <> 'succeeded' OR (row_count, digest, as_of, expires_at) all NOT NULL)
  CHECK ((state IN ('failed')) = (failure_reason IS NOT NULL))
  trigger report_runs_state_edge: BEFORE UPDATE OF state, refuses any edge not in the table below
  INDEX (tenant_id, runner_account, created_at DESC, id DESC)   -- the history list (§6.6), keyset on (created_at, id)

report_run_rows (ADR-0010)
  tenant_id, run_id, row_key text (<= 200), ordinal bigint, cells jsonb, sort_keys jsonb
  PK (tenant_id, run_id, row_key); UNIQUE (tenant_id, run_id, ordinal) DEFERRABLE INITIALLY DEFERRED
  FK (tenant_id, run_id) → report_runs
  trigger: INSERT/UPDATE only while the run is 'running'; DELETE only when it is failed, cancelled or expired

report_exports (§7)  report_schedules, report_schedule_versions, report_schedule_recipients (§8)
```

```go
// package run (internal/modules/reports/run)
type State string
const (
    StateQueued    State = "queued"
    StateRunning   State = "running"
    StateSucceeded State = "succeeded"
    StateFailed    State = "failed"
    StateCancelled State = "cancelled"
    StateExpired   State = "expired"
)
func (s State) Terminal() bool          // succeeded, failed, cancelled, expired
func (s State) CanMoveTo(n State) bool  // exactly the edges below; the trigger enforces the same set

type FailureReason string
const (
    FailRunnerInactive        FailureReason = "runner_inactive"
    FailTokenRefused          FailureReason = "token_refused"
    FailRowCapExceeded        FailureReason = "row_cap_exceeded"
    FailPerDCReadCapExceeded  FailureReason = "per_dc_read_cap_exceeded"
    FailScopeTooLarge         FailureReason = "scope_too_large"
    FailQueryTimeout          FailureReason = "query_timeout"
    FailConnectionUnavailable FailureReason = "connection_unavailable" // per-DC only
    FailDefinitionRetired     FailureReason = "definition_retired"
    FailInterrupted           FailureReason = "interrupted"            // §6.3 rule 6
    FailInternal              FailureReason = "internal"
)
```

The UI and audit show the enum and its fixed text, never driver error text. A test in B4 asserts
that the Go constants and the two `CHECK` lists are the same sets.

**State transitions (every edge; anything else is refused by `CanMoveTo` and by the trigger):**

| From | To | When | Rows |
| --- | --- | --- | --- |
| `queued` | `running` | T1 of the run job | none yet |
| `queued` | `cancelled` | cancel before the job starts | none |
| `queued` | `failed` | T1 finds the definition retired (`definition_retired`) | none |
| `running` | `succeeded` | the final commit (§6.3 step 2.6, or §6.5 stage 4) | kept, read-only |
| `running` | `failed` | any `FailureReason`, including `interrupted` | deleted in the same transaction |
| `running` | `cancelled` | `jobs.Cancel` while running | deleted in the same transaction |
| `succeeded` | `expired` | `reports.retention`, at `expires_at` | deleted in batches after the flip |

- `failed`, `cancelled` and `expired` are final. **Failed and cancelled records do not become
  `expired`**: they hold no rows. Their `expires_at` is set like any other (`finished_at` + 7 days).
- `reports.retention` **deletes run records** in any final state 30 days after `expires_at`
  (`[PROPOSED]`). Until then the **record** stays readable (`GET /reports/runs/{id}`, §6.6): an
  expired run answers 200 with state `expired` and its header (`as_of`, row count, digest, scope
  applied), and a failed or cancelled run answers 200 with its state and reason. The **rows and
  files** are what is gone: a page read or file download of an expired run answers 410
  `report-result-expired`, and a page read of a failed or cancelled run answers 409 `run_failed`
  with the reason. Export create of an expired run re-runs instead (§7.1). After the record is
  deleted, every read answers 404. Audit events keep the run ID for ever.

**Cells (`report.Cell`).** `cells` is a JSON array in `columns` order. Each cell is
`[tag, value]`:

| Tag | Meaning | Value | API `ReportCell` kind |
| --- | --- | --- | --- |
| `"a"` | absent | none | `absent` |
| `"s"` | text | UTF-8 string | `text` |
| `"i"` | integer | decimal string, so 64-bit values stay exact | `integer` |
| `"b"` | boolean | `true` / `false` | `boolean` |
| `"t"` | time | RFC 3339 UTC, whole seconds | `time` |
| `"e"` | enum | the enum value's stable ID | `enum` |
| `"g"` | GUID | canonical lower-case string | `guid` |
| `"l"` | text list | array of strings | `textList` |
| `"n"` | never | none | `never` |
| `"u"` | unknown (input missing, FR-09; §3.3) | none | `unknown` |
| `"p"` | personal reference (ADR-0010 amendment 1, T-2128) | the `personal.PersonalRef` as stored by `platform/personal`: subject reference, `value_id`, field, commitment. **Never the resolved text** | `personalRef` (the API resolves it to `text` on read) |

The tags map one-to-one onto:
- the **canonical digest tags** of spec §8.3. Row B9 fixes the byte values. `u` has its own digest
  tag with length 0, distinct from `a` and `n`, so a run whose inputs were missing never has the
  digest of one where the value was absent;
- **`export.Cell`**: `"n"` maps to `export.Never()`, `"l"` to `export.Multi`, and `"u"` to
  `export.Unknown()`. Row B9 adds that constructor; it resolves to the fixed text
  `Unknown (input missing)`, as `Never()` resolves to `Never`;
- the **API `ReportCell` kinds** in the last column (`api/openapi/modules/reports.yaml`, T-0866).
  A test in B4 asserts the three sets are equal.

**`PersonalRef` cell (`"p"`, ADR-0010 amendment 1).** Report cells are persisted in `report_run_rows`
and survive an erasure, so a column that shows a personal value (a name, UPN, mail, client address;
ADR-0005 rule 12) is stored as the reference and never as the resolved text. The first users are
the audit dataset's `actor_name` and `target_name` (spec audit-dataset-history §5.4). Rules:
1. **Write.** A column the dataset marks `Personal` (a closed column attribute, set only in the
   dataset registration) yields a `"p"` cell. The run path never calls `personal.Resolve`, and
   `report.NewTextCell` on a `Personal` column is refused by the run path and by the dataset
   validator. The stored value holds no clear text. A dataset whose source holds only clear text
   cannot mark a column `Personal`; it must come from a `PersonalRef`.
2. **Read.** The page query and the export serialiser resolve a `"p"` cell through
   `personal.Resolve(ctx, ref)` at that moment, per page and per export row, in batches, within the
   reader's tenant transaction. The result is a `text` cell in the API and `export.Cell` text in
   exports; it is held in memory for the response only. `Resolve` runs under the reader's authz;
   the reader-scope fingerprint check (§6.6) still gates the page first, and `ErrTampered` fails
   the read closed with no cached fallback. An erased value resolves to `[erased]`
   (`Resolve`'s placeholder); a value the reader may not see resolves as `Resolve` decides, never
   from a cache.
3. **No sort, no filter.** A `"p"` cell has no sort key (like `a` and `u`), so the column is
   not sortable or filterable. Filtering is on the GUID and ID columns beside it.
4. **Digest.** The canonical digest takes a `"p"` cell as its own tag over the reference bytes
   (`value_id` and commitment), never the resolved text. A run's digest therefore does not change
   when a subject is erased, and the page, the API recompute and the export agree. The RP5 CSV
   parse-back recompute excludes `Personal` columns and checks them from the run's digest instead
   (follow-on in B9 / T-0963's fitness; recorded as a ticket, not done here).
5. **Exports.** An export resolves at serialisation. The About block states `names resolved at
   <generated-at>`. The export blob is stored for the run's retention (ADR-0010 rule 4), so it is
   inside our reach: a file already downloaded is the only copy outside it.
6. **Erasure and stored artefacts.** The run path records the run's distinct subject references in
   `report_run_personal_subjects (tenant_id, run_id, subject_id)` (references only; RLS + `FORCE`;
   expires with the run). Erasure calls a `reports` erasure sink in the same transaction. It
   selects, tenant-scoped, the unexpired `report_exports` rows whose run references the subject,
   sets them `deleted` and enqueues blob deletion (`blob.Sweep` is the backstop). A `deleted`
   export answers 410 at once. Stored rows stay immutable (ADR-0010 rule 2); `PurgeValues` and the
   retention job still need no knowledge of reports, because the sink is registered on
   `personal/erasure` by `compose/server`, not called from `personal`.
7. **Delivery.** Link delivery is covered by rule 6 (it points at the export). Email attachments
   and webhook payloads never carry a `Personal` column; the renderer drops it and the message
   says so.
Fitness: `Test_personal_cells_hold_no_clear_text` (reconciles AC-AD-11): run an audit report, assert
every `Personal` column of `report_run_rows.cells` decodes to `"p"` and contains no substring of the
subject's name; erase the subject; page-read the stored run and export it, and assert `[erased]`;
assert the earlier export refuses download (410) and its blob is gone, and that a mail or webhook
render holds no `Personal` column.

`u` has no sort key, like `a`, so unknown rows sort `NULLS LAST`. That is where
`unknown_input_missing` sits in every state enum's `SortRank` anyway.

**Sort keys.** `sort_keys` holds, for each sortable stored column, an order-preserving text:
- text is NFC and case-folded;
- an integer is sign-flipped and zero-padded to 20 digits;
- a time is fixed-width RFC 3339;
- an enum is its `SortRank`, zero-padded;
- an absent value has no key, so it sorts `NULLS LAST`.

`report.SortKey(c Cell, col Column) (string, bool)` is the one encoder.

### 6.3 The run job (`reports.run`, `jobs.ModeManagedTx`, timeout `[PROPOSED]` 30 min)

Every transaction below starts with `SELECT … FROM report_runs WHERE id = $1 FOR UPDATE` and
checks the state and `attempt` it expects. Two deliveries of the same job therefore serialise on the
run row, and the one that does not own the run changes nothing.

1. **T1:** lock the run. If it is `queued`, set `running`, `started_at` and `attempt` = this job
   attempt. If it is `cancelled`, stop. If it is `running`, apply rule 6.
2. **T2**, one `WithTenant` transaction holding the snapshot:
   1. `ReadScopes.For(runner chain, reports.run)`. `ErrOwnerDead` fails the run with
      `runner_inactive`; `ErrTokenRefused` fails it with `token_refused`.
   2. **Store the applied scope:** set `scope_fingerprint` to this `ReadScope.Fingerprint()`. This,
      not the create-time value, is what §6.6 compares against.
   3. Read the freshness watermarks (§6.4) **before** opening the cursor, so `as_of` never claims
      data newer than it read.
   4. `Compile`.
   5. `Exec` with batch size 2,000. Each batch is inserted with one static sqlc statement
      (`INSERT … SELECT * FROM unnest($1::text[], $2::bigint[], $3::jsonb[], $4::jsonb[])`). The
      job assigns `ordinal` in cursor order, counts the hidden groups, and feeds the digest from
      `platform/export` as rows stream.
   6. At `cap + 1` rows: roll back T2, run `CompileCount` for the message, and fail the run with
      `row_cap_exceeded {rows, cap}` (refuse and explain, FR-18).
   7. **Non-per-DC run:** in the same transaction, set `row_count`, `hidden_counts`, `digest`,
      `as_of`, `freshness`, `scope_applied`, `expires_at`, state `succeeded`, and append the audit
      event `reports.run.completed`. **One commit**, so a reader never sees a partial run.
3. **Per-DC run:** T2 commits the candidate rows with the run still `running`, and §6.5 continues.
4. **Cancel** (`jobs.Cancel`) or failure: a short transaction sets the terminal state and deletes
   the run's rows (the trigger allows that only in a terminal state).
5. **Failure reasons** are the `run.FailureReason` constants (§6.2).
6. **Interrupted runs.** A job delivery that finds its run already `running` (a retry after a
   crash, or a lease lost) does not resume it. Under the row lock it sets `failed` with
   `interrupted` and deletes any rows (per-DC candidates may exist), in one transaction, and
   appends `reports.run.failed`. The admin re-runs; a schedule fires again at its next tick. Because
   the run is never re-filled, a retry can't collide on `(run_id, row_key)`. If the first delivery
   is still alive inside T2, the second waits on the row lock and then finds `succeeded` (and
   stops) or `running` after a rollback (and fails it).

**Pages** are static sqlc queries over `report_run_rows` joined to `report_runs`
(`state = 'succeeded' AND expires_at > now()`). They run only after the §6.6 check. They order by
`ordinal`, or by `sort_keys->>@col COLLATE "C"` (two static variants, `ASC` and `DESC`, with
`NULLS LAST`), then by `ordinal`. Page size is ≤ 500, with a bound `LIMIT` and `OFFSET`. The total
is `report_runs.row_count` (ADR-0010 rule 3, FR-12). An expired run gives `ErrRunExpired` (410).

### 6.4 Freshness label (spec §8.2, D6, FR-08)

- **Source.** `inventory.Freshness` (row P1) returns
  `[]NCWatermark{Connection, NC, LastPassAt, State (ok | resync_required | paused | never_synced)}`.
  `LastPassAt` is the **last successful sync pass**, not `last_change_at`, so a quiet domain is not
  "Stale" (AC-09).
- **Covered NCs** are those of the connections the scope's terms and the narrowing reach
  (`ReadScope.Connections()`, which with a policy layer is the intersection, §4.2).
- **The label** is computed by the pure function `report.Label(ws []NCWatermark, threshold, now) Freshness`:
  - `synced` when every covered NC is `ok` and within the threshold;
  - `stale` (naming the age and the connection) when any covered NC is older than the threshold,
    `resync_required` or `paused`;
  - `not_synced_yet` lists the connections skipped.
- **`as_of`** is the oldest `LastPassAt` among the covered NCs.
- **The threshold** belongs to `inventory`: `[PROPOSED]` 60 min, set by row P1 (spec Q6).
- **"Live" is never used.** Per-DC runs add `read_from {answered, in_scope, at}` (§6.5).
- **What the API returns (T-1074).** `ReportFreshness` carries `stale[]`, one `ReportStaleSource` per naming
  context behind a stale result, oldest first: `connectionId`, `connectionName` (the display name recorded when
  the run was made, so a later rename does not rewrite the run; the id's text for a record that predates names),
  `namingContextId`, `cause` (`older_than_threshold` | `resync_required` | `paused`), `lastPassAt` and
  `ageSeconds`; and `thresholdSeconds` (null when the run covered no connection). `stale` is empty unless the
  state is `stale`. The names come from `inventory.FreshnessResult.Names` through `run.FreshnessRead`; a naming
  context has no stored name (DM-14 holds the GUID only), so it is identified by id.
- **Hidden groups on a run.** `ReportRun.hiddenGroups[]` is `run.Service.HiddenGroups`: the run's
  `hidden_counts` joined to the label and `Locked` of the preset's `HiddenGroup`s, largest first. Only groups with
  at least one hidden row appear, so the console shows "N probable service accounts hidden" from this count and
  nothing else; `locked` removes the Show control. Counts are taken after scope trimming, so they never
  disclose rows the caller cannot read. Objects checked = stored rows + the sum of the counts.

### 6.5 Per-DC reads (USR-04, PWD-03; spec §6.5, FR-10)

**Mechanism (spec Q2, decided here).** We read live: one `ReadPerDC` per candidate object. The
connector fans the read out over the domain's DCs (`read.proto`). We do not keep a stored per-DC
dataset refreshed by a sweep, because:
- the connector contract already bounds the fan-out (`max_concurrency`, a closed attribute enum);
- a sweep would read every user on every DC every day for two reports;
- the read cap of spec §6.5 is defined per object per DC, which a live read meets directly.

The port keeps this reversible:

```go
// package report
type PerDCReader interface {
    // Read returns, per object, one value per DC in scope and the coverage; it never sums.
    Read(ctx context.Context, conn authz.ObjectID, nc authz.ObjectID, objs []authz.ObjectID,
        attrs []PerDCAttr, scope PerDCScope) ([]PerDCObject, PerDcSummary, error)
}
```

Row P5 implements it over `directory/client`, through `directory.Services`. A stored-dataset
implementation could replace it later without touching the module.

**Stages:**
1. **Candidates.** T2 as in §6.3, with the run still `running`.
2. **Read cap.** `candidates × DCs in scope > 250,000` (**confirmed by T-0972**: a run exactly at the cap, 50,000 candidates × 5 DCs, completes in 93 s on PG16 and PG18 with a zero-latency reader, in 250 reader calls of 200 objects; real DC latency adds to that and is not yet measured) fails the run with
   `per_dc_read_cap_exceeded {candidates, dcs, cap}` **before any read** (AC-41).
3. **Reads.** These happen outside any transaction (ModeManagedTx, ADR-0005 rule 6), in batches
   of 200 objects. After each batch, a short transaction locks the run row, checks it is still
   `running` with this `attempt` (§6.3), and updates those rows' `PerDC` cells and sort keys by
   `row_key` (static SQL).
   - Under `PARTIAL` coverage the column label becomes "(at least)" and an empty maximum is
     `"Not confirmed"`, never "never" (AC-40).
   - `PerDCWhere` is evaluated over the per-DC cells by `report.EvalPerDC`. Rows that fail it are
     deleted in the same short transaction. This is the one predicate evaluated outside SQL, and it
     touches only values SQL cannot see. Scope trimming has already happened in SQL.
4. **Finalise** (one transaction):
   - if the sort uses a `PerDC` column, renumber `ordinal` with one static statement per
     direction;
   - stream the rows in `ordinal` order into the digest;
   - set `row_count`, `per_dc`, `as_of` (the read time) and `succeeded`.

Schedules of per-DC reports are floored at daily (§8, AC-38).

### 6.6 Who may read a run (run GET, pages, reuse, export create)

A stored run holds rows trimmed to one account's scope at one moment. Holding `reports.run` or
`reports.export` is not enough to read someone else's. `run.ReadAccess(ctx, tx, runID, chain)
(Run, error)` is the **one gate** every run read goes through: run GET, page GET, the reuse lookup
(§6.1) and export create (§7). It checks, in this order:

| # | Check | On failure |
| --- | --- | --- |
| 1 | The caller holds the operation's permission: `reports.run` for GET, pages and reuse; `reports.run` and `reports.export` for export create (route-level, before any run is looked up) | 403, as for any operation (FR-30) |
| 2 | The run exists in the tenant (RLS) **and** `runner_account = chain.Requester` | **404** `run_not_found` (it does not say that the run exists) |
| 3 | The run's rows still exist (not `expired`). **Pages only.** Run GET of an expired run answers 200 with the record and state `expired`, and export create re-runs instead (§7.1) | **410** `report-result-expired` |
| 4 | `rbac.ReadScopes.For(chain, reports.run).Fingerprint()` **equals** the stored `scope_fingerprint`, the scope applied in T2 | **409** `scope_changed_rerun`: the caller's scope (or token) differs from the one the rows were trimmed with |
| 5 | The run is `succeeded` (pages, export create) | 409 `run_not_ready` or `run_failed` with the reason |

- **Which checks each read runs**, as the contract declares them: run GET runs 1, 2 and 4. Pages
  run 1 to 5. Export create runs 1, 2, 4 and 5, and an expired run there starts a re-run rather
  than failing check 5. The creator's file download needs its route permission `reports.export`, runs 2
  and 4 on the export's run (§7.1), and answers 410 `report-result-expired` once the file has
  expired.
- Check 4 runs on every request, so a scope revoke or a narrower token stops reads at once, not 7
  days later. It costs one producer call per request; the result is not cached across requests.
- A token request carries the token layer in its fingerprint. A run created in a session is
  therefore not readable through a narrower token, and the reverse also holds. That costs a
  re-run, never a leak.
- **Expired run, export requested:** the handler creates a new run as the **caller**, with the
  caller's current scope, and the export follows that run.
- **Scheduled runs** have `runner_account` = the schedule owner. Only the owner can open them
  through the run API. Recipients get files only through §7.2.
- **`reports.schedule.manage_all`** shows schedule metadata (definition, preset, owner, recipients,
  state, last fire, last run state and row count). It never opens a run's rows or files.
- Every refusal at checks 2, 3 and 4 appends `reports.run.read_denied {run_id, check, operation}` (§10).
  `operation` is one of `get`, `page`, `cancel`, `retry`, `export_create`, `download` (B9: the creator's
  download re-checks the run scope; the export's own refusal is `download_denied`); `run.Service.Read` takes it as an argument, and `Cancel` and `Retry` supply
  their own. The refusal is answered whether or not the append succeeds. A failed append is logged at
  error level (`run_id`, `operation`, `check`, `error_class`; never the error text or a request value).
  Retry and cancel by another account (check 2) are refused as 404 and audited the same way.
- **History list** (`GET /reports/runs`, `listReportRuns`, T-0891) is not a run read, so it does not go
  through `run.ReadAccess`. It selects `WHERE runner_account = chain.Requester` ordered by
  `(created_at DESC, id DESC)` and takes no parameter that names another runner. It makes **one**
  `ReadScopes.For` call per request and sets each item's `scopeCurrent` to "fingerprint equals the
  stored one" (check 4 as data, not as a 409). Where it is false the item's `rowCount` is null. No
  refusal here, so no `read_denied` event.
- **Latest run** (`GET /reports/runs/latest`, `getLatestReportRun`, T-2083, home-report-widgets §3.2) is
  `run.Service.Latest`. It selects `WHERE runner_account = chain.Requester AND definition_id AND preset`
  (never another account, so a schedule owned by someone else that delivers to the caller is never a
  candidate: `never_run`), prefers the latest succeeded run over a newer failed one, and reports a newer
  queued or running run as `inFlight`. Header only (`rows=0`) it does one `ReadScopes.For` call and compares the
  fingerprint like the history list (`scope_changed`: no count, no rows). With `rows=10` the first page goes through
  `Service.Page` and so through `ReadAccess` (checks 1 to 5): no second gate. The page is trimmed to the
  definition's **widget profile** (`report.WidgetProfile`: `views`, at most 5 `tableColumns`, optional `widget` member of
  the definition file, validated against the definition's own columns; no profile means count only and
  `rows=10` is a 400 `no_table_view`). `stale_data` is a current run whose freshness state is `stale`.
  The response carries `asOf` and `freshness` (with `stale[]`), never the digest, parameters or scope text.
  The shipped definitions get their profiles in the shipped-library change (LOCK-hashed files).
- **Retry** (`POST /reports/runs/{id}/retry`, `retryReportRun`, T-0891) passes checks 1 and 2 only. It
  is not blocked by 3 or 4, which is its purpose. It resolves the stored `definition_id`, version,
  preset and `params` again under the caller's current scope, then takes the §6.1 create path
  (reuse window, job limit) with `rerun_of` = the source run. A source in `queued` or `running` is a 409
  `run_in_progress`.

- **SYS-03 contract (T-1720; implementation T-1743, T-1744, T-1745).** `api/openapi/modules/reports.yaml` carries, for DC
  Replication Status: ten new `ReportColumnId` values (`domain_controller`, `partition`, `partner_dc`, `last_attempt`,
  `last_success`, `consecutive_failures`, `last_error_code`, `last_error`, `lingering_risk`, `read_at`; `domain` and
  `status` are reused); `ReportRun.coverage` extended with optional `unanswered[]` (DC, reason, error code and fixed
  message, row key, read time), `notReadByCap` and `readCap` (100); and `ReportRun.replication` (pinned thresholds,
  `statusCounts` for failing, warning, healthy and not_reported in that order, `tombstoneLifetimeDays`,
  `nextReadAllowedAfter`). A DC that did not answer is **both** an `unanswered` entry and one stored row with status
  `not_reported`, so exports and the digest cannot drop it, and it is counted under not_reported, never healthy. A DC
  left unread by the cap has no row, only the `notReadByCap` count. SYS-03 reads at most 100 DCs, in DNS-name order,
  and does not refuse the run (the USR-04/PWD-03 cap refuses with `per_dc_read_cap_exceeded`). The status `status`
  sort is by severity (failing, warning, not_reported, healthy). Two permissions, distinct from `reports.run`:
  `reports.replication.read` (thresholds read; also checked inside `createReportRun` for the SYS-03 definition, like
  the export check of `reports.run`) and `reports.replication.configure` (thresholds Action
  `reports.replication.thresholds.update` with preview twin and undo pair `…restore`). The thresholds are a tenant
  setting; a run pins the values it used. `listReportManagers` (`GET /reports/managers`) is the USR-12 picker list; the
  pick travels as the existing `ReportSubjectRef`. Until the owning rows land the new operations answer 501 from `pending.go`.

**Test RP9** (row B4, listed by T-0873): `Test_run_read_bound_to_runner_and_scope`:
- a second account holding `reports.run` and `reports.export` gets 404 on GET, page and export
  create of the first account's run, by ID;
- the runner, after an assignment is narrowed or revoked, gets 409 on page and export create;
- the runner, through a token narrower than the session that created the run, gets 409;
- a `manage_all` holder gets schedule metadata and 404 on the schedule's runs;
- every refusal (get, page, cancel, retry; export create from B9) leaves a `reports.run.read_denied` event
  carrying the operation, the failed check and the run ID;
- a sink that fails on the append leaves an error-level log record and the caller still gets the refusal
  (`Test_read_denied_append_failure_is_logged`).

#### As built (T-0971, row B8)

- **Files.** `platform/report/perdc_eval.go` (fold, cells, `EvalPerDC`, tally, `DCCounter`, `DefaultPerDCReadCap` 250 000, `PerDCBatchSize` 200),
  `modules/reports/run/perdc.go` (stages 2 to 4), `job.go` (`execute` routes a definition with `PerDC` and stops stage 1 after storing the
  candidates), `record.go` (`Run.PerDC`, `ColumnLabel`).
- **Stages.** 1 candidates (T2, run left `running`; `connection_id` and `domain` ride along as unstored helper columns; SQL sort keys and
  `PerDCWhere` on per-DC columns are taken out of the compiled query). 2 cap: `DCCounter.DCsInScope` per (connection, NC), candidates × DCs
  against `Service.PerDCReadCap`; over it the run fails `per_dc_read_cap_exceeded` with `candidates`, `dcs`, `reads`, `cap` in the detail,
  rows deleted, **zero reads made** (AC-41). 3 reads: one `PerDCReader.Read` in flight at a time, at most 200 objects per call, outside any
  transaction; after each batch a short transaction locks the run, checks it is still this attempt's, writes the per-DC cells and sort keys,
  deletes rows `PerDCWhere` rejects and updates `report_runs.per_dc` progress. Cancel stops the next read (the batch transaction finds the run
  no longer running). 4 finalise: order by stored sort keys (a cell with no key sorts last), renumber ordinals, digest in that order, succeed.
- **Cells.** `PerDCFold` takes the maximum (or minimum) over the DCs that answered, never a sum; a count column shows the count at the DC of the
  latest failed logon (`PartAtWinner`). Row coverage reads "2 of 3 DCs". With a DC silent, a time with no value reads "Not confirmed" (text cell,
  Unknown to filters, never "never"); with every DC answering, unset is `Never`.
- **Run record.** `report_runs.per_dc` (progress while running; `complete`, `dcs_in_scope`, `dcs_answered`, `unreachable[{dc,error}]`, `read_at` when
  done). `Run.ColumnLabel` appends " (at least)" to value columns of a partial run; the API `coverage` has `label` and `unreachable`; the export
  header uses the same label and the About block gains a "DC coverage" line.
- **Migration 0076** lets `report_run_rows` rows be deleted while the run is `running` (per-DC filtering removes rows).
- **Not wired yet.** `Service.PerDC` and `Service.PerDCDCs` are nil in `compose/server`; until the follow-ups land a per-DC run fails
  `connection_unavailable`. Needed: a `DCsInScope` on `client.ConnectorPerDC` and the wiring (directory-engineer), calibration of the cap and a
  500k-candidate timing (B13), the coverage label and "(at least)" header on screen (B12).
- **Tests.** `run/perdc_pg_test.go`: `TestPerDCRunTakesTheMaximumOverDCsAndNamesTheDC` (AC-39), `TestPerDCRunWithADCDownIsLabelledPartial` (AC-40),
  `TestPerDCRunOverTheReadCapIsRefusedBeforeAnyRead` (AC-41), `TestPerDCRunReadsInBoundedBatchesAndShowsProgress`, `TestPerDCRunCancelStopsReading`,
  `TestPerDCRunFiltersAndSortsOnPerDCColumns`, `TestPerDCRunWithoutAReaderFailsConnectionUnavailable`; unit tests in `platform/report/perdc_eval_test.go`.

## 7. Export (spec §8.3, FR-16 to FR-22)

### 7.1 Creating and downloading an export

- **Request.** `POST /reports/runs/{id}/exports {format}` passes `run.ReadAccess` (§6.6) first:
  same runner, `reports.run` and `reports.export`, same scope fingerprint, run `succeeded`.
  - For an expired run, the handler creates a new run as the caller (§6.6). The export follows
    that run and says so: `ReportExport.rerun = true`, `runId` = the new run, `rerunOfRunId` = the
    expired one. Its file carries the new run's `as_of`.
  - The format's cap is checked against `row_count` **before** the job is enqueued. Above the cap
    the request is refused and explained (AC-24); at the cap it succeeds (AC-25).
- **Job.** `reports.export` (`ModeManagedTx`) streams `report_run_rows` in `ordinal` order through
  `export.RunToBlob`, with an adapter `run.StoredSource` (an `export.Source` and `export.Counter`).
  - The blob key is tenant-prefixed, and its expiry equals the run's.
  - **Export code never calls `reportsql`** (RP3; ADR-0010 rule 4).
- **About block.** XLSX gets a first sheet; PDF and HTML get a header. CSV carries none. The block
  is built from the run record only: report and preset, scope applied, filters, freshness, DC
  coverage, generated by and at, row count, **the run's stored digest**. The GRP-02 effective views
  add the evidence-pack summary (AC-27).
- **Digest.** Row B9 implements the canonical form of spec §8.3 **once**, in `platform/export`:
  `export.Digest(columns []string, rows iter.Seq[[]export.Typed]) [32]byte`, with test vectors. The
  run path computes it; export and API recompute it only in tests (RP5, AC-50).
- **`report_exports`** (migration 0067, as built): `tenant_id, id, run_id, rerun, rerun_of_run_id, format,
  state (queued|running|succeeded|failed|expired|deleted), failure_reason, failure_detail, attempt,
  created_by, chain, row_count, digest, byte_size, file_sha256, blob_key, file_name, created_at,
  finished_at, expires_at`. A guard trigger fixes the state edges, makes `failed`, `expired` and
  `deleted` final, and describes the file once.
- **Download by the creator.** `GET /reports/exports/{export_id}/file` is authenticated. The
  export is looked up **by its ID** under RLS. The caller must be its `created_by`, and
  `run.ReadAccess` must pass for its run (§6.6), so a scope change stops downloads too. Otherwise
  404; after expiry 410. The creator can delete an export early. That is bookkeeping: an audit
  event, not an Action (ADR-0005 rule 10).
- **`blob_key` never leaves the server.** No URL, API response or mail carries it. Every download
  resolves the export ID to the row first, and only the row names the blob.
- Every download appends `reports.export.downloaded`; every refusal appends
  `reports.export.download_denied {export_id, check}`.

- **Encoders.** Bytes come only from the P7 encoders (FR-19, FF-SP10). PDF and HTML are row B10 (built,
  §7.1b), and the UI offers only formats that exist (FR-16).

### 7.1a As built (T-0963, row B9)

- **Package `internal/modules/reports/export`.** `Service{DB, Jobs, Runs, Blob, Audit, Authz, Now, Caps, Log}`
  with `Create`, `Get`, `Delete`, `Download`; `job.go` is the `reports.export` job; `about.go` builds the
  About lines. The 4 export operations of the API are served from it (no longer 501).
- **Second permission.** The route carries `reports.export`; `Create` checks `reports.run` itself,
  through `export.Authorizer` (compose adapter `reportsAuthz` over the RBAC authorizer, tenant scope), as its
  first act, before the run is read and before a rerun could start one: 403 on both the finished and the
  expired-source path, with no row, job, file or new run. No `Authz` fails closed (403). Putting
  it in the service, not the handler, means B11's scheduled exports pass the same gate (security review F1).
- **The refusal is audited (AG-2, review F2).** A `reports.run` denial appends one `authz.permission.denied`
  event (`export.KindPermissionDenied`, the kind and shape the API host's route-level refusals use:
  Outcome Denied, Reason `permission_denied`, details `permission=reports.run`, `scope=tenant`, no request
  content) in a fresh tenant transaction. If it cannot be written, `Create` returns `ErrDenialNotRecorded`:
  503 `not-ready`, never a 403 without a record and never an approval. An authorizer fault stays an error,
  not a recorded denial.
- **Authority factor (review F3).** `reportsAuthz` carries the session's authority factor from the request's
  principal (`apihost.PrincipalFrom`), as `consoleAuthz` does. The rerun job has no principal, so the factor
  is absent there and a grant that needs it is refused: it fails closed. `reports.run` needs no factor today.
- **Caps refuse, never truncate.** `Create` checks `row_count` against the format's cap before any
  row, job or file exists (`*CapError`, names the alternative format). The job checks again (an
  expired source is rerun, so its count is known only then). `Service.Caps` may only lower the hard
  cap (`export.DefaultCap`); there is no config surface for it yet.
- **Job.** `ModeManagedTx`; it polls (5 s, at most 480 tries) while the run is `queued` or `running`,
  then streams through `run.StoredSource` and `export.RunToBlob`. Rows are read by keyset on `ordinal`
  in short per-page transactions (`run.PageAfter`), so no transaction or cursor is held while the file
  is written. `StoredSource` feeds each row it serves into `export.Digester`; the job compares the
  served digest and row count with the run's before marking the export `succeeded`. A mismatch fails
  the export `internal` and deletes the blob.
- **Rerun.** An expired source triggers `Runs.Retry` as the caller, under the current scope; the
  export follows the new run (`rerun`, `rerun_of_run_id`).
- **Blob.** `blob_key = reports/exports/<id>.<ext>` under the tenant prefix; `expires_at` = the
  run's. `ACTIVEDIQ_BLOB_DIR` (absolute path; `blob.NewFS`) enables exports. Unset, they answer 503
  `not-ready` (`ErrExportUnavailable`); the text names the setting, and the server logs a start-up WARN. Out of the
  box (M2a-F5 S2): `compose.tls.yaml` sets it to `/var/lib/activediq/blobs` on a named volume, the server image
  creates that directory owned by uid 10001 at 0700 (a fresh volume inherits it), and the lab boot sets it to a
  directory in its working dir. P2-oci checks the inherited owner and mode on a real boot.
- **Download.** Creator only (delivery links are B11). Refusals append `download_denied` with
  `check` = `exists`, `creator`, `scope` or `expired`, and answer 404, 404, 409
  `scope_changed_rerun`, 410. `apihost.Stream` closes the blob reader.
- **Delete.** A succeeded export becomes `deleted`, its blob is removed and the delete is audited.
  A failed export is a no-op 204: the guard makes `failed` final.
- **Job limit.** `run.countOpen` counts runs and exports together.
- **Audit kinds added:** `reports.export.failed` and `reports.export.download_denied` (with
  `created`, `downloaded`, `deleted`).
- **Evidence.** `Test_export_digest_equals_run_digest` (RP5), the cap, hostile-cell, audit and
  retention tests in `export/export_pg_test.go`, the API tests in `reports/exports_api_pg_test.go`
  and the 300k-row memory test `run/stored_test.go` (`TestStoredExportStreamsInBoundedMemory`).

### 7.1b As built (T-0964, row B10)

- **Formats.** `export.Formats()` = csv, xlsx, pdf, html. `Format.HTTPX()` gives the download description and
  `Format.DownloadOptions()` the extra header input of an HTML file (`httpx.WithStyleSHA256(htmlx.StyleSHA256())`,
  carried by `apihost.Stream.FileOptions`), so the one place that builds `Content-Disposition` and the CSP stays
  `httpx.Headers`.
- **Encoders.** PDF: `platform/export/pdf`, a hand-built streaming writer (no library, so no link, action,
  annotation, attachment or form API exists to call). A4 landscape, the header row repeated on every page, standard
  non-embedded Helvetica, every string a hex string; a character with no glyph in WinAnsi is drawn with a visible
  fallback glyph and a `/ToUnicode` map keeps the real code point, so extracted text equals the input. Controls, bidi
  and format characters are drawn as `⟨U+XXXX⟩`; a cell is capped at 200 lines plus a `… [truncated: N chars]`
  marker; at most 24 columns. HTML: `platform/htmlx`, a streaming `export.Encoder` over embedded `html/template`
  files (CSP meta first, one hashed `<style>`, no script or URL, every value in `<bdi>`, text cells typed as text
  for Excel). Both print the same About block as the XLSX About sheet (`pexport.AboutLine`, now shared).
  Limitation: no CJK glyphs are drawn in the PDF (the text is still in the file and extractable); an embedded
  font is a follow-up.
- **Caps.** Per-format hard caps in `export.HardCap`: CSV and XLSX 1,000,000, **PDF 5,000, HTML 20,000**;
  `Service.Caps` may only lower them. A larger result is refused before any record, job or file exists, with the
  count, the cap and every format that would take it ("This export has 5001 rows. PDF allows 5000. Narrow the
  filters or use CSV, XLSX or HTML."). The PDF encoder has its own backstop (`pdf.MaxRows` 100,000).
- **Wide reports.** A PDF page lays out 24 columns. `export.FormatsFor(columns)` drops PDF for a wider table: the
  definition view lists the formats per definition, and `Create` answers `format_unavailable` for a PDF of a run
  with more columns.
- **API.** `ReportDefinition.exportFormats` is the formats of `FormatsFor` when the host has an export service
  (a blob store is configured) and empty otherwise; it was empty before B10.
- **Digest.** Unchanged and format-independent: the job's `StoredSource` digests the rows it serves and compares
  them with the run's before the file is kept (RP5); the test loop runs all four formats.
- **Time zone.** Both encoders take a `Location`; the service passes none (UTC with the abbreviation) because a run
  records no viewer zone. Spec §8.3 wants the owner's; follow-up ticket.
- **Evidence.** `export/pdf` `TestCorpus` (PDF-01..14) with the independent oracle `export/pdf/pdftest`,
  `htmlx` `TestCorpus` (HT-xx, which also runs `httpx.Attachment` records), both fuzz targets;
  `export_pg_test.go` `Test_export_digest_equals_run_digest`, `TestHostileValuesAreInertInPDFAndHTML`,
  `TestPageFormatCapsRefuse`; `reports/exports_api_pg_test.go` `TestExportPDFAndHTMLAPI`;
  `definitions_pg_test.go` `TestDefinitionOffersExportFormats`.

### 7.2 Delivery-link downloads: authorised by the DM-84 Delivery row

A link in a scheduled mail is `GET /reports/exports/{export_id}/file` as well, and the recipient
is not the export's creator (the schedule owner is). The recipient's right comes from **the
delivery, not from the schedule's current recipient list**:

1. At fire time (§8 step 5), for each account recipient with `link` delivery, `notify` writes one
   DM-84 Delivery row: `source_ref = (report_export, export_id)`, `recipient = (account,
   account_id)`. This is the record of who was sent what.
2. On download, when the caller is not `created_by`, the handler asks
   `notify.Deliveries.ForSource(ctx, tx, source, recipient) (Delivery, bool)` for a row with this
   export ID and the caller's account. The lookup runs under RLS in the caller's tenant.
3. It then re-checks that the caller **currently** holds `reports.export` (spec FR-24) and that the
   account is enabled.
4. It serves the stored owner-scope artefact byte for byte (AC-47). The recipient was sent the
   owner's view on purpose: §6.6 does not apply to the recipient, and the delivery row is the
   authority.
5. No delivery row, a row for another account, a missing permission, or a signed-out request: 404
   (401 when signed out), plus `reports.export.download_denied`. After expiry: 410.

Consequences:
- A recipient removed from the schedule after a fire can still open what that fire sent them, and
  nothing later.
- An account holding `reports.export` that was never sent the file gets 404, even with the export
  ID.

**Test RP10** (row B11, listed by T-0873): `Test_delivery_link_authorised_by_delivery_row`:
- the named recipient downloads, and the bytes equal the artefact;
- another account in the tenant holding `reports.export` gets 404;
- the recipient after losing `reports.export` gets 404;
- the recipient after removal from the schedule still gets the earlier fire's file;
- an export ID from another tenant gets 404;
- each refusal leaves `reports.export.download_denied`.

## 8. Schedules and delivery (spec §8.4, FR-23 to FR-29)

- **Tables.**
  - `report_schedules` (DM-73): definition, preset, `RunParams`, `schedule_id` (DM-44, owned by
    `platform/jobs`), `owner_account`, `notify_only_if_data`, `state` (`active | paused |
    archived`), `pause_reason`.
  - `report_schedule_versions`: the before-image used for undo.
  - `report_schedule_recipients`: an account or an address, formats, `attachment | link`.
- **Writes are Actions** (ADR-0005 rule 10): `reports.schedule.create | update | pause | resume |
  reassign | delete`.
  - Target `Store`, inline preview diff, gate, step-up per policy, audit, and undo to the previous
    version.
  - The external-recipient confirmation is part of the preview.
  - `Plan` refuses a per-DC report more often than daily (AC-38) and an interval below 1 hour.
  - `reassign` needs `reports.schedule.manage_all` and leaves the schedule paused.
- **Preview and undo over HTTP** (ADR-0004 rule 14, ADR-0005 rule 10 as amended by T-0892).
  - Each of the six writes has a preview twin under `…/previews/<verb>`. A plan refusal is a `200` with `outcome: refused` and the codes below. The external-recipient confirmation is `requiredConfirmations` of kind `external_recipients`, and the write carries it as `confirmedExternal`.
  - Every write answers `ActiveDIQ-Operation-Id`. The family's undo pair is `POST /reports/schedules/operations/{operationId}/undo` and `…/previews/undo`, bound to `reports.schedule`.
  - Every inverse is **`reports.schedule.restore`** `{scheduleId, version}`. It is planned for the principal undoing, and is refused as `superseded` when the schedule's current version is not the one the operation wrote:

    | Undo of | Restores | Class | Checks for the undoing principal (blocked code) |
    | --- | --- | --- | --- |
    | `create` | archives the schedule ("Schedule removed. Nothing was sent." when it has not fired) | `Reversible` | the owner only (`not_owner`): archiving is a delete, which `manage_all` never does (R2) |
    | `update` | the previous version | `Reversible` | the checks of `update` for the restored content: `reports.deliver.external` and the confirmation for every external recipient it restores (`external_not_permitted`), and the scope refusals when the result is active (`report_scope_empty`, `report_scope_unsupported`) |
    | `delete` | the schedule as it was, active or paused | `Reversible` | as for `update`, over the whole restored version, and the owner only (`not_owner`) |
    | `pause` | active | `Reversible` | only the owner, as for `resume` (`not_owner`), plus the scope refusals |
    | `resume` | paused | `Reversible` | owner, or `manage_all` (the undo of a `resume` is a pause, which `manage_all` may do) |
    | `reassign` | the previous owner, **still paused** | `Lossy`: the earlier active state is not restored, and the previous owner resumes it | `reports.schedule.manage_all` (`manage_all_required`) |

  - An undo never sends anything. A fire that ran between the change and its undo stays sent and is not recalled.
  - **Who may write (TM-D30 R1, R2; one code, `not_owner`).** `update`, `delete`, `resume` and the restore of an `update`, `delete` or `create` are **owner-only**. A non-owner who cannot see the schedule gets `404`. A `manage_all` holder, who can see it, gets `403` with `errors[].code not_owner`; the preview twins answer `200 outcome: refused` with `blocked[].code not_owner`. `manage_all` is see, pause and reassign, never update or delete. `runReportScheduleNow` is owner-only and answers `404` to **every** non-owner, a `manage_all` holder included. `reports.deliver.external` is checked against the caller, who is the owner, at write time (`external_not_permitted`, R4), and against the owner again at every fire.
  - **Resume confirms (R5).** `resumeReportSchedule` takes a body with `confirmedExternal`, which must equal every external recipient classified now. A missing or partial set is `400 external_not_confirmed`; a caller without `reports.deliver.external` is `403 external_not_permitted`. The step-up predicate below applies when that set is non-empty.
  - **Held and step-up answers** (TM-D30 SX-1, SX-2, SX-4). A held write or undo answers `202 OperationRef` with `holdReason`. `create`, `update`, `resume` and the undo of any of them step up when the after-state has an external recipient. An interactive caller without a fresh MFA gets `401 step-up-required`; a token or automation is held `step_up`. `pause`, `delete`, `reassign` and run now never step up. The kernel evaluates the predicate over the canonical `Input` (SX-3, T-0980), so a recurrence-only edit of a schedule with an external recipient steps up and removing the last external recipient does not. An account recipient's mail address counts as external under SX-5. The undo route declares `401 StepUpRequired` (T-0892). The three writes get theirs from T-0979 (R6).
- **Audit fields (TM-D30 SX-8).** A `reports.schedule.*` event whose write needed step-up records `step_up: fresh` and the factor kind. A held write records the approver. A delivery failed under SX-5 or SX-6 records its reason code (spec §8.6, AC-56).
- **Fire.** A DM-44 tick enqueues `reports.schedule.fire`, which runs the owner-authority checks
  of spec §8.4 in order:
  1. Owner state and permissions. A failure gives a system pause plus `reports.schedule.paused`
     with the reason, notifies the tenant owners, and sends nothing.
  2. Create a run with the runner set to the owner. The owner's `ReadScope` is computed now, so a
     shrunk scope applies (AC-30).
  3. Export each format the recipients need.
  4. Re-evaluate every recipient against the current allowed domains and the owner's current
     `reports.deliver.external`. A failing recipient fails alone, with its reason (AC-33, AC-46).
     Per recipient (TM-D30, spec §8.4 check 3):
     - *SX-5.* An account recipient with attachment delivery is classified by the **account's mail
       address**; if external it fails with "account address is outside the allowed domains; use a
       link". A link delivery is not failed.
     - *SX-6.* An address external now and **not in the schedule's stored confirmed-external set**
       fails with "address became external; confirm it on the schedule", even when the owner holds
       `reports.deliver.external`. The owner re-confirms through `update` (step-up) (AC-53).
     - Otherwise an external address needs the owner's `reports.deliver.external` now.
     - An address that became internal needs no check.
     Each failure writes its reason code to the delivery audit event (SX-8).
  5. Hand one DM-84 Delivery per recipient to `notify`. For a link, the Delivery row carries the
     export ID as `source_ref` and the recipient account (§7.2).
- **Delivery.**
  - A ZIP is built when there are several attachments.
  - "Notify only if data" with zero rows sends nothing and records "ran, nothing to send".
  - A **link** serves the stored owner-scope artefact, byte for byte, to the named recipient
    account only, signed in and holding `reports.export` (AC-47). It is authorised against the
    DM-84 Delivery row written at fire time (§7.2).
  - Attachments above the size limit (`[PROPOSED]` 10 MB) go as a link to account recipients and
    fail for external ones.
- **Allowed recipient domains (spec Q3, decided here).** This is a tenant setting owned by
  `platform/notify` beside the SMTP settings (row P3), changed by a `notify.settings.update`
  Action. Any later mail sender reuses it. Reports only read it.

### 8.1 As built (T-0965, row B11)

Package `internal/modules/reports/schedule`, migration `0093_report_schedules.sql`, handlers `reports/schedules.go`.

- **Store (DM-73).** `report_schedules` (current version), `report_schedule_versions` (`content` is the
  AFTER-image of each version; undo restores one), `report_schedule_recipients` (current version only),
  `report_schedule_fires` (unique `(schedule, due_at)` = the idempotency key; `run_id`, `exports`,
  `recipients`, `scope_applied`). `recurrence` holds the API-shape recurrence, converted to the DM-44
  `jobs.Schedule` by `Recurrence.Jobs`. Schedules are archived, never deleted.
- **Actions.** `reports.schedule.{create,update,pause,resume,reassign,delete,restore}`. Input = the request body
  plus `scheduleId`. The inverse of every write is `restore` (modes `version`, `archive`, `reassign_back`). Plan
  holds the rules: owner-only edit (R1), `manage_all` pauses and reassigns, external recipients confirmed and
  stepped up (SX-1/SX-6), `reports.deliver.external`, the per-DC floor (AC-38), non-empty owner scope (AC-31/32).
- **Jobs.** `reports.schedule.tick` (seeded per tenant, every minute) turns due schedules into fire rows and moves
  `next_run_at`; a schedule missed for several periods fires once (coalesce). `reports.schedule.fire` is staged,
  because run and export are jobs: (1) owner checks (active, `reports.run`, non-empty scope; a failure pauses the
  schedule as the system, audits `system_paused`, tells the tenant owners, sends nothing); (2) the run as the
  owner, recording its scope (AC-30); (3) one export per format needed; (4) per-recipient re-evaluation with the
  settings in force now, each failing alone with a stable reason (`account_address_external`,
  `address_became_external`, `owner_external_not_permitted`, `no_address`, `recipient_not_active`,
  `format_unavailable`, `format_not_attachable`, `attachment_too_large`), audited `delivery_failed`; (5) one DM-84
  Delivery per recipient (attachments: one message, `RequireInternal`; links: one per format, which is what the RP10
  authority reads). Zero rows with `notifyOnlyIfData` is `nothing_to_send`. A step that must wait re-enqueues the
  fire 10 s on; a fire older than 30 min fails `run_timeout`. A crash repeats a step, never a send (delivery
  dedup key `<fire>:<ordinal>`).
- **Handlers.** The 17 schedule operations; previews are `Runner.PreviewStore` with the external set classified
  server-side; `not_owner` is 403 for a `manage_all` holder and 404 for anyone who cannot see the schedule;
  `runReportScheduleNow` is owner-only.
- **Renderer.** `schedule.Renderer` renders purposes `reports.schedule.delivery` and `reports.schedule.paused`
  (reads the blob by export id at send time). **No `notify.dispatch` Dispatcher is composed anywhere yet**: mail
  does not leave until P3/P4 wires it with these renderers.
- **Not built / deviations.** No ZIP of several attachments (one attachment per format); the HTML format is
  link-only (the mailer cannot attach it); the per-DC daily limit is checked at write time only; formats against
  the column count are not checked at write time (a bad format fails alone at fire time).

## 9. Fitness functions

The job is `fitness-reports` (`tools/fitness/reports`, **T-0873**), plus the FF-SP2 amendment.
Every check has a failing fixture.

| ID | Kind | Fails when | Enforces |
| --- | --- | --- | --- |
| RP1 | static (FF-SP2 `sqlconst`) | a conversion to `reportsql.CompiledSQL`, or a composite literal of `reportsql.Query`, appears outside `store/reportsql`; or `report.SQL` is called with a non-constant argument | P5 rule 3; §3.3 |
| RP2 | static | `(authz.ReadScope).Terms` or `.Token` is called outside `store/reportsql` (T-1474), or `authz.NewReadScope` outside `rbac` and `authz` (non-test files) | one producer, one renderer (§4) |
| RP3 | static | under `internal/modules/reports/**`, a package other than `…/reports/run` calls `reportsql.Compile`, `CompileCount` or `Exec` | ADR-0010 rule 4 |
| RP4 | test (B4) | `Test_expired_run_is_not_served`; also: the row trigger refuses an insert or update once the run is `succeeded`, and the state trigger refuses every edge not in §6.2 | ADR-0010 rules 2 and 5; §6.2 |
| RP5 | test (B9) | `Test_export_digest_equals_run_digest` | ADR-0010 rule 4, AC-50 |
| RP6 | test (B2, landed in `internal/directory/inventory`) | `Test_compiled_scope_matches_read_oracle` (property; oracle `authz.Evaluator.AuthorizeRead`, trees through the inventory writer with OU moves; §4.6) | FR-07, spec §8.1, LF-39 |
| RP7 | static | a file listed in `library/LOCK` changed | FR-03 |
| RP8 | test (B3) | `Test_derived_columns_match_reference` | FR-09, AC-49 |
| RP9 | test (B4) | `Test_run_read_bound_to_runner_and_scope` (§6.6) | §6.6; FR-07, FR-30 |
| RP10 | test (B11) | `Test_delivery_link_authorised_by_delivery_row` (§7.2) | FR-24, AC-47 |
| RP11 | test (B3, B6) | `Test_dataset_reveals_nothing_outside_scope`, run for every registered dataset (§3.3) | LF-39, FR-07 |
| RP12 to RP16 | test, static (second slice) | defined in §3.3a: scope-only duplicates, hour mask and logon columns, object-change grain and noise versions, policy rows, fragment allowlist and no new AST node | T-1124 |

FF-SP4 (report-AST vectors) and FF-SP10 (output structure) already exist in safe-primitives §8, and
`fitness-tenancy` covers RLS on the new tables.

**Note for T-0873:** RP1 also covers the constant-only `report.SQL`; RP2 also covers
`ReadScope.Token`. The job lists the test names of RP4, RP5, RP6, RP8, RP9, RP10 and RP11 and fails
when one is missing or skipped. RP11 must run once per dataset that `report.Host` registers, so
the job compares the dataset list with the test's subtests.

**As built (T-0873, runbook `reports-fitness.md`):** RP1 lives in the `sqlconst` analyzer and also
rejects the address of a `CompiledSQL` (an unmarshal target). RP2 also allows `authz/authztest`
(the test double must call `NewReadScope`) and fails non-test code that imports it. `library/LOCK`
is `sha256sum` format, covers every `*.json` under `library/`, and is append-only against the base
ref. The dataset list is every `report.Dataset` literal in non-test code, whose `ID` must be a
string constant; the RP11 subtest for a dataset is named by that ID. A check whose code has not
landed prints `pending`; the owning build ticket flips `Landed` in `tools/fitness/reports/bindings.go`.

## 10. Contributions (what `Register` registers)

| Kind | ID | Notes |
| --- | --- | --- |
| API (EP-2) | tag `reports` | `api/openapi/reports.yaml`, T-0866 |
| Action (EP-3) | `reports.schedule.create`, `.update`, `.pause`, `.resume`, `.reassign`, `.delete` | `Target: Store`; undo restores the previous version |
| Permission (EP-6) | `reports.run`, `reports.export`, `reports.schedule`, `reports.schedule.manage_all`, `reports.deliver.external` | spec §8.5; reads apply over the directory scope kinds of §4 |
| AuditKind (EP-7) | `reports.run.completed`, `reports.run.failed`, `reports.run.read_denied`, `reports.export.created`, `.downloaded`, `.download_denied`, `.failed`, `.expired`, `.deleted`, `reports.schedule.*` (the Actions), `reports.schedule.paused` (system), `reports.schedule.fired`, `reports.delivery.sent`, `reports.delivery.failed` | see below |
| Dataset (EP-8) | none | consumes `inventory.*` |
| Job (EP-5) | `reports.run`, `reports.export`, `reports.schedule.fire`, `reports.retention` (daily per tenant) | all tenant-carrying |

**What every reports audit event records** (FR-22):
- the **full initiator chain** (`authority.Chain`): the requester, then every principal acted
  through, with typed references. A token request records the token ID. A scheduled run records
  the schedule ID, with the owner as the requester. The recorder writes this as on-behalf-of: the
  schedule or token acted on behalf of the account;
- the report ID and version, the preset, the scope summary and `scope_fingerprint`,
  `Query.Hash()`, the row count and the digest, as applicable;
- for `read_denied` and `download_denied`: the run or export ID, the operation (run GET, page,
  export create, download) and the failed check from §6.6 or §7.2;
- never cell values, filter values or file contents.

## 11. Retention

- Runs, rows and exports expire after the tenant's retention setting from `finished_at`: 1 to 30 days,
  default 7 (`[PROPOSED]`). The value is read when a run or export finishes, so a change governs later
  results only; stored results keep the expiry they were given. Run and export records are still deleted
  30 days after `expires_at` (fixed, not a setting).
- `reports.retention`:
  - flips runs past `expires_at` to `expired`;
  - deletes their rows in batches of 10,000;
  - marks their exports `expired`.
- `reports.retention` also deletes the files of failed, expired and deleted exports, before their records go;
  `blob.Sweep` removes the expired artefact blobs.
- **The setting (T-0969, row B15).** `report_settings` (migration 0105, one row per tenant, `retention_days`
  CHECK 1–30, `version`; no row = 7) is written only by the configuration Action `reports.retention.set`
  (`modules/reports/retention_action.go`, reversible, permission `reports.retention.set`, held by no built-in
  role). Plan is the preview and refuses a value outside 1–30; Apply is version-checked; the audit event
  `reports.retention.set` carries `retention_days` before and after; the kernel's undo runs the inverse (the
  before-image). `run.SettingsStore` reads it in the finishing transaction (`run.RetentionIn`).

## 12. Build-ticket breakdown (for the project-manager, T-0869)

**P rows** are prerequisites outside the reports module that are missing from the board. File them
with the same owners. Existing tickets are named by ID. "AC" means reports-2a §14.

| Row | Title | Owner | Depends on | Spec FRs / ACs consumed |
| --- | --- | --- | --- | --- |
| T-0880 | `authz.ReadScope` types with the token layer and `Fingerprint` (§4.2), `authztest.ReadScope`, EP-6 `ScopeEvaluator` host, `delegation` evaluators (filed) | backend-engineer | — | FR-07; AC-06 |
| T-0881 | `ou_one_level` assignment root kind: migration and per-target `Authorize` (filed) | backend-engineer | — | FR-07; AC-06 |
| T-0882 | `rbac.ReadScopes.For` producer, read oracle `authz.Evaluator.AuthorizeRead` (§4.6), delete the old per-object post-filter (done) | backend-engineer | T-0880, T-0881 | FR-07; AC-06, AC-07 |
| T-0873 | `fitness-reports` RP1 to RP11 and the FF-SP2 amendment (filed) | devops-engineer | B1, B2 stubs | FR-03, FR-05, FR-19 (guards) |
| T-0866 | OpenAPI contract for the 2a report operations (exists) | api-engineer | this page | FR-31; AC-43 |
| P1 | inventory: per-NC sync passes and the **last-successful-pass watermark** (D6); `inventory.Freshness`; staleness threshold | directory-engineer | — | FR-08; AC-09, AC-10, AC-11 |
| P2 | inventory: rewrite descendants' `ancestry` in the move transaction; `ancestry_complete` column, set and repaired by the writer; move test (§4.5) | directory-engineer | — | FR-07; AC-06 |
| P3 | **Built (T-0950; dispatcher wiring, SMTP AUTH and the HTTP operation are follow-ups).** `platform/notify`: SMTP delivery through egress, DM-84 Delivery with per-recipient state and retries, `source_ref` and account `recipient` for links, `Deliveries.ForSource` lookup (§7.2), allowed-recipient-domains setting (`notify.settings.update` Action) | backend-engineer | EP-3 (exists) | FR-24, FR-27; AC-36, AC-47 |
| P4 | `platform/jobs`: DM-44 Schedule (recurrence, IANA zone, DST skip and repeat, missed run fires once, 1 h floor) | backend-engineer | — | FR-23, FR-28; AC-37 |
| P5 | `directory/client.ReadPerDC` plus `report.PerDCReader` implementation (bounded concurrency, coverage) | directory-engineer | B1; live connector reads (fleet tunnel mount) | FR-10; AC-39, AC-40 |
| **B1** | `platform/report`: EP-8 host (`Dataset`, `Column`, `Fragment`, `Definition`, `Query`, `Resolve`, `Cell` with the `u` tag, `Column.UnknownWhen`, `SortKey`, `Label`, `PerDCReader`), `Registrar.Dataset`, Boot table-ownership check, `Deps.Report`, flip the `ReportAst` gen binding | reporting-engineer | — | FR-03 (version fields), FR-05; AC-05 |
| **B2** | `store/reportsql`: `NewRegistry` (pre-quoting, table-name and rel checks), `Compile`, `CompileCount`, `Exec` (cursor), anchor and rel expansion (§3.3), the `UnknownWhen` checks and filter guard (§3.3), scope with token layer and narrowing rendering (§4.3, §4.4), SQL vectors, **RP6** | reporting-engineer (security-architect reviews) | B1, T-0880; RP6 also needs T-0882 (oracle) and P2 | FR-05, FR-07, FR-12; AC-05, AC-06, AC-07 |
| **B3** (built, T-0958; §3.3 "As built") | inventory: `inventory.users` and `inventory.computers` datasets, D4 policy-input tables and sync, D7 inputs, GIN index on `ancestry`, derived-state fragments, PSO `MaskAnchor` for `policy_source`, service-account signal, secret-key refusal, **RP8**, **RP11** for its datasets | directory-engineer (ad-expert consult) | B1, B2, P2 | FR-09, FR-14, FR-21; AC-12, AC-13, AC-14, AC-15, AC-29, AC-49 |
| **B4** | `modules/reports` run path: module skeleton and page, `report_runs`/`report_run_rows` migrations and both triggers, `run.State`/`run.FailureReason`, `reports.run` job with row lock, `attempt` and interrupted rule, reuse window, concurrency cap, `run.ReadAccess` (§6.6), page queries, freshness label, permissions, run audit kinds with the full chain, retention job, run API handlers, **RP4**, **RP9** | reporting-engineer (backend-engineer reviews) | B1, B2, T-0882, P1, P2, T-0866 | FR-06, FR-07, FR-08, FR-11, FR-12, FR-13 (server-side sort and filter), FR-22 (run), FR-30, FR-31; AC-06–AC-11, AC-42, AC-48 |
| **B5** (built, T-0960; §3.6 "As built") | Library batch 1: loader, `LOCK`, crosswalk search index, USR-01, USR-02, USR-03, USR-05 with presets and hidden groups, sync-interval-0 narrowing | reporting-engineer | B3, B4 | FR-01, FR-02, FR-03, FR-04, FR-06, FR-09, FR-14; AC-01–AC-04, AC-12, AC-16, AC-17, AC-18, AC-49 |
| **B6** (built, T-0961; §3.3 "As built (T-0961)") | inventory: `inventory.groups`, `.group_members` (`grp` and `mbr` row anchors, primary-group edges, effective closure, cycle findings, FSP rows, `Via` hop as `MaskAnchor`), `.ous` (in-scope subtree counts over a `FilterAnchor`), `.contacts`, **RP11** for its datasets | directory-engineer | B1, B2, P2 | FR-15, FR-06; AC-19, AC-20, AC-21 |
| **B7** (built, T-0962) | Library batch 2: PWD-01, PWD-02, GRP-01–GRP-04, CMP-01, CMP-02, OU-01, CTC-01 | reporting-engineer | B5, B6 | FR-01, FR-02, FR-09, FR-14, FR-15; AC-13, AC-19, AC-20, AC-22, AC-23 |
| **B8** (built, T-0971; §6.5 "As built") | Per-DC runs: the §6.5 stages, read cap, coverage labels, `EvalPerDC`; USR-04, PWD-03 | reporting-engineer | B4, B5, P5 | FR-10; AC-39, AC-40, AC-41 |
| **B9** | Export: `export.Digest` (canonical form and vectors, `u` tag included), `export.Unknown()`, `run.StoredSource`, About block, CSV and XLSX export jobs, `report_exports`, creator download through `run.ReadAccess` (§7.1), 410, delete, caps, export audit kinds, **RP5** | reporting-engineer | B4 | FR-16, FR-17, FR-18, FR-19, FR-20, FR-21, FR-22 (export), FR-31; AC-24–AC-28, AC-50 |
| **B10** | PDF and HTML encoders and export formats (before M2 exit). **Built (T-0964), §7.1b** | reporting-engineer | B9 | FR-16, FR-19 |
| **B11** | Schedules: DM-73 tables, `reports.schedule.*` Actions, fire job, owner-authority checks, delivery links authorised by the Delivery row (§7.2), ZIP, notify-only-if-data, `manage_all` metadata view, delivery audit kinds, **RP10** | reporting-engineer (backend-engineer reviews) | B4, B9, P3, P4 | FR-22 (delivery), FR-23–FR-29, FR-26a–FR-26d, FR-31; AC-30–AC-38, AC-45, AC-46, AC-47, AC-51–AC-57 |
| **B12** | Screens: library and `/` search, run and results grid (sort, column filters, column chooser, row count, freshness, coverage, hidden-group banner), export dialog, schedule sheet; empty, error, stale and loading states | frontend-engineer | T-0866, T-0867, B4 (then B9, B11 per screen) | FR-01, FR-02, FR-04, FR-13, FR-32; AC-44 |
| **B13** | Scale-tier calibration: row caps, sort p95 on 1M rows (ADR-0010 budget), per-DC read cap, report accuracy | test-engineer | B7, B8, B9 | FR-12, FR-18; AC-21, AC-22, AC-23, AC-39 |
| **B14** (done, T-0968; accepted 2026-11-01) | ADR-0010 to `accepted`: confirm RP3–RP5 are green in CI and update the ADR status | solution-architect | T-0873, B4, B9 | none (ADR ladder) |
| **B15** | (built, T-0969) Report retention tenant setting, 1–30 days, as a configuration Action | reporting-engineer | B4 | spec §8.1 retention |

**Coverage check:** every FR-01 to FR-32 appears in at least one row above.

**Sequencing.** Do not run two tickets on the same package in parallel:
- B1, then B2 (B3 and B6 can run in parallel with each other);
- B2 needs T-0880 to start; RP6 inside B2 needs T-0882 and P2;
- B4 needs P1, P2 and T-0882;
- B5, B7 and B8 run in order;
- B9 can run in parallel with B5;
- B11 is last of the server rows.

## 13. Open items

None for a 2a ticket. Calibration numbers marked `[PROPOSED]` (caps, timeouts, the 60-minute
threshold, the 10 MB limit) are confirmed by row B13, and the defaults apply until then.

## 14. Decisions made on this page

1. **Live per-DC reads** behind `report.PerDCReader` (spec Q2). These are reversible behind the
   port.
2. **Allowed recipient domains** are a `platform/notify` tenant setting (spec Q3).
3. **Effective password and lockout policy is resolved in the query** from the D4 tables (spec
   §6.4). This refines "policy bound as arguments", which cannot express PSOs.
4. **Edge rows need every row anchor in scope, and every other directory relation is a
   compiler-scoped anchor** (filter or mask, §3.3). Counts, `Via` labels and PSO names count and
   name only in-scope objects; RP11 checks every dataset.
5. **Hidden groups are counted, not stored.** "Show" starts a new run.
6. **A read scope has a separate token layer** AND-ed with the grant union, as per-target
   `Authorize` already does (§4.2).
7. **Scope rendering is fail-closed by construction**: parenthesised, `COALESCE` on every term
   and on the whole scope, `NULL` excludes count as excluded, zero roots and incomplete ancestry
   render `FALSE`, and narrowing has its own renderer (§4.3–§4.5).
8. **Run reads are bound to the runner and the applied scope fingerprint**; delivery links are
   bound to the DM-84 Delivery row (§6.6, §7.2).
9. **A run found `running` by a job retry is failed `interrupted`**, never resumed (§6.3).
10. **Result storage** is rows in PostgreSQL ([ADR-0010](../../decisions/0010-report-results-stored-as-rows-in-postgres.md),
   `accepted`).
11. **Unknown is its own cell, never absent or inferred** (`"u"`, §6.2). State enums keep
   `unknown_input_missing` for filtering, and dependent columns name their state in `UnknownWhen`, so
   one stored shape, one digest tag and one API kind say "input missing" (§3.3).

12. **Second-slice fragments need no AST node** (T-1124, §3.3a): aggregation stays inside constant
   fragments over compiler-scoped anchors; the closed attribute list is a preset list; run inputs reach a
   fragment only through the new `{arg.<id>}` slot, typed and bound. RP16 pins it.
13. **Change history is shown for the places the runner can read** (the change row's recorded ancestry is
   scoped, §3.3a d), and policy rows exist only for a runner who can read the domain head (§3.3a e).

## Changelog

- 2026-11-15 · T-2128 · §6.2 gains the `"p"` `PersonalRef` cell kind, resolved at page read and export through `personal.Resolve`; amends ADR-0010 (amendment 1). Resolves audit-dataset-history Q2.  Rework after security review: export-erasure sink (`report_run_personal_subjects`), delivery rule, Resolve under reader authz.

- 2026-11-04 · T-0917 · `ReadScope` gains the policy layer for a chain with an automation hop
  (§4.2, §4.3, §6.4); the fingerprint of a scope without one is unchanged.
- 2026-11-14 · T-2083 · §6.6 latest-run read (`getLatestReportRun`) and the definition widget profile (home-report-widgets §3).
- 2026-11-15 · T-2130 · §3.2 `Group` node built (`report/group.go`, `reportsql/group.go`), flags and refusals, RP11 item 4 as `<dataset>/grouped`. Review nits of T-2107 fixed: Multi is `TypeTextList` only; `object_count` dropped (the count measure and `_group_size` are what RP11 compares); N is 0 with zero groups.
- 2026-11-04 · T-1124 · §3.3a second-slice fragments (duplicates, direct reports, logon hours in a zone, noise-filtered change aggregation, policy rows), slot `{arg}`, `HourMask`, RP12 to RP16, decisions 12 and 13. No AST change.
- 2026-11-04 · T-0981 · §8 aligned with TM-D30 and spec reports-2a §8.4–§8.6: owner-only update, delete and resume with `not_owner` (was `owner_only`), run now 404 to every non-owner, resume `confirmedExternal` (R5), SX-1/SX-2 step-up, SX-5 and SX-6 in the fire checks, SX-8 audit fields. Proof: spec AC-51–AC-57 (B11).

- 2026-10-30 · T-0865 · created as the build contract ahead of the module.
- 2026-10-30 · T-0865 rework (review M1–M9): run-read gate and RP9 (§6.6); token layer in
  `ReadScope` (§4.2); parenthesised, fail-closed scope rendering and separate narrowing renderer
  (§4.3, §4.4); ancestry rewrite and `ancestry_complete` (§4.5, row P2); filter and mask anchors
  and RP11 (§3.3); delivery-row authorisation and RP10 (§7.2); RP6 oracle `AuthorizeRead` (§4.6);
  `run.State`, `run.FailureReason`, transitions and the interrupted rule (§6.2, §6.3); T-0872
  replaced by T-0880, T-0881, T-0882; audit records the full chain and denied reads (§10).
- 2026-10-30 · T-0894 · aligned with the T-0866 OpenAPI contract: `report.Cell` gains `"u"`
  (unknown, FR-09) with its own digest tag, `export.Unknown()` and an API-kind column (§6.2);
  `Column.UnknownWhen` and the no-inference filter guard (§3.1, §3.3); an expired run's record stays
  readable (200, state `expired`) while pages and downloads answer 410 `report-result-expired`
  (§6.2, §6.6 check 3 and the per-read check list); export re-run fields `rerun`/`rerunOfRunId` (§7.1);
  rows B1, B2, B9.
- 2026-10-30 · T-0956 · row B1 built: `internal/platform/report` (types, `Resolve`, strict `DecodeRunParams`,
  `Cell` with the `u` tag, `Label`, `PerDCReader` port, `Host`, `CheckTables`), `Registrar.Dataset`,
  `module.WithTableOwners`, `platform.Deps.Report`, `compose/server.bootReport`; the `ReportAst` gen
  binding now points at `report.Query`. As built, against §3:
  - `Cmp` carries `Values []Value` for `OpIn`; `RunParams.Filters` takes any `Expr` (wire filters
    have groups); there is no `Period` field (the API adapter maps it to the `days` Param).
  - `DecodeRunParams(data, def)` returns `(RunParams, preset, error)` and refuses an undeclared name
    before reading its value (`unknown_parameter`).
  - Per-DC terms are split from top-level conjuncts; a mixed term is `per_dc_misplaced`.
  - `report.SortKey` is the type; the page sort-key encoder is `CellSortKey`, built in B4.
  - Fragment validation rejects `;`, `--`, `/*`, `$`, `\`, quoted identifiers, unknown slots and
    unbalanced parentheses. The check that a fragment names no table is B2 (needs the ownership map).
  - `store/owners.Lookup` is an **empty** map: no generator exists yet, so any dataset fails Boot
    (fail closed, ADR-0003 rule 6). A `tools/gen/modules` ticket fills it; B3 needs it.
- 2026-10-31 · T-0997 · the ownership map exists: `tools/gen/modules` writes
  `internal/platform/store/owners/owners.gen.tsv` (69 tables: owner key from the migration's file name,
  write class from `-- write-class:`). `owners.Lookup` and `owners.ClassOf` now answer, so a dataset over
  a table its module owns passes Boot's `report.CheckTables` (`report_runs`, `report_run_rows` belong to
  `reports`) and one over a foreign or uncreated table still fails. B3 is unblocked. Note the owner key
  is the migration's owner segment (`inventory`, `reports`, `connection`), which is what `Dataset.ID.Owner()`
  must equal.
- 2026-10-30 · T-0957 · row B2 built: `internal/platform/store/reportsql` (§5 "As built"). Signature
  changes: `NewRegistry(opt Options, ds ...)`, `Inputs{Now, Limit}`, `Count`, `CatalogSchema`.
  RP6 moved to `internal/directory/inventory` (platform tests cannot import `internal/directory`) and
  is landed in `tools/fitness/reports`; AC-06's lab count is T-1030.

- 2026-10-30 · T-0959 · row B4 built: `modules/reports` (module, handlers, `Codec` for API params and
  views, 501 stubs for the 15 operations of B5/B9/B11), `modules/reports/run` (record, service, job,
  pages, history, retention), migrations 0064 and 0065, `compose/server/reports.go`. As built, against §6:
  - T2 does **not** hold `FOR UPDATE` for its life (a cancel would wait up to 30 min). Every T2 write is
    fenced (`WHERE state = 'running' AND attempt = $n`) and the rows trigger reads committed state, so a
    concurrent cancel aborts the next insert (`AD403` -> stopped). T1 and the failure paths lock
    (`lockRun`, then `selectRun`).
  - Freshness is read **between** two short transactions (`inventory.Reader` opens its own; nesting is
    refused); T2 re-checks the fingerprint, at most 3 tries.
  - Both guard triggers are `AFTER` triggers: row security refuses a cross-tenant write before the guard
    reads a run the caller cannot see (fitness-tenancy probes). `report_run_rows.tenant_id` also has a
    direct foreign key to `tenants`.
  - `ReadAccess` is pure (returns a denial); `Service.Read` opens the transaction and audits
    `reports.run.read_denied` after it ends. `Page` goes through `Read`.
  - `ParamsCodec.Decode(raw, def)` takes the definition (`period.lastDays` maps to its single Days param).
  - Covered NCs for the freshness label = `ReadScope.Connections()` intersected with the narrowing.
  - Cancel is audited as `reports.run.failed` with Reason `cancelled`. Token principals (a Via chain) are
    refused at 2a (403). `too_many_report_jobs` is `errors[].code` on a 429.
  - Production wiring: compose passes the composed `*rbac.ReadScopes` (T-0916, the producer search shares)
    to the reports module, whose `Register` refuses to start without it (`ErrNoReadScopes`); `noScopes` and its 503 `not-ready` fallback are gone
    (T-1151). The handler still maps `run.ErrScopesUnavailable` to 503 for any other host that builds the
    service without a producer. The catalogue is the shipped library since T-1104 (an unknown id is 404
    `definition_not_found`).
  - Page timings, 500k-row result, PostgreSQL 16, after `ANALYZE` (`TestLargeResultPageTimings`, opt-in
    via `ACTIVEDIQ_REPORTS_LARGE_ROWS`): ordinal first page 10 ms; ordinal offset 250k 254 ms; sorted
    first page 370 ms (either direction); sorted offset 250k 628 ms. Sorted pages are a top-N over
    `sort_keys ->> col` (no per-column index); offset paging is O(offset). Storing 500k rows took 59 s.
- 2026-10-30 · T-0958 · row B3 built: `inventory.users` and `inventory.computers`, migration 0061 (D7 inputs, D4
  policy tables, GIN index on `ancestry`), `PolicyWriter`, derived states with the effective policy resolved in
  SQL, RP8 and RP11 landed in `tools/fitness/reports`, `reportsql.Query.Statement`. See §3.3 "As built".
- 2026-11-01 · T-0961 · closure decision made linear (O(groups + nesting edges): memoised bound over SCCs, no per-group reach sets); privileged set adds RIDs 521, 526, 527 (third security review). See §3.3.
- 2026-11-01 · T-0961 · closure expansion decided from the current links alone (privileged first, eviction), no history dependence (second security review). See §3.3.
- 2026-10-31 · T-0961 · closure row budget (250,000 per group, 500,000 per connection), `over_budget` marker, `membership_listing`; `nesting_cut` named as a one-bit exception (security review). See §3.3.
- 2026-10-31 · T-0961 · row B6 built: `inventory.groups`, `.group_members`, `.ous`, `.contacts`, migration 0068 (group closure and dirty set, refreshed by `Populate`), `primary_group` and `in_other_groups` on users and computers, RP11 for the four datasets. See §3.3 "As built (T-0961)".
- 2026-10-31 · T-0960 · row B5 built: `internal/modules/reports/library` (loader, `LOCK`, crosswalk search, USR-01, USR-02,
  USR-03, USR-05), `HiddenGroup.Locked`, four derived columns on `inventory.users`. See §3.6 "As built".
- 2026-10-31 · T-1105 · reports API: `listReportDefinitions` and `getReportDefinition` answer from the library (the 501 stubs are
  deleted from `pending.go`); `report.ParamValue` gained `Days()` and `Enum()`. See §3.6 "Served by the API".
- 2026-10-31 · T-1074 · reports API: `ReportFreshness.stale[]`/`thresholdSeconds` and `ReportRun.hiddenGroups[]`. See §6.4.
- 2026-10-31 · T-0966 · §0: the reports console screens (library, `/` search, run and results) are built; what they read; the stale cause, connection names and hidden counts come from T-1074's fields.
- 2026-10-31 · T-0963 · row B9 built: `modules/reports/export`, migration 0067 (`report_exports`),
  `run.StoredSource` and `run.PageAfter`, `ACTIVEDIQ_BLOB_DIR`, RP5 landed. As built: §7.1a. Follow-ups:
  no scheduled `blob.Sweep` in the compose root (expired files stay on disk until swept; reads are
  already refused); the export row cap has no config surface; a rerun run can be left behind when the job
  limit refuses the export right after `Retry`. Security review F1 added the `reports.run` check inside
  `Create`; F2 its audited denial and 503 when unrecordable; F3 the adapter test and authority factor
  (see §7.1a).
- 2026-11-01 · T-0964 · row B10 built: `platform/export/pdf` (+ `pdftest`), `platform/htmlx`, PDF and HTML formats with
  caps of 5,000 and 20,000 rows, per-format `HardCap`, `FormatsFor`, `exportFormats` served by the API. As built:
  §7.1b. Follow-ups: the owner's time zone on a run; an embedded font for CJK in the PDF.
- 2026-11-04 · T-0971 · row B8 built: per-DC run stages, read cap, coverage labels, `EvalPerDC`, USR-04 and PWD-03 (§6.5 "As built"); `DCCounter` port; migration 0076.
- 2026-11-15 · T-2107 · §3.2 amended for EB-5: closed `Group` node, `Column.Groupable/Numeric/Multi`, 1,000-group cut-off with N by window count, `(none)` as `IS NULL` drill-through, RP11 extended to grouped runs. Follow-ups: build and fitness tickets (see T-2107 note).
