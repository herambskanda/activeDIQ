---
title: "Runbook: CI, build and the repository scaffold"
date: 2026-10-02
updated: 2026-10-28
status: draft
owner: devops-engineer
ticket: T-0014
---

# Runbook: CI, build and the repository scaffold

Standard: `knowledge/development/standards/ci-gates.md`. Layout: blueprint §1.

## Prerequisites

`go` (any 1.21+; it downloads the pinned 1.27.5 toolchain on first use, so the machine needs
network access once), `node` ≥ 22 with `npm`, `python3`, `make`, `bash`. Everything else is installed
by the targets: web packages by `npm ci`, gitleaks by `make secrets-install`.

## Everyday commands

| Task | Command |
| --- | --- |
| The full gate (what the merge needs) | `make ci` (about 25 s warm) |
| Just lint / tests / fitness / build | `make lint`, `make test`, `make fitness`, `make build` |
| Format everything in place | `make fmt` |
| The cheap checks first (T-2313, <= 5 min, no Docker) | `make prescreen`: lint-go, gen-check, gen-modules-check, gen-api-check, lint-api, the Docker-free fitness rules (sso, proto, safeprim, corpus, objectid, grantbootstrap, disclosure, fleet-ca-scope, merge-order), workflows-check, secrets-scan, vuln-scan and the repo-scanning Go tests (`prescreen-gotests`). It runs every check and lists all red ones. Not part of `make ci`; `make ci` still runs everything |
| Prove each prescreen check goes red on a violation | `make prescreen-proof` (clean tree needed, ~5 min, mutates and restores the tree) |
| Prove the gates still fail on violations | `make ci-proof` |
| The opt-in scale job (T-2008) | `make test-scale` (sets `ADIQ_SCALE_FULL=1`; `SCALE_TIMEOUT=45m` by default) |
| List all targets | `make help` |

## Fresh clone

```bash
git clone <repo> && cd activediq
make ci        # installs web dependencies from the lockfile, then runs every gate
```

If `make ci` fails on a fresh clone, that is a bug in the scaffold; file an `ops` ticket.

## When a gate fails

- **`gofmt`**: run `make fmt`.
- **`go mod tidy -diff`**: run `go mod tidy` and commit `go.mod`/`go.sum`.
- **`gen-modules-check`** (T-0997; the table ownership map): a new migration table needs a `-- write-class: <table> config|system` line
  directly above its `CREATE TABLE` (`config`: a principal changes it, so writes are Actions that take a `step.Step`; `system`: bookkeeping its
  owner writes, the closed list in ADR-0005 rule 10; a partition takes its parent's class). The owner key is the migration's file-name
  segment. Then run `make gen-modules` and commit `owners.gen.tsv`; never edit it. A `DROP TABLE` or rename needs `tools/gen/modules`
  extended first (the generator refuses it rather than guess).
- **`gen-api-check`** (stale or missing generated file): run `make gen-api` and commit the result; never edit a `*.gen.*` file.
  **`lint-api`**: vacuum findings on the bundled contract. Both: `runbooks/api-contract-workflow.md`.
- **`fuzz-saml`** (T-0490; `tools/ci/fuzz-target.sh`): `FuzzSAMLComplete` found a forged or replayed login. Go writes the crasher to
  `internal/platform/authn/sso/saml/testdata/fuzz/FuzzSAMLComplete/`; reproduce with `go test ./internal/platform/authn/sso/saml -run FuzzSAMLComplete`,
  fix the verifier (never the oracle), and commit the crasher file as a regression seed. Runs 60s; `make fuzz-saml SAML_FUZZ_TIME=5s` for a quick local run.
- **`fitness-connector-repl`** (T-1724, connector-contract v1.3 RX1-RX6; part of `make fitness`; every message starts with `path: [RXn]`):
  *RX1* a file outside `internal/connector/ad/replxml` imports `encoding/xml`: move the parsing into `replxml`; only if it reads no DC value, add
  `<path> | <reason>` to `tools/fitness/connectorrepl/xmlusers.txt` **and** name the path on the contract page (RX table paragraph). *RX2* `replxml`
  imports `net`/`os`/`reflect`/..., builds a non-strict decoder, sets `CharsetReader`/`Entity`, or its `xml.Directive` case does not return: fix the decoder.
  *RX3/RX6* a bound test (`Test_replxml_hostile_corpus`, `TestReadReplicationStatus_no_repsFrom`) failed, skipped or vanished, or `repsFrom`/`repsTo`
  appeared in a non-test connector file. *RX4* a `FuzzDecode*` target is missing or skips, or a committed crash input fails its replay.
  *RX5* is in `fitness-proto` (`[RX5]`): the ReadReplicationStatus request grew a string/bytes/Dn/Any/binary switch, the enum, `OPERATION_..._STATUS = 9`,
  server streaming or the ten-RPC count changed; that needs a contract version bump, not a lint edit.
- **`fitness-connector-repl-fuzz`** (in `make ci`, 60 s per target; `CONNECTOR_REPL_FUZZ_TIME=5s` locally) and **`fitness-connector-repl-nightly`**
  (`.github/workflows/fitness-nightly.yml`, 02:23 UTC, 10 minutes per target): a crash prints `[RX4] ... crash input internal/connector/ad/replxml/testdata/fuzz/<Target>/<hash>`.
  Go has written that file; **commit it before the fix merges** (it is the regression seed, replayed by every `make fitness-connector-repl`), reproduce with
  `go test ./internal/connector/ad/replxml -run <Target>/<hash>`, then fix the decoder (never the invariants). On the nightly run the crash files are printed in the log's last step.
- **`vuln-scan`** (T-0010; `go run ./tools/vulnscan`, govulncheck pinned in `tools/vulntools`): each line names an OSV
  id, the vulnerable symbol your code reaches, the module and the fixed version.
  - *Called vulnerability*: upgrade the module (`go get <module>@<fixed>`, `go mod tidy`) or, for a standard-library
    id, the Go toolchain. If it cannot be fixed yet, add an entry to `tools/ci/vuln-allow.json`:
    `{"osv": "GO-…", "reason": "…", "ticket": "T-NNNN", "expires": "YYYY-MM-DD"}`, with a ticket that owns the fix.
    An entry covers its OSV id in every module that carries it. Imported-but-not-called findings are not gated.
  - *Allow entry expired* or *matches no finding*: fix the finding and delete the entry, or renew it with a new reason and
    date. A renewal is visible in review.
  - *Database could not be read* (`cause: the vulnerability database …`): the scan is not skipped. Check the network or
    proxy, or point `GOVULNDB` at a mirror: `GOVULNDB=https://mirror.example/vulndb make vuln-scan` or
    `GOVULNDB=file:///srv/vulndb make vuln-scan` (a copy of the database in the
    [Go vulndb layout](https://go.dev/security/vuln/database#api)). Air-gapped CI keeps such a mirror up to date.
- **`fitness-stack`** (F1–F5, ADR-0001): the message names the file, the check and the ADR rule.
  `make fitness-stack` re-runs it alone; `go run ./tools/fitness/stack -checks F1,F5 -skip-build`
  runs a subset without the cross-build. The fix is in the code, not the manifest, unless a real
  exception is needed: that takes a ratified ADR first, then a manifest entry
  (`standards/ci-gates.md`, "fitness-stack in one page").
  - F1 on a new file: move it into its zone, or rewrite it in the zone's language.
  - F2 `build tag`: custom tags are for tests (`lab`, `windowslab`, in `_test.go` only). OS-specific
    Go goes in a declared platform-adapter package.
  - F3: remove the import. A second stateful service needs its own ADR.
  - F4 `no licence-register row`: add the row to the register first (CLAUDE.md rule 9), exact
    package path in backticks in the Project cell. A transitive copyleft hit means picking another
    library, or an ADR plus a `licenceExceptions` entry.
  - F5: set the ADR's status through the `adr` skill first.
- **`fitness-api`** (A1, A3, A5, A7 static, A8, A10, A11, A12, A13, A15 document half, ADR-0004): `make fitness-api` re-runs it alone;
  `-checks A1` runs one. It prints a line per check A1-A15: `active`, `active ...; inactive part: <what is
  missing>` (a check whose runtime half has no input yet), or `inactive (<missing input>)`. It exits 0 while
  anything is inactive: **a green run is not "the contract is fully checked"**, read the table. ADR-0004
  stays `ratified` until no line says inactive and no active line has an inactive part.
  A2 is not re-run here: `tools/gen/api` rejects the dialect (`make gen-api-check`) and vacuum lints it
  (`make lint-api`), both in `make ci`; its line stays inactive until the ADR's owner decides that
  delegation satisfies A2.
  - A1: the message names the file, line and the rule 1 clause. Move the file to a rule 1 place
    (`openapi.yaml`, `shared/`, `modules/<id>.yaml`, `platform/<pkg>.yaml`), or create the module or
    kernel package it belongs to; give an operation its file's one tag; rename the duplicate; move a
    shape two tags need to `shared/`. A stale bundle is `make gen-api` (that gate is `gen-api-check`).
  - A13: every `policy.yaml` entry needs `reason` and `ref` (an `AN-n` row or a `TM-` section) and
    must name something that exists (`operation`, `method`+`path`, `permission`, `schema`). Delete the
    stale entry or fix the name. An entry with `host` fails until the apihost hostname-binding table
    exists (A4's input): do not work around it, raise it on the A4 ticket. An `AN-n` must be a row of the
    threat model's anonymous allow-list, and every `anonymous` entry cites one (`TM-` tokens are
    shape-checked only; resolving them is a follow-up). A repeated mapping key anywhere in a file under
    `api/openapi` fails (A13 for `policy.yaml`, A1 for the rest): merge the two blocks. Entry fields: `api/openapi/policy.yaml` header.
  - A3 (document half): every operation has exactly one `x-permission` (a permission ID, `authenticated`
    or `anonymous`). `anonymous` needs `x-activediq-anonymous: AN-n` (an operation row of the allow-list)
    and a `policy.yaml` `anonymous` entry citing that AN-n; `authenticated` needs a `policy.yaml`
    `authenticated` entry; a policy row may not name an operation that declares a real permission. The
    runtime half (a permission nobody declares in the EP-6 catalogue) is the printed inactive part.
  - A5 (static half): `web/src/api/` holds the generated files, `client.ts`, its test and the README
    only; `schema.gen.d.ts` has an entry per operation and every `x-activediq-enum: open` schema widened
    with `| (string & {})` (run `make gen-api`); a `*.test.ts` there assigns an unknown string to a
    generated open enum so `tsc` (lint-web) fails if the widening is lost; `web/eslint.config.js` keeps
    the rule 12 bans. The real ESLint run on `web/proof/api-client-violation.ts` is in `make ci-proof`.
  - A7 (static half): no `encoding/json` import in `internal/**` or `cmd/**` (tests and tools may), no
    `AllowInvalidUTF8`, `AllowDuplicateNames` or `MatchCaseInsensitiveNames`, no `GOEXPERIMENT` value
    containing `nojsonv2` in a Makefile, script, Dockerfile, env or CI file. Existing v1 importers are
    listed in `tools/fitness/api/json-v1-baseline.txt` (migration: T-0064). The list only shrinks: a new
    importer fails, a listed file that no longer imports v1 fails until its line is deleted, and a line
    absent from `main:tools/fitness/api/json-v1-baseline.txt` fails (growth is caught against main; an
    unresolvable `main` in a git checkout is an error, a shallow clone needs `git fetch origin main`).
  - A8 (linter half): nothing reachable from a response, response headers included (a header name
    matching the secret list, or a header schema with a secret marker, fails; through `$ref`, `items`, `oneOf`,
    `additionalProperties`) may carry `x-activediq-secret`, `writeOnly`, `format: password` or a
    property matching the rule 9 name list (exact or camelCase suffix: `adminPassword` yes,
    `passwordLastSet` no), unless the operation is in `policy.secretResponses`; no credential-named
    query parameter (snake and kebab spellings count), no `apiKey` scheme `in: query`; a
    `secretResponses` operation is class `reveal` with a `secret.*` or token-creation permission.
  - A10: every operation is `x-activediq-stability: preview|stable`; `deprecated: true` needs
    `x-activediq-sunset` (a release, `1.4.0`) and the reverse. Against `main` (and the latest `v*` tag
    once one exists) the stable operations of the committed bundle are diffed with the pinned oasdiff
    (`tools/apitools`, `go tool oasdiff`); a breaking change, a stable to preview demotion or an early
    removal fails: ship a new operation and deprecate the old one. `main` must resolve (in a shallow
    clone: `git fetch origin main --tags`); outside a git checkout the diff is skipped.
  - A11: every 4xx/5xx/`default` response is `application/problem+json` with
    `shared/problems.yaml#/components/schemas/Problem`, and any example `type` is one of the catalogue's
    (the example types of `shared/problems.yaml` `components.responses`); no `http.Error` or
    `WriteHeader` in `internal/**` outside `apihost` (tests exempt). Prefer `$ref` to a catalogue response.
  - A12: `x-activediq-limits` holds `class` (read, write, bulk, auth, reveal, secret, anonymous) and
    `maxBodyBytes` only; anonymous operations use `anonymous` or `auth`; a non-JSON or binary body needs
    `maxBodyBytes`; above 16 MiB needs a `policy.largeBodies` entry; an operation taking `SecretInput`
    is class `secret`, declares `maxBodyBytes` of at most 65536 and has a JSON body.
    An operation with no request body takes none at all: the generator emits `MaxBody: 0` and apihost answers
    `413 /problems/payload-too-large` to any `Content-Length > 0` or `Transfer-Encoding` before authentication (TM §7.6 AN-1).
  - `[ADR-0004 self-test]`: the check read fewer operations or entries than a plain text count or
    the committed bundle shows. Fix the reader (`tools/fitness/api/tree.go`), never the assertion.
  - An inactive line ending `[INPUT NOW PRESENT: ... overdue]` means a subject landed (operations,
    `apihost.Build`) and its check has not; it does not fail the job but the ADR cannot be accepted.
    Implement the check, with a failing fixture (`check_test.go`, `check_static_test.go`) and a `tools/ci/proof.sh` case, and remove its `needs` text in `inactive.go`.
- **`fitness-profiles`** (P1, P4 telemetry, P7, U1, U2 and the activation table, ADR-0002): `make fitness-profiles`
  re-runs it alone and prints the activation table first. `-checks P1,U2` runs a subset.
  - P1 domain code: take the compose import, environment read or profile-named identifier out of
    domain code; pass a value in from the composition root instead, or name the *capability*
    (`directory.ad`), never the profile. Profile logic belongs in `internal/compose/**`.
  - P1 capability asymmetry: both self-hosted manifests get the capability, or the solution-architect
    adds an ADR-cited `Exceptions` entry to the manifest first.
  - P4 telemetry (T-0135, TM-TB17-T8): a log line in a function that has a tenant in scope (a `tenant.ID`
    parameter, variable or receiver field) must pass `"tenant_id"` or log through `With("tenant_id", ...)`;
    a Prometheus-style metric constructor must list the label `tenant_id` in a `[]string` literal; a map in a
    struct field or package variable named `*cache*` (or in a `*Cache` type) is keyed by `tenant.ID` or a struct
    with a `tenant.ID` field. Fix the code. A platform-scope or one-tenant-per-instance case is a
    `p4.exempt` entry in the manifest (`path` = `file`, `file#Func` or `file#Name`, a ratified ADR, a reason);
    a stale entry fails. The check is syntactic: it cannot see a log line whose tenant is only in a context.
  - P7: delete the branch (`git branch -D <name>`, and the remote copy); only `main` and
    `factory/T-NNNN` exist.
  - U1: remove the module. Ported UEM or PatchIQ code is copied with its source named in the commit
    and placed under `internal/platform/`; it is never imported or `replace`d.
  - U2: the platform root imports nothing from the directory domain, connector, modules or compose.
  - Activation (`activation table P2-oci: ... not implemented`): a subject has landed (an installer
    directory, the first connector package, the updater, the agent protos) and its check does not
    exist yet. Implement the check and register its `command` in
    `tools/fitness/profiles/manifest.json`; never delete the row. A new subject path is a change to
    the row's `paths` and is reviewed like a rule change.
  - Deferral (`activation table P2-oci: deferral ...`, ADR-0002 erratum E-3): a row may carry
    `"deferral": {"ticket", "expires", "adr"}`, which prints `ACTIVE, DEFERRED (T-NNNN until
    YYYY-MM-DD)` instead of failing. It is valid only while the row has no `command`, the ticket is
    `T-` and four or more digits, the expiry (UTC date) is today or later, and the "Activation
    deferrals" table of the named ADR (in `decisionsDir`, ratified or accepted) lists the same
    check, ticket and expiry. Editing the date in the manifest extends nothing: extend by an
    amendment line and a new table row in the ADR. When the check lands, add its `command` **and
    remove the deferral** in the same change, or the job calls the deferral stale.
  - Deferral warning (T-2593): from `deferralWarnDays` (14, in the manifest) days before its expiry a
    valid deferral prints `fitness-profiles: WARNING: deferral of <check> (ticket <T>) expires …` and
    the job still passes; the factory's daily deferral watch raises a P0 ticket when the deferral's
    ticket is not moving (`factory/README.md`, "Deferral expiry watch"). `0` switches the warning off.
  - Lab runs the table cannot do yet (P2-msi on a `windows-2025` runner, P3 against the Samba lab, P6
    with egress denied) are the registered commands' job; the lab and runner must be documented
    in a runbook by the ticket that registers them.
- **`fitness-modules`**: the message names the file, line and blueprint rule. Fix the import. Do not
  edit the rule to pass; a rule changes only by amending the blueprint/ADR.
- **`fitness-objectid`** (T-0180): fails on any conversion `authz.ObjectID(x)` (any spelling: alias,
  rename, dot-import) outside package `authz` and its tests, as `file:line:col`. Fix: build the value
  with `authz.ObjectIDFromOctets` (raw objectGUID bytes) or `authz.ParseObjectID` (text); `guid.GUID`
  is also `[16]byte` but its byte order differs. Type errors in other packages are printed as
  warnings (the build gate owns them). Proof: `go test ./tools/fitness/objectid` (positive and negative fixtures).
- **`fitness-sso`** (T-0211, console-sso.md §13): FIT-SSO-1 and FIT-SSO-2. Output lines name the file and
  line (`internal/platform/x/y.go:3: imports github.com/russellhaering/goxmldsig; only
  internal/platform/authn/sso/saml may`), the go.mod line, or the check number (`saml: SAML-7 is cited by
  no corpus record`). Fixes: move the parsing into `sso/saml` or `sso/oidc` (never widen the fence, which
  changes only by amending the spec); raise the module in `go.mod`; add a corpus record that cites the
  number (records are `sso/testdata/corpus/{saml,oidc}/<id>.json`, spec §10.1) and make sure `TestCorpus`
  in that package runs it as a subtest named `<id>`. The check numbers are read from the spec's tables, so
  adding a check to §4 or §5 turns this red until a record cites it. A deleted record, or one whose subtest
  is missing or skipped, fails the same way for OIDC (T-0911) as for SAML. Proof: `go test ./tools/fitness/sso` and the `fitness-sso` cases of `make ci-proof`.
- **`fitness-grantbootstrap`** (T-0808): fails on any identifier or string mention of `GrantBootstrap`
  outside `internal/compose/server/localaccount.go`, the method declaration in
  `internal/platform/rbac/grants.go` and `_test.go` files, as `file:line:col`. `GrantBootstrap`
  skips the grantor's own-authority check, so only the first-account CLI may call it (and the method
  itself accepts only `rbac.BootstrapPrincipal`). Fix: use `rbac.Grants.Grant`, which requires the
  actor to hold what it grants. Proof: `go test ./tools/fitness/grantbootstrap` (a new reference fails).
- **`fitness-update`** (T-0139): TM-F-UPDATE, see `tm-f-update.md`.
- **`fitness-disclosure`** (T-0258): checks `SECURITY.md` and `.well-known/security.txt`
  (RFC 9116). It fails **30 days before `Expires`** on purpose: that failure is the renewal job.
  Renew by setting `Expires` to a date 9–12 months ahead (RFC 3339, UTC), and change `Contact` only
  together with the channel named in `SECURITY.md` (the check requires both to match). Do not move
  the date without reading `SECURITY.md` for anything stale. Owner: security-architect.
  It also checks advisories (T-0260): the message names `security/advisories/<CVE-ID>/advisory.md` or
  `record.json` and what differs. Fix the advisory or the record so that both say the same thing; never
  change the score to make the files agree without the second scorer
  (`security-disclosure.md` §3.2). If the gate says `target_met` is wrong, the advisory must admit the miss.
- **`fitness-keys`** (FF-KEY-1..6 of `keys-custody-design.md` §7; T-0525): `make fitness-keys` (needs Docker for FF-KEY-1 and the bound database tests). A violation prints `file:line CHECK [rule]: …`. FF-KEY-2/3/5 are source scans (`-static-only` runs just those; `internal/compose/server` is the only place that may name the KEK settings, and `internal/platform/keys` the only owner of `tenant_keys`). Parts whose code has not landed are printed `pending` on every run (not a pass): the boot checks and `keys provision --missing` (FF-KEY-4/5), `installation_kek` privileges, the problem-body/audit non-leak and transition property test (FF-KEY-6). The ticket that lands each removes its `pending` line and adds the test to `bindings.go`; when `Rotate`, `ShredTenant` or `OpenMaintenance` land, add their allowed caller packages to `callersAllow` in `static5.go` in the same change.
- **`fitness-fleet-ca-scope`** (ADR-0008 fitness items 1-6, TM-TB6-T15..T18; T-0738): `make fitness-fleet-ca-scope` (no Docker). A violation prints `file:line FCS-n [rule]: …`. Code that has not landed (the server CA, `SignServerLeaf`, `dial.PinnedRoots`, the `fleet_server_ca` migration) is printed as `pending`, which is not a pass: **ADR-0008 stays `proposed`/`ratified` until nothing is pending.** Each build ticket of the ADR lands its tests and then flips `Landed: true` on its row in `tools/fitness/fleetca/bindings.go` using the test names listed there (a test that exists while its row is not landed fails, and a landed test that is missing, failed or skipped fails). The static rules switch on by themselves when their code appears; a `fleet_server_ca` migration without `SignServerLeaf` fails. The rules' own failing fixtures are `go test ./tools/fitness/fleetca`; the real CLI is proven failing and passing in `make ci-proof`. When the last pending line disappears, ask solution-architect to move ADR-0008 to `accepted`.
- **`fitness-audit`** (A1–A9 of ADR-0005, TM-F-AUDIT; T-0133): `make fitness-audit` (needs Docker).
  - **A1** runs the real migrations in PostgreSQL 16 and 18 containers and prints
    `A1 <rule> [<table>]: …` for a runtime-role privilege (UPDATE/DELETE/TRUNCATE on the audit tables,
    UPDATE on the personal and secret side tables, anything beyond SELECT/INSERT/UPDATE on
    `audit_head`), a missing or disabled genesis trigger, a trigger that accepts a head other than
    `seq 0` with the tenant's `hash_0` or keeps a caller-supplied `at`, and a runtime role that owns
    `audit_head`, is a superuser or can `SET session_replication_role`. Fix the migration or the role
    bootstrap, never the check.
  - **A2, A3, A5, A6, A9** run the tests listed in `tools/fitness/audit/bindings.go` and fail with
    `test-failed`, `test-skipped` (no Docker is a failure, not a pass) or `test-missing` (renamed or
    deleted: update the binding in the same change, with the reviewer's eyes on it).
  - **A4, A7, A8** and the alerting half of A6 are printed `pending` with the owning ticket (T-0638,
    T-0639, T-0640) on every run. Whoever lands the guarded code lands the check and deletes the line.
  - Proof: `tools/fitness/audit` tests (one mutation per A1 rule) and `tools/ci/proof.sh`.
- **`fitness-operation`** (O9 of ADR-0005, the kernel import DAG): `make fitness-operation` prints every
  package of the `dag` block as `existing` or `pending`, then the violations as
  `file:line: O9 [rule 13] <importer> imports <imported>; …` with what the importer may import.
  - The source is the `dag` block in ADR-0005 rule 13, read on every run. To change a direction,
    amend the ADR (the `adr` skill) and the check follows; never edit the tool to pass.
  - A violation is fixed by moving the type or the call down to the package the block allows
    (usually `authority` or `operation/step`), not by adding the edge. `(anything operation may
    import)` means the row of `operation` itself.
  - `pending` packages are not checked until they exist; a `self-test` finding means the
    `internal/platform/<name>` mapping found none of the listed packages while the tree has them
    elsewhere. O1 (step escape) also runs `tools/analyzers/stepescape` type-aware: the module must build first. To exempt a deliberate smuggle in a test, put `//fitness:allow-step-escape <reason>` on or above the line (test files only). O2 (write surface) also runs `tools/analyzers/connwrite` type-aware in the same load as stepescape (a violation reads `file:line: O2 [rule 2] …` like the syntactic ones; outside `internal/directory/client` it also rejects any call, tuple, conversion or function value (a bare `s.Connector`) that carries the client — the `hold(s.Connector(..))` / `any` + `reflect` laundering route — and `reflect`/`unsafe` imports in non-test files of packages that import the client; to hold a read-only view of the client, declare a narrow interface without Plan/Apply, never an alias of `ConnectorClient`; the exemptions apply to the top-level `internal/proto` and `internal/directory/client` only, judged by the path below the module root, so a nested `cmd/<x>/internal/…` directory of the same name is checked like any other package; the `_test` suffix is dropped only for a genuine external test package — `package x_test`, `_test.go` files only, in the directory of `x` — so a real directory named `internal/proto_test` or `internal/directory/client_test` is checked like any other package; the `_test.go` allowances use the file's real name, never a `//line`-adjusted one, so a non-test file cannot pose as a test). O2 (write surface) and the SQL half of O4 (state column) run on every invocation; violations read `file:line: O2 [rule 2] …` / `O4 [rule 3] …`. O3 (below) runs on every invocation; O5–O7 print `pending <id> … (owner T-…)` until their code lands (T-0392); the owner replaces the pending entry in `pendingChecks` (tools/fitness/operation/main.go) with the check. A pending line is not a pass.
  - **O3 (configuration writes, ADR-0005 rule 10 "The O3 rule", T-0391)** type-checks the module once per ship target (non-test code under `internal/` and `cmd/`, default build tags; `lab`-tagged files and the test-support packages are not judged) and finds every `Exec`/`Query`/`QueryRow`/`CopyFrom`/`Queue` whose constant SQL writes a table that `owners.ClassOf` calls `config`. Each write root must be guarded: (a) an exported function with a `step.Step` parameter, no `store.Tx`/`*store.DB` parameter, no `store.DB` call, writing only in `s.Tx()`; (b) a `system` row of `tools/fitness/operation/o3-writers.json`; or (c) an unexported helper called only from guarded functions of its package. Output: `fitness-operation O3: <sites> SQL write site(s) …`, then one `pending O3 <package> <Func> [tables] (T-nnnn)` line per `convert` row (a baseline entry, never a pass), then violations as `file:line: O3 [rule 10] …`.
    - **To fix a violation:** make the writer take the `step.Step` (an Action, rule 2) and write in `s.Tx()`; do not add a row. A new `system` row, or a new table on one, is an amendment to ADR-0005 (the `adr` skill). A new caller of a `system` row in a non-widening category needs a reviewed edit of its `callers`. A new caller or row in a widening category (`bootstrap`, `attestation`, `enduser-enrolment`) must first be added to the ADR's ```` ```o3-widening ```` block (security-architect reviews); O3 fails when the block and the JSON differ in either direction.
    - **When a `convert` ticket (T-1228…T-1232, T-1246) lands:** delete its row, and remove the function from any `system` row's `callers` and from the `o3-widening` block, in the same change. O3 fails a stale row, a stale caller, a malformed row (unknown category, no reason, callers or ticket, duplicate, a table that is not `config`), SQL it cannot fold (not a constant, not `CompiledSQL`), and a migration function, `DO` or trigger body that writes a `config` table (top-level backfill DML is allowed). A single-quoted function body in a migration fails closed.
    - **Cost:** about 30 s (five ship-target loads). Proof: `go test ./tools/fitness/operation -run 'O3|SQLWrites'` runs fixture modules for every failure class and the real tree (`TestO3OnTheRepository`).
  - **O8 (pipeline behaviour, T-0393)** reads `internal/platform/operation/o8_manifest_test.go` (it parses the Go source; the list is never copied into the tool), then runs every test the manifest names with `go test -json -count=1` and fails, as `<dir> <Test>: O8 [pipeline behaviour] …`, when a named test is missing (renamed or deleted), fails, is skipped, or has a skipped subtest. **No Docker is a failure, not a skip**: the Postgres tests need the Docker daemon, exactly as `fitness-audit` does. A clause the manifest lists as a `Gap` prints `pending O8 <id>: T-nnnn …` (today the non-ancestry scope roots on T-0824, undo of a failed item T-0830, the Provenance implementation T-0831); when the ticket lands, the manifest owner moves the clause to `Tests`. Tests in `lab`-tagged files must exist but are listed `not run` unless you pass `-o8-lab` (`make lab-up` first, then `go run ./tools/fitness/operation -o8-lab`); a failing run of the lab arm fails the check. Proof: `go test ./tools/fitness/operation` (o8_test.go runs a real `go test` in a throw-away module: failing, skipped, subtest-skipped, renamed, deleted, unbuildable and gap-without-ticket each fail; the clean tree passes).
- **`fitness-safeprim`** (FF-SP1 to FF-SP3, safe-primitives §8): each finding reads
  `file:line: FF-SPn [rule] message`. `make fitness-safeprim` re-runs it alone;
  `go run ./tools/fitness/safeprim -p3` runs only the static half of activation row P3 (ADR-0002: the
  `ldap-library`, `kerberos-library`, `graph-library`, `credential-sealed-import`, `credential-local-import`,
  `directory-credential-type` and `directory-credential-unseal` rules); the fitness-profiles activation table runs
  it as the P3 row's `static` command. The library lists are `LDAPLibraries`, `KerberosLibraries` and
  `GraphLibraries` in `tools/analyzers/policy/policy.go`: add a new directory, Kerberos or Entra library there and
  nowhere else. The credential types are read from `internal/connector/credential` (every exported type except
  `policy.CredentialPassable`), so a type added there is fenced with no edit to the checker. A lab test outside
  `internal/connector` that needs a keytab uses `internal/connector/ad/adtest`.
  `go run ./tools/fitness/safeprim -checks FF-SP1,FF-SP3 -no-analyzers` runs a subset without the
  type-aware passes. The same passes run as `go vet -vettool=$(go build -o /tmp/safeprim-vet ./tools/vettool && echo /tmp/safeprim-vet) ./...`.
  The web half is `eslint` (rule names `no-hand-built-security-string`, `no-quote-doubling`,
  `no-dn-string-ops`, `no-export-media-types`, `no-unsafe-dom-sinks`, `safe-url-attributes`).
  - The fix is to call the primitive (filter builder, DN builder, `proc`, `psx`, data-access
    package), not to move the string or silence the rule. Test files and tier L (`tools/`, `lab/`)
    are exempt from FF-SP2 and FF-SP3 literal rules only; FF-SP1 still applies to tests.
  - Where each primitive lives is one table: `tools/analyzers/policy/policy.go`. A new home (for
    example when T-0004 fixes the export package roots) is a change to that table plus a case in
    `tools/fitness/safeprim/scan/scan_test.go`. Rule lists are in `scan/rules.go`.
  - What is skipped: `.git` at any depth; `testdata` only under `tools/` (the analyzer fixtures are
    deliberate violations; Go can import a `testdata` package elsewhere, so it is scanned there).
    `node_modules` beside a `package.json` is skipped except every `.go` file and `go.mod` under it
    (Go builds them, and a `replace` can compile a nested module; no structural skip). At the repo
    root: `knowledge`, `factory`, `garage`, `.claude`, `vendor`, `dist`, `third_party`, unless a
    package that product code imports lives in one (T-0082). `bin`/`obj` only beside a `.csproj`,
    `target` only beside `Cargo.toml`, `dist` only beside `package.json`; even then their `.go`
    files are scanned. Never skip by a bare directory name: a package called `target` is product
    code.
  - Limits: the syntactic scan ignores build tags on purpose; the type-aware passes see only the
    host OS files (run them with `GOOS=windows` once `_windows.go` files exist, follow-up ticket);
    C# and Rust are scanned as text until their toolchains land. `sidecars/BannedSymbols.txt` and
    `tools/fitness/safeprim/configs/native-clippy.toml` are dormant configs for the first sidecar
    and the first crate.
- **`npm ci` fails with a lockfile error**: `web/package.json` and the lockfile disagree; run
  `npm --prefix web install` once and commit both.
- **Go toolchain download fails**: check network/proxy (`go env GOPROXY`).
- **`secrets-scan`**: see `secret-scanning.md`.

## Adding code

- A new Go package goes where blueprint §1 says. Run `make fitness` early; it checks the import
  rules before a reviewer has to.
- A new dependency needs a row in `knowledge/business/licensing/open-source-license-register.md`
  first, with its exact package path in backticks.
- Go dependencies: `go get <path>@<exact version>` then `go mod tidy`. Web: `npm --prefix web i -E`.

## Test Postgres containers: labels, `rm -f -v`, reaping (T-0377)

`storetest` and `tools/fitness/pgharness` start throw-away Postgres containers through
`internal/testlab/harnessdocker`. The postgres image declares an anonymous data volume (~74 MB), so:

- containers carry `activediq.harness=1` and `activediq.harness.pid=<owner pid>`;
- they are removed with `docker rm -f -v` (never without `-v`);
- every start first reaps harness containers whose owner pid is dead (a killed test run). Containers
  of live sibling test processes are left alone.

Proofs: `internal/testlab/harnessdocker` (remove + reap, fails if `-v` is dropped) and
`storetest.TestStopRemovesContainerAndAnonymousVolume`. Factory workers: the dispatcher kills a worker's whole process group (so its `go test` dies with it) and removes
harness containers whose labelled pid is dead after each run, at start and every 5 min (T-1286);
`factory doctor` lists orphans and `factory doctor --fix` removes them. Manual sweep of old leaks:
`docker ps -aq --filter label=activediq.harness=1 | xargs -r docker rm -f -v`.

## API TLS directory permissions (T-0104, TM-TB16-T3)

Go's 0600/0700 modes do nothing on Windows, so packaging sets the access control itself. Files in `packaging/`:

- **Windows** `windows/Set-ApiTlsDirAcl.ps1 -Path <ACTIVEDIQ_API_TLS_DIR> -ServiceIdentity 'DOMAIN\svc$'`: the MSI custom action (and the upgrade path) runs it after the gMSA exists. Inheritance off, owner Administrators, FullControl for Administrators and the service identity only; existing files get owner Administrators and lose explicit entries. Idempotent. Never recurses (flat layout). Refuses: a broad group, a non-directory, a reparse point, a subdirectory/junction/symlink/hard-linked file inside, a pre-existing directory not owned by Administrators/SYSTEM/the service, and a parent that grants write to anyone but Administrators/SYSTEM/TrustedInstaller/CREATOR OWNER (create a protected parent first).
- **Windows lab test** `windows/Test-ApiTlsDirAcl.ps1 -Path … -ServiceIdentity … -ProbeCredential (Get-Credential)`: run as Administrator on the lab member (`windows-lab.md`). It asserts the ACL and, with a non-administrator local user's credential, that listing the directory and reading a file inside are denied (exit 5); the path reaches the probe via `ADIQ_PROBE_PATH`, never string-built. T-0409 adds the lab cases: directory pre-created by a non-admin is refused; a junction child is refused and its target ACL unchanged; an Administrators-owned directory granting Users Modify is refused; a parent pre-created by a non-admin with an Administrators-only DACL is refused (ancestor owner walk); a parent that is a junction created by a non-admin pointing at an Administrators-owned directory is refused and the target's ACL unchanged. Installs must use a real path: any ancestor that is a reparse point (junction, symlink, mounted-folder volume root) is refused. Use a throwaway local user created for the run; never commit its password. Save the output under `windows-lab-runs/`.
- **linux-oci** `linux-oci/prepare-tls-dir.sh <host-dir> [10001 [10001]]` (root) then merge `linux-oci/compose.tls.yaml`: directory owned by the numeric non-root service uid:gid, mode 0700, the container runs as that user. Root never chowns/chmods by path inside the directory (the container can swap paths for symlinks): the script refuses non-regular entries, hard-linked files and files owned by another uid (exit 2), and tightens modes as the service uid via `setpriv`. The server itself also refuses a directory it does not own or that is group/other-writable.

### linux-oci export blob directory (M2a-F5 S2)

`linux-oci/compose.tls.yaml` keeps report exports in the named volume `blobs` at `/var/lib/activediq/blobs` (`ACTIVEDIQ_BLOB_DIR`). A fresh named volume takes owner `10001:10001` and mode 0700 from the image, so it needs no preparation.

- **Bind mount instead of the named volume:** create the host directory before the first start, `sudo install -d -o 10001 -g 10001 -m 0700 <host-dir>`, and mount it at `/var/lib/activediq/blobs`. A directory owned by root (what Docker creates for a missing `-v` host path) cannot be written by uid 10001. The server does not check or tighten the owner or mode of an existing blob directory (`internal/platform/blob/fs.go`, `NewFS`), so set both yourself. Do not run `prepare-tls-dir.sh` on it: that script is for the flat TLS directory.
- **Protect it and its backups:** the files are **not encrypted**. Each is a small header followed by the content as produced (`fs.go`, `Put`), so an export is readable directory data (accounts, groups, attributes) to anyone who can read the volume. Files are written mode 0600 and removed after they expire, but a backup or snapshot of the volume keeps its copy: encrypt backups, restrict who can read or restore them, and apply a retention no longer than you would for the directory data itself.

`make fitness-packaging` renders the Compose fragment (`linux-oci/compose_test.sh`: blob volume and env present, root filesystem read-only, uid 10001), checks the files statically, runs the prepare script for real and parses every `packaging/**/*.ps1` with PowerShell's own parser (needs pwsh or Docker); `make ci-proof` shows it failing on a violation.

## Release tooling (T-0261)

`workflows-check` guards `.github/workflows/`; the security.txt renewal job, the per-release SBOM and the
signed publication are in `release-and-security-txt.md`. The renewal PR is the job `fitness-disclosure`
above refers to, opened 60+ days before that gate fails.

## TM-F-HOST proof (`make fitness-host`, T-0136)

What it enforces: a booted install is judged on eight named cases (threat-model §15, TM-F-HOST):
`HOST-DC-REFUSED`, `HOST-SERVICE-NOT-PRIVILEGED`, `HOST-FILE-PERMISSIONS`, `HOST-NO-DEFAULT-CREDENTIAL`,
`HOST-NO-PLAINTEXT-LISTENER`, `HOST-SETUP-SECRET-SINGLE-USE`, `HOST-NO-DUMPS`, `HOST-REMOTE-DSN-FULL-TLS`.

- **linux-oci (needs Docker):** `go run ./tools/fitness/host oci` builds `cmd/server` (static) into
  `packaging/linux-oci/Dockerfile.server` (`FROM scratch`, uid 10001, TLS dir 0700), boots it against PostgreSQL 16
  and observes the live process: kernel uid, `/proc/<pid>/limits`, the TLS directory's tar headers, a plaintext
  request and well-known logins against the TLS listener, and five remote-DSN boots (`disable`, `allow`, `prefer`,
  `require`, `verify-ca` without a root) that must each be refused before any dial. "Before any dial" is
  proved directly (T-1415): each DSN names a TCP listener the harness owns on a non-loopback address of the host
  (the container runs `--network host`), and the case fails if that listener accepted a connection or received a
  byte. Elapsed time is never evidence, so load on the runner cannot flip the result. A self-test dials the listener
  first, so a blind counter fails the run instead of passing it. The host needs one non-loopback IPv4 address
  (docker0 or the NIC); without one the run errors rather than skipping. Failing proof: a server that dials
  the DSN host before refusing makes the case fail (`TestDialBeforeRefusingFailsTheCase`, and an end-to-end run
  with a dial patched in).
- **windows (lab):** on a lab host run `packaging/windows/Get-HostObservation.ps1 -ServiceName … -InstallDir …
  -ConfigPaths … -InstallerResult refused|installed > obs.json`, then `go run ./tools/fitness/host evaluate obs.json`.
  For the DC refusal run the driver instead: `packaging/windows/Test-MsiRefusesDc.ps1 -MsiPath … -LogPath … > obs.json`
  on dc1 (expects msiexec exit 1603 and the sentence "cannot be installed on a domain controller" in the log) and on
  fs1 as the control (must install). It runs msiexec, then `Get-HostObservation.ps1` observes the leftovers itself
  (install directory, service), so `installed` is measured, not taken from the driver. The MSI source is
  `packaging/windows/msi/Server.wxs` (a LaunchCondition on `MsiNTProductType`, which runs before any change).
  `make fitness-packaging` parses `Server.wxs` as XML and asserts structure (exactly one `Launch` with the DC condition directly under `Package`; no sequence tables, custom actions, `SetProperty`, preprocessor instructions or authored `MsiNTProductType`/`Installed`, whatever the quoting or comments); `make fitness-packaging` first runs `make build-server-msi` (T-1214: `tools/wix/build-msi.sh` builds `Server.wxs` to `obj/msi/ActiveDIQ-Server.msi` with the pinned WiX under Wine; needs Docker, git-ignored) and then runs the check with `ADIQ_SERVER_MSI` on that MSI and `-require-built-msi`, so the built `LaunchCondition` and `InstallExecuteSequence` tables are always checked with `msidump` (`apt-get install msitools`). A `Server.wxs` with `LaunchConditions` suppressed fails the job (checked 2026-11-04: WiX warns WIX1008, the source check and the built-table check both fail). A set `ADIQ_SERVER_MSI` with no `msidump`, or `-require-built-msi` with the variable unset, **fails**; it never skips. The release workflow runs the same target before Publish; the server MSI is not published yet (it joins `dist/` once `fitness-built-msi`, which today judges the agent MSI's service rules, can judge a server MSI and the release signs it). Proof: `tools/ci/proof.sh` builds real MSIs with `msibuild` (clean passes; suppressed, conditioned and missing-row fail) and the unset-variable and no-`msidump` cases. The lab driver quotes and validates its msiexec paths because `Start-Process -ArgumentList` does no quoting. The driver ran on dc1 on 2026-10-30 (Windows Server 2025): the MSI exited 1603 with the DC message, left nothing, and HOST-DC-REFUSED is ok there ([run log](windows-lab-runs/T-0635-msi-refuses-dc-20261030.md)). The fs1 control install has not run on Windows yet (T-0849). The setup secret is issued server-side
  (T-0636: the server generates it and stores only its SHA-256); the MSI does not write one. The Windows probe for
  HOST-SETUP-SECRET-SINGLE-USE is T-0706.
- **Results:** `ok`, `FAIL` (build fails), `INACTIVE` (the collector could not observe it: the subject does not exist
  yet), `GAP` (fails today, tolerated until the named ticket lands). `tools/fitness/host/known-gaps.json` is a
  ratchet: a gap that passes fails the build until its entry is deleted. Never add a gap without a ticket.
- **Proof it fails:** `hostcheck_test.go` has one violating fixture per case (and asserts no other case trips);
  `make ci-proof` runs `host evaluate` on a compliant observation and on eight mutated ones.
- **Setup secret (T-0636):** on linux-oci `HOST-SETUP-SECRET-SINGLE-USE` is active: the harness reads the
  secret file's tar header (mode/owner), POSTs it twice to `/api/v1/setup/claim` over verified TLS with a valid
  `owner{displayName,email}` block (the route validates the owner before the secret, so a body without one gets a
  400 that proves nothing, T-1161; `claim_test.go` judges the body with the server's own validator) (first 204,
  second must be 401; an unexpected status prints the server log), and boots a second server with `ACTIVEDIQ_SETUP_TTL=2s` to present an expired secret
  (must be 401). The harness also provisions the KEK (`kek init` into a volume) because the server has no
  default custody model; without it no boot gets past start-up. Windows stays INACTIVE for this case until the
  MSI exists (T-0635) and the lab collector grows the same probe.
- **Open gaps:** `HOST-NO-DUMPS` on linux-oci (T-0634); `HOST-DC-REFUSED` (T-0635) and the Windows half of
  `HOST-SETUP-SECRET-SINGLE-USE` are INACTIVE until their product subject exists. The positive verify-full DSN control needs a TLS
  PostgreSQL and is covered by `store.CheckTransport`'s own tests.

## `fitness-host p6` (T-1466: ADR-0002 P6, erratum E-4)

What it enforces: the `P6` row of the `fitness-profiles` activation table runs `go run ./tools/fitness/host p6`
(`make fitness-p6` runs it alone; about 4 minutes; needs Docker, nothing else). It proves that the `linux-oci` server boots,
signs in the install-time local administrator and reads the directory through its embedded connector while the only network it
has reaches the lab DC and PostgreSQL. Steps, in order:

1. **isolation**: creates a Docker network with `--internal` (no route out) and proves it: a control container on it cannot
   reach `1.1.1.1` (the model is `fitness-update-offline`'s `--network none` probe).
2. **lab**: builds `lab/samba/Dockerfile`, provisions the `small` seed tier with `--network none`, and serves the Samba DC on the
   internal network at a fixed address. Credentials are generated per run and never written down; the CA is read from the DC.
3. **postgres**: PostgreSQL 16 (`-pg 18` for 18) from `pgharness`, migrations applied from the host, attached to the internal
   network, TLS switched on with a per-run CA. The server refuses a remote database it cannot verify, so it connects with
   `sslmode=verify-full`.
4. **build**: `cmd/server` with `-tags lab` into `packaging/linux-oci/Dockerfile.server`. The embedded connector exists only in
   the lab composition (a production build reaches a directory through a fleet tunnel); the tag adds no other network peer.
   `lab bootstrap` takes the DC from `LAB_LDAPS_HOST`, `LAB_LDAPS_PORT`, `LAB_TLS_NAME`, `LAB_SVC_PASSWORD`, `LAB_CA`.
5. **holder**: a container on the internal network owns the server's network namespace. It points the namespace's default route
   at a phantom gateway (a static `arp -s` entry nobody answers) and runs `tools/fitness/host/egresswitness`, an `AF_PACKET`
   reader that prints `EGRESS <proto> <ip>:<port>` once per distinct destination other than the DC and PostgreSQL. A connection the
   server *starts* (TCP SYN without ACK, or any UDP/ICMP packet) counts; its replies to the harness do not.
6. **boot**: the server joins the holder's namespace (`--network container:<holder>`), read-only, uid 10001, all capabilities
   dropped; `/api/v1/health/ready` must answer.
7. **sign-in**: `account init-local` creates the local administrator (password on stdin, TOTP enrolled), then the two real
   sign-in steps (`/auth/break-glass/password`, `/auth/second-factor/totp/verify`) issue a session cookie.
8. **directory-read**: a user is created on the DC with `samba-tool`, and `GET /api/v1/directory/users?q=<sam>` must list it.
9. **egress**: any recorded destination fails the run: `P6 REFUSED outbound connection from the server: tcp 203.0.113.9:443`
   followed by `P6 FAIL step=egress: ...`.

A failure prints `P6 FAIL step=<s>: ...` (a failed boot also prints reachability from the server's namespace and the witness log).

- **Proof it fails:** `go run ./tools/fitness/host p6 -fixture-dial 203.0.113.9:443` wraps the real server image with
  `tools/fitness/host/p6dialer`, a launcher that dials that address during boot and then execs the server. The run completes
  boot, sign-in and the read, then fails at `step=egress` naming the address. `make ci-proof` runs it and requires that output.
  The frame parser and the allow list are unit-tested (`tools/fitness/host/egress`); TOTP against the RFC 6238 vector
  (`hostcheck/p6_test.go`).
- **What it does not see:** IPv6 (the internal network is IPv4-only, so a v6 dial fails with "network is unreachable" and leaves
  no frame) and a dial to the loopback of the namespace. Both are unreachable anyway; the witness records, the internal network
  enforces.
- **Operating notes:** containers carry the `activediq.harness` labels with the owner pid, because any other fitness run on the
  host reaps unlabelled harness containers (this is what killed the first DC and holder). A killed run can leave an
  `activediq-p6-*` network and volumes: `docker network rm`, `docker volume rm` (they hold no secrets of value; credentials are per
  run). The server container's environment carries the per-run lab service password; it is visible to `docker inspect` on that
  host for the length of the run only.
- **Known limit:** the migration-numbering problems on `main` (duplicate 0072/0073 numbers) are logged and ignored here; the
  migration gates own them.

## `fitness-host p2-oci` (T-1462: ADR-0002 P2, OCI half, erratum E-3)

What it enforces: the `P2-oci` row of the `fitness-profiles` activation table runs
`go run ./tools/fitness/host p2-oci` (`make fitness-p2-oci` runs the same command alone; it is not in `make fitness`
because `make fitness-profiles` already runs it). For each OCI manifest from `internal/compose/profile` (`linux-oci`,
`saas`) it:

1. **manifest**: checks the manifest is an `oci` service host, and that only `saas` enables `tenant-provisioning`;
2. **build**: builds `cmd/server` statically for `linux/amd64` and `linux/arm64` (`-trimpath`, `CGO_ENABLED=0`), checks the
   ELF machine, builds `packaging/linux-oci/Dockerfile.server` with `--platform` and checks the image's architecture.
   The Dockerfile has no `RUN`, so the foreign-architecture **build never needs emulation and is never skipped**;
3. **emulation**: runs the real image with `kek` (prints usage). `exec format error` means the Docker host cannot run that
   architecture. The **boot** of that architecture is then skipped with a printed `SKIP ... step=boot` line, or fails when
   `P2_OCI_REQUIRE_BOOT=1` (set it on any CI host that has qemu-user binfmt handlers; install them with
   `docker run --privileged --rm tonistiigi/binfmt --install arm64`);
4. for PostgreSQL **16 and 18** (the pinned images of `pgharness`): applies every `migrations/*.sql` under the owner role
   (**migrations**), provisions the KEK, boots the image with TLS on loopback (**boot**), requires
   `GET /api/v1/health/ready` to answer `200 {"status":"ok"}` (**health**) and counts `public.tenants` (**tenants**): exactly one for
   `linux-oci`, and one for `saas` at boot (`provision.FirstRun`); the boot runs with `ACTIVEDIQ_PROFILE=<profile>`.
   The boot mounts a fresh volume at `/var/lib/activediq/blobs`: it must belong to uid 10001 at mode 0700 (**blobdir**),
   and a newly created administrator signs in, runs a library report, exports it as CSV and downloads the file
   (**export**, M2a-F5 acceptance 28; no directory is connected, so the report has no rows);
   On the `linux-oci` / `amd64` / PostgreSQL 16 leg only (**mail**, M2a-F5 acceptance 25, some minutes) the lab's pinned
   Mailpit runs on loopback with a certificate from a per-run CA (`lab/bin/mail-sink-tls.sh`, needs `openssl`); the image,
   booted with `ACTIVEDIQ_EGRESS_ALLOW=127.0.0.1/32`, must record `tls_failed` for the owner alert without
   `ACTIVEDIQ_EGRESS_CA_FILE` and deliver it over STARTTLS with it;
5. **tenants, provisioning leg** (T-1490): for `saas`, `activediq-server tenant provision --name N --key K` (the entry point of
   `provision.NewTenant`) creates a second tenant (count 2) and a repeat of the key creates none; for every profile the same
   command run under a profile without `tenant-provisioning` (`linux-oci`) refuses and the count is unchanged.

A failure prints `P2-oci FAIL profile=<p> arch=<a> postgres=<v> step=<s>: ...` and the run exits 1 after trying every other leg.
Flags for a fixture run: `-profile`, `-arch`, `-pg`, `-migrations <dir>`.

- **Proof it fails:** `hostcheck/p2oci_test.go` (a 503, a wrong body and a refused connection fail the health step; the error
  names profile and step; a broken migration fixture, `tools/fitness/host/testdata/p2oci-broken-migrations/`, fails the
  migrations step against a real PostgreSQL), `hostcheck/exportleg_test.go` (a problem body, an inline answer or an empty
  file is not a download; with `ACTIVEDIQ_BLOB_DIR` empty the real run fails `step=export` on the 503) and `make ci-proof` (`host p2-oci` on the broken fixture must fail with
  `step=migrations`).
- **Known limit (follow-up ticket):** the server has no multi-tenant provisioning entry point yet (`provision` holds only
  `FirstRun`; the comment there says SaaS provisioning "will add its entry point here"), so the `saas` leg proves the
  composed manifest enables the capability and that the booted install holds one provisioned tenant. When the entry
  point lands, that leg must provision a second tenant through it.
- **Runtime cost:** about 10 minutes on a loaded host (four server boots plus two PostgreSQL starts).

## `fitness-agent-host` (T-0554: ADR-0006 A1/A4, ADR-0007 P1-P8, contract R1-R5, F1)

`make fitness-agent-host` (part of `make fitness` and `make ci`). Run a subset: `go run ./tools/fitness/agenthost -checks A1,P`. It prints one line per check; `inactive (<missing input>)` means the subject does not exist yet and the check did not run (exit 0). **ADR-0006 and ADR-0007 become `accepted` only when no line is inactive** and the lab items in ADR-0006 "Verification owed" are confirmed.

| Check | Inactive until | Who lands it |
| --- | --- | --- |
| R1, R2, R5 | `proto/skenzeriq/agent/v1/*.proto` and `proto/activediq/addc/v1/*.proto` exist | T-0600 (the proto) |
| A1 | any WiX source under `packaging/`, or a file there that names the agent (path contains `agent`, or body mentions `activediq-agent`/`activeDIQAgent`) | the agent MSI ticket (windows-engineer) |
| R3, R4, A4, P1-P8, F1 | always active | — |

**What the installer author must write for A1 (allow by exception).** A1 judges **every WiX source under `packaging/`** (`.wxs .wxi .wixproj .xml`), whether or not it names the agent, plus every other file whose path or body names the agent (`activediq-agent`/`activeDIQAgent`). In a WiX source: (1) exactly one `ServiceInstall` naming the agent service with `Account="NT SERVICE\activeDIQAgent"` and no `Password`; every `ServiceSid` on it or on a `ServiceConfig` for it must be `restricted` (an `unrestricted` anywhere fails, whatever order) and the privileges must be exactly `SeChangeNotifyPrivilege`; (2) every `ServiceInstall`, `ServiceConfig` and `ServiceControl` names its service as a **literal**: a name containing `$(var.`, `[Property]` or `!(bind.` fails, because the service cannot then be judged; (3) **no `CustomAction` or `Binary` at all** unless its `Id` is in `tools/fitness/agenthost/installer-allow.txt` (empty today): nothing may compute the account, SID type or privileges at install time, however it spells `sc.exe`; (4) no `RegistryKey`/`RegistryValue`/`RemoveRegistryKey`/`RemoveRegistryValue` under HKLM/HKMU whose key (joined through nested `RegistryKey` elements) starts with `SYSTEM\`, or is built from a property or variable; HKCU/HKCR/HKU and `HKLM\SOFTWARE\...` are fine. The channel ACE (ADR-0006 rule 2) therefore needs its own reviewed element or custom action, listed in `installer-allow.txt` after a security-architect review. In every judged file: any `LocalSystem`, `LocalService`, `NetworkService`, `NT AUTHORITY\SYSTEM` or SID S-1-5-18/19/20 text fails, comments included (write "never the system account"), and any reference to `CurrentControlSet\Services` / `ControlSet001\Services` (any backslash count) fails. In files that name the agent: a **script-type file** (`.ps1 .psm1 .cmd .bat .vbs .js .wsf .sh .py ...`) fails unless its repo-relative path is in `installer-allow.txt`; and an `sc.exe config|create`, `Set-Service`, `New-Service` line with `obj=`/`-Credential`, or any line with `StartName`, `Win32_Service` Change/Create, `ChangeServiceConfig` or `CreateService`, must name the pin on that line (the message layer; the allowlist is what makes the check complete). UTF-16 files (BOM or NUL pattern) are decoded; a WiX or agent-path file that is not text, or over 4 MiB, fails closed unless it has a binary extension (`.ico .png .dll .exe .cab .msi ...`). If WiX spells something differently, extend `judgeInstallerXML` and its fixture together; do not loosen the pin. **Round-4 additions (parsed structure).** The agent pin is driven by the *parsed, entity-decoded* XML, not raw text: an element that decodes to the agent name (`activeDIQ&#65;gent`) gets the full pin wherever it sits, `&#...;` references in WiX fail, and `LocalSystem` text is also searched in decoded attribute values. A `ServiceInstall` with no `Account` fails everywhere (implicit LocalSystem); every non-agent `ServiceInstall` must use `NT SERVICE\<its own Name>` or be listed by `Id`; a Component holding the agent service, and any file naming the agent, may hold exactly one `ServiceInstall`. Any `Permission`, `PermissionEx` or `util:PermissionEx` fails unless its parent element `Id` is in `installer-allow.txt` (the service DACL and data-directory DACL are reviewed items). Templates and transforms (`.in .tmpl .xsl .xslt .j2 ...`) under `packaging/` fail unless listed, and any non-WiX, non-script, non-binary file naming the agent fails unless listed. **Round-5 additions.** (a) Any `<!DOCTYPE`, `<!ENTITY` or named entity other than `amp lt gt quot apos` in a WiX file fails (a DTD entity can build a name the check never sees decoded). (b) Scope is the whole repo, not only `packaging/`: every `.wxs .wxi .wxl .wixproj` (and `Name.wxs.in`-style templates) anywhere is MSI source; only `.git`, `node_modules`, `testdata` and `tools/fitness` are skipped. (c) **Every** `ServiceInstall` (not only the agent's) must carry `ServiceSid="restricted"` and RequiredPrivileges exactly `SeChangeNotifyPrivilege`, from the element, its children, or a `ServiceConfig` naming it in the same file, unless its `Id` is in `installer-allow.txt` (the agent's own service is never exempt); an unmatched `ServiceConfig` may not set any other SID type or privileges.

A core MSI with no agent in it is still judged by rules 2-4 and the LocalSystem/registry text rules, so its own custom actions and system-account services need an `installer-allow.txt` line or a different packaging path: raise it in the MSI ticket.

**R3 and A4 are allowlists.** R3: an agent module (`internal/agentmodules/**`) may import only the standard-library packages in `r3AllowedStd` plus our `<module>/internal/agentmodules/...`, exactly `<module>/internal/platform/agentpolicy` and exactly `<module>/internal/agenthost/hostapi` (module path read from `go.mod`; a look-alike path under another module or a longer name fails); `syscall`, `unsafe`, `import "C"`, `io/ioutil`, `golang.org/x/sys/*`, `plugin`, `os/exec` and every dot or blank import fail by name, and `filepath.WalkDir/Walk/Glob/EvalSymlinks` fail (reads go through the host's dependency struct); package `os` is allowed only as `os.Getenv`, `os.LookupEnv`, `os.Err*` and `os.Is*` (everything else, including `OpenRoot`, `CopyFS`, `FindProcess`, `*os.File`, fails: methods on values cannot be told apart by name); the file-mutating call denylist is a second layer; and any non-`.go` file in a module directory (`.s`, `.syso`, `.c`, `.h`, ...; `testdata/` excepted) fails because it links code the scan cannot see. To give modules another package, add it to `r3AllowedStd`/`r3OwnPrefix`/`r3OwnExact` with a security-architect review. R4: every own-module package in `go list -deps ./cmd/agent` (windows and linux), not a fixed directory list, is scanned; any selector named `Listen*`, `Serve*`, `ListenConfig`, `NewServer`, or `Bind` on `syscall`/`windows`/`unix` fails whatever it is called on. A4: the agent closure may hold only the non-stdlib packages in `tools/fitness/agenthost/closure-allow.txt` (today our own `cmd/agent`, `internal/compose/agent`, `internal/compose/config`); anything else fails, and the named LDAP/SMB/RPC/Kerberos/SSPI bans stay as messages and win over the allowlist. Adding a line to `closure-allow.txt` needs a security-architect review. The tool also fails when ADR-0006/0007 front-matter says `status: accepted` while any check is inactive.

**A1 walker fails closed (T-0677).** A1 does not guess what MSBuild evaluates (`%XX` escapes, properties, globs, `Directory.Build.props`/imports), and it does not trust file names: WiX compiles any file and `<?include?>` takes any name. It scans every WiX-named file (`.wxs/.wxi/.wxl/.wixproj` and their templates) **and, by content, every other text file in the repo (except `.git`; **no extension, binary ones included, exempts a file**, a real binary has NULs and is not text; UTF-16 and UTF-32 are decoded) that is an XML document rooted at `Wix`, `Include` or `WixLocalization`**, wherever it sits; Go/shell files holding a snippet in a string are not XML documents and pass. Consequence: test fixtures must never be WiX on disk (keep them as Go strings written to `t.TempDir()`); WiX under `tools/fitness` fails A1. Prebuilt WiX intermediates (`.wixlib/.wixipl/.wixobj`, or any zip holding `wix-ir.json`) anywhere are violations: we build from source only. A path the walk cannot read (e.g. a mode-000 directory) is a violation. A symbolic link anywhere (except `.git`) is a violation if it is WiX-named, dangling or looping, leaves the repo root, resolves to a directory, or targets a WiX file (by name or content); plain in-repo file links (`node_modules/.bin/*`) pass. Proofs: `TestA1Installer` and `tools/ci/proof.sh` (one fixture per bypass; the unreadable-directory case is skipped as root). **Residual risk:** a Compile Include of an absolute path or one leaving the repo root cannot be checked statically; and so is WiX generated at build time (MSBuild `Exec`/`UsingTask` inline tasks, `WixExtension`/`PackageReference`); that is judged on the built artefact by **`make fitness-built-msi`** (T-0697, below), not by A1's source scan.

**Built-MSI check, `make fitness-built-msi` (T-0697).** After the build, `go run ./tools/fitness/builtmsi -glob 'dist/*.msi'` dumps each MSI with `msidump -t` (msitools) and judges the tables Windows Installer executes: every `ServiceInstall` row must have `StartName` = `NT SERVICE\<its own Name>` (the agent: `NT SERVICE\activeDIQAgent`, exactly one row, no `Password`; empty `StartName` is LocalSystem and fails), every installed service needs an `MsiServiceConfig` row `ConfigType 5` (SERVICE_CONFIG_SERVICE_SID_INFO) with `Argument 3` (restricted SID) and `ConfigType 6` (REQUIRED_PRIVILEGES_INFO) with exactly `SeChangeNotifyPrivilege`, and any other row for those config types that differs fails; a `ServiceConfig` (util) table with rows fails; every `CustomAction` row must be in both `tools/fitness/agenthost/installer-allow.txt` and `tools/fitness/builtmsi/pinned-actions.txt` with the same Type/Source/Target (the Type numbers there are derived from the flags; verify them against the first real WiX build, and a mismatch is a review item, never a loosening); any `Binary` row fails; every `MsiLockPermissionsEx`/`LockPermissions` row fails (no DACL is reviewed; `installer-allow.txt` lists CustomAction Ids and never vouches for a permission, because MSI keys are per table; a future reviewed DACL needs its own pin keyed by Table+LockObject with the exact SDDL); the `ConfigType 5`/`6` rows count only when `Event` includes install (bit 1), their `Component_` is the one that installs the service, and that component has no `Condition`; any `MsiEmbeddedChainer`/`MsiEmbeddedUI` row fails, `MsiServiceConfigFailureActions` may only restart (0/1, no reboot, no `Command`), and `ServiceControl` may name only the agent service; `Registry`/`RemoveRegistry` rows under HKLM\SYSTEM (or built from a property) fail. Each message names the table and row key. With no MSI the check prints `inactive` (never a pass); the release workflow (T-0724) builds the agent MSI on a Windows runner (`tools/release/build-agent-msi.sh`, WiX 5.0.2), downloads it into `dist/` in the publish job and runs `go run ./tools/fitness/builtmsi -require -glob 'dist/*.msi'` (`make fitness-built-msi-release`) before the checksums, then refuses an MSI without an Authenticode signature (signing is deferred, D-0010, so a release fails there until a signer exists). Plain `make fitness-built-msi` stays non-`-require` in `make ci` because WiX is Windows-only (`BUILT_MSI=<glob>` overrides the glob). The Type numbers in `pinned-actions.txt` were checked against a real `msidump` of the lab-built MSI (T-0724); the check once used ConfigType 3/4 where Windows Installer uses 5/6 ([MsiServiceConfig](https://learn.microsoft.com/en-us/windows/win32/msi/msiserviceconfig-table)). To judge a lab build locally: `lab/windows/bin/agent-verify --build-only --msi-out <dir>`, copy the MSI to `dist/`, run the command above. **Prerequisite:** `apt-get install msitools` (LGPL-2.1+, CI tooling only, never shipped; `wixl` from the same family is needed only by `make ci-proof` and the `TestRealMSI` test, which build real throw-away MSIs). Proof: `tools/ci/proof.sh` builds MSIs whose `.wxs` is generated into `obj/` at build time (as an MSBuild inline task would) and requires the clean one to pass and LocalSystem, an unrestricted SID, an extra privilege, an unreviewed custom action, a service-keyed DACL row, uninstall-only settings and a missing required MSI to fail.

**If it fails.** The line names the rule and the file. A4: the import path is in the message; the agent has no directory or network-identity client, so remove the import, never the ban. P/F1: the test name is printed; fix the verifier or the bound, never the test. A missing test means a rename: P1-P8 are found by the prefixes `TestP1`…`TestP8`, `TestF1`, `FuzzF1`. A `FuzzF1` crasher is written to `internal/platform/agentpolicy/testdata/fuzz/`: commit it as a regression seed. `make fitness-agent-host AGENT_POLICY_FUZZ_TIME=2s` for a quick local run.

**Not covered here (lab or other tickets).** The contract §3 bound "event_ids in the compiled-in catalogue" and the local-ceiling clamp are not enforced by `agentpolicy.Validate` (they need the module catalogue and the host's local config) and so are not in F1: owning ticket T-0555 (agent host and addc module). ADR-0006 A2/A3 (token privilege refusal, channel ACE read, write-denied outside the data directory) run in the Windows lab; F2/F3 (hostile in-bounds policy has no side effect beyond verdicts, applying a policy writes the local entry) need the agent host and rule engine; S1 is T-0556's ingest test.

## The pre-merge gate (T-0941)

**What it is.** The dispatcher builds `main` + `factory/T-NNNN` in a scratch worktree
(`<worktree_root>/.premerge/`) and runs `dispatcher.pre_merge.argv` (default `make -k ci`) there before
it merges. Settings: `factory/config.json` `dispatcher.pre_merge` (`enabled`, `argv`,
`timeout_minutes`, `baseline_reuse_roots`). Logs and the baseline cache: `factory/state/premerge/`.

**Findings from repo refs (T-1422).** P7 lists the branches of the checkout, and the scratch worktree shares the main repo's refs, so a branch another session creates after the baseline was cached would read as a finding the merge result "adds". `excuseRefFindings` drops `branch X: P7 …` findings (and the `FAILED fitness-profiles` line, when no other profiles finding remains) from the comparison; the summary says `not counted, they come from the repository's refs`. The candidate's own `factory/<id>` branch is never excused, and P7 itself still fails in CI on `main`.

**The baseline is reused, not re-run per `main` commit (T-1378).** When the merge result is red, the gate
needs `make -k ci` findings of `main`. It takes them from a cached run (`baseline-*.json`) on the same
tree, or on a tree that differs only in files under `knowledge/`, `.claude/`, `factory/`, `garage/` that
no gate file (tracked, outside those directories, not `*.md`) mentions as a path (`readSurface` in
`factory/lib/premerge.mjs`, computed from the tree each time). So memory, report and digest commits cost
nothing, while a commit to the ADRs, the licence register, the architecture map or the runbooks the
fitness tools name does re-run it. The gate summary (event, `factory premerge` output) states which:
`baseline: reused the cached run …` or `baseline: ran a fresh baseline …`. A passing gate stores its
merge-result run as the baseline of the tree it will become, so the second half of a split train runs no
baseline. If a fresh baseline times out, the nearest cached run stands in: the train can pass if all its
findings are in it, otherwise the gate stops with a message naming the findings. Never raise
`timeout_minutes` as the fix for that; find what is loading the host (`uptime`) first.
Rules and the comparison: `standards/ci-gates.md` "The pre-merge gate". It needs what `make ci` needs
(Docker for the container jobs, Node, network once for toolchains).

**See what it would do:** `factory/bin/factory premerge T-NNNN` (exit 0 pass, 1 refused or conflict).
`factory/bin/factory premerge T-NNNN -- make fitness-profiles` runs one job instead.

**A ticket was reopened by the gate.** The note lists the new findings. Fix them in code; merge `main`
into the branch first, because the findings are judged against current `main`. Never edit the
check, add `continue-on-error` or delete a baseline file to get through.

**Reopened with "Renumber to NNNN" (T-1067).** Another branch landed the same migration number
first. Merge `main` into the branch, run the `git mv` the note gives, fix references to the old
number (tests, comments, docs), run `go test ./migrations/ -run TestMigrationNumbersAreUniqueAndContiguous`,
advance again. Settings: `dispatcher.pre_merge.numbering` (`dir`, `argv`, `timeout_seconds`); remove the key
to turn the check off (do not, without the director).

**Everything is refused for the same unrelated reason.** `main` is green and a job is red in the
merge result with no change of ours (an expired token, a tool missing on the dispatcher host): the
refusal names `FAILED <target>`. Fix the environment; the gate fails closed on purpose. To stop the
gate temporarily set `dispatcher.pre_merge.enabled` to `false`, say why in an event, and re-enable it
as soon as the cause is fixed; the director owns that call.

**A red job that is not ratcheted.** Findings are recognised by shape (the table in
`standards/ci-gates.md`, Pre-merge gate). If a job prints violations in another shape, new ones in
it pass while it is red on `main`. Print one self-contained line per violation, add a sample of it
to `JOBS` in `factory/test/premerge.test.mjs` (the test fails for a `make fitness` job without one)
and, for a new shape, extend `findingKey` in `factory/lib/premerge.mjs`. Check a log by hand:
`node -e "import('./factory/lib/premerge.mjs').then(m=>console.log(m.extractFindings(require('fs').readFileSync('job.log','utf8'))))"`
prints the findings it counts; fewer than the job's own violation count means a shape is missed.
For a job outside `make fitness` (go test, lint, web, secrets-scan, vuln-scan, ci-proof, lab tests, fuzz)
the sample goes in `CI_JOBS` (T-1470): record the real tool's failing output into
`factory/test/fixtures/ci-output/`, never a hand-written copy when the tool runs here. Why fitness
regressions merged while the T-0973 ratchet existed (T-1186, T-1470): the dispatcher is a long-lived
process and kept the code it started with, so it ran no gate for about 29 hours after T-0941 merged
(no gate log between 2026-10-31 09:43 and 2026-11-01 06:04, first refusal 14:46); T-1336 added self-reload.
After changing `factory/lib/premerge.mjs`, check `factory/state/premerge/` gets a log for the next merge.

**Merges fail with "the main checkout is mid-merge".** A previous merge left `MERGE_HEAD` in the main
checkout (a failed `merge --abort`, for example "Unable to write index"). `mergeTicket` now reports
that as an error and retries, instead of calling it the next ticket's conflict and reopening it
(T-0941 was reopened twice that way). Finish or abort that merge by hand (`git -C <root> merge --abort`
once its index is writable); every pending merge then proceeds on the next pass.

## Go test parallelism and the shared PostgreSQL (T-1615)

`make test-go` runs `go run ./tools/ci/gotest -- python3 factory/bin/split-go-test.py ...` (the T-2619 exactly-once splitter), not a bare `go test`. Without `--` the runner runs `go test -p N` itself. The wrapped splitter takes its package parallelism from `LIGHT_REST_P`, which the runner sets to the same cores-minus-headroom value unless you set it:

- **`-p` tracks the cores**: `GOMAXPROCS` (cgroup-aware) minus headroom for the dispatcher's concurrent
  agent workers. Headroom is `ACTIVEDIQ_CI_HEADROOM` (default 3; on a 12-core box `-p 9`; `0` on a dedicated
  runner). Never below 1. A malformed value fails the run. Pass `-p N` yourself to override. The value is per
  host: the factory host runs more agent workers than the default allows for, so set
  `ACTIVEDIQ_CI_HEADROOM=12` there when landing; the default stays 3. The old fixed
  `-p 3` (T-0550) existed because every PG-backed package started its own containers and starved.
- **One PostgreSQL per version per gate run** (16 and 18; `ACTIVEDIQ_TEST_PG_VERSIONS` narrows). The runner
  starts them (`storetest.StartShared`, `max_connections=1000`), exports `ACTIVEDIQ_TEST_PG_SHARED_<v>`
  (address and per-run generated passwords; never printed, never committed) and removes them at the end.
  Every test still gets its own database (`NewDatabase`, dropped at cleanup), so parallel packages share a
  server and never data. Without the variable a package starts its own container as before
  (`go test ./pkg` by hand still works).
- **Packages that change cluster-wide state** (roles, memberships: `Database.Break`) must use
  `storetest.MainIsolated` in `TestMain`; they start their own containers. Today: `internal/platform/store`.
  A new test that alters a role or `pg_hba` and uses plain `storetest.Main` will break other packages
  intermittently; that is the symptom to look for.
- Orphans: containers carry the harness labels and the runner's pid; the next run reaps those of a dead owner.
- Proof: `tools/ci/proof.sh` (gate test runner section) checks a failing test fails the runner, a malformed
  headroom is refused and `-p` is cores minus 3; `storetest.TestSharedServerGivesEachPackageItsOwnDatabase`
  checks two attached packages get one server and two databases.

### fitness-api A15 (Action surface, ADR-0004 rule 14; T-0976)

- Add `x-activediq-action: <owner>.<noun>.<verb>` to each Action-backed write, then give it the preview twin
  (`POST <R>/previews/<verb>`), the required `ActiveDIQ-Operation-Id` header on every 2xx, `202 OperationRef`, and
  one undo pair per family (`POST <C>/operations/{operationId}/undo` and `…/previews/undo`, bound to the create or
  update permission). Copy `api/openapi/modules/reports.yaml`; the failing fixtures are in
  `tools/fitness/api/check_a15_test.go`, one per clause.
- Runtime half (the ID is in `operation.Catalogue()`, its Descriptor permission) is still inactive and is printed as
  the inactive part of the A15 line.

## fitness-merge-order (T-1707, ADR-0012)

`make fitness-merge-order` is part of `make fitness`, so of `make ci` and the pre-merge gate.

- **Checker tests** (`factory/test/fitness-merge-order.test.mjs`): a history where a dependent merged before its dependency fails M5; a clean one, a dependency without a branch (spec/docs) and a fast-forwarded dependency pass; a stacked dependent that carries its dependency's commits but lands first still fails.
- **M1-M4** are bound tests: subtests titled `M1 …` to `M3 …` in `factory/test/stacking.test.mjs` and `M4 …` in `factory/test/premerge.test.mjs` (T-1706 writes them). Until `max_depth` exists in `factory/lib` they print `pending (not a pass)`; afterwards a missing, failed or skipped one fails the build.
- **M5** (`factory/bin/fitness-merge-order`) scans `git log --first-parent main` against `depends_on` in `factory/state/tickets/` (found via `FACTORY_STATE_DIR`, this tree, or the primary checkout). Without ticket data it prints `inactive`, not a pass. History up to `GRANDFATHER_UNTIL` (main at ratification, `6cb96d24d`) is not judged: it holds dependents merged before their dependency and reused ticket numbers. `KNOWN_EXCEPTIONS` records the exact (merge, dependency) pairs that landed after that, before T-1706 existed (T-1191 on T-1189, stacked by hand; T-1101 on T-1100, which landed first against a "merge T-1100 first" condition, T-2237); each is exact and tested, and none is added without an ADR note.
- **Accepting ADR-0012** needs every line green (no `pending`, no `inactive`) on main; flip the ADR then.
- A violation line names the ticket, the merge SHA and the dependency; fix by landing the dependency first, never by editing the boundary.

## fitness-modules (T-1869, ADR-0013)

`make fitness-modules` is its own target and the first prerequisite of `make ci` and `make fitness`, so a failing earlier gate cannot hide it. It runs the import-rule checker (M3 rule 2.5, M7, and M11: an `exempt.json` entry targeting 2.5, M1, M2, M3, M6 or M9 fails, as does one without reason, ticket or a future expiry) and the M14 Boot test `Test_M14_*` in `internal/compose/server`. M14's `m14Pending` map lists the tags whose builder move (T-1865, T-1866, T-1867) has not landed; delete each entry in the move's change (a stale entry fails).
## Scale tests are a separate, opt-in job (T-2008)

`internal/directory/inventory` runs about 93 database tests on PostgreSQL 16 and 18; with the three scale tests it hit the 600 s
test timeout. `Test_group_member_counts_at_scale`, `Test_group_closure_fanout_is_bounded` and `Test_reports_library_batch2_at_scale`
skip unless `ADIQ_SCALE_FULL=1` (`requireScaleFull` in `scale_gate_test.go`). `make ci` does not set it; the package currently takes ~900 s wall (wait-bound, not scale-test-bound; T-2047 trims the search_* tests; `make ci` uses -timeout 45m) and the 400 s target
applies once T-2047 lands. Run the scale job with `make test-scale` (own timeout, `SCALE_TIMEOUT`); it is a prerequisite of `make fitness-nightly`, so the nightly job runs it (run it by hand before a release too)
on the runner that has Docker or the embedded PostgreSQL. A new test that loads more than a few thousand objects calls `requireScaleFull`.

## `make prescreen` (T-2313, merge plan step 3.1)

A fast first pass over the checks that need no Docker, so a simple mistake shows in minutes, not after
the 35-50 minute `make ci`. Each check is a target `make ci` also runs, so prescreen only reorders work;
it is deliberately not a prerequisite of `ci`, `ci-fast` or `ci-full` (it would run twice). Left out of
prescreen because they need Docker or pwsh, or exceed the 5-minute budget: fitness-stack (cross-build
matrix, 70-170 s), fitness-packaging, -tenancy, -domain-keys, -keys, -search, -operation, -audit,
-host, -update-offline, -api, -reports, -agent-host, fuzz, lab tests, ci-proof, and `make test`.
The check list is `PRESCREEN_FITNESS` and the `prescreen` recipe in `tools/ci/ci.mk`; add a check there
only with a case in `tools/ci/prescreen-proof.sh` that makes it red. Judge a prescreen result against
main's: `fitness-merge-order` is red on main today (M5: T-1101 merged before T-1100).
