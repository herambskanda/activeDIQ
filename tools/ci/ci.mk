# CI entry point (T-0014). `make ci` is the one command that must pass before a merge.
# Standard: knowledge/development/standards/ci-gates.md · Runbook: knowledge/development/runbooks/ci-and-build.md
# Every gate below has a failing run proving it catches a violation: `make ci-proof` (part of `make ci`).

.PHONY: fitness-pinscan fitness-chartimg fitness-connector-repl fitness-connector-repl-fuzz fitness-connector-repl-nightly fitness-platform-scope fitness-modules prescreen prescreen-proof test-scale test-inventory test-inventory-gate fitness-p2-oci fitness-p6 gen-modules gen-modules-check fitness-sso fitness-reports fitness-search fitness-search-nightly fitness-fleet-ca-scope fitness-objectid fitness-grantbootstrap ci ci-fast ci-full gen-proto gen-check lint lint-go lint-web fmt test test-go test-web fitness fitness-stack fitness-tenancy fitness-domain-keys fitness-profiles fitness-proto fitness-safeprim fitness-corpus fitness-oracles fitness-api fitness-oracles-windows fitness-oracles-lab fitness-fuzz-nightly fitness-nightly search-latency search-latency-pg16 search-latency-pg18 fuzz-saml build build-web web-install ci-proof fitness-operation fitness-audit fitness-disclosure fitness-packaging build-server-msi fitness-host fitness-agent-host fitness-built-msi fitness-built-msi-release fitness-update fitness-update-offline fitness-keys fitness-fleet-ca-scope workflows-check fitness-merge-order fitness-group-member fitness-migration-parser test-parser-sandbox fitness-migration-fuzz-nightly

# T-2313 (merge plan step 3.1): the cheap, Docker-free checks first. NOT a prerequisite of ci, ci-fast or
# ci-full (it would run twice); every check below is also run by `make ci`. Nothing is removed from ci.
# Not included on purpose (need Docker or pwsh, or too slow for 5 minutes): fitness-stack (cross-build matrix, 70-170 s), fitness-packaging, fitness-tenancy,
# -keys, -search, -operation, -audit, -host, -update-offline, -api, -reports, -agent-host, fuzz, lab tests, ci-proof.
PRESCREEN_FITNESS = fitness-migration-parser fitness-sso fitness-proto fitness-safeprim fitness-corpus fitness-objectid fitness-grantbootstrap fitness-disclosure fitness-fleet-ca-scope fitness-merge-order fitness-domain-keys fitness-profiles
PRESCREEN_GOTESTS = TestOnlyPermitted|ImportedOnlyBy|TestRepository|TestMigrationNumbersAreUniqueAndContiguous|TestObjectHistory_NoHandWrittenScope

prescreen: ## T-2313: the cheap Docker-free checks in <= 5 minutes, run before the 35-50 minute `make ci` (lint-go, generated-file checks, lint-api, static fitness rules, secrets-scan, vuln-scan, workflows-check, the repo-scanning Go tests); keeps going after a failure and lists every red check, exits non-zero if any. Not part of `make ci`
	@fail=""; \
	for t in lint-go gen-check gen-modules-check gen-api-check lint-api $(PRESCREEN_FITNESS) workflows-check secrets-scan vuln-scan prescreen-gotests; do \
	  s=$$(date +%s); echo "== prescreen: $$t"; \
	  if $(MAKE) --no-print-directory $$t; then r=ok; else r=FAILED; fail="$$fail $$t"; fi; \
	  echo "== prescreen: $$t $$r ($$(( $$(date +%s) - s ))s)"; \
	done; \
	if [ -n "$$fail" ]; then echo "make prescreen: FAILED:$$fail"; exit 1; fi; echo "make prescreen: passed"

.PHONY: prescreen-gotests
prescreen-gotests: ## T-2313: the repo-scanning Go tests (TestOnlyPermitted*, *ImportedOnlyBy*, TestRepository*) and the migration-numbering test; package tests that need Docker skip or are not matched
	go test -count=1 -p 3 -timeout 10m -run '$(PRESCREEN_GOTESTS)' ./internal/... ./tools/... ./migrations/...

prescreen-proof: ## T-2313: prove every prescreen check goes red on a deliberate violation (mutates the work tree, restores it); ~10-15 min, run on demand and after changing prescreen; not part of `make ci`
	tools/ci/prescreen-proof.sh

ci: fitness-modules ci-fast ci-full ## Everything a merge needs: see ci-fast and ci-full
	@echo "make ci: passed"

ci-fast: lint gen-check gen-modules-check gen-api-check lint-api test ## The quick half of `make ci` (T-2xxx, merge-queue throughput): lint, generated-code freshness (connector proto, table ownership map and the API contract), API lint, unit tests. Not yet the merge gate on its own — it runs alongside the full `make ci` so its pass/fail is compared against ci-full's before it is trusted to gate alone
	@echo "make ci-fast: passed"

ci-full: fitness workflows-check build secrets-scan vuln-scan fuzz-saml fitness-connector-repl-fuzz lab-test-unit lab-test-windows-unit test-parser-sandbox ci-proof ## The slow half of `make ci`: fitness functions (incl. the ADR-0001 build matrix), web build, secret scan, dependency vulnerability scan, fuzzing, lab tests, parser sandbox proof (privileged container), gate proofs
	@echo "make ci-full: passed"

gen-proto: ## T-0157: regenerate the connector contract's Go code (internal/proto) from proto/ with the pinned pure-Go toolchain (no protoc, no buf)
	go run ./tools/gen/proto

gen-check: ## T-0157: fail if the generated Go code under internal/proto is stale, hand-edited or orphaned (regenerates in memory and compares)
	go run ./tools/gen/proto -check

gen-modules: ## T-0997, T-2164: regenerate internal/platform/store/owners/owners.gen.tsv (table -> owner key and write class) from the migrations, and the module lists internal/compose/{server,agent}/modules.gen.go from internal/modules and internal/agentmodules
	go run ./tools/gen/modules

gen-modules-check: ## T-0997, T-2164: fail if a module list (modules.gen.go) is stale or hand-edited, or owners.gen.tsv is stale, hand-edited or missing, or a migration table has no `-- write-class: <table> config|system` line (run `make gen-modules`)
	go run ./tools/gen/modules -check

web-install: ## Install the pinned web dependencies from the lockfile (npm ci)
	npm ci --prefix web

lint: lint-go lint-web ## gofmt, go vet, go.mod tidiness; eslint, prettier, tsc

lint-go:
	tools/ci/gofmt-check.sh cmd internal tools
	go vet ./...
	go mod tidy -diff
	go mod verify

lint-web: web-install
	npm --prefix web run --silent typecheck
	npm --prefix web run --silent lint
	npm --prefix web run --silent format:check

fmt: ## Format Go and web sources in place
	gofmt -w cmd internal tools
	npm --prefix web run --silent format

test: test-go test-web ## Go and web unit tests

# The affected-only merge gate (ADR-0012 amendment A1) names the packages whose tests a change can affect and, in other
# packages, the single tests whose inputs it changed. Left alone, every test of every package runs.
GO_TEST_PKGS ?= ./...
GO_TEST_ONLY ?=
GO_TEST_ONLY_PKGS ?=
# `-static-only` for a check whose bound tests no change can affect (set by the same gate; empty = everything).
SEARCH_FLAGS ?=
REPORTS_FLAGS ?=
KEYS_FLAGS ?=
FLEETCA_FLAGS ?=

test-go: web-install ## Go tests; -p for the other packages = cores minus ACTIVEDIQ_CI_HEADROOM (default 3, for the dispatcher's agent workers), one shared PostgreSQL per version with a database per test, started by tools/ci/gotest (T-1615, replaces the fixed -p 3 of T-0550). 45m per part or package (unchanged). T-2619: internal/directory/inventory and internal/directory/sync run as 3 parts each (factory/bin/split-go-test.py --exactly-once; names from `go test -list` on this tree, the run fails if a test started zero or two times), at most 3 parts at once beside -p for the other packages
	go run ./tools/ci/gotest -- python3 factory/bin/split-go-test.py --exactly-once --only=$(GO_TEST_ONLY) --only-packages='$(GO_TEST_ONLY_PKGS)' $(GO_TEST_PKGS)

SCALE_TIMEOUT ?= 45m

test-scale: ## T-2008: the opt-in scale job (ADIQ_SCALE_FULL=1): group_member_counts, closure fan-out budget and batch-2 reports at 25,000 objects on PostgreSQL 16 and 18, with its own timeout ($(SCALE_TIMEOUT)); not part of `make ci`, whose inventory run must stay under 400 s
	ADIQ_SCALE_FULL=1 go test -count=1 -timeout $(SCALE_TIMEOUT) ./internal/directory/inventory -run 'Test_group_member_counts_at_scale|Test_group_closure_fanout_is_bounded|Test_reports_library_batch2_at_scale' -v

# T-1831: internal/directory/inventory is database-bound (~200 tests) and a bare `go test` of it hits Go's default
# 600 s timeout on a loaded host. These two targets give it its own 30m timeout and split the gate-bound tests
# (pg16 + pg18, bound by fitness-search / fitness-reports) from the rest (newest PostgreSQL only). The names must
# equal gateBound in internal/directory/inventory/scale_gate_test.go (Test_makefile_gate_list_matches checks it).
INVENTORY_TIMEOUT ?= 30m
INVENTORY_GATE_TESTS = Test_search_scope_matches_read_oracle Test_search_text_is_a_bound_parameter Test_search_stores_no_secret_attribute Test_search_work_is_bounded Test_search_plan_uses_the_indexes Test_search_fuzzy_reads_only_the_tenants_own_postings Test_compiled_scope_matches_read_oracle Test_derived_columns_match_reference Test_dataset_reveals_nothing_outside_scope
INVENTORY_GATE_RE = ^($(subst $(space),|,$(strip $(INVENTORY_GATE_TESTS))))$$
space := $(subst ,, )

test-inventory: ## T-1831: the inventory package without the gate-bound tests, 30m timeout
	go test -count=1 -timeout $(INVENTORY_TIMEOUT) -skip '$(INVENTORY_GATE_RE)' ./internal/directory/inventory

test-inventory-gate: ## T-1831: only the gate-bound inventory tests (pg16 + pg18), 30m timeout
	go test -count=1 -timeout $(INVENTORY_TIMEOUT) -run '$(INVENTORY_GATE_RE)' ./internal/directory/inventory

test-web: web-install
	npm --prefix web run --silent test

fitness: fitness-chartimg fitness-modules fitness-platform-scope fitness-sso fitness-stack fitness-tenancy fitness-domain-keys fitness-profiles fitness-proto fitness-safeprim fitness-corpus fitness-oracles fitness-api fitness-operation fitness-audit fitness-objectid fitness-grantbootstrap fitness-disclosure fitness-packaging fitness-host fitness-agent-host fitness-built-msi fitness-update fitness-update-offline fitness-keys fitness-fleet-ca-scope fitness-reports fitness-search fitness-merge-order fitness-group-member fitness-migration-parser fitness-connector-repl fitness-explorer ## Architecture fitness-migration-parser (M2c-F5 S0, ADR-0002 parser-process amendment, e2-11 AC-05 and AC-11: MP1 no in-process parse, MP2 parser sandbox, MP3 no script-execution route, MP4 cgroup and Job Object in the host, MZ1 FF-SP5 importer fuzz targets run nightly; parts whose code has not landed are listed pending), fitness-connector-repl (T-1724, connector-contract v1.3 RX1-RX6: only replxml imports encoding/xml (xmlusers.txt), replxml import deny list and strict decoder, bound hostile-corpus, no_repsFrom and proto-count tests, five fuzz targets present and replaying, no repsFrom/repsTo in connector sources; RX5 runs in fitness-proto), fitness-merge-order (T-1707, ADR-0012 M1-M5: the checker's own tests, the bound dispatcher tests M1-M4 and the first-parent history scan M5; see the target), fitness-sso (T-0211, console-sso.md section 13: FIT-SSO-1 SAML libraries imported only under authn/sso/saml, go-oidc and go-jose only under authn/sso/oidc, no encoding/xml under platform/authn outside sso/saml, go.mod floors goxmldsig v1.6.0 and gosaml2 v0.12.0; FIT-SSO-2 every OIDC-n/SAML-n check cited by a corpus record, a record of every class per protocol, every record a passing TestCorpus subtest, for the OIDC and the SAML corpus), fitness-search (T-1126, ADR-0011 SE1-SE6: one scope renderer, no pattern or trigram operator in search SQL, bound search tests on PostgreSQL 16 and 18; see the target), fitness-reports (T-0873, ADR-0010 and reports contract §9: RP2 ReadScope.Terms/.Token and NewReadScope have one renderer and one producer, RP3 only reports/run calls reportsql.Compile/CompileCount/Exec, RP7 library/LOCK hashes and append-only history, and the bound tests RP4-RP6 and RP8-RP11 run here, a missing or skipped one fails, RP11 once per report.Dataset; RP1 is the sqlconst amendment inside fitness-safeprim; parts whose code has not landed are listed pending), fitness-grantbootstrap (T-0808: GrantBootstrap referenced only by the first-account CLI), fitness-fleet-ca-scope (T-0738, ADR-0008 items 1-6: only SignServerLeaf uses the server CA key and it takes no key/CSR, the server CA is never in the client pool, dial roots are pinned certificates only, fleet_server_ca has no tenant_id, the presented chain is [leaf, server CA]; parts whose code has not landed are listed pending), fitness-keys (T-0525 keys-custody-design FF-KEY-1..6: tenant_keys schema guards, single owner of keys calls, KEK config only in the composition root, bound behaviour tests; parts whose code has not landed are listed pending; needs Docker), fitness-built-msi (T-0697, ADR-0006 A1 on the built MSI: opens dist/*.msi with msidump and judges ServiceInstall, MsiServiceConfig, CustomAction, Binary, MsiLockPermissionsEx, Registry; inactive until a build produces one), fitness-update (T-0139 TM-F-UPDATE: bad updates refused through the online courier and the offline bundle; the offline one again under docker --network none), fitness-agent-host (T-0554, ADR-0006 A1/A4 and ADR-0007 P1-P8, TM-F-AGENTCMD CI half: agent proto lints R1/R2/R5, module capability scans R3/R4, installer identity, agent import closure, P1-P8 and the F1 policy fuzz), fitness-host (T-0136 TM-F-HOST: boots the real server in a container and judges identity, file modes, TLS-only listener, default credentials, dumps and remote-DSN TLS; needs Docker), fitness functions: fitness-packaging (T-0104 API TLS directory ACL/mode in packaging/), fitness-disclosure (T-0258 SECURITY.md and RFC 9116 security.txt intake, Expires renewal; T-0260 advisory and CVE record carry one CVE ID and one CVSS on the fix day), fitness-modules (blueprint §2 import rules 1-5, 7, 8, and M7, T-0991: every top-level internal/platform, internal/directory and internal/connector package has exactly one row in its own blueprint §5.1/§5.2/§5.3 table), fitness-stack (ADR-0001 F1-F5), fitness-tenancy (ADR-0002 T1-T5), fitness-domain-keys (domain-model X3-X5), fitness-profiles (ADR-0002 P1, P4 logs/metrics/caches, P7, U1, U2 and the activation table, whose P3 row runs the static half of P3 now: `safeprim -p3`), fitness-proto (connector contract compiles and keeps its rules) fitness-safeprim (safe-primitives FF-SP1-3), fitness-corpus (FF-SP4, FF-SP5 declarations, FF-SP8) fitness-oracles (FF-SP6 on Linux) and fitness-api (ADR-0004 A1, A3, A4, A5, A6, A7, A8, A10, A11, A12, A13, A14; prints every inactive check and inactive part)

# Its own target, listed first in `ci` and `fitness`: it used to be the recipe line of `fitness`, which
# make skips when any prerequisite fails, so a failing gate hid the layering check (T-1869).
fitness-modules: ## T-0991, T-1869, T-2164 (M3a generated lists and module pages, TG2, TG3, OW1), ADR-0003 M1-M11 and ADR-0013: blueprint §2 import rules, M7 catalogue rows, M11 exempt.json (an entry for 2.5/M3 and the other no-exemption rules fails) and M14 (every contract tag has one registering module, every x-permission is in Contributions.Permissions; bound test in compose/server)
	@go run ./tools/fitness/modules; a=$$?; go test -count=1 -run '^Test_M14_' ./internal/compose/server; b=$$?; exit $$((a | b))

fitness-keys: ## T-0525, keys-custody-design §7: FF-KEY-1 schema (tenant_keys RLS/index/trigger/grants, installation_kek grants once it exists) on PostgreSQL 16 and 18 containers (needs Docker), FF-KEY-2 single owner of tenant_keys and DEK/wrap calls, FF-KEY-3 KEK config only in compose/server, FF-KEY-5 insert sites and Rotate/ShredTenant/OpenMaintenance callers, and the bound tests of FF-KEY-1/3/4/5/6 (missing, failed or skipped fails); lists every part still pending
	go run ./tools/fitness/keycustody $(KEYS_FLAGS)

fitness-fleet-ca-scope: ## T-0738, ADR-0008 fitness function: FCS-1..6 static rules on the tree and migrations, plus the bound tests of each landed part (a missing, failed or skipped bound test fails); lists every part whose code has not landed as pending, which is not a pass
	go run ./tools/fitness/fleetca $(FLEETCA_FLAGS)

REPORTS_LOCK_BASE ?= $(shell git rev-parse --verify -q main >/dev/null && echo main || echo origin/main)

fitness-reports: ## T-0873, ADR-0010 / reports contract §9: RP2 (ReadScope.Terms/.Token only in authz and reportsql, NewReadScope only in rbac and authz), RP3 (only reports/run calls reportsql.Compile/CompileCount/Exec), RP7 (library/LOCK SHA-256s, append-only against $(REPORTS_LOCK_BASE)), and the bound tests RP4-RP6, RP8-RP11 (a missing, failed or skipped one fails; RP11 needs one subtest per report.Dataset); lists every part whose code has not landed as pending, which is not a pass
	go run ./tools/fitness/reports -lock-base $(REPORTS_LOCK_BASE) $(REPORTS_FLAGS)

fitness-search: ## T-1126, ADR-0011 Fitness function: SE1 one scope renderer (ReadScope.Terms/.Token only in store/reportsql, Admits/SearchRoots only in authz, CompileSearch only from inventory, RBAC assignment tables named only in rbac/authz/migrations, trigger-guard allow-list), SE2 no LIKE/regex/trigram operator or persistent set_config in search SQL, and the bound tests SE3-SE5 on PostgreSQL 16 and 18 (needs Docker; a missing, failed or skipped one fails); parts whose code has not landed are listed pending, which is not a pass
	go run ./tools/fitness/search $(SEARCH_FLAGS)
	go test -count=1 -run TestObjectHistory_NoHandWrittenScope ./tools/fitness/objecthistory

fitness-explorer: ## M2b-F10, spec ad-explorer-read-api §10 and ADR-0011 E3, EX1-EX10: one caller of CompileTree and a closed set of scope entries, no tree SQL in Explorer code, a port that carries no ancestry, no DN in the contract, no directory or connector import, and the bound tests on PostgreSQL 16 and 18 (needs Docker; a missing, failed or skipped one fails); parts whose test has not landed are listed pending, which is not a pass
	go run ./tools/fitness/explorer $(EXPLORER_FLAGS)

CONNECTOR_REPL_FUZZ_TIME ?= 60s

fitness-connector-repl: ## T-1724, connector-contract v1.3 RX1 (only internal/connector/ad/replxml imports encoding/xml; exceptions in tools/fitness/connectorrepl/xmlusers.txt and named on the contract page), RX2 (replxml import deny list, xml.NewDecoder with Strict true, no CharsetReader/Entity, xml.Directive returns), RX3 Test_replxml_hostile_corpus, RX4 (five fuzz targets declared, not skipped, seeds and committed crashers replay), RX5 count tests (the proto half is P-rule RX5 in fitness-proto), RX6 TestReadReplicationStatus_no_repsFrom and no repsFrom/repsTo in non-test connector files; a missing, failed or skipped bound test fails
	go run ./tools/fitness/connectorrepl

fitness-connector-repl-fuzz: ## T-1724 RX4 per PR: each of the five replxml fuzz targets for $(CONNECTOR_REPL_FUZZ_TIME); a crash fails and names the input written under testdata/fuzz/ (commit it before the fix merges)
	go run ./tools/fitness/connectorrepl -fuzz -fuzz-time $(CONNECTOR_REPL_FUZZ_TIME)

fitness-connector-repl-nightly: ## T-1724 RX4 nightly: each of the five replxml fuzz targets for 10 minutes; every crash is reported with its input
	go run ./tools/fitness/connectorrepl -fuzz -nightly

fitness-migration-fuzz-nightly: ## M2c-F5 S3, e2-11 AC-05, FF-SP5: each importer parser fuzz target for 10 minutes; a crash fails the run and go test writes the input under testdata/fuzz
	go test -run '^$$' -fuzz '^FuzzParseCSV$$' -fuzztime=10m -fuzzminimizetime=1000x ./internal/migrationparser/formats
	go test -run '^$$' -fuzz '^FuzzParseXLSX$$' -fuzztime=10m -fuzzminimizetime=1000x ./internal/migrationparser/formats
	go test -run '^$$' -fuzz '^FuzzParseHTML$$' -fuzztime=10m -fuzzminimizetime=1000x ./internal/migrationparser/formats

fitness-merge-order: ## T-1707, ADR-0012: node tests of the checker itself (a violating history fails, a clean one passes), then factory/bin/fitness-merge-order: M1-M4 the named dispatcher/premerge tests (pending, not a pass, until T-1706 lands stacking; missing, failed or skipped after that fails) and M5 the first-parent history scan of main (inactive without factory/state/tickets; set FACTORY_STATE_DIR)
	node --test factory/test/fitness-merge-order.test.mjs
	factory/bin/fitness-merge-order

fitness-search-nightly: ## T-1126, ADR-0011 SE6: the 50,000-object latency benchmark on PostgreSQL 16 and 18 behind the large-dataset switch (needs Docker)
	go run ./tools/fitness/search -nightly

fitness-sso: ## T-0211, console-sso.md §13: FIT-SSO-1 import fence and go.mod floors for the SAML and JOSE libraries; FIT-SSO-2 corpus coverage of the §4/§5 checks and one passing TestCorpus subtest per record (for both protocols)
	go run ./tools/fitness/sso

fitness-chartimg: ## T-2134, ADR-0014 CI1-CI5: chartimg imports/build tags/system fonts and one renderer (CI1), corpus equals goldens.json (CI2), asm vs generic rasteriser within the arm64 bound (CI4), bound PDF/PNG/mail tests and Plex font pins (CI5); the cross-profile compare CI3 runs in .github/workflows/chartimg.yml. Every part is required
	go test -count=1 ./tools/fitness/chartimg
	go run ./tools/fitness/chartimg

fitness-grantbootstrap: ## T-0808: rbac.Grants.GrantBootstrap (privilege-check bypass for the install-time CLI) is referenced only by internal/compose/server/localaccount.go, its definition and tests
	go run ./tools/fitness/grantbootstrap

fitness-objectid: ## T-0180: no conversion to authz.ObjectID outside internal/platform/authz (type-checked, tests included); use ObjectIDFromOctets or ParseObjectID
	go run ./tools/fitness/objectid

fitness-stack: ## ADR-0001: language zones, cgo-free cross-build, one stateful service, licence register, exceptions cite an ADR
	go run ./tools/fitness/stack -v

fitness-tenancy: ## ADR-0002 T1-T5 (and safe-primitives FF-SP7): migration 1, catalog, roles, isolation probes, static rules, against PostgreSQL 16 and 18 containers (needs Docker)
	go run ./tools/fitness/tenancy

fitness-domain-keys: ## T-0050: domain-model X3 (no directory table keyed or joined on a DN, SID, name), X4 (no column for a SecretAttrs attribute outside the declared sealed columns), X5 (append-only tables: no UPDATE, DELETE only by the retention role, no state column; DM-25.I6 property test present), and every table declared through tablekind.Declare; against PostgreSQL 16 and 18 containers (needs Docker)
	go run ./tools/fitness/domainkeys

fitness-profiles: ## T-0038, T-0135, ADR-0002: P1 composition boundary, P4 tenant ID on every log line, metric and cache key (TM-TB17-T8), P7 branch policy, U1 UEM independence, U2 extractable platform root, and the activation table (P2-oci, P2-msi, P3-P6, U3, U4 become mandatory the moment their subject lands)
	go run ./tools/fitness/profiles

fitness-proto: ## T-0064, T-0144, T-1467 (ADR-0002 U3): every proto/ file compiles (pure Go, no protoc) and the connector contract keeps its structural rules P1-P8, fleet F1-F11 and the agent contracts (skenzeriq.agent.v1, activediq.addc.v1, activediq.fileserver.v1) AG1-AG8 (closed RPC list, denied verbs, unary, no free-form fields, policy data only; TM-F-AGENTCMD contract half), NS1 (skenzeriq.* references no activediq.* type) and the breaking-change check BC1-BC7 of both namespaces against the golden descriptors in tools/fitness/proto/golden (refresh: go run ./tools/fitness/proto -golden tools/fitness/proto/golden -update-golden proto, a reviewed change)
	go run ./tools/fitness/proto -golden tools/fitness/proto/golden proto

fitness-safeprim: ## T-0033: safe-primitives FF-SP1 import boundaries (LDAP, Kerberos and Graph/Entra client libraries and the credential/sealed and credential/local packages: ADR-0002 P3, T-1464; `go run ./tools/fitness/safeprim -p3` runs just those rules plus FF-SP2 directory-credential-type and directory-credential-unseal), FF-SP2 banned APIs and analyzers (dnstring, sqlconst, secretjson, tmplconst, constdisp, showdeleted: TM-F-RIGHTS (b) show-deleted allow-list, T-2074), FF-SP3 literal shapes; the web/ half of FF-SP3 runs in lint-web
	go run ./tools/fitness/safeprim

SAFEPRIM_REPORTS ?= .safeprim-reports

fitness-corpus: ## T-0034: safe-primitives FF-SP4 corpus gate (every unit >= 10 hostile records, no skipped or vanished record, every implementation declared and run), FF-SP5 fuzz targets declared and seeded, FF-SP8 constant argv; keeps the run reports in $(SAFEPRIM_REPORTS)
	go run ./tools/fitness/corpus -report-dir $(SAFEPRIM_REPORTS)

fitness-oracles: fitness-corpus ## T-0034: safe-primitives FF-SP6 on Linux: pslit output through PowerShell's own parser (pwsh, or the pinned container; needs Docker), P1 filters through go-ldap's parser. Checks an implementation's actual outputs once one has reported, the corpus's expected values before
	go run ./tools/fitness/oracles pslit -source auto -reports $(SAFEPRIM_REPORTS) -if-present
	go run ./tools/fitness/oracles ldapfilter -source auto -reports $(SAFEPRIM_REPORTS) -if-present

fitness-api: web-install ## T-0011, T-0017, T-0018, ADR-0004: A1 layout, A3 permission (document half), A4 route set and HTTP probe per profile (apihost.Build), A5 generated client (static), A6 generated server (source), A7 strict JSON (static, type closure, corpus, ajv cross-check from the pinned web deps), A8 secret linter, A10 versioning (oasdiff against main), A11 problems, A12 limits, A13 policy hygiene (host bindings from the apihost table) and A14 responses conform (apitest harness), with a self-test that fails when a check finds nothing where the tree has something. Prints one line per check A1-A14 (active, or inactive (<missing input>)); exits 0 with inactive checks, and the ADR is not accepted while any is
	go run ./tools/fitness/api

fitness-operation: ## T-0013: ADR-0005 O9, the kernel import DAG of rule 13: parses the dag block of the ADR itself and fails on any import among the listed platform packages it does not allow; lists each package as existing or pending plus O1 step escape (syntactic and the type-aware stepescape analyzer), O2, the O4 SQL half, O-F4K.create-verify, O-F4K.verdict and O8 (T-0393: runs the tests named in internal/platform/operation/o8_manifest_test.go and fails when one is missing, failed or skipped; needs Docker; -o8-lab adds the Samba arm) (O3, O5-O7 land with the code they inspect)
	go run ./tools/fitness/operation
	$(MAKE) fitness-pinscan

fitness-pinscan: ## ADR-0005 amendment M2b-F4K O-F4K.pin, pin.lit, pin.pinner, O-F4K.nolimiter: every directory read is proven pinned or has a forestwide.json row (a new row needs security-architect); runs the planted fixtures too. Static, needs no Docker
	go run ./tools/fitness/pinscan -enforce
	go test -count=1 ./tools/fitness/pinscan

fitness-platform-scope: ## T-0827, ADR-0009 fitness 1-4: the scope-class drift guard (catalogue platform set equals authz.IsPlatformOnly and holds connections.Tier0OverridePermission), platform descriptors need step-up and an audit kind, no platform permission in a built-in role or migration allow-list, the catalogue x principal-kind table, and no RegisterScopeClass caller outside the catalogue; each bound test must exist and run
	go test -count=1 -run 'Test_scope_class|Test_platform_' ./internal/compose/server/ -v | tee /dev/stderr | grep -c -- '^--- PASS' | grep -qx 5

fitness-audit: ## T-0133, ADR-0005 A1-A9 and TM-F-AUDIT: A1 catalogue of the audit tables and audit_head's genesis trigger against PostgreSQL 16 and 18 containers (needs Docker); A2, A3, A5, A6, A9 run the bound audit-chain, verifier and retention tests and fail when one is missing, failed or skipped; A4, A7, A8 are listed as pending, not as passes
	go run ./tools/fitness/audit

SERVER_MSI ?= obj/msi/ActiveDIQ-Server.msi

build-server-msi: ## T-1214: build packaging/windows/msi/Server.wxs into $(SERVER_MSI) with the pinned WiX 5.0.2 under Wine (tools/wix/build-msi.sh; needs Docker, builds the pinned image on first use); a compile defect fails the target. Kept out of dist/ until fitness-built-msi can judge a server MSI and the release signs it
	tools/wix/build-msi.sh packaging/windows/msi/Server.wxs '$(SERVER_MSI)'

fitness-packaging: build-server-msi ## T-0104, TM-TB16-T3: the Windows ACL script (Administrators + service identity only, inheritance off), the linux-oci prepare script (run for real: non-root uid, mode 0700, refuses uid 0 and symlinks) and the Compose fragment (numeric non-root user, bind mount); the Windows lab test is packaging/windows/Test-ApiTlsDirAcl.ps1. T-1214, TM-TB16-T1: builds Server.wxs and runs the check with ADIQ_SERVER_MSI on the built MSI (-require-built-msi: its LaunchCondition/InstallExecuteSequence tables are read with msidump from msitools, and a missing msidump or an unset path FAILS, never skips). M2a-F5 S2: packaging/linux-oci/compose_test.sh renders the Compose fragment with `docker compose config` and requires the export blob volume and env, the read-only root and the non-root user. M2a-F5 S4: packaging/linux-oci/mail_image_test.sh checks cacert.pem against cacert.pem.pin (a tampered bundle and a wrong pin must fail), builds Dockerfile.server over a placeholder binary and requires the image copy of the root bundle to be byte-identical, root-owned and read-only
	ADIQ_SERVER_MSI='$(abspath $(SERVER_MSI))' go run ./tools/fitness/packaging -require-built-msi
	sh packaging/linux-oci/compose_test.sh
	sh packaging/linux-oci/mail_image_test.sh

fitness-host: ## T-0136, TM-F-HOST: build cmd/server into packaging/linux-oci/Dockerfile.server, boot it against PostgreSQL 16 and judge the named cases (needs Docker); the Windows half is packaging/windows/Get-HostObservation.ps1 judged by `go run ./tools/fitness/host evaluate`. Known gaps are listed in tools/fitness/host/known-gaps.json
	go run ./tools/fitness/host oci

fitness-p6: ## T-1466, ADR-0002 P6 (erratum E-4): boot, local-admin sign-in and one directory read of the linux-oci server on an internal Docker network that reaches only a Samba lab DC and PostgreSQL; any other outbound address fails the run and is printed (needs Docker, ~4 min). Not in `fitness`: `make fitness-profiles` runs it as the P6 activation row
	go run ./tools/fitness/host p6

fitness-p2-oci: ## T-1462, ADR-0002 P2 (OCI half): build the server image of linux-oci and saas for linux/amd64 and linux/arm64, boot each against PostgreSQL 16 and 18 and prove migrations, health and tenant count (needs Docker; the arm64 boot needs qemu-user binfmt, else it is skipped with a printed reason; P2_OCI_REQUIRE_BOOT=1 forbids the skip). Not in `fitness`: `make fitness-profiles` runs it as the P2-oci activation row
	go run ./tools/fitness/host p2-oci

BUILT_MSI ?= dist/*.msi

fitness-built-msi: ## T-0697: ADR-0006 A1 on the built artefact: every MSI matching $(BUILT_MSI) is dumped with msidump (msitools) and its service account (NT SERVICE\\activeDIQAgent), restricted SID, pinned privileges, custom actions, binaries, DACLs and HKLM\\SYSTEM writes are judged; prints inactive when none exists. The release job runs it with -require (fitness-built-msi-release, T-0724) on the MSI its Windows job builds
	go run ./tools/fitness/builtmsi -glob '$(BUILT_MSI)'

fitness-built-msi-release: ## T-0724: the release gate: as fitness-built-msi but -require (fails when no MSI exists); release.yml runs the same command on the MSI the Windows job built. Not in `make ci`: WiX needs Windows
	go run ./tools/fitness/builtmsi -require -glob '$(BUILT_MSI)'

AGENT_POLICY_FUZZ_TIME ?= 20s

fitness-agent-host: ## T-0554: ADR-0006 A1 (installer source: NT SERVICE\\activeDIQAgent, restricted SID, pinned privileges, no LocalSystem), A4 (agent closure has no LDAP/SMB/RPC/Kerberos/SSPI client), ADR-0007 P1-P8 tests must exist and pass, contract R1-R5 (proto lints, module capability and listener scans) and F1 (out-of-bounds policy rejected, then FuzzF1 for $(AGENT_POLICY_FUZZ_TIME)); prints inactive for a check whose subject does not exist yet
	go run ./tools/fitness/agenthost
	tools/ci/fuzz-target.sh internal/platform/agentpolicy FuzzF1DecodeOnlyAcceptsInBounds $(AGENT_POLICY_FUZZ_TIME)

fitness-update: ## T-0139 TM-F-UPDATE (threat model s10, ENH-07 AC-1..AC-8): tampered artefact, tampered manifest, overlong artefact, revoked key, rollback (incl. after a database restore), freeze, clock rewind, under-threshold root rotation, server-signed artefact and withdrawn release are each refused with their reason through both couriers, nothing lands outside quarantine, a good release and an old-threshold-signed root rotation are accepted
	go run ./tools/fitness/update

fitness-update-offline: ## T-0139: the same matrix through the offline bundle courier inside a container with --network none (needs Docker)
	tools/fitness/update/offline.sh

fitness-disclosure: ## T-0258: SECURITY.md and .well-known/security.txt (RFC 9116): Contact named in SECURITY.md, one RFC 3339 Expires under a year ahead, fails 30 days before it so the file is renewed, Policy points at SECURITY.md; T-0260: advisory template present, every security/advisories/<CVE-ID>/ advisory.md and record.json agree on CVE ID and one CVSS v3.1 vector/score, published on the fix day, target_met honest
	go run ./tools/fitness/disclosure

workflows-check: ## T-0261: .github/workflows has no continue-on-error, every action is pinned to a commit SHA, release.yml verifies its signatures; the release tools' tests run in `make test`, their failing cases in `make ci-proof`
	tools/ci/workflows-check.sh

fitness-oracles-windows: ## T-0034: FF-SP6 on the Windows runner/lab (nightly): Windows PowerShell 5.1 parses pslit output; SID and GUID text/bytes through the Win32/.NET APIs. Run from a Windows host with Go and PowerShell 5.1; fails if the oracle cannot run
	go run ./tools/fitness/corpus -report-dir $(SAFEPRIM_REPORTS)
	go run ./tools/fitness/oracles pslit -engine powershell -source auto -reports $(SAFEPRIM_REPORTS) -if-present
	go run ./tools/fitness/oracles winids -unit attr.sid -engine powershell -source auto -reports $(SAFEPRIM_REPORTS) -if-present -verify-as windows -out $(SAFEPRIM_REPORTS)/windows-sid.json
	go run ./tools/fitness/oracles winids -unit attr.guid -engine powershell -source auto -reports $(SAFEPRIM_REPORTS) -if-present -verify-as windows -out $(SAFEPRIM_REPORTS)/windows-guid.json

fitness-oracles-lab: ## T-0034: FF-SP6 Samba lab row for P1 (nightly), on a lab booted for this run: the DC must accept every rendered filter; passing records get "verified": samba in the corpus (commit the change)
	@set -e; . $(LAB_DIR)/bin/lab-for-run.sh; lab_for_run $(LAB_PROJECT); \
	( $(LAB_BOOT) ); \
	go run ./tools/fitness/corpus -report-dir $(SAFEPRIM_REPORTS); \
	go run ./tools/fitness/oracles lab -source auto -reports $(SAFEPRIM_REPORTS) -if-present -verify-as samba -out $(SAFEPRIM_REPORTS)/samba.json; \
	test ! -f $(SAFEPRIM_REPORTS)/samba.json || go run ./tools/fitness/corpus -set-verified $(SAFEPRIM_REPORTS)/samba.json

fitness-fuzz-nightly: ## T-0034: FF-SP5 nightly: every declared fuzz target for 10 minutes (go test -fuzz); 4 at a time; log in $(SAFEPRIM_REPORTS)/fuzz.log. A crasher is written under testdata/fuzz/ of its package: commit it
	@mkdir -p $(SAFEPRIM_REPORTS)
	go run ./tools/fitness/corpus -fuzz -nightly -parallel 4 -log $(SAFEPRIM_REPORTS)/fuzz.log

fitness-nightly: fitness-fuzz-nightly fitness-oracles-lab fitness-search-nightly fitness-connector-repl-nightly fitness-migration-fuzz-nightly search-latency test-scale ## T-0034, T-2008 (test-scale: inventory scale tests): the nightly job: FF-SP5 long fuzz, FF-SP6 Samba lab; the Windows rows are fitness-oracles-windows on the Windows lab (runbook safe-primitives-fitness.md)

SEARCH_LATENCY_OUT ?= $(CURDIR)/factory/demos/evidence/T-1102

SEARCH_LATENCY_LOCK ?= $(CURDIR)/.search-latency.lock
SEARCH_LATENCY_RUN = ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 ACTIVEDIQ_SEARCH_LARGE_OUT=$(SEARCH_LATENCY_OUT) flock -n $(SEARCH_LATENCY_LOCK) go test -count=1 -timeout 90m -v ./internal/modules/directory/latency

search-latency: ## T-1102, ADR-0011 SE6 (nightly, large-dataset switch): universal search p95 <= 200 ms per class over 50,000 objects on PostgreSQL 16 and 18, unscoped and scoped, through the HTTP handler; needs Docker; a miss fails naming the class, caller, version and percentile; tables in $(SEARCH_LATENCY_OUT); holds an exclusive lock so two runs never overlap
	$(SEARCH_LATENCY_RUN) -run '^TestSearchLatency50k$$'

search-latency-pg16 search-latency-pg18: search-latency-pg%: ## T-1102: the same benchmark on one PostgreSQL version (a run is ~25 min; use when the 90 min budget is shared)
	$(SEARCH_LATENCY_RUN) -run '^TestSearchLatency50k$$/^pg$*$$'

SAML_FUZZ_TIME ?= 60s

fuzz-saml: ## T-0490: FuzzSAMLComplete for 60s (go test -fuzz): any forged Verified tuple or replayed assertion fails the build; a crasher lands in internal/platform/authn/sso/saml/testdata/fuzz/ (commit it)
	tools/ci/fuzz-target.sh internal/platform/authn/sso/saml FuzzSAMLComplete $(SAML_FUZZ_TIME)

build: build-web ## Build the web assets; the CGO_ENABLED=0 Go cross-build of the ADR-0001 matrix runs in fitness-stack (F2)

build-web: web-install
	npm --prefix web run --silent build

.PHONY: vuln-scan
vuln-scan: ## T-0010: govulncheck (pinned in tools/vulntools) over ./...; fails on a called vulnerability not in tools/ci/vuln-allow.json, on an expired or stale allow entry, and when the vulnerability database cannot be read (override: GOVULNDB=<mirror>)
	go run ./tools/vulnscan

ci-proof: web-install ## Prove each gate fails on a deliberate violation and passes on clean input
	tools/ci/proof.sh

PARSER_SANDBOX_IMAGE ?= debian@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
PARSER_SANDBOX_DIR := $(CURDIR)/dist/parser-sandbox

test-parser-sandbox: ## M2c-F5 S2: the parser sandbox integration tests (connect and write fail inside the child, breaches kill it) in a privileged throw-away container with no network, because a plain `go test` skips them where unprivileged user namespaces or a delegated cgroup are missing; here a skip is a failure. Needs Docker. This proves the sandbox as root of a privileged container, not as an unprivileged service user
	CGO_ENABLED=0 go test -c -o '$(PARSER_SANDBOX_DIR)/parserhost.test' ./internal/modules/migration/parserhost
	mkdir -p '$(PARSER_SANDBOX_DIR)/probe' '$(PARSER_SANDBOX_DIR)/parser'
	cp '$(PARSER_SANDBOX_DIR)/parserhost.test' '$(PARSER_SANDBOX_DIR)/probe/activediq-migration-parser'
	CGO_ENABLED=0 go build -o '$(PARSER_SANDBOX_DIR)/parser/activediq-migration-parser' ./cmd/migration-parser
	docker run --rm --privileged --network none --cgroupns private -v '$(PARSER_SANDBOX_DIR):/t:ro' \
	  -v '$(CURDIR)/internal/migrationparser/formats:/src/internal/migrationparser/formats:ro' -w /src/internal/modules/migration/parserhost \
	  -e ACTIVEDIQ_REQUIRE_PARSER_SANDBOX=1 -e ACTIVEDIQ_TEST_PROBE=/t/probe/activediq-migration-parser -e ACTIVEDIQ_TEST_PARSER=/t/parser/activediq-migration-parser \
	  --entrypoint /t/parserhost.test $(PARSER_SANDBOX_IMAGE) -test.v -test.count=1

fitness-migration-parser: ## M2c-F5 S0, ADR-0002 parser-process amendment and e2-11 AC-05/AC-11: MP1 the server imports no parser package (only internal/migrationparser/wire) and internal/modules/migration no archive, compression, csv, xml or html library; MP2 the parser process imports no network, os/exec, database or file-system write; MP3 no plugin, template or script-engine import, no process API in the module (it is internal/platform/proc), only parserhost calls proc.StartParser, no shell in an argv; MP4 parserhost starts the parser through proc, which has a cgroup (_linux.go) and a JobObject (_windows.go) file; MZ1 FuzzParseCSV/XLSX/HTML exist, are seeded and not skipped, and make fitness-migration-fuzz-nightly runs them 10 minutes each from the nightly workflow; lists parts whose code has not landed as pending, which is not a pass
	go test ./tools/fitness/migrationparser
	go run ./tools/fitness/migrationparser

fitness-group-member: ## T-1916, connector-contract §8.10.8 GM1-GM4: group-member Actions declare only the group permissions with the group as authz Target (GM1), kindTable rows with a class for wired kinds 11-13 and the thirteen-key TestKindTableClosed (GM2), guarded-v1 carries unicodePwd[user] and unicodePwd[computer] and ComputerReset() only under objects.computer.reset_account (GM3, B1/B4), every WriteKind has a WriteChange arm of its number and the pinned list equals §8.10.1 (GM4); lists parts whose code has not landed as pending, which is not a pass
	go run ./tools/fitness/groupmember
