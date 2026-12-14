---
title: "Connector contract v1.6: the read side (Describe, search, read, per-DC read, change feed), the write group (Plan, Apply) and VerifyConnection"
date: 2026-10-02
updated: 2026-11-15
status: review
owner: heramb
author: directory-engineer
ticket: T-0064
amended_by: T-0236 (§8.1 C17/C18 live rows, CC-WRITE-15, author solution-architect), T-0091 (v1.1, author solution-architect), T-0122 (v1.2, author solution-architect: TM-D23 rules 7-11), T-0230 (§8.9, author security-architect: TM-D25 rule 7 guard input), T-0240 (§8.9, author security-architect: group-based licensing, canonical keys), T-1124 (v1.3, author solution-architect: §5.6 `ReadReplicationStatus`, §5.7 replication-metadata decoder, §9.4a), T-1581 (v1.4, author solution-architect: §8.10 the first ten `WriteKind` values, `SecretValue`, CC-WK-01..31), T-1621 (§8.9 `DELETE` op, §8.10.9 security review, author security-architect), T-1567 (v1.5, author solution-architect: §5.9 `attr/tsprops` read-only `userParameters` decoder and `TsPropertiesValue`, wire-value identity gate, `NOT_CONFIRMED` readability proof, `not_filterable` schema flag, §8.10.4 OID-resolved deny-list and `AllowedAttr`, §9.4b CC-TS-01..10, fitness TS1-TS8; rounds 2 and 3 after review: shared `wirevalue` builder, as-built T-1623 deny-list and its delta, rights-check token set), T-1643 (§8.1 basis C20, §8.10.3 kinds 7/9/10, CC-WK-27/28/36-40, TM-D34, author security-architect), T-1730 (§8.10.3 kind 6 step-7 read mechanics, §8.10.9 R2 conflict resolved, §8.4 R15 (b) findings, CC-WK-32..35, author security-architect), T-1751 (§8.10.3 kind 6 step 4a, §8.10.9 R2 amendment, CC-WK-41..44, author security-architect), T-1632 (§8.10.9 DELETE as built; security review: delete of a manager also checked as CLEAR_MANAGER; author directory-engineer), T-1899 (v1.6, author solution-architect: §8.10 kinds 11-13 `GROUP_MEMBER_ADD`, `GROUP_MEMBER_REMOVE`, `COMPUTER_ACCOUNT_RESET`, CC-WK-45..62, §5.3a `ReadHeader.child_count` for OU delete, fitness GM1-GM4), T-1909 (§5.9.1 `Millis`, T7 Windows findings: ANSI/`W` twin rule, little-endian, inherit precedence, missing `CtxCfgFlags1`; author solution-architect), T-1735 (§8.4 R15 (b) rows as built: codes, `AD_RIGHT_KIND_LIST_CONTENTS`, author directory-engineer), T-1757 (§8.10.3 kind 6 read set and §8.10.9 R2: `sAMAccountName`, author directory-engineer)
binding_sources: blueprint §7.1-7.2, safe-primitives §3.6-3.7, domain-model DM-10, DM-13..DM-20, DM-24, DM-25, threat-model §6.2-§6.6 (TM-D1, TM-D2, TM-D4, TM-D5, TM-D23), §16.1 TM-R14..R17, §6.3 R1/R2 and TM-TB3-*, ADR-0005 rules 2, 4, 5, 7
---

# Connector contract v1.6: the read side, the write group and the rights check

The source is `proto/activediq/connector/v1/`. This document is its long form: why each shape is as
it is, what every operation promises, how failures look, and which cases a provider must pass
(§9). If the two disagree the proto wins and this file is the bug. `make fitness-proto` compiles
the proto and enforces rules P1 to P8 (§2) on every merge.

**In scope:** `Describe`, `DescribeSchema`, `ScopedSearch`, `Read`, `ReadPerDC`, `ReadReplicationStatus` (v1.3), `ChangeFeed`, the
error and capability model, the provider conformance suite. **v1.1 (T-0091) adds** `VerifyConnection`,
`Plan` and `Apply`, the errors `TIER0_REFUSED`, `ACTIVATION_REFUSED_OVERPRIVILEGED` and
`TARGET_CHANGED`, and the fail-closed rule for cross-directory Tier-0 context (§8). **v1.2 (T-0122)
applies the threat model's TM-D23 rules 7 to 11** (TM §6.2, from T-0108): `computed_at` is an as-of
time (§8.3 F3), the connector's set ratchets within a verification epoch and a shrinking
verification leaves a `tier0_set_shrink` record (§8.3a), override admissions are logged (§8.1),
direct C9 links are read live (§8.1), a `tier0` object found after a write is reported (§8.1 step
9), and an unexpired client secret is an EV3 block (§8.4). §8.7 maps each rule to its stage and
case. **Reserved by
name only:** `ReadSecret`, `VerifyUser` (§8.6). **Out of scope:** concrete write kinds (one spec
ticket each, §8.1), server-side activation logic (T-0100), the classifiers (T-0093, T-0095), named
secret operations, the fleet stream limits (TM-Q8), inventory tables and sync passes (T-0065), the
Entra provider's Graph mapping. **v1.5 (T-1567) adds** the read-only `userParameters` decoder
`attr/tsprops` and its typed value `TsPropertiesValue` (§5.9), puts `userParameters` on the write
deny-list (§8.10.4), and adds fitness TS1 to TS8.

## 1. What this contract is for

The server (sync ingester, search, reports, Action Plans) and the connector meet here. One
`Connector` service, two transports (blueprint §7.2): in-process for the embedded connector, and
the connector-initiated mTLS stream for remote ones. The same messages cross both, and one
conformance suite runs against both (§9). A compromised server is in the threat model (TM-TB6-T4),
so **the connector never trusts a request**: it re-validates every filter node, attribute name and
limit under its own rules before touching a directory.

## 2. Rules every message obeys

| # | Rule | Why | Enforced by |
| --- | --- | --- | --- |
| 1 | No request carries a DN, a filter or a base as text. Objects are addressed by `Guid`; DNs in filters are the typed `Dn` (a list of RDNs); filters are the typed `Filter` AST. Response DNs are `display_dn`, display only | Safe primitives P1 and P2 (CLAUDE.md rule 5). The unsafe string is unrepresentable | `fitness-proto` P2 |
| 2 | No free-form query, script or command verb. Every operation is a typed RPC | ADR-0002 rule 3 | P2, P5 |
| 3 | No `google.protobuf.Any` in a request | An `Any` is a back door for an untyped payload | P3 |
| 4 | RPCs are unary or server-streaming. Never client or bidirectional streaming | Flow control, cancellation and resource release stay simple | P4 |
| 5 | Every RPC has an `OPERATION_<NAME>` value, so every operation has a capability entry in `Describe` | One place to ask "can this provider do it" | P5 |
| 6 | `ReadSecret` and `VerifyUser` exist as names in `Operation` and have no RPC. `OPERATION_APPLY = 100` keeps its number now that `Apply` has a shape (v1.1) | Reserved, shape later | P6 |
| 7 | No `string` or `bytes` field is named `password`, `unicode_pwd`, `credential` or `secret` | Secrets use the `Secret` type, never this contract | P7 |
| 8 | The tenant is never a field | ADR-0002: a remote connector's tenant comes from its certificate SAN; the embedded one runs inside the caller's `WithTenantTx` | P2 (`tenant`, `tenant_id`) |
| 9 | GUID bytes are in RFC 4122 network order, the order of the canonical string, never the LDAP wire order | One order on the contract, so no caller can get the mixed-endian mistake (gotcha 24) | CC-DATA-01 |
| 10 | A value the directory does not expose is unset or `UNKNOWN`, never `0` or `FALSE` | Samba omits facts Windows has; a default would turn a gap into an answer | CC-DESC-03 |
| 11 | A result is valid only if its stream ends with the completion event (`SearchCompleted`, `ReadCompleted`, a `PerDcSummary`, a `ChangeBatch` with `cycle_complete`) | A silently partial result is a wrong number (TM-TB3-T9) | CC-SRCH-10, CC-FEED-14 |
| 12 | Evolution is additive: field numbers are never reused, removed fields are `reserved`, new enum values are added at the end, `contract_minor` goes up. A caller treats an unknown `ErrorCode` as `PROVIDER_FAILURE` | Both transports, mixed versions during an update | review |
| 13 | Every write-group request (`Plan`, `Apply`) has a top-level, non-repeated `Tier0Context` field, and `Tier0Context` has a repeated `CorrelationStatement` field | No write can be expressed without the per-object context the connector evaluates fail-closed (§8.3 F1) | P8 |

## 3. Layout

| File | Holds |
| --- | --- |
| `common.proto` | `Operation`, `Guid`, `Sid`, `ConnectionRef`, `DirectoryIdentity`, `DcIdentity`, `Observation`, `DcSelection`, `TimeValue`, `AttributeValue`, `Attribute`, `DirectoryEntry`, `ValueRange` |
| `filter.proto` | `Filter` AST, `FilterValue`, `Dn`, `Rdn` (the P1 and P2 wire forms) |
| `errors.proto` | `ConnectorError`, `ErrorCode`, `RetryAdvice`, `ResyncReason`, per-code details |
| `describe.proto` | `Feature`, `SupportState`, `DescribeRequest/Response`, `DescribeSchema*`, topology and health messages |
| `read.proto` | `ScopedSearch*`, `Read*`, `ReadPerDC*` |
| `changefeed.proto` | `ChangeFeedRequest`, `FeedCookie`, `ChangeBatch`, `ObjectChange` |
| `tier0.proto` (v1.1) | `Tier0Basis` (C1-C19 from the TM-D26/TM-D27 amendments, E1-E5, designated), `Tier0Context`, `CorrelationStatement`, `CorrelatedPeer`, `CorrelationEvidence` |
| `write.proto` (v1.1) | `PlanRequest/Response`, `ApplyRequest/Response`, `WriteKind`, `WriteChange`, `WriteTarget`, `TargetPrecondition`, `StepKey`, `ActingPrincipal`, `WriteGateOverride`, `Tier0Evaluation` |
| `verify.proto` (v1.1) | `VerifyConnectionRequest/Response`, `RightsFinding` and its right and source types, `RightsFamily`, `VerificationCheck`, `VerificationVerdict` |
| `connector.proto` | the `Connector` service |

Go package `internal/proto/activediq/connector/v1` (`go_package`) is generated and never
hand-edited (blueprint §1). It is generated by `make gen-proto` (`tools/gen/proto`, T-0157), which
compiles `proto/` with the pure-Go protocompile and runs `protoc-gen-go` and `protoc-gen-go-grpc`,
both pinned as `tool`s in `go.mod`: no protoc, no buf, no non-Go toolchain. Output is
reproducible. `make gen-check`, a step of `make ci`, regenerates in memory and fails on a stale,
hand-edited or orphaned `*.pb.go`. The reserved names `ReadSecret` and `VerifyUser` are
also pinned at compile time by `internal/proto/activediq/connector/v1/reserved_test.go`: the
package stops compiling if either generated interface gains one of those methods or the
`Operation` enum loses one of those values. The same test pins the RPC list (nine in v1.1), the
numbers of `PLAN`, `VERIFY_CONNECTION`, `APPLY`, `READ_SECRET` and `VERIFY_USER`, that a provider
with no write path answers `Plan`, `Apply` and `VerifyConnection` only with `UNIMPLEMENTED`, and that
`WriteKind` has ten kinds since v1.4 (§8.10); none is wired until its build ticket lands.

## 4. Describe and the capability model

`Describe(connection, refresh)` is the DM-13.I2 binding check: a connection binds to a connector
only if `Describe` reports a provider for the connection's kind. It returns:

- **`operations[]`**: one `OperationSupport` per `Operation` value with `SUPPORTED`,
  `UNSUPPORTED`, `UNVERIFIED` or `RESERVED`, and a reason. This is the capability flag of every
  read operation. `directory/client` checks it before it plans, and a call to an operation that is
  not `SUPPORTED` fails with `CAPABILITY_UNSUPPORTED` (for `Plan` and `Apply` the write gate and the Tier-0 refusal answer first, §8.1). From v1.1, `PLAN` and `APPLY` are
  `SUPPORTED` only when the provider's write path is wired for at least one `WriteKind` **and**
  `VERIFY_CONNECTION` is `SUPPORTED` (a write path without its own rights check and tier0 set would
  have nothing to refuse with); otherwise both are `UNSUPPORTED`. `PLAN` and `APPLY` are always
  reported with the same state. `RESERVED` is now only `READ_SECRET` and `VERIFY_USER` (CC-DESC-10).
- **`features[]`**: finer flags with their **source** (`DECLARED` by the provider's code,
  `PROBED` from the directory, `ASSUMED` where the directory exposes nothing). `UNVERIFIED` means
  the provider declares it but it depends on a right or a DC behaviour that cannot be checked
  without a side effect. `FEED_DELETIONS` is always `UNVERIFIED` on AD (§6.5).
- **Topology (AD):** `naming_contexts[]` (DM-14), `forest_settings` (Recycle Bin, tombstone and
  deleted-object lifetime, read and never assumed; an absent attribute is unset and the caller
  applies the documented default, DM-10.I6), and `domain_controllers[]` (DM-15).
- **Per DC:** `dsa_guid` and `invocation_id` (read from the NTDS Settings object, found through
  rootDSE `dsServiceName`, because `invocationId` is not a rootDSE attribute), site, RODC, GC, PDC
  emulator (the `fSMORoleOwner` on the domain head, **cross-checked** against that DC's own
  `validFSMOs`, since a DC that has not replicated a role move reports the old owner),
  `highest_committed_usn` sampled with a DC clock reading, clock skew, the features this DC can
  serve, and `reachable` with the error. The list comes from the configuration NC's NTDS Settings
  objects, so DCs that are down or left over from an incomplete metadata cleanup appear with an
  error. Nothing is dropped silently.
- **`limits`**: `max_page_size`, `max_value_range` (the DC's MaxValRange, read from
  `lDAPAdminLimits`), `max_message_bytes` (provisional 1 MiB), the P1 filter limits, per-DC
  concurrency.
- **Health:** an overall state and per-check results (DC locator, TLS, bind, rootDSE, clock skew,
  schema, Graph token). The *delegated-rights check* of onboarding is `VerifyConnection` (§8.4),
  not `Describe`: it is slower, it streams findings that are access-restricted (DM-24.I5), and its
  result is the connector's write gate.

**Served so far (T-1258, T-2481):** `read.Handler.Describe` answers `contract`, `contract_minor` (4),
`provider_kind`, `directory_identity`, `described_at`, `operations[]`, `features[]` (each with its
`source`; `FEED_DELETIONS` `UNVERIFIED`, `FEED_FULL_START` `UNSUPPORTED`, `RECYCLE_BIN` `PROBED` from the
Recycle Bin optional feature), `naming_contexts[]`, `forest_settings`, `domain_controllers[]`,
`limits`, `health` with `health_checks[]`, and `schema_fingerprint` (a digest of the schema NC's
`schemaInfo`; empty when the DC does not expose it). The partitions are read live from the `crossRef` objects in
`CN=Partitions` with the extended-DN control, so a domain this DC does not hold is listed with its GUID
and SID; the kind is the configuration/schema NC by DN, a domain by `systemFlags & 2`, else
application; a `crossRef` with `enabled = FALSE` is not listed; `functional_level` is set only for the
DC's own domain (rootDSE `domainFunctionality`). `max_page_size` is the DC's `lDAPAdminLimits`
`MaxPageSize` (the NTDS Settings `queryPolicyObject`, else `Default Query Policy`; AD's documented 1000
when absent) capped at the session's own page ceiling of 1000, never 0. `operations` carries the
provider rows, the write group's PLAN and APPLY rows (`write.Capabilities`, SUPPORTED with the wired
kinds named in `reason`) and the read rows `DESCRIBE`, `CHANGE_FEED`, `READ_PER_DC`,
`DESCRIBE_SCHEMA` (each from the provider's facet), plus `READ_SECRET` and `VERIFY_USER` as `RESERVED`.
`schema_fingerprint` is DescribeSchema's (T-2480), never a second digest.

`domain_controllers[]` is the nTDSDSA list of the DC's own domain; the bound DC is read on the bound
session and every other one on a short-lived session to that host only (at most four at once, 8 s
each). `is_pdc_emulator` is `TRUE` only when the DC's own `validFSMOs` names the domain head, `FALSE`
when it answers `validFSMOs` without it (an empty answer included: the DC holds no valid role, and its
own `fSMORoleOwner` is not consulted). Only when the DC refuses the `validFSMOs` request (Samba: an
operations error) does the DC's own copy of the head's `fSMORoleOwner` decide; otherwise `UNKNOWN`. `is_global_catalog`,
`domain_controller_functionality`, `highest_committed_usn` and `clock_skew_ms` are unset or `UNKNOWN`
when the rootDSE omits them. A DC that cannot be probed stays in the list with `reachable = false` and an
`UNREACHABLE_DC` error naming one `DcAttempt` (DNS, TCP connect, timeout, TLS or bind). `forest_settings`
leaves an absent `tombstoneLifetime` / `msDS-DeletedObjectLifetime` unset. Health is `OK`, or `DEGRADED`
when a DC is unreachable or the bound DC's clock is more than five minutes off.

**No DC reachable (CC-DESC-05).** The connector keeps the last successful answer in memory only for
this case. When the bound session is unreachable, `Describe` returns that answer with `health =
UNAVAILABLE`, every DC `reachable = false` with its error, and `described_at` unchanged (so its age is
visible). With no earlier answer it is `UNREACHABLE_DC` carrying `UnreachableDetails` with one attempt
per configured server and per DC of the last answer, each probed on its own session where the provider
can open one. `refresh` changes nothing: every answer is read live first.

`DescribeSchema` streams the schema the server-side filter builder needs for its allowlist
(safe-primitives §3.3 rule 1): per attribute its syntax, value kind, single or multi, constructed,
indexed, in the GC, linked (with link id), `secret`, and the raw `searchFlags` and `systemFlags`.
`secret` is the connector's `SecretAttrs` (§3.7: schema flags `0x80`, `0x200`, `0x1000` plus the
static list minus the reviewed exemptions), so the server refuses early and the connector refuses
again. The fingerprint in `Describe` tells a caller when to re-fetch.

## 5. The read group

### 5.1 `ScopedSearch`

`ScopedSearchRequest{connection, roots[], depth, filter, attributes[], page_size, dc}`.

- **Page size**: `page_size` 0 (unset) means `Limits.max_page_size`; a value above it is clamped to it. Neither is an error (a page size is a batching hint, and a caller must not learn the DC limit by failing). The connector never relies on the DC's size limit to end a search.

- **Base is the delegation root's `Guid`** (with the `nc_guid` of the domain that holds it). Scope
  is `SUBTREE` or `ONE_LEVEL` (the AD Explorer tree, ADM-004) and never reaches above the root.
  One search per root; results de-duplicated by object GUID (a set of 16-byte GUIDs, not a buffer
  of objects). A deleted root fails the call with `DELEGATION_ROOT_GONE`, with no fallback to a
  wider root (LF-31); a moved root works because the GUID follows the object.
- **Controls are not the caller's.** There are no control, sort, VLV or port fields. Slots 8 to 15
  are reserved so none can be added casually. The connector attaches only paged results (319),
  domain scope (1339, no continuation references), extended DN (529, response only) and, from
  T-0118, SD flags (801) (safe-primitives §3.6).
- **Filter** is required. The connector composes `And(scope, filter)`, so it only narrows, and
  re-validates the AST: schema allowlist, value kind against syntax, constructed attributes not
  filterable, no substring on DN syntax, no empty assertions, secret attributes refused,
  matching rules limited to 803, 804 and 1941, and the size and depth limits. Violations return
  `FILTER_REJECTED` with the P1 rule id (`rejected_input.rule_id`) and the request path, never the
  value.
- **Attributes** are explicit, one or more. `*` and `+` are `INVALID_ARGUMENT`. A secret
  attribute is `SECRET_ATTRIBUTE` (LF-37). Constructed attributes are readable only by `Read`
  (`tokenGroups` returns nothing in a subtree search, gotcha 6), so a search naming one gets
  `ATTRIBUTE_NOT_ALLOWED`.
- **Paging is the connector's.** It runs the paged control on one pinned connection and DC and
  streams entries in `SearchBatch` messages of at most `max_message_bytes`. gRPC flow control is the
  backpressure; cancelling the stream abandons the LDAP search and releases the DC resources
  (CC-SRCH-14). There is **no resume cursor**: an LDAP paging cookie belongs to its connection and
  DC (gotcha 3). The finest checkpoint is `RootCompleted`, so a caller splits large work into
  roots (for example one per top-level OU) and re-runs only the unfinished roots after a failure.
- **Referrals are never chased.** A continuation reference in any response fails the stream with
  `UNEXPECTED_REFERRAL` (count only, no URLs, LF-32) and no page is returned as complete.
  Connections to the Global Catalog are refused (`GLOBAL_CATALOG_NOT_ALLOWED`, LF-33).
- **No counts.** The contract has no total, estimate or `contentCount`. Per-object authorisation
  and the numbers users see are applied by `directory/client` on what the contract returns, so a
  DC-side count cannot reach a screen (LF-39). `[REVIEW → D1]`
- **Entries** carry the typed `DirectoryEntry`: `object_guid`, display DN, `parent_guid` and
  attributes decoded by the codecs (§5.4). A multi-valued attribute beyond one range returns the
  first range with `complete = false`; **a search never follows ranges** (it would turn one page
  into N reads). Completion is `Read`'s job.
- **Served over the tunnel (T-0683, T-0665).** `connector.Run` (`compose/connector`) loads the
  connector's local JSON config (`ACTIVEDIQ_CONNECTOR_CONFIG`: `connection_id`, enrolment and data
  directories, DC list, customer CA, Kerberos principal/realm/keytab; unknown keys refused, no password
  field), loads the enrolled mTLS leaf (`dial.Load`; it must carry a `connector` component identity),
  opens the AD session (Kerberos GSSAPI over LDAPS with channel binding, trusting only the customer CA),
  reloads the durable baseline, then dials out with `platform/fleet/tunnelclient` (contract-agnostic; the `activediq.fleet.v1` stream and frame binding is `compose/tunnelbind`, passed as `Config.Open`) and serves ONE composite
  `ConnectorServer` (`compose/connectorbind.TunnelBinding`) on the RoleComponent mux. `rights.Register` and
  `write.Register` each register the whole Connector service, so the composite is registered once per
  tunnel registrar. It serves `VerifyConnection`, `Read`, `ScopedSearch`, `ChangeFeed` (T-1194), `Plan` and `Apply`; every
  other method is Unimplemented until its group is mounted, and a golden-list test pins the served set.
  The binary opens no listener (`TestNoListenerInConnectorComposition`).
- **Connection binding (T-0665).** `VerifyConfig.ConnectionID` is the connection the config names;
  a `VerifyConnection` for any other `connection_id` is refused `INVALID_ARGUMENT` before the directory
  is touched. `Run` always sets it (it is optional only for in-process lab callers).
- **Connector data directory.** `baseline.json` (reported tier-0 set; reloaded on restart so the epoch
  continues), `records.log` (shrink / baseline-missing records), `gate-ratchet.log` (write gate
  ratchet), `c13-pins.json` (C13 group pins). Directory 0700, files 0600, atomic replace.
- **`parent_guid` on search entries (T-0694).** Every entry except a naming-context head carries the
  same `parent_guid` `Read` reports. `ad.Session.ScopedSearch` runs on `SearchPages`, which holds the
  session lock only around each page request, never while the page is processed; after each page it
  resolves parents there (one `Read` per distinct parent DN for the whole call, cached; entries
  withheld as duplicates or by authorisation cost no read) and sets them on the entries. A parent that
  cannot be resolved fails the stream, never "no parent".

### 5.2 Initial inventory and the reconcile pass

The connector offers one way to read a whole NC: `ScopedSearch` rooted at the NC head by a system
delegation, a few attributes (`objectGUID` only for the reconcile pass), paged and streamed. T-0065
owns when and how often. The contract's part is that this pass must be cheap and streamable at 200,000
objects (CC-SRCH-15) because it is also the only mechanism that notices what the feed cannot (§6.5).

### 5.3 `Read` and ranged attributes

`Read{connection, guid, nc_guid, attributes[], dc, max_values_per_attribute}` is a base read by
GUID. It is a server stream: a `ReadHeader` with the object and every attribute that fit one DC
response, then `ValueChunk` messages for each multi-valued attribute that was ranged
(`member;range=0-1499`, then `1500-*`, until the range ends in `*`), then `ReadCompleted`. A group
with 50,000 members is 34 chunks, never one 4 MiB message.

- The connector asks for ranges explicitly. **Samba returns all values of a >1,500-value attribute
  unranged on a plain read while Windows ranges it** (measured, ad-lab runbook §6), so a connector
  that forgets to range passes the lab and fails at a customer. CC-READ-01 asserts the explicit
  range request and the first range's size.
- Ranges arrive in order; values are as-of-read, not a snapshot. A membership change during the
  read can duplicate or skip a value. Exact membership comes from the feed.
- `max_values_per_attribute` caps what one call returns; a cut attribute is named in
  `ReadCompleted.truncated_attributes`. The connector has its own ceiling when the field is 0.
- Constructed attributes (`tokenGroups`, `msDS-User-Account-Control-Computed`,
  `msDS-UserPasswordExpiryTimeComputed`) are readable here and only here.
- **Pin and Tier-0 verdict (v1.3, T-0433).** With `dc.pinned_dsa_guid` set, `Read` is served by that
  DC or fails with `UNREACHABLE_DC`: the connector compares the pin with the DSA GUID of the DC its
  session is bound to before the read and again after it, and `ReadHeader.observed.dc` names the DC
  that answered. `ReadRequest.include_tier0` asks for `ReadHeader.tier0` (`Tier0Verdict{tier0, basis[]}`):
  the connector classifier's answer, run on the same session and so the same DC as the read. The
  verdict is present exactly when asked for; a classification that cannot be decided fails the
  whole call (`PROVIDER_FAILURE`, nothing streamed), never `tier0 = false`. The verdict is the
  connector's computed set only: server-held designations and cross-directory correlation (§8.3)
  only add to it. `directory/client.ConnectorReads` reads it from the header and refuses a header
  that names another DC than the pin; the separate `Tier0Verdicts` port is gone. Implemented in
  `internal/connector/read` (Handler, gRPC Server) over the `ObjectReader` and `DCBound` facets of
  `provider/ad`, whose one constructor builds the reads, the classification and the DC identity over
  one session (a provider whose directory or binder is replaced fails every facet closed), so the pin,
  the read and the verdict cannot come from different DCs).
- **Parent.** `parent_guid` is empty only for a naming-context head, which the connector reads from
  the object's `instanceType` (`IT_NC_HEAD`; also `CN=Configuration`). Any other object whose parent
  cannot be read or decoded fails the call (`INSUFFICIENT_RIGHTS` / `PROVIDER_FAILURE`): consumers
  take an empty parent as "top of the tree" and authorisation relies on that ancestry.
  `nTSecurityDescriptor` is refused (`ATTRIBUTE_NOT_ALLOWED`) until T-0118.
- `Read` of a GUID that does not exist, or was deleted, is `OBJECT_NOT_FOUND`. Show-deleted is not
  available on this contract (it belongs to a later named operation). An object the identity cannot
  read can be `INSUFFICIENT_RIGHTS` or `OBJECT_NOT_FOUND` depending on the DC; **callers must not
  show the difference to a user** (LF-36).
- `nTSecurityDescriptor` fails with `CAPABILITY_UNSUPPORTED` until T-0028 and T-0118 add its typed
  shape. Request slots 7 to 15 are reserved for the SD-flags selection.

### 5.3a `ReadHeader.child_count`: the OU delete preview (v1.6, T-1899)

`OBJECT_DELETE` answers `NotLeaf` for an object with children (§8.10.3 kind 3), and the console's
"blocked: this OU contains N objects" needs N. `ReadRequest.include_child_count` (field 16; 8 to 15 stay
reserved for the SD flags) asks for `ReadHeader.child_count`, a `ChildCount{count, capped}`.

- **How.** One `ONE_LEVEL` search under the object, attributes `objectGUID` only, on the same DC as the read,
  paged by the connector, counted and discarded. It stops at 1,000 and sets `capped = true`, so a huge OU
  costs a bounded read. It is exact up to the cap. **Rejected:** the constructed attribute
  `msDS-Approx-Immed-Subordinates`, which is approximate by its name and is no basis for a number a technician
  acts on, and a subtree count, which is not what blocks a delete (`notAllowedOnNonLeaf` is about direct
  children only).
- **Containers only.** Allowed for `organizationalUnit` and `container`; any other class is
  `INVALID_ARGUMENT` `ClassNotAllowed` (a user or group has no children to block on; computers can,
  in the DC's schema, but are not an object kind this slice deletes with children).
- **The count is what the connector's identity sees.** An object it cannot read is not counted, so
  `count = 0` does not prove a leaf; the DC decides, and a delete still answers `NotLeaf` if the DC says so
  (CC-READ-10).
- **No counts is still the rule (D1, LF-39).** This is not a total for a result set and is not in
  `ScopedSearch`. `directory/client` releases it only to the delete Action's preview for an OU the caller
  holds the delete permission on, never to a screen as a statistic, and never with the children's names.
  Deleting a non-empty OU is a different, later kind (subtree delete, every descendant a touched object),
  not a bigger count here.

**As built (T-1586).** `read.ChildCounter` is an optional half of `Source` (`ADSource.CountChildren`); a
Source without it answers `CAPABILITY_UNSUPPORTED`. `client.ConnectorReads.ObjectWithChildCount` treats a
count that is present when not asked, or absent when asked, as `ErrReadProtocol`. The Action
(`ad.ou.delete`, `modules/ad.md`) turns children into a Plan refusal naming the count; cascade is refused.
Kinds 11-13 themselves are T-1913's (`kinds_group.go`, `writechange`); the module digests kinds 11/12
with the group as target class `group` and the member GUID and class as `~member`/`~memberClass`. The
Plan-time `member` write-property probe and the C20 refusals are not built; kind 13's cluster-object
refusal is proven on Windows only (CC-WK-59).

**As built (T-2343).** Two more optional halves of `Source`, both Go-level only (no RPC or proto surface yet; the
`authn` adapters are a later ticket).

- `read.ChangeTimer` (`ADSource.AttrChangeTimes` over `ad.Session.AttrChangeTimes`) reads the constructed,
  read-only `msDS-ReplAttributeMetaData` of one object and decodes it with `replxml`. Per attribute it answers
  `AttrChange{Known, At}`: `At` is the **originating** change time (when the value was written on the originating DC,
  not when this DC received it). Missing metadata, an undecodable entry, or a FILETIME of 0 is `Known=false`, never a
  zero time, so the caller (HeldContacts 24h rule, spec 11 Q1) applies its tenant fallback. `mail`, `mobile` and
  `otherMobile` are each read independently; `otherMobile` and the metadata attribute are in `DefaultSchema`.
  The decode is proven offline (synthetic MS-DRSR-shaped XML; no captured value yet). **Samba 4.22 does not serve
  `msDS-ReplAttributeMetaData` over LDAP** (only `replPropertyMetaData`), so the lab test skips there with a reason; real
  originating-time behaviour needs a Windows DC (follow-up T-2346, which should also capture a fixture).
- `read.SignInResolver` (`ADSource.ResolveSignInName` over `ad.Session.ResolveSignInName`) resolves an exact
  `sAMAccountName` or UPN through the filter builder (the two-match abort is unit-tested through a search seam; Samba
  cannot build an ambiguous pair). Empty names, `*` and control characters are rejected before any
  search; zero or more than one match is `OBJECT_NOT_FOUND` (no ambiguity leak). The match carries `Disabled`,
  `Expired` and `MustChange`, decoded from `userAccountControl`, `accountExpires` and `pwdLastSet`; an unreadable flag
  attribute refuses the answer rather than reporting the user as fine.

### 5.4 Typed values

The connector's codecs (P3) decode, so no caller sees raw bytes of a known syntax.

| Source syntax | Contract form | Note |
| --- | --- | --- |
| `objectGUID`, Entra id | `Guid` (16 bytes, RFC 4122 order) | rule 9 |
| `objectSid`, `sIDHistory` | `Sid` (MS-DTYP binary) | text form is the codec's |
| Integer (2.5.5.9) | `int32_value` (signed) | `groupType` stays negative for security groups; `userAccountControl` flags decoded by `attr/flags` |
| Large Integer, not a time | `int64_value` | |
| FILETIME, Generalized Time | `TimeValue` | `ZERO` (0), `MAX` (`0x7FFF…`), a timestamp, or raw ticks past year 9999. `accountExpires` 0 and `MAX` are both "never" to the caller; `pwdLastSet` 0 is "must change" |
| DN syntax | `DnValue{display_dn, guid, sid}` | the GUID (RFC 4122 order) and SID come from the extended-DN control, which `ScopedSearch` and `Read` attach (T-1202), and are the identity of the target. Each is set only if the DC sent it (a dangling or foreign link may have a SID and no GUID, a non-principal no SID, a DC that ignores the control neither); never derived. `display_dn` and the entry `dn` are the plain DN. Other session callers do not get the control: it is opt-in (`ReadOptions/SearchRequest/ScopedRequest.ExtendedDN`) |
| `userParameters` (v1.5) | `TsPropertiesValue` | the wire-value builder's identity gate runs **before** the syntax switch (its live syntax 2.5.5.12 would otherwise be `text`), and decodes with `attr/tsprops` only; never `octets` or `text` (§5.9 T3) |
| Unknown syntax | `octets` | |

### 5.5 `ReadPerDC`

Attributes that are not replicated (`lastLogon`, `logonCount`, `badPwdCount`, `badPasswordTime`)
and `lockoutTime` (replicated but authoritative on the PDC emulator) are read from **every DC of the
object's domain** (exact last logon, ADM-084; DM-15.I1). The attribute set is a closed enum, so this
is no back door for arbitrary reads. The call streams one `PerDcResult` per DC (values or a typed
error, with `Observation`), then a `PerDcSummary{dcs_in_scope, dcs_answered, coverage}`.

- **Coverage is explicit.** `COMPLETE` only when every DC in scope answered. With `PARTIAL`, a
  maximum over the answered DCs is a lower bound: a caller must not report "never logged on" or an
  exact time from it. An unreachable or stale DC is a result with an error, never a silent drop.
- RODCs are included with `PER_DC_SCOPE_ALL` and excluded with `WRITABLE`. An RODC holds the logons
  it served and is not a feed source.
- Reads run concurrently under the connector's per-DC and per-domain caps (TM-TB3-T8). `lastLogon`
  is not in the GC partial attribute set, so no GC shortcut exists `[UNVERIFIED]`.
- **Implementation (T-1143, `internal/connector/read/perdc.go`).** The DC list is the nTDSDSA objects under
  `CN=Sites` whose `msDS-HasDomainNCs` names the domain NC (`nc_guid` must be a domain NC head, else
  `OBJECT_NOT_FOUND`); `msDS-isRODC` absent = unknown, in scope for both scopes. One short-lived session per DC
  read, opened by the connection's opener (the Session never holds the credential); the answering DC's DSA GUID must
  equal the listed one or the result is `UNREACHABLE_DC`. Caps live on the handler and are shared by all calls:
  1 read per DC, 8 per domain, `max_concurrency` only lowers; more than 100 DCs is `LIMIT_EXCEEDED`. An absent
  `lastLogon`/count is `ZERO`/0 (never logged on). A cancelled call ends without a summary.

### 5.6 `ReadReplicationStatus` (v1.3, T-1124; spec reports-2-second-slice §7.3, D14)

`ReadPerDC` is per **object** (one object, a closed set of per-DC attributes, every DC of its domain).
Replication health is per **DC** (each DC reports its own inbound view of every partition it holds),
so it gets its own call rather than a bent `ReadPerDC`. Source:
[MS-ADTS 3.1.1.3.2.28](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b4a0b2bf-95f9-40b4-9301-834ccadea40c):
`msDS-ReplAllInboundNeighbors`, `msDS-ReplPendingOps`, `msDS-ReplConnectionFailures` and
`msDS-ReplLinkFailures` are read-only, operational (returned only when asked for) **rootDSE** constructed
attributes of the DC answering, and are returned as **XML** unless the `;binary` qualifier is added.

```proto
rpc ReadReplicationStatus(ReadReplicationStatusRequest) returns (stream ReadReplicationStatusResponse);
// Operation: OPERATION_READ_REPLICATION_STATUS = 9   (7 and 8 are PLAN and VERIFY_CONNECTION; 100+ reserved)

message ReadReplicationStatusRequest {
  ConnectionRef connection = 1;
  PerDcScope scope = 2;                       // reused: WRITABLE or ALL (RODCs are included with ALL)
  repeated ReplicationAttribute attributes = 3;   // closed enum, below; empty = all four
  repeated Guid partitions = 4;               // optional NC GUIDs to restrict to; never a DN (rule 1)
  uint32 max_concurrency = 5;                 // lowered, never raised, by the connector's per-DC cap
}
enum ReplicationAttribute {
  REPLICATION_ATTRIBUTE_UNSPECIFIED = 0;
  REPLICATION_ATTRIBUTE_INBOUND_NEIGHBORS = 1;    // msDS-ReplAllInboundNeighbors
  REPLICATION_ATTRIBUTE_PENDING_OPS = 2;          // msDS-ReplPendingOps
  REPLICATION_ATTRIBUTE_CONNECTION_FAILURES = 3;  // msDS-ReplConnectionFailures
  REPLICATION_ATTRIBUTE_LINK_FAILURES = 4;        // msDS-ReplLinkFailures
  // Outbound neighbours and queue statistics exist on the DC and are NOT in the enum: nothing
  // in the product reads them. A new value is a contract_minor bump and a spec (rule 12).
}
message ReplicationDcResult {                  // one per DC in scope, streamed as it completes
  DcIdentity dc = 1;
  Observation observed = 2;
  oneof outcome { ReplicationState state = 3; ConnectorError error = 4; }   // error: the DC was not read
}
message ReplicationState {
  repeated AttributeOutcome attributes = 1;    // one per requested attribute, always present
  repeated InboundNeighbor neighbors = 2;
  repeated PendingOp pending_ops = 3;
  repeated ReplFailure connection_failures = 4;
  repeated ReplFailure link_failures = 5;
}
enum OutcomeKind { OUTCOME_KIND_UNSPECIFIED = 0; RETURNED = 1; NOT_RETURNED = 2; PERMISSION_DENIED = 3; DECODE_FAILED = 4; }
message AttributeOutcome { ReplicationAttribute attribute = 1; OutcomeKind kind = 2; string detail_code = 3; } // fixed codes, no DC text
message InboundNeighbor {
  Guid partition = 1;                          // NC GUID; partition_display_dn is display only
  string partition_display_dn = 2;
  Guid source_dsa = 3;                         // unset if the DC omitted it; never zero-filled (rule 10)
  string source_dns_host = 4;                  // display only, bounded (§5.7)
  optional TimeValue last_attempt = 5;         // ZERO = "never attempted", unset = "not reported"
  optional TimeValue last_success = 6;
  optional uint32 consecutive_failures = 7;
  optional uint32 last_result_win32 = 8;       // the number is the fact; text below is the DC's words
  string last_result_text = 9;                 // untrusted display string, <= 512 bytes, encoded on output (FF-SP4)
  optional uint32 flags = 10;                  // DS_REPL_NBR_* bits, decoded by the report not here; unset = not reported (T-1723)
}
// PendingOp and ReplFailure carry the same kind of fields (DSA GUID, DNS host, times, count, win32 result).
message ReplicationSummary { uint32 dcs_in_scope = 1; uint32 dcs_answered = 2; Coverage coverage = 3; }
message ReadReplicationStatusResponse { oneof event { ReplicationDcResult result = 1; ReplicationSummary summary = 2; } }
```

Rules:
1. **Coverage is explicit, exactly as `ReadPerDC` (§5.5).** `COMPLETE` only if every DC in scope
   answered. A DC that did not answer is a `ReplicationDcResult` with an error, never dropped; the stream
   ends with the summary (rule 11). The caller (reports §6.5) shows "Read from n of m DCs" and never "no
   problems" from `PARTIAL`.
2. **A fact the DC does not return is unset or `NOT_RETURNED`, never `0`, never "healthy" (rule 10).**
   `AttributeOutcome` is per attribute per DC, so "this DC returned neighbours but not pending ops" is
   representable. A DC with all four `NOT_RETURNED` is a result, not an error.
3. **No `repsFrom` fallback, no binary qualifier.** The connector requests the XML form only and never sends
   `;binary` (the binary blobs are the same class of work as the Terminal Services blob the spec keeps
   out). A request for the binary form is not representable in the request.
4. **Decoding is §5.7 and nothing else.** The XML is parsed only by the safe decoder. A value it refuses is
   `DECODE_FAILED` for that attribute on that DC with a fixed `detail_code`; the raw text is never copied
   into the response or the logs.
5. **Bounds.** One read in flight per DC (`max_concurrent_ops_per_dc`); at most **100 DCs** per call
   (`[PROPOSED]`, spec §7.3.6): more is `LIMIT_EXCEEDED` before any read, never a silent truncation.
   Reads are per DC and per attribute, a handful of requests per DC. Multi-valued results use ranged
   retrieval (§5.3); a range that never completes is `DECODE_FAILED`/`RANGE_INCOMPLETE`, not a short list.
6. **Right.** What the connection account must hold ("Monitor Active Directory Replication" / the DRS
   `GetReplInfo` extended right) is the T-1125 ruling `[UNVERIFIED]` `[LAB: Windows]`. A refusal is
   `PERMISSION_DENIED` per DC, so a partly-delegated forest yields a partial, honest result. The call
   adds **no write, no LDAP control and no privilege**; it is a read of four operational attributes.
7. **Capability.** `OPERATION_READ_REPLICATION_STATUS` is `SUPPORTED` for AD when `Describe` lists at least
   one reachable DC; `UNSUPPORTED` for Entra (no replication). Callers check it before planning
   (`CAPABILITY_UNSUPPORTED`, §4). Samba: `UNVERIFIED` with a reason; its answers are expected to be
   partial (spec §7.3.1 `[UNVERIFIED]`), which rule 2 already handles.
8. **Tombstone lifetime is not in this call.** The risk indicator (spec §7.3.4) takes it from `Describe`
   `forest_settings` (§4), read and never assumed.
9. **Evolution.** Additive (rule 12). `contract_minor` goes to 3. `reserved_test.go` pins the RPC count
   (ten) and the number 9.

**As built (T-1723).** Messages live in `replication.proto`; the handler is
`internal/connector/replstatus` (`Handler`, `Server`, `Capability`), the one rootDSE read is
`ad.Session.ReadReplication` (one base search per attribute, **no LDAP control** - it bypasses the
domain-scope control the other reads add - ranges followed to `*`, 8 MiB per DC cap). DC listing
and per-DC sessions are seams (`DCLister`, `Opener`); `replstatus.Bound` serves the one bound DC
until Describe's `domain_controllers` can feed a multi-DC source, and it cannot tell an RODC
(`ReadOnly` is false [UNVERIFIED]). `flags`, the times, counts and win32 results are `optional`
(unset = not reported, rule 10). `last_result_text` is declared but not set: the decoder returns
no result text. `PendingOp` and `ReplFailure` carry exactly the decoder's fields. Zero DCs in scope
is `UNREACHABLE_DC`, never a `COMPLETE` summary over nothing. Samba is recognised by rootDSE
`vendorName` containing "samba" [UNVERIFIED on Windows]; an unreadable rootDSE counts as
Samba, so the row is `UNVERIFIED`, never `SUPPORTED` by default. `Describe.contract_minor` is not
populated by any group yet, so this ticket does not set it.

### 5.7 The replication-metadata decoder (v1.3, T-1124)

Some attributes the product reads are **XML text constructed by the DC**: the four of §5.6, and the
per-object `msDS-ReplAttributeMetaData` and `msDS-ReplValueMetaData` (inventory D10: when and where each
attribute or link value last changed; names and times only, never the value). They are not attacker
controlled in the strict sense, but a compromised or malfunctioning DC, a man in the middle of a
misconfigured LDAP channel, or a Samba or third-party server can send anything, and the connector runs
inside a domain. So one decoder, one package, one set of limits.

**Package:** `internal/connector/ad/replxml`. Public surface: `DecodeNeighbors`, `DecodePendingOps`,
`DecodeFailures`, `DecodeAttrMetaData`, `DecodeValueMetaData`. Each takes `[]byte` and returns typed
structs or a `*DecodeError{Code}` whose code is fixed text. Nobody else in the module parses XML.

| # | Rule |
| --- | --- |
| X1 | **Standard library only** (`encoding/xml`; no new dependency, nothing to add to the licence register). Go's decoder does not resolve DTD-declared entities `[UNVERIFIED]`; the decoder does not rely on that: it drives `xml.Decoder.Token()` itself and **refuses** any `xml.Directive` token (`<!DOCTYPE`, `<!ENTITY`), any processing instruction other than the leading `<?xml … ?>` declaration, and any declared encoding other than UTF-8 (`CharsetReader` is nil). `Strict` stays true and `Entity` nil, so an undeclared entity such as `&xxe;` is an error. Comments are skipped. CDATA is accepted as text |
| X2 | **Bounded input.** At most 64 KiB per value and 8 MiB per DC per call; a value over it is `too_large` before parsing. Reading is `io.LimitReader`-capped, not trusted from a length field |
| X3 | **Bounded structure.** Depth <= 8; <= 20,000 elements per value; attributes per element <= 16; text node <= 1,024 bytes except `last_result_text` (<= 512 after truncation on a rune boundary). NUL, invalid UTF-8 and C0 controls except TAB/LF/CR are `bad_text`. **Implementation note (T-1721):** `encoding/xml` allocates about 200 bytes per element, so the 8 x input bound of X6 cannot hold at 20,000 elements in 64 KiB; the effective element cap is `min(20,000, (8 x len + 8 KiB) / 256)`, and a value past it is `too_many_elements`. Attributes are charged to the same budget (about 128 bytes each: `encoding/xml` allocates them inside the one call that returns the start tag), so a raw-byte pre-scan counts start tags and attributes before the XML decoder runs and refuses an over-budget value as `too_many_attrs`. A real `DS_REPL_*` value averages tens of bytes per element and is far below it |
| X4 | **Closed element names.** The document root and the field names are an allowlist per structure (the `DS_REPL_*` names of [MS-DRSR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/0597aff6-0177-4d52-99f2-14a5441bc3c1)). An unknown element is skipped with its subtree **under the same depth and count limits** and counted; it is not an error, so a newer Windows build does not break the report (the report shows nothing for a field it does not know, rule 10). The exact names and value formats are `[UNVERIFIED]` `[LAB: Windows]` until the fixtures of CC-REPLXML-01 are captured |
| X5 | **Typed fields, parsed once.** Counts are `uint32`, times are `TimeValue` (the XML time format is parsed strictly; anything else is `bad_time`, never "now" and never zero), GUIDs are `Guid` (RFC 4122 order, rule 9), Win32 results are `uint32`. A missing field is unset. Only `source_dns_host`, `partition_display_dn`, `last_result_text` and attribute names remain text; they are bounded (X3), valid UTF-8, and go out as display strings that every output encoder escapes (FF-SP4) |
| X6 | **Pure.** The package imports nothing that can do I/O: no `net`, `os`, `net/http`, `io/ioutil`, `os/exec`, `plugin`, `unsafe`, `reflect`. It allocates at most 8 x input size. It logs nothing derived from the input |
| X7 | **Names, never values.** For metadata the output is attribute name, version, originating time, originating DSA GUID, originating and local USN. A value that appears in the XML (some structures carry an object DN or the linked value) is dropped, not copied, except the linked value's target **GUID** where present |
| X8 | **Fuzzed.** Go native fuzz targets `FuzzDecodeNeighbors`, `FuzzDecodeAttrMetaData`, `FuzzDecodeValueMetaData`, `FuzzDecodeFailures` and `FuzzDecodePendingOps`. Invariants: no panic, returns within 100 ms for any input of at most 64 KiB, allocation within X6, output obeys X3 and X5. Seed corpus is committed: valid captures, a billion-laughs document, an external-entity document (file and URL), a parameter-entity document, a 10,000-deep nest, a 1 MiB text node, a 20,001-element document, invalid UTF-8, NUL, a UTF-16 BOM, a truncated document, duplicate and unknown elements |

**Why a dedicated decoder and not "parse where needed".** Three call sites would each need X1 to X8.
One owner means one review and one fuzz run. This is the same reasoning as the LDAP filter builder.

### 5.8 Metadata on `Read` and `ChangeFeed` (v1.3)

`msDS-ReplAttributeMetaData` and `msDS-ReplValueMetaData` are constructed per object and are not
delivered by DirSync (spec §10 D10). They are read with `Read` from the same DC that produced the
change, for flagged objects only. `AttributeValue` gains the typed value `ReplMetaValue` (repeated
`{attribute_name, version, origin_time, originating_dsa, originating_usn, local_usn}`), produced by §5.7
and by nothing else; the `octets` form of these attributes is refused: like `userParameters` (§5.9 T3), they are
routed to `replxml` by an identity gate ahead of the wire-value builder's syntax switch, so an
unknown-syntax fall-through to `octets` cannot happen. (v1.3 called this "the codec registry"; no such
registry exists, and the gate is the mechanism.) `DescribeSchema` marks both as
`constructed`; they are on the read allowlist, not the secret list: **names and times of
`unicodePwd`, `pwdLastSet` and `ntPwdHistory` changes are the credential-event signal (spec §4.1.2) and
no value is involved.**

### 5.9 The `userParameters` decoder: `attr/tsprops`, read-only (v1.5, T-1567)

`userParameters` (attributeID 1.2.840.113556.1.4.138, syntax 2.5.5.12 Unicode string) is a binary
blob stored as a Unicode string. Remote Desktop Services keeps its per-user `Ctx*` session settings
in it
([MS-TSTS userParameters](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/15f8b01d-900d-4f89-a3fa-1681e55f383d)),
and RAS dial-in data sits in the same blob
([MS-ADA3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/8710a141-a607-4b14-9d7c-f6370bff9b96)).
Spec [reports-terminal-services.md](../../product/specs/reports-terminal-services.md) decision
D-TS1 builds USR-10a/10b and dataset D16 on it. Spec §2 defines the format and §4 rules 1 to 11
define parser safety. Both are binding here. This section places the decoder, fixes how its output
crosses the contract, and names the control behind each rule. Round 2 (after the T-1567 review)
replaces controls that did not exist with ones that do or that a named ticket builds. Round 3
reconciles the write side with the T-1623 code as built (branch `factory/T-1623`, done, not yet on
`main`): a second wire-value builder, a deny-list keyed by name, and no `CheckAttribute` yet. It
also tightens the readability proof (§5.9.4), moves the filter check into the renderer (§5.9.3), and
makes the feed's clear fail closed (§5.9.5).

**"The collector" in spec §5 means the connector's read path** (`internal/connector/read`). The
blueprint has no component called "collector". The spec amendment is T-1732.

#### 5.9.1 Placement

The decoder is the package **`internal/directory/attr/tsprops`**, beside `attr/flags` and
`attr/filetime`. It is a P3 attribute codec (safe-primitives §5) and is **decode-only**. It is not
under `internal/connector/ad/` the way `replxml` (§5.7) is, because its input is the octets of one
attribute (bytes in, typed value out, a corpus unit), the same shape as the other `attr` codecs, and
because the package is pure (T6), so its location gives it no extra reach.

**One importer: the wire-value builder, one package.** Two functions build an `AttributeValue`
from raw directory bytes today. One is `read.Handler.value` in `internal/connector/read/handler.go`
(on `main`). It serves `Read`, `ScopedSearch` and `ValueChunk`, and the T-1005 extraction leaves it in
`read`. The other is `attrValue` in `internal/connector/write/kinds_object.go` (T-1623, not yet on
`main`). It builds the `Plan` before-image of edited attributes, and on `SynString` or an unknown
syntax it falls through to `AttributeValue_Text`. Both switch on syntax, so both would emit the blob
as text. `write` cannot call `read`, because `read` imports `write` (`write.GUIDToWire`), so the fix
is one leaf package, not a cross-call. **`internal/connector/wirevalue`** (`wirevalue.Of(desc,
schema, raw)`) owns the syntax switch, and `read` and `write` both call it. T-1739 extracts it and
deletes both switches in the same change. The T3 identity gate lives there, and **only `wirevalue`
may import `tsprops`** (TS2(c)). `ChangeFeed`, when the connector serves it, builds
`AttributeChange.values` through it as well. TS7 fails on any `AttributeValue_Octets` or
`AttributeValue_Text` literal outside it. Blueprint §7.4 gives `directory/attr/*` to the connector,
`inventory` and the modules. `tsprops` narrows that (T-1729). The server, the sync, the reports and
the API get the typed value, never the blob and never the codec.

**Until T-1739 lands**, `attrValue` is a second builder without the gate. It can see
`userParameters` only if the deny-list lets the attribute through, because `entryOf` renders edited
names only. So T-1738 (the deny-list row, P1) closes the gap in the meantime, and T-1566 depends on
T-1739.

**Public surface.** `tsprops.Decode(raw []byte) Properties`. It returns no error, because each
field carries its own status (spec §4 rule 6). `Properties` is `{State, BlobReason, Fields,
Counts}`:

- `State` is one of `Configured`, `NotConfigured` or `Unreadable`. The decoder sees bytes only,
  so it cannot know about read rights. `NOT_CONFIRMED` (§5.9.4) is added by the read path, not by
  `tsprops`.
- `BlobReason` is the closed reason enum of spec §4 rule 6. It is set when `State` is not
  `Configured`.
- `Fields` holds one `Field[T]` per row of spec §3, each `{Status: Value | NotConfigured |
  Unreadable, Reason, Value T}`. `T` is `bool`, `uint32`, a `Shadow` enum, a `Millis` value (u32 milliseconds, T-1909) or a
  bounded display `Text`.
- `Counts` is `{unknown_properties, skipped_properties, duplicates}`.

Nothing else is exported except these types and their constants.

#### 5.9.2 Rules

| # | Rule | Control (what enforces it) |
| --- | --- | --- |
| T1 | **Decode only.** The package exports no `Encode*`, `Marshal*`, `Append*`, `Set*`, `Write*` or `Format*` function, and none of its types implements `encoding.BinaryMarshaler`, `encoding.TextMarshaler`, `json.Marshaler` or `fmt.Formatter`. Spec §4 rule 1 forbids a round trip. This is the one P3 codec with no `encode` (safe-primitives §5 "decode/encode" does not apply; T-1729 aligns that page) | TS3 |
| T2 | **No write of `userParameters` from the product.** It has three parts. **(a) The runtime deny-list is the control.** `AttributeEdit.attribute` and the `psx` attribute fields are runtime data, so no constant lint can see them. The deny check runs in the connector (§8.10.4), so a compromised server cannot get round it. As built in T-1623 it refuses any option and resolves the name through the session schema (`ldapfilter.ParseAttrName`: a `descr` case-insensitively, a numericoid through the schema's OID alias), but it compares names only and has no `userParameters` row. **T-1738 (P1)** adds the row and the match by resolved attributeID OID, so a schema that gives the OID another name is still refused. **(b) The token.** **T-1740** turns the check into `write.CheckAttribute(desc, schema) (write.AllowedAttr, error)`. `AllowedAttr` has only an unexported constructor, the same pattern as `Authorised`. Every write body takes `AllowedAttr`, never a `string`: LDAP modify and add in a `WriteOp`, and every `psx` operation that carries an attribute name. That includes a future `Set-ADUser -Replace` adapter: the connector calls `CheckAttribute` before dispatch, and the sidecar refuses the name again. **(c) Paths that never use the name.** ADSI `IADsTSUserEx` ([interface](https://learn.microsoft.com/en-us/windows/win32/api/tsuserex/nn-tsuserex-iadstsuserex)) and its `InvokeSet`/`Put` of TS property names, and `WTSSetUserConfigW`/`WTSSetUserConfigA` ([function](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtssetuserconfigw)), write the blob without naming it. They are banned in sidecar, agent and Windows-native code. A future write feature needs its own spec and a contract change (spec §4 rule 1), never an edit to the deny-list. **The `NotFilterable` refusal (§5.9.3) also makes `EditableAttr` refuse `userParameters`.** That is a side effect and not this control, so the TS6 deny tests call the deny check directly, never through `EditableAttr` | (a) TS6 `TestUserParameters_deny_listed` and `TestDenyList_userParameters_OID_row`, both live from T-1738; (b) TS2(e) from T-1740; (c) TS2(d) |
| T3 | **Typed on the wire, never raw.** The wire-value builder (`wirevalue.Of`, §5.9.1) checks the attribute's identity **before** its syntax switch. Without that check the live schema's 2.5.5.12 would route the blob to `SynString` and emit it as text, and an attribute unknown to the session schema would fall through to `octets`. The gate fires when the description, with every option (`;binary`, `;range=…`, tags) removed, equals `userParameters` case-insensitively, equals `1.2.840.113556.1.4.138`, **or** resolves through the session schema to that OID. On a match the value goes to `tsprops.Decode` and comes out as `TsPropertiesValue`, never `octets` and never `text`. This covers every path through the builder: `Read`, `ScopedSearch`, `ValueChunk` (chunks are built from the same values), the `Plan` before-image of `OBJECT_UPDATE`, and `ChangeFeed` `AttributeChange.values` (§5.9.5). The raw blob, `ReservedData` and unknown properties do not cross the contract. That is FR-TS07 at the earliest point. `DefaultSchema` (`internal/connector/ad/schema.go`) gains the `userParameters` entry with its OID, so it is a known attribute before `DescribeSchema` replaces the default | TS6 `TestUserParameters_never_raw`; TS7 |
| T4 | **Not a filter or sort attribute.** `userParameters` stays readable, but no filter or sort may name it. A substring or ordering filter on it would be a byte-by-byte oracle on `ReservedData` (spec §4 rule 1). The control is a schema flag that survives a reload: see §5.9.3 | TS6 `TestUserParameters_not_filterable`, CC-TS-06, CC-TS-10 |
| T5 | **Spec §4 rules 2 to 11 hold as written.** These are the hard bounds, strict hex, signature and `CtxCfgPresent` gate, per-field status, duplicate policy, typed output, text hygiene, cost budget and logging rule. Limits are constants in the package, and a test pins each one to the spec's number | TS1, unit tests |
| T6 | **Pure.** Imports only the **tsprops import allowlist**: `unicode/utf16`, `unicode/utf8`, `encoding/binary`, `errors`, `math`, `strings` and `internal/directory/attr/codec`. This one list is used by T6, §5.9.7 and TS4. That excludes the X6 deny list of §5.7 (`net`, `os`, `net/http`, `io/ioutil`, `os/exec`, `plugin`, `unsafe`, `reflect`) and any `log`, `log/slog` or project logger. Logging happens in the read path, with only the object GUID, the reason enum and the counts (spec §4 rule 11). At most 256 KiB allocated per call | TS4, TS1 |
| T7 | **Windows fixtures are committed; the decoder follows them (T-1565 became T-1890, T-1909).** The fixtures are under `testdata/tsprops/windows/` (Windows Server 2025 build 26100; 2019/2022 re-capture is a follow-up) and TSP-W01 to TSP-W18 join `attr.tsprops.jsonl`. The decoder rules they fix, normative in spec §3 and §4: **(a)** u32 values are little-endian; session limits are **milliseconds**, typed `Millis`, any u32 valid, no minute bound; **(b)** each text field is an ANSI property plus a `W` UTF-16LE twin: ANSI accepted only as printable ASCII, `W` strict UTF-16, `W`-only accepted only with a non-ASCII code point, both present must be equal, anything else `unreadable(bad_encoding)`; the twin names are known names and never count as unknown; **(c)** `inherit_initial_program` is the 0x10000000 bit **and** no `CtxInitialProgram`/`W` present; **(d)** duplicates stay `unreadable(duplicate)` (a twin is not a duplicate of its pair); **(e)** a blob without `CtxCfgFlags1` is `NotConfigured(bad_signature)`; **(f)** KD-1: an all-zero `ReservedData` that Windows ignores is **not** emulated. The old interim `Unreadable(bad_encoding)` for every text field no longer applies and the D16 text columns may turn on when T-1566 lands. The build ticket may not close until TSP-W01 to TSP-W18 pass | T-1566 acceptance, CC-TS-01, TSP-W01 to TSP-W18, TSP-44 to TSP-48 |

#### 5.9.3 Not filterable: the schema flag (T4)

`ldapfilter.AttrInfo` today has only `Secret` and `Constructed`. Neither fits: `Secret` refuses
every request including `Read`, and `Constructed` refuses the attribute in `ScopedSearch` results.
So this section adds a third flag:

- **`AttrInfo.NotFilterable bool`, enforced in the renderer.** `renderer.attr()` in
  `internal/directory/ldapfilter/render.go` refuses an attribute with the flag, with the new code
  `AttributeNotFilterable` mapped to `INVALID_ARGUMENT`, after the `Secret` and `Constructed`
  checks. Every filter reaches the wire through `Render`, so this one place covers the API AST
  (`ParseFilterAST`), the admin text filter (`ParseAdminFilter`) and the filters code builds itself,
  such as `internal/connector/tier0/ad_dir.go` and `internal/connector/rights/ad_dir.go`. A check in the parsers
  alone would miss the last two. It covers every node type: equality, substring, presence, ordering,
  approximate, extensible match and matching-rule-in-chain. `ParseSortKey` refuses the flag too,
  because a sort key is never rendered and ordering is an oracle (LF-35).
- **Requesting the attribute stays allowed.** `ad.Session.checkAttrs` (`internal/connector/ad/search.go`)
  classifies a requested name by rendering a presence test. It must accept `AttributeNotFilterable`
  the way it accepts `ConstructedNotFilterable`, or every `Read` and `ScopedSearch` asking for
  `userParameters` would fail. `ad.Session.EditableAttr` uses the same presence test and refuses
  on every non-empty code. So it now refuses `userParameters` too. That is a side
  effect, not the T2 control (§5.9.2 T2).
- **A static list keyed by attributeID, with names as aliases.** The list is
  `internal/directory/attr/filterdeny` (`Static() []Entry{Name, OID}`; v1.5 has one row,
  `userParameters`/`1.2.840.113556.1.4.138`). `ldapfilter.NewSchema` sets the flag when either the
  `Name` (case-insensitively) **or** the `OID` matches, whatever the caller passed. It merges the
  flag upward across names that share an OID, the same way it merges `Secret` and `Constructed`.
  So neither `With`, a `DescribeSchema` reload nor a schema that renames the attribute can clear
  it. This mirrors `secretattr.Static()`, but the match is on the OID as well as the name. A
  hostile schema that maps `userParameters` to another OID still trips the name match, and one
  that renames it still trips the OID match.
- **On the wire.** `describe.proto` `AttributeSchema` gains `bool not_filterable = 14`. It is
  additive (rule 12), and false is the default, so only the listed attributes change. `DescribeSchema`
  reports what the connector enforces, and the server's form builder hides the attribute from
  filter pickers. The server is not the control.

#### 5.9.4 Absent vs. no read right: `NOT_CONFIRMED`

`Read` and `ChangeFeed` carry no per-attribute outcome. `PERMISSION_DENIED` exists only in the
§5.6 `OutcomeKind`. AD **omits** an attribute the reader cannot see, the same as one that is not
set. If "absent" became `NOT_CONFIGURED`, USR-10b would report a user whose blob we could not read
as Basis *Default*. That breaks rule 10. So:

- **`TsState` gains `NOT_CONFIRMED`**: absent, and readability not established. This is the D15
  pattern (spec §5 "Not confirmed"; the T-1019 *Cannot Change Password* read).
- **A present value is proof enough.** If the DC returned it, it was readable. The state is then
  `CONFIGURED` or `UNREADABLE` from the decoder.
- **`Read` establishes readability per object.** When a `Read` asks for `userParameters`, the
  connector adds `nTSecurityDescriptor` (with the SD-flags control set to DACL only), `objectSid`
  and `objectClass` to **the same base read**, so there is no second round trip and no race. If `userParameters` is
  absent, the connector evaluates `READ_PROPERTY` on it with `sd.Grants`, against the object's own
  stored DACL with inherited ACEs included. So a per-object deny ACE is evaluated, not assumed away.
- **Whose token.** The principal is the **full access-token SID set of the rights check**, never
  `objectSid` plus `tokenGroups`. `tokenGroups` lacks the implicit logon SIDs (Everyone, NETWORK,
  Authenticated Users, This Organization: `implicitNetworkLogonSIDs` in
  `internal/connector/rights/ad.go`) and the identity's `sIDHistory`. It also holds domain-local
  groups of the identity's own domain only. A missing allow-granting SID gives a false *No*, which
  is safe. A missing deny-carrying SID gives a false *Yes*, and so a false `NOT_CONFIGURED`. T-1741
  exports that set as `TokenSet {IdentityGUID, DomainSID, Epoch, SIDs, Complete}`: the identity's
  `objectSid`, its `tokenGroups`, the implicit SIDs and its `sIDHistory`, recorded with the newest
  clean rights check (§8.4). **As built (T-1741):** `rights.TokenSet` is recorded by
  `EpochState.CompleteWithTokens` only when the run's verdict is PASS, and `EpochState.TokenSet() (TokenSet, ok)`
  returns a copy; `Epoch` is the run's `verification_id`. `ok` is false before any run in this process (the set is in
  memory only, like the gate), after a run that did not pass, and after a failed `Complete`. `Complete` is
  false when the domain SID cannot be derived, `tokenGroups` came back empty or a `sIDHistory` value did not decode.
  `rights.PrincipalFromTokenSet(ts)` returns an `sd.Principal` that is Incomplete unless `Complete`. The
  principal gets `WithObjectSID(target objectSid)`,
  so PRINCIPAL_SELF ACEs apply. The proof uses it only when **all** of these hold, and otherwise
  answers `readability_unknown`:
  1. The identity that bound this session (its object GUID) is the rights check's `IdentityGUID`.
  2. The check belongs to the **current verification epoch** (§8.3a) and passed clean.
  3. The target is in the domain whose DC computed `tokenGroups`: the domain part of the target
     user's `objectSid` equals `DomainSID`. A target in another domain of the forest has
     domain-local groups the set cannot know.
  4. `Complete` is true.
  5. The DC that served the base read is **writable** (Describe's `is_rodc` for the session DC is
     false). An RODC omits the values of its filtered attribute set, so "absent" there is not proof.
     A forest that puts `userParameters` in the filtered set (`searchFlags` 0x200) already makes it a
     SecretAttr (§3.7, `internal/connector/ad/secrets.go`). This condition covers a schema snapshot
     older than the RODC's set.
- **Lab record (T-1762, Samba AD 4.x):** a live `sIDHistory` on the identity is in `TokenSet` (`TestLabADTokenSetSIDHistory`).
  Samba's `tokenGroups` does **not** hold the `sIDHistory` of a group the user belongs to, and the exported set
  does not either. Windows result for the same case, and `tokenGroups` vs the real access token, is **not yet
  recorded** `[LAB: Windows]` (follow-up ticket); T-1763 item 2 must not treat Samba as proof for Windows.
- **The answer maps to a state:**
  - `Yes`, not `Incomplete` and not `Anomalous`: `NOT_CONFIGURED`, `blob_reason: absent`.
  - `No`: `NOT_CONFIRMED`, `read_denied`.
  - `Unknown`, `Incomplete`, `Anomalous`, no DACL or `objectSid` returned, or any of conditions 1-5
    failing: `NOT_CONFIRMED`, `readability_unknown`.
- **Precondition: `sd.Grants` must resolve object-type ACEs.** Today `sd.Grants` answers `Unknown`
  (`property_set_unresolved`) when an ACE on a property set meets an attribute ask
  (`internal/directory/sd/grants.go`). Authenticated Users read `userParameters` through its
  property set by default (spec §5, `attributeSecurityGuid` 4c164200-20c0-11d0-a768-00aa006e0529
  `[UNVERIFIED]` `[LAB: Windows]`). Without the fix every absent blob would be `NOT_CONFIRMED`.
  T-1731 (built: `sd.Right.Tree`, `sd.ObjectTree`) extends the primitive to evaluate the **object-type tree the DC's access check builds**
  ([MS-ADTS 5.1.3.3.3 Checking Object-Specific Access](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3da5080d-de25-4ac8-9f2b-982709253dfb)).
  The **object's class `schemaIDGUID`** is at the root, the property set (`attributeSecurityGuid`) is
  below it, and the attribute's `schemaIDGUID` is a leaf. All three come from the schema snapshot,
  never hard-coded. Its rules are fail-closed:
  - An ACE with no object type, or whose object type is the class GUID, applies to the whole tree,
    the attribute included.
  - An ACE whose object type is the property set or the attribute applies.
  - An ACE with another object-type GUID is ignored **only when the schema snapshot proves it
    unrelated**, meaning it resolves to another attribute's `schemaIDGUID`, another class or another
    property set or control-access right. An object-type GUID the snapshot cannot resolve gives
    `Unknown`.
  - A missing or unknown `attributeSecurityGuid` for the asked attribute gives `Unknown`, never
    "belongs to no set". This includes the `DefaultSchema` entry, which carries none until
    `DescribeSchema` loads the live one.
  - A class GUID that is unknown or missing (`objectClass` not returned, or the class not in the
    snapshot) gives `Unknown`.
  T-1566 depends on T-1731 and T-1741.
- **`ScopedSearch` cannot establish readability.** It does not return `nTSecurityDescriptor` in
  bulk (`constructedReadOnly`). When `userParameters` is asked for and absent, the entry carries
  `TsPropertiesValue{state: NOT_CONFIRMED, blob_reason: readability_not_evaluated}`. The D16 sync
  (T-1566) resolves each such user with `Read`. That costs one base read per user without a blob,
  the same order as the T-1019 per-user DACL read, and T-1566 may serve both from one base read.
- **Confidential in this forest.** If the forest marks `userParameters` confidential (`searchFlags`
  0x80), it joins SecretAttrs (§3.7), every request naming it fails, and the D16 sync records
  `NOT_CONFIRMED`, `secret_attribute`.
- **`userParameters` is the one attribute for which `Read`, `ScopedSearch` and `ChangeFeed` (§5.9.5)
  emit a value when the DC returned none.** Absence is an answer here, because spec FR-TS03 defines it as *Not
  configured*. It is only an answer when it is proved.

**Residual risk.** (1) `sd.Grants` reimplements the DC's access check. A divergence, such as an
object-type ACE form it does not model, gives a wrong `Yes`. The guards are that `Unknown` fails
closed, an unresolvable object-type GUID is `Unknown`, and CC-TS-04's Windows rows run the DC's own
answer against ours. (2) The token set is a snapshot from the newest clean rights check of the
current epoch. A group membership change since then can change the answer until the next check
(TM §6.5). (3) Claims and device groups (compound identity) are not in the set. The connector binds
with a service identity, where they do not apply `[UNVERIFIED]`. (4) Conditional (callback) ACEs evaluate to `Unknown`, and
so to `NOT_CONFIRMED`: safe, but noisy in forests that use them.

#### 5.9.5 `ChangeFeed`

DirSync returns the changed attributes, and it may return attributes nobody asked for (§6.4). If
the feed passes `userParameters` on, the value goes through the wire-value builder (T3, TS7), so it
is `TsPropertiesValue` or nothing. A present value proves readability, as in §5.9.4.

**`CHANGE_OP_CLEARED` for `userParameters` becomes `CHANGE_OP_SET` with one value
`TsPropertiesValue{state: NOT_CONFIRMED, blob_reason: readability_not_evaluated}`.** The feed never
emits `userParameters` with `CLEARED` and zero values. The D16 sync resolves the user with a `Read`
(§5.9.4), the same as an absent value in `ScopedSearch`. This is the fail-closed default. A clear
*might* mean the identity lost read access rather than the value being removed. The premise that
DirSync in object-security mode does not report lost access as a clear is `[UNVERIFIED]`
`[LAB: Windows]`.

**The mapping flips to `NOT_CONFIGURED`, `absent` only by contract amendment, after CC-TS-09(c)
passes on a Windows DC.** Samba does not count. Until then, the extra cost is one base read per
cleared user, which is rare.

#### 5.9.6 Contract form

`AttributeValue` gains one typed value, **`TsPropertiesValue`**. It is built only by the wire-value
builder from `tsprops` output, and by nothing else. It is additive (rule 12), and `contract_minor`
goes up. The message has these fields:

- `state`: the `TsState` enum: `UNSPECIFIED` 0, `CONFIGURED` 1, `NOT_CONFIGURED` 2,
  `UNREADABLE` 3, `NOT_CONFIRMED` 4.
- `blob_reason`: the `TsReason` enum. It mirrors spec §4 rule 6 and then adds `absent`,
  `readability_not_evaluated`, `read_denied`, `readability_unknown` and `secret_attribute`. New
  values go at the end.
- One `TsField*` sub-message per spec §3 row. Each has a `TsFieldStatus`, a `TsReason` and one
  typed value: `bool`, `uint32`, the `TsShadow` enum, or a `string` for the bounded display texts
  `initial_program`, `work_directory`, `home_dir`, `home_drive` and `profile_path`.
- The three `uint32` counts.

`TsPropertiesValue` has no `bytes` field and no `map`. A text value is display data: every output
encoder escapes it (FF-SP4, spec FR-TS06), and nothing dereferences it.

#### 5.9.7 Platform matrix

| Provider | `userParameters` | Note |
| --- | --- | --- |
| AD, Windows DC | read, decoded, never written | ground truth (spec §6 V1, V4) |
| AD, Samba | read, decoded, never written | Samba fixtures are LDIF-injected by `internal/connector/labadmin`. That package is exempt from TS2(a)/(b) only because `write.TestLabAdminImportedOnlyByTests` fails when any non-`_test.go` file imports it. If that test is removed or weakened, the exemption lapses, and TS2 checks that the test exists. **A Samba pass is not evidence for Windows** (spec §2 trap 6), and that includes Samba's access check for CC-TS-04 |
| Entra | not applicable | Graph has no such property. The Entra provider never returns `TsPropertiesValue`, and `DescribeSchema` does not list the attribute |
| Server OS | platform-independent | pure Go: the tsprops import allowlist of T6 (`unicode/utf16`, `unicode/utf8`, `encoding/binary`, `errors`, `math`, `strings`, `internal/directory/attr/codec`). No new dependency, nothing for the licence register |

**Why a dedicated decoder.** It has the same reasoning as §5.7. The blob is shared with other
applications (RAS) and comes from a DC we do not control, so it is untrusted input. One package and
one fuzz target means one review. Read-only by construction means no code path can destroy the
`ReservedData` and unknown properties we chose not to understand.

## 6. `ChangeFeed`

### 6.1 Shape

`ChangeFeedRequest{connection, partition, start, attributes[]}`, where `start` is one of:

| Start | Meaning | AD | Entra |
| --- | --- | --- | --- |
| `prime` | Establish a cookie and return **no object data**. The connector drains the first cycle itself | yes | yes (delta without data is a full enumeration the connector discards) |
| `full` | Deliver the whole current state as changes | **no** (`CAPABILITY_UNSUPPORTED`; the initial state is a `ScopedSearch`) | yes |
| `resume{cookie}` | Continue from a cookie. **There is no DC choice**: the cookie names its DC | yes | yes |

Sequence for a new AD partition: **prime, then paged search, then resume.** Changes between the
prime and the search are delivered again by the feed; replays are harmless because apply is an
idempotent upsert by GUID (DM-16.I1). This is the reason for `prime`: it removes the race without
streaming the domain twice. The cost is that `prime` drains a full DirSync cycle on the DC, so an AD initial sync costs two DC-side enumerations (the prime's and the search's). T-0065 measures this at 200,000 objects (the CC-SRCH-15 scale) `[OPEN → T-0065]`.

A call streams `ChangeBatch` messages and ends with the one that has `cycle_complete = true`
(DirSync `MoreResults = 0`, Graph deltaLink reached). Every successful call ends with one, even
with zero changes, so the cookie's `issued_at` advances. A stream that ends without it, or with an
error, was cut off: the caller keeps its last committed cookie (CC-FEED-14).

Server side: `client.ChangeFeedReader.Read` (T-1195) opens the call, hands each `ChangeBatch` to the
caller's callback in order (the place to commit rows with `cookie_after`, DM-19.I1), and returns
success only after a `cycle_complete` batch; a cut-off is `ErrFeedIncomplete`, a sequence gap, a batch
after the last or a batch without a cookie is `ErrFeedProtocol`. `STALE_COOKIE` (with its
`ResyncReason`), `UNREACHABLE_DC`, `THROTTLED` (`retry_after`, capped at one hour) and
`SECRET_ATTRIBUTE` map to typed errors with no DC name, attribute or message; `ResyncRequired(err)` is
true for the stale one only. A non-ACTIVE or non-AD connection, or a partition outside the managed set
(`ManagedPartitions`, DM-14), is refused before any connector call.

### 6.2 DirSync is object-security mode only (TM §6.3 R2)

The AD feed sends the DirSync control with `LDAP_DIRSYNC_OBJECT_SECURITY` (0x1) and
`INCREMENTAL_VALUES` (0x80000000) and **nothing else**. The request has no flags field and
slots 7 to 15 are reserved, so replication-rights mode and DirSync EX (`…2090`) cannot be asked for.
Reasons, from the threat model and the spec:

- With the object-security flag the server skips the NC-root Get-Changes check and returns only
  "objects and attributes that are otherwise accessible to the client"
  ([MS-ADTS DirSync](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/2213a7f2-0a36-483c-b2a4-8574d53aa1e3);
  [ProcessDirSyncSearchRequest](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/0e61ce24-eac7-40d1-a014-37854e932b43)).
  The right is not needed since Windows 2003, and Samba's fix for its own bypass confirms the
  split ([CVE-2023-4154](https://www.samba.org/samba/security/CVE-2023-4154.html)).
- Plain Get-Changes through DirSync bypasses object and attribute ACLs and reads confidential
  attributes; Get-Changes-All is DCSync. Neither is held (threat-model §6.3 R2).
- The base must be the NC root; the scope is treated as subtree. A non-root base gets
  `unwillingToPerform`. The control must be critical.
- The connector adds the show-deleted control (`…417`) because DirSync "automatically includes"
  deleted objects on ADSI but not on raw LDAP, and requests `objectClass` and `isDeleted` (not
  `objectCategory`, which tombstones lack; DM-19, T-0018). DirSync and DirSync EX in one request is
  a protocol error.

### 6.3 Cookie, issuing DC and the DM-19 mapping

`FeedCookie{provider_state, provider_kind, format_version, issuer{dsa_guid, invocation_id,
hostname, site}, highest_committed_usn_before, issued_at}`. `provider_state` is the DirSync cookie
bytes (Entra: the delta link) and is **never parsed by callers**. The rest is the connector's own
record, made when the cookie is issued, because the server does not report a restore.

| DM-19 | Contract |
| --- | --- |
| I1 written in the same transaction as the rows it covers | Each `ChangeBatch.cookie_after` is the cookie that, resumed, yields everything after that batch. The caller commits the batch's rows and that cookie together. No acknowledgement RPC exists: replays are harmless |
| I2 one reader per partition (lease) | The caller's lease (DM-06). The connector holds no per-partition state between calls |
| I3 an invalid or expired cookie forces a full resync | `STALE_COOKIE` with a `ResyncReason` (below). The caller sets `resync_required`, re-primes, searches, and diffs forest-wide by GUID, so a deletion missed while the cookie was stale still becomes `deleted` or `purged` |
| I4 a cookie is reused only on the DC that issued it | `resume` has no DC field. The connector pins the issuer and never switches a cookie to another DC. If the issuer cannot be reached the error is `UNREACHABLE_DC` (retry the same DC), **not** `STALE_COOKIE`. A caller that gives up re-primes on another DC; that is a resync by definition |
| I5 children of a moved or renamed parent are not reported | Documented on `ObjectChange.dn`: a DN is a snapshot at emission. The caller re-derives `dn` and `ancestry` from the parent's new position |
| I6 a Graph delta token expires after 7 days; `410 Gone` is a full sync | `STALE_COOKIE` with `DELTA_TOKEN_EXPIRED`. Never surfaced to an admin as an error |

**Client-side checks before the first search** (the server does not report these; a cookie from a
restored DC is silently treated as USN zero,
[MS-DRSR cycle start](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/eb6876c5-6997-4541-8165-3844e46b464d)).
Each failure is a `STALE_COOKIE` raised **before any batch**:

| Check | `ResyncReason` |
| --- | --- |
| DC reached has a different `dsa_guid` than `issuer` | `ISSUER_MISMATCH` |
| NTDS Settings `invocationId` differs from `issuer.invocation_id` | `INVOCATION_ID_CHANGED` |
| `highestCommittedUSN` is lower than `highest_committed_usn_before` | `USN_ROLLBACK` |
| Cookie age (now minus `issued_at`) is at or beyond the smaller of `tombstoneLifetime` and `msDS-deletedObjectLifetime`, less a margin | `COOKIE_TOO_OLD` |
| `format_version` unknown to this build | `COOKIE_FORMAT_UNKNOWN` |

The DC is also asked, and may itself reject the cookie (Windows, observed T-1282: a truncated cookie gives LDAP result 2 `protocolError` whose diagnostic text is `0000203D`; a garbage cookie gives result 12 `unavailableCriticalExtension`, diagnostic `00000057`; Samba gives 2 or 12, as does Windows depending on the corruption.
A cookie with only its last bytes altered is accepted, so corruption is not always detectable): `SERVER_REJECTED`. Classification is on the
LDAP result code, never on the Windows text. Replays and near-full resyncs after a wrong-DC cookie
are the third outcome in DM-19.I4 and cannot be detected; the pre-checks exist so that is only
reachable by a DNS change that the `dsa_guid` check missed. The margin is provisional (the larger of
one day and 10 % of the lifetime) `[OPEN → T-0065]`.

**The caller (T-1198).** `sync.Engine.IncrementalCycle` is the DM-19 caller for one AD naming context. It stores the
whole marshalled `FeedCookie` (not only `provider_state`) with the SyncCursor; per batch it commits the lease claim,
the applied patches and the cursor advance in one transaction (I1); and it treats any `ResyncRequired` error, a
`SERVER_REJECTED` or unreadable stored cookie, and a batch the applier could not apply in full (`NeedsRead`) as I3:
`resync_required` is written first, then prime, full read, forest-wide reconcile and cookie store happen in one
re-establish step. `UNREACHABLE_DC`, `THROTTLED` and an incomplete feed are retryable and leave cookie and cursor
untouched. A suspended connection pauses the NC and resumes as a resync. Not yet wired to a job (follow-up).

### 6.4 The batch

`ObjectChange{object_guid, state, dn, parent_guid, attributes[]}` is **final state since the cookie,
as a patch, not a snapshot**. Several changes between polls collapse and an add followed by a remove
can vanish (DM-18.I2). No change carries an old value; the old value is the caller's own previous
observation.

- `state` is `LIVE`, `DELETED` (`isDeleted = TRUE`) or `RECYCLED` (`isRecycled = TRUE`: past the
  deleted-object lifetime, no longer restorable). A physical purge is **never** reported by the feed
  (the object simply vanishes) and is found by the reconcile pass (§6.5).
- `AttributeChange.op` is `SET` (the full current set), `CLEARED`, `VALUES_ADDED` or
  `VALUES_REMOVED`. The last two are the normalised form of the provider's incremental encodings:
  Windows `member;range=1-1` for an added value, Samba also `;range=0-0` for a removed one
  `[UNVERIFIED Windows]`, Graph `members@delta`. **These are not paging cursors**: a dedicated
  decoder maps them, and the ranged-read loop of §5.3 is never applied to feed output (it would
  chase `range=1-*`).
- The connector requests, always, a **mandatory set**: `objectGUID`, `objectClass`, `name`,
  `isDeleted`, `isRecycled`, `lastKnownParent`. `name` is required for the DC to supply
  `parentGUID` `[UNVERIFIED lab]`. The caller's `attributes` are added to it. Zero attribute changes
  on an `ObjectChange` is legal (the object changed only in attributes not requested): callers infer
  nothing from it.
- **No order.** Batches are not parent-first (the ancestors-first flag is not used and Samba does
  not enforce it either). A change may reference a parent not yet seen. Apply is order-independent
  (CC-FEED-16).
- **Secrets never leave the connector.** A `SecretAttrs` member **named in the request** fails the
  call with `SECRET_ATTRIBUTE` before any DirSync or delta call (LF-37, the same rule as
  `ScopedSearch` and `Read`). `SecretAttrs` that arrive unrequested (DirSync returns what the
  object-security mode permits, and a schema flag can change between calls) are stripped from every
  change, name included, before the batch is built. The batch reports only `secret_attributes_dropped`, a count
  for diagnosis (TM-TB3-T6, DM-16.I3, DM-18.I4).
- A removed member whose target was deleted may not appear as `VALUES_REMOVED` on Samba (the entry is
  skipped when the target no longer resolves). Membership removal is derived by the caller from the
  member's `DELETED` and by the reconcile; both are idempotent.
- **As captured on a Windows DC (T-1320, dc1, Server 2025, Recycle Bin on, 2026-11-14; goldens in
  `internal/directory/sync/testdata/windows/`, pinned by `windows_golden_test.go`).** These replace the
  `[UNVERIFIED Windows]` marks on the points below.
  - A `DELETED` change has the tombstone DN (`CN=x\0ADEL:<guid>,CN=Deleted Objects,…`), a `parent_guid` that is
    the **Deleted Objects container** (not the old parent: the mapper must not move the object there), and only
    `name` and `lastKnownParent`. **`objectClass` is not returned for a tombstone**, whatever the request names; the
    mandatory set is therefore a request, not a promise. `cn` is never sent (the RDN is `name`).
  - An object created and deleted between two polls arrives **once**, `DELETED`, with the full attribute set
    (class, SID, account name, `whenCreated`): the inventory's first sight of it is its tombstone.
  - A `RECYCLED` change keeps the tombstone DN and carries only what recycling leaves (`accountExpires`,
    `primaryGroupID`, `pwdLastSet` on a user): no class, SID or account name. `isDeleted`/`isRecycled` arrive as
    `state`, never as attributes. The state is reached by garbage collection after `msDS-DeletedObjectLifetime`.
  - A `member` delta names its values **by DN only, with no GUID**, in one `VALUES_ADDED` or `VALUES_REMOVED`
    attribute. 1600 values (above MaxValRange 1500) arrive in one attribute with no `;range=` suffix. The
    mapper therefore writes no edge from a DN-only delta: an add keeps the group's edges and reports the group in
    `NeedsRead`; a removal ends the group's edges and reports it too (T-2038). The engine reads exactly the groups
    with member deltas; the read, not the delta, names the members.

### 6.5 What the feed cannot promise, and what the caller must do

Deletions and visibility are the weakest part of an object-security feed, and Microsoft's documents
are silent on several edges. The ad-expert consult (T-0064, 2026-10-02) found, and this contract
therefore states, the following; every `[UNVERIFIED]` needs a Windows lab case (§9, **W-**cases).

1. **The feed is not authoritative for deletions.** Whether a non-administrator sees tombstones in an
   object-security feed is unspecified: by default only SYSTEM and Administrators can list
   `CN=Deleted Objects` ([KB 892806](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/non-administrators-view-deleted-object-container)),
   and the deleted object's own security descriptor, not the container's, may be the one evaluated
   `[UNVERIFIED Windows]`. `FEED_DELETIONS` is therefore `UNVERIFIED` in `Describe`.
   **Windows lab, T-1257 (dc1, WS2025, Recycle Bin on, 2026-11-14):** the delegated connector identity
   (`svc-activediq`, rights on `OU=Managed` only, not an administrator) *did* receive the tombstone of a user
   deleted after a prime, as `DELETED` with an empty entry DN (use the GUID; `ObjectChange.DN` is display only).
   That is one identity on one default-ACL DC, not a guarantee: customer ACLs on the deleted object and on
   `CN=Deleted Objects` vary, so `FEED_DELETIONS` **stays `UNVERIFIED`** (this keeps CC-DESC-06 true) and the
   reconcile pass stays mandatory. Run: `windows-lab-runs/T-1257-dirsync-20261114.log.txt`.
2. **Gaining or losing visibility is silent.** An ACL change that makes an object unreadable gives
   no "lost access" entry and no delete-like entry; the object just stops appearing, or returns
   with fewer attributes. Gaining access is not replayed: the object appears only at its next
   change. An inheritable-ACE change on a parent does not report the children, either way, and a
   move or rename of a parent does not report its children
   ([DirSync polling](https://learn.microsoft.com/en-us/windows/win32/ad/polling-for-changes-using-the-dirsync-control)).
3. **Consequence, as a binding rule for T-0065:** deletes are "observed by the feed" **plus**
   "inferred by a periodic reconcile", never feed-only. The reconcile is a paged `ScopedSearch` of
   the NC head returning `objectGUID` only, diffed forest-wide against inventory by GUID (DM-16.I1,
   DM-19.I3). Feed silence never means "unchanged".
4. **Notifications are hints, not the feed** (T-0018): the change-notification control is not used
   here, so nothing in this contract depends on Samba delivering delete notifications, which it
   likely does not.
5. **Samba never sets `MoreResults` and ignores the byte limit**, so batch-boundary behaviour
   cannot be tested on it; Windows enforces a minimum of `0x100000` bytes per response and the
   maximum of one `MaxPageSize` of objects, so small batches cannot be forced there either.
   `cookie_after` at every response boundary is nevertheless defined, and mid-cycle cookies are
   tested on Windows (CC-FEED-21).
6. **A batch is bounded at 3 MiB on the wire (T-1283).** The client's gRPC receive limit is the
   4 MiB default. A batch cannot be split: `cookie_after` is valid only after every change in it,
   and a `SET` value list has no range form, so a newly visible 50,000-member group arrives whole.
   The connector measures each `ChangeBatch` before sending it and, over the bound, refuses the
   call with `LIMIT_EXCEEDED`, `LimitDetails{limit: "batch_bytes", value: <size>}` and
   `RETRY_ADVICE_NEVER` (a retry rebuilds the same batch). Batches already sent stand and their
   cookie is committed. The caller treats it as a resync for that partition: a `ScopedSearch` with
   `ValueChunk` ranges reads the group, which the feed cannot. Splitting a batch or range-chunking
   `AttributeChange` is a contract amendment, not made here.

### 6.6 Entra

The same shape. `prime` and `full` both start a delta query with no token; `resume` carries the
delta link in `provider_state`. `$select` is the attribute list, `@removed` becomes `DELETED`,
`members@delta` becomes `VALUES_ADDED` and `VALUES_REMOVED`, and honouring `Retry-After` is the
connector's (`THROTTLED` with `retry_after`). An expired token or `410 Gone` is `STALE_COOKIE`
`DELTA_TOKEN_EXPIRED`. The Graph mapping is the Entra provider's spec; its conformance cases need
the Entra test tenant and are listed as **E-**cases `[LAB: Entra]`.

## 7. Errors

Every failure is one `ConnectorError{code, retry, message, dc, provider_result_code, details}`: on the
wire the single detail of a gRPC status, on the embedded transport the same message in a Go error.
Both transports must give the same `code` for the same cause (CC-ERR-01). **Callers classify on
`code`**, never on `message` and never on a directory's diagnostic text. `message` never contains
credentials, filter text, attribute values, cookies or a raw LDAP response (CC-ERR-02).

| Code | Meaning (typical source) | Retry advice | gRPC status | Details |
| --- | --- | --- | --- | --- |
| `UNREACHABLE_DC` | No DC, or the pinned or issuing DC, could not be reached or served. `dc` carries the bound DC's identity (DSA GUID) when one was established. A pin mismatch, an unavailable identity and a cancellation are **not** this code | same DC after backoff, or other DC (not for a resume) | `UNAVAILABLE` | `unreachable` (each attempt and cause) |
| `DC_PIN_MISMATCH` (v1.3) | The DC answered, but it is not the DC the call was bound to: the caller's `pinned_dsa_guid` names another DC, or the DC changed between the start and the end of one read. `dc` names the DC observed. Never a silent switch (ADR-0005 rule 5) | after re-plan | `FAILED_PRECONDITION` | none |
| `DC_IDENTITY_UNAVAILABLE` (v1.3) | The connector could not establish which DC it is bound to (rootDSE identity unreadable), so no pin or DC-switch check was possible | same DC after backoff | `UNAVAILABLE` | none |
| `CANCELLED` (v1.3) | The call was cancelled or its deadline passed (including a cancel seen by a session call). Says nothing about the DC; callers must not count it as a DC failure | never | `CANCELLED` | none |
| `UNEXPECTED_REFERRAL` | A referral or continuation reference (LF-32) | never | `FAILED_PRECONDITION` | `referral` (count only) |
| `STALE_COOKIE` | The feed cookie cannot continue (§6.3) | after resync | `FAILED_PRECONDITION` | `stale_cookie` (reason, issuer, observed) |
| `INSUFFICIENT_RIGHTS` | `insufficientAccessRights`, Graph 403 | operator action | `PERMISSION_DENIED` | `insufficient_rights` (`Operation`, object) |
| `OBJECT_NOT_FOUND` | `noSuchObject`, deleted or unreadable object | never | `NOT_FOUND` | none |
| `DELEGATION_ROOT_GONE` | A root GUID resolves to nothing (LF-31) | never | `NOT_FOUND` | `root_gone` |
| `FILTER_REJECTED` | The AST failed P1 validation | never | `INVALID_ARGUMENT` | `rejected_input` (rule id, field) |
| `ATTRIBUTE_NOT_ALLOWED` | Unknown, constructed-in-filter, or `tokenGroups` outside a base read | never | `INVALID_ARGUMENT` | `rejected_input` |
| `SECRET_ATTRIBUTE` | A `SecretAttrs` member in a filter or an attribute list (LF-22, 34, 37, 38). Sort keys do not exist on this contract; LF-35 (`ForbiddenSortKey`) belongs to the server-side filter builder | never | `PERMISSION_DENIED` | `rejected_input` |
| `INVALID_ARGUMENT` | Malformed request: no roots, `*` attribute, no filter, an unset connection | never | `INVALID_ARGUMENT` | `rejected_input` |
| `CAPABILITY_UNSUPPORTED` | Operation or feature not `SUPPORTED`, or a reserved name | never | `UNIMPLEMENTED` | none |
| `DIRECTORY_IDENTITY_MISMATCH` | The connection points at another directory (DM-10.I1) | operator action | `FAILED_PRECONDITION` | none |
| `TRANSPORT_SECURITY` | TLS, signing or channel binding failed. Never downgraded, never retried with validation off | operator action | `FAILED_PRECONDITION` | none |
| `BIND_FAILED` | The directory refused the connector's credential | operator action | `FAILED_PRECONDITION` | none |
| `GLOBAL_CATALOG_NOT_ALLOWED` | The connection is bound to a GC port (LF-33) | operator action | `FAILED_PRECONDITION` | none |
| `THROTTLED` | DC busy, `adminLimitExceeded`, Graph 429 | same DC after backoff | `RESOURCE_EXHAUSTED` | `throttled` (`retry_after`) |
| `LIMIT_EXCEEDED` | A connector limit (value cap, message size, outstanding ops) | never | `RESOURCE_EXHAUSTED` | `limit` |
| `PROVIDER_FAILURE` | Unmapped directory failure; result code in `provider_result_code` for diagnosis only | never | `INTERNAL` | none |
| `TIER0_REFUSED` (v1.1) | `Plan` or `Apply`: an object the write touches is `tier0`, or the request's Tier-0 context is missing, stale or contradicted (§8.1, §8.3). Nothing was written | never | `PERMISSION_DENIED` | `tier0_refused` (object, bases, stage) |
| `ACTIVATION_REFUSED_OVERPRIVILEGED` (v1.1) | `Plan` or `Apply`: the connector's own last `VerifyConnection` does not open its write gate (§8.2). Nothing was written | operator action | `FAILED_PRECONDITION` | `activation_refused` (gate state, verification id, unacknowledged count) |
| `LOCAL_RECORD_FAILED` (v1.2) | `VerifyConnection`: the connector could not make the `tier0_set_shrink` record or the shrink baseline durable on its host (disk full, permission, Windows event-log error, §8.3a). Sent in place of `completed`; the run starts no epoch and the write gate closes with `LOCAL_RECORD_FAILED` | operator action | `INTERNAL` | none |
| `TARGET_CHANGED` (v1.1) | `Apply`: the target no longer matches the `TargetPrecondition` from `Plan`. Nothing was written. The pipeline records the step `stale_state` (DM-42.I2) | after re-plan | `ABORTED` | `target_changed` (object) |

A cancellation or deadline seen by the transport uses the gRPC statuses `CANCELLED` and
`DEADLINE_EXCEEDED` with no `ConnectorError`; one the connector itself observes in a session call
(embedded transport included) is `CANCELLED` with a `ConnectorError`, so both transports classify
alike (CC-ERR-01). v1.3 adds `DC_PIN_MISMATCH`, `DC_IDENTITY_UNAVAILABLE` and `CANCELLED`: additive
enum values, so a caller that does not know them sees an unknown code and must treat it as a failure
of the call. Read group only in v1.3; the write group still answers a pin mismatch with
`UNREACHABLE_DC` (follow-up ticket). The connector releases its DC resources in both cases (CC-TR-03, CC-TR-04).
`UNREACHABLE_DC`, `STALE_COOKIE`, `UNEXPECTED_REFERRAL` and `INSUFFICIENT_RIGHTS` are the four
typed failures of the ticket's acceptance criterion; they are the ones every caller must handle.
Write-group callers (`directory/client`) must also handle `TIER0_REFUSED`,
`ACTIVATION_REFUSED_OVERPRIVILEGED` and `TARGET_CHANGED`, and `VerifyConnection` callers
`LOCAL_RECORD_FAILED` (v1.2); none of the four is ever retried as is.
`RetryAdvice` gains `AFTER_REPLAN` (v1.1). `Tier0RefusedDetails` carries a `tier0` object GUID:
the server may store it with the step's outcome, but never copies it into an audit event, under the
same rule as DM-24.I5 (it maps the Tier-0 set).

## 8. The write group and the rights check (v1.1, tightened in v1.2)

v1.1 (T-0091) adds three RPCs. `VerifyConnection` is the connector's own rights check (TM §6.5,
§6.6). `Plan` and `Apply` are the write group that the operation pipeline calls (ADR-0005). The
server's pipeline stays the place where authorisation, approvals and audit happen. The connector adds
two guards of its own that hold even when the server is compromised (TM-TB6-T4), and matter most
for remote and SaaS connectors (TB6, TB17):

- **the write gate** (TM-D1 in the connector, §8.2): no `Plan` or `Apply` unless the connector's
  own latest `VerifyConnection` says its identity is not over-privileged, or every over-privilege
  finding is acknowledged;
- **the Tier-0 refusal** (TM-D2 check 2, §8.1, §8.3): no write to a `tier0` object, whatever the
  server asks. Nothing in a request can make an object *less* protected than the connector computes
  on its own.

### 8.1 `Plan` and `Apply`

**Kinds (v1.4).** `WriteKind` had no kind in v1.1; v1.4 (T-1581) defines the first ten in §8.10. The
rule below still governs every kind after them. Each concrete kind
(create user, set attribute, add member, move, …) comes with its own spec ticket, which adds the
kind, its `WriteChange` arm, its **touched-set rule** (every object the change writes or whose
protection it changes; for example adding a member touches the group, and a move touches the old
and the new parent), its conformance cases and its `Describe` entry. The connector derives the
touched set from the typed change and never from a list the server sends. `reserved_test.go` fails
when the first kind is added, so the kind arrives with its test changes.

**No credential material.** No field of `Plan` or `Apply` carries a password, key or token (P7 by
name, review by intent). The one exception is `ApplyRequest.secret_input` for the two kinds that set a password
(§8.10.5, fitness P9); `PlanRequest` never carries one.

**What `Apply` carries for ADR-0005.** The step key `(operation, item, step)` and the fenced
claim's `attempt` (rule 6), the `acting_principal` and the `plan_digest` (rule 2), the DC pin as
`precondition.dc` (rule 5), and the before-state as `TargetPrecondition` (rule 4). The connector
logs the step key, attempt, acting principal, plan digest, outcome and any refusal stage locally for
every `Plan` and `Apply`, including refusals (TM-TB6-T5). It logs identifiers only, never values or
the peer list of the Tier-0 context.

**Override admissions are logged (v1.2, TM-D23 rule 9).** A call is *admitted by override* when the
write gate (§8.2) passes only through its last condition's second branch: V7 or EV3 is `FAIL` and
every blocking fingerprint is in `WriteGateOverride.acknowledged_fingerprints`. For every such
`Plan` and `Apply`, refused later or not, the local log line above also carries `override_id`, the
number of the run's blocking fingerprints the override acknowledged, and the number of fingerprints
the override lists. Fingerprints themselves are not logged (they are FR-16 data). A call whose gate
is open without the override carries no override fields, even when the request has one. This is
the connector-side trace of TM-R15 (a forged override): the server cannot remove it from a remote
connector's host.

**Order of evaluation.** `Plan` and `Apply` run the same steps (step 9 is `Apply` only). The first
failing step ends the call, and nothing after it runs.

| # | Step | Failure | Directory calls before it |
| --- | --- | --- | --- |
| 1 | Request shape: connection and directory identity, `target.object` set; `Apply` also needs `precondition` and `plan_digest` | `DIRECTORY_IDENTITY_MISMATCH`, `INVALID_ARGUMENT` | none |
| 2 | Write gate (§8.2) | `ACTIVATION_REFUSED_OVERPRIVILEGED` | none |
| 3 | Tier-0 context present; a `CorrelationStatement` for `target` with `correlation` and `computed_at` set, fresh (§8.3 F1, F3) | `TIER0_REFUSED` `CONTEXT_MISSING`, `CONTEXT_STALE` | none |
| 4 | **Target** against the request's designations and tier0 peers (F2) and the connector's set: its last `VerifyConnection`'s set plus the epoch's ratchet (§8.3a) | `TIER0_REFUSED` `REQUEST_CONTEXT`, `CONNECTOR_SET` | **none** |
| 5 | Kind known and wired; `Apply`: plan digest recomputed from the typed fields with the `operation/step` function, rule id `PlanDigestMismatch` | `INVALID_ARGUMENT`, `CAPABILITY_UNSUPPORTED` | none |
| 6 | The connector derives the touched set from the typed change. Every touched object other than the target needs its own present, fresh statement (F1, F3); then each is checked against the designations, its statement's peers (F2, F5) and the connector's set | `TIER0_REFUSED` `CONTEXT_MISSING`, `CONTEXT_STALE`, `REQUEST_CONTEXT`, `CONNECTOR_SET` | none |
| 7 | Live re-read on the pinned DC (AD) or Graph (Entra) of every touched object and of the facts named **live** in the per-basis table below, plus the correlation evidence for F4. Then classification with the connector's classifier (T-0093, T-0095), using the live facts for the live bases and the connector's set for the rest. A read error or an unknown answer counts as `tier0` | `TIER0_REFUSED` `LIVE_REREAD`, `CONTEXT_CONTRADICTED` | reads only |
| 8 | `Plan`: return `precondition`, `before`, `Tier0Evaluation`. `Apply`: compare with `precondition`; if the after-state is already in place return `ALREADY_APPLIED` with `read_back`; otherwise run the conditional write of ADR-0005 rule 4 and read back | `TARGET_CHANGED` | reads only, then the write |
| 9 | `Apply` that wrote (v1.2, TM-D23 rule 11): repeat step 7's live reads and classification for every touched object on the DC that took the write; return each object found `tier0` in `tier0_after_write`, with its bases, and write the list to the connector's local log and, on Windows hosts, the Windows event log. **A failed re-read counts as `tier0`, as at step 7:** when the DC is unreachable, a read times out or errors, the codec rejects a value, or a SOM cannot be read, the object is listed in `tier0_after_write` with an **empty `basis`** (the "could not be classified after the write" marker, D30); if the whole step fails, every touched object is listed that way | none: the write has happened; the answer is still `APPLIED`, and the server's Verify records `verify_failed` `tier0_after_write` for every listed object, with or without a basis | reads after the write |

**Live re-read per basis (step 7).** The connector's set is computed by its last `VerifyConnection`,
which can be up to the maximum verification age old (26 hours, §8.2). Step 7 therefore re-reads,
for each touched object X, the facts below. A basis marked **set** rests on the connector's set and
the request's context only; it is the residual R-T0SET-1 below.

| Basis | Step 7 reads, live | Status |
| --- | --- | --- |
| C1, C4, C13 (identity) | X's `objectSid` (well-known RIDs: C1 groups, 502), `msDS-SecondaryKrbTgtNumber` (RODC `krbtgt`). C13 groups without a well-known RID (DnsAdmins, Exchange groups) by GUID from the set | **live**, C13 by GUID **set** |
| C2 | X's `tokenGroups` (transitive, primary-group edge included) intersected with the C1 SIDs and the designated groups | **live** |
| C3, C6 (container), C7, C8, C10 | X's parent chain by `objectGUID` up to the NC head, compared with AdminSDHolder, the NC heads, `CN=System`'s sensitive children and `CN=Public Key Services` | **live** |
| C5 | X's `userAccountControl` (0x2000, 0x4000000) and `primaryGroupID` (516, 521) | **live** |
| C6 (OU holding a DC) | When X is an OU or container: one subtree search under X for a computer with 0x2000 or 0x4000000 in `userAccountControl`, size limit 1 | **live** |
| C9, direct links (v1.2, TM-D23 rule 10) | When X is a `groupPolicyContainer`: X's own `cn` (the GPO ID, parsed as a GUID by the same codec; a `cn` that does not parse as a GUID makes X `tier0`, basis C9, with no further reads), then `gPLink` (base scope, that attribute only) on every domain head in the connector's set (C7), on each domain's Domain Controllers OU resolved live through the head's `wellKnownObjects` (`GUID_DOMAIN_CONTROLLERS_CONTAINER_W`, [WKGUID binding](https://learn.microsoft.com/en-us/windows/win32/ad/binding-to-well-known-objects-using-wkguid)), and on every C6 OU and C15 site in the connector's set. Each value is parsed by the DM-23.I1 `gPLink` codec on the P2 DN parser (safe-primitives §4), never matched as a string. An entry whose GPO ID (the first RDN of its DN, parsed as a GUID) equals X's `cn` makes X `tier0`, basis C9, **whatever the link's options**: a disabled (`0x1`) link counts, because enabling it is one write. A value or entry the codec rejects, or a SOM that cannot be read, counts as `tier0` | **live** |
| C9, other reach | GPO reach through any other SOM, enforcement, block inheritance and loopback (DM-23.I5). Too wide to recompute per write | **set** (TM-R16, pinned by CC-WRITE-16). A write to the *SOM's* `gPLink`/`gPOptions` on the domain head, a C6 OU or a C15 site is live through those bases |
| C11 | The domain head's DACL (SD-flags control, DACL only, through the typed security-descriptor primitive), evaluated against X's `objectSid` and `tokenGroups` for Get-Changes **and** Get-Changes-All, or an access mask that implies both (`GENERIC_ALL`, all extended rights), with the same evaluation as the classifier's C11 (T-0093) | **live** |
| C12 | X's `userAccountControl` (TRUSTED_FOR_DELEGATION, TRUSTED_TO_AUTH_FOR_DELEGATION) and `msDS-AllowedToDelegateTo`, where a value whose host is in the set's DC list or does not resolve counts as a DC service; the `msDS-AllowedToActOnBehalfOfOtherIdentity` of the DCs in the set's DC list | **live**; the DC list is **set** |
| C14 | X's `sAMAccountName` = `AZUREADSSOACC$` | **live** |
| C17 (TM-D26 rules 1-5, 8) | X's `objectSid`, `tokenGroups` and every `sIDHistory` SID; then, on each C17 object in the connector's set (the domain head of every domain, the Configuration head, the Schema head, `CN=AdminSDHolder,CN=System`), the **head DACL and owner** (SD-flags control, OWNER and DACL, through the typed security-descriptor primitive, T-0149, with the same effective-rights helper as the classifier). X is `tier0`, basis C17, when its token holds an allow ACE with `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL` or `GENERIC_WRITE` (generic and mapped bits), an all-properties or `gPLink` `WriteProperty`, or all extended rights (any one is enough); when X's token contains the owner SID of a C17 object and that owner is not a C1 principal (OWNER RIGHTS and `dSHeuristics` character 29 are ignored); or when X is a group that is a trustee of such an ACE and the walk reaches X's members. Callback allow ACEs (0x09, 0x0B) count as unconditional, deny callbacks (0x0A, 0x0C) are ignored. An ACE trustee SID that is not on the explicit ignore list and does not resolve, a callback ACE or ACE the primitive flags `Unknown`, an unreadable owner or DACL, or a C17 object that cannot be read counts as `tier0`, basis `UNKNOWN` | **live**; the list of C17 objects is **set** (C7, C3) |
| C18 (TM-D26 rules 6-8) | X's `sIDHistory`, read live. X is `tier0`, basis C18, when a value is privileged **by RID alone**, whatever the domain prefix (500, 502, 512, 516-519, 521, 525-527 and the C1 built-in S-1-5-32 groups), or resolves through the Global Catalog to an object that is `tier0` by another basis (an object of another domain of the forest that the GC resolves is `tier0`: the GC cannot clear it; a customer designation counts here too). When X is a group, its `sIDHistory` is checked the same way, and a member or owner of such a group is `tier0` through C2. An unresolvable value with RID 1000 or more is not `tier0`. An unreadable `sIDHistory` or a failed Global Catalog lookup counts as `tier0`, basis `UNKNOWN` | **live**; the privileged-RID list is code, the designated closure is **context** |
| C19 (TM-D27 rules 1-8) | On each C19 object (C1 and C13 groups, C1 accounts and every `krbtgt`, DC computer objects from the primary-group edge and `nTDSDSA`, the Domain Controllers OU and the container directly holding each DC, each GPO C9 marks), the **own DACL and owner**, read live. X is `tier0`, basis C19, when its token holds an allow ACE with a takeover right for that class (TM-D27 rule 2 table; GUIDs read from the schema and `CN=Extended-Rights` at snapshot, property sets included), when X owns the object and is not C1, or, for a group, holds the Self-Membership validated write and is not already `tier0`. Depth 1: C19 does not iterate. Trustee handling, ignore list and fail-closed as C17 | **live**; the object list is **set** (C1, C4, C5, C9, C13) |
| C20 (TM-D34, T-1643) | X is the connector's **own bound principal**: X's `objectGUID` or `objectSid` equals it, or X's `objectSid` or any `sIDHistory` SID equals its SID; X is the bound gMSA or a principal in its `msDS-GroupMSAMembership`; or X is in the request's `ACTIVEDIQ_SERVICE` designations (registered service identities). The principal comes from LDAP Who am I on the bound session, resolved to exactly one object by the filter builder, the same function V7 uses; never from config text or the request. A principal that does not resolve to one object, or any failed read, counts as `tier0`, basis `UNKNOWN`, for every account write. Refused for every kind, Plan and Apply, no override | **live** for the principal, gMSA and `sIDHistory`; **context** for the registered service identities |
| C15 | When X is a site: one subtree search under X for a `server` object with a `serverReference` | **live** |
| C16, E5 | The request's statement (§8.3), whose evidence F4 checks against X as re-read | context |
| E1, E4 (roles) | Role assignments and eligibility schedules with `principalId` = X, directly and through its role-assignable groups | **live** |
| E2 | X's `isAssignableToRole` when X is a group; X's transitive memberships and owned objects filtered to role-assignable groups | **live** |
| E3 | X's owned applications and service principals | **live**; which of those apps hold a role or deny-list permission is **set** |
| E4 (sync clients) | X's `appId` against the registered sync-client list | **live** |
| Designated | The request's `designated` list (§8.3 F2) | context |

**Residual R-T0SET-1 (stale connector set; TM-R16, accepted after narrowing).** An object that
became `tier0` since the connector's last `VerifyConnection` through a **set** basis above (a GPO
newly linked to an OU that holds a C1–C4 account but is not a C6 OU, or reaching a DC only through
loopback; a C13 group that appeared with an Exchange install; a newly promoted DC that is not yet
in the DC list for C12; an app that gained a role after X became its owner) is not found by step 7.
The canonical case, a new GPO linked to the Domain Controllers OU, is no longer in it: v1.2 reads
direct C9 links live (TM-D23 rule 10, CC-WRITE-20). The window is bounded by the maximum
verification age (26 hours, confirmed by T-0108), and the server's own `tier0` guard, recomputed on
every sync (TM §6.4), is checked first at Plan. A connector may always re-read more than this table
requires, never less.

**Residual R-T0RACE-1 (step 7 to step 8).** LDAP cannot make a write conditional on membership,
ancestry or a DACL elsewhere. Adding X to Domain Admins changes the group's `member` attribute;
`memberOf` is a back-link, so X's own `uSNChanged` does not move and the conditional modify of
ADR-0005 rule 4 still succeeds. The same holds for a new DCSync ACE on the domain head (C11) and a
move of a DC into an OU (C6). An object that becomes `tier0` between the step-7 read and the write
can therefore be written. This is the same window as ADR-0005 rule 7's residual ("no directory makes
a write conditional on ancestry, membership or correlation"), lasts milliseconds to seconds, and is
detected the same way: Verify reads the facts again after the write, and the next set computation
reports the object as `tier0`. Entra has the same window plus Graph's read consistency `[UNVERIFIED]`.
Accepted by T-0108 as TM-R17. **Detective control (v1.2, TM-D23 rule 11):** `Apply` step 9 re-reads
and re-classifies every touched object right after the write and returns any `tier0` object in
`ApplyResponse.tier0_after_write`, logged on the connector host (local log and, on Windows, the
Windows event log). A step-9 re-read that fails lists the object with an empty basis, so blocking
or faulting the reads after the write raises the alert instead of suppressing it. Independently, the pipeline's Verify
re-runs the *server's* `tier0` guard on each touched object's live re-read (ADR-0005 rule 7). If
either finds an object `tier0`, the step is recorded `verify_failed` with reason
`tier0_after_write`, and a security alert is raised at a severity above the `scope_changed` alert.
The connector never undoes the write itself: undo is a new, gated operation (ADR-0005 rule 3), and
an undo of a write to a `tier0` object is refused like any other write to it, so recovery is an
administrator's task the alert hands over. The `tier0_after_write` reason and its alert are added
to ADR-0005 rule 7 and DM-42 by T-0129 (§10).

**What AC 3 of T-0091 promises.** `Apply` on a `tier0` target returns `TIER0_REFUSED` before any
directory write, except within the declared residuals R-T0CTX-1, R-T0SET-1 and R-T0RACE-1. When the
target is already in the connector's set or marked by the request's context, the refusal (step 4)
also comes before any directory call. An object that became `tier0` after the connector's last set
computation through a **live** basis (for example, added to Domain Admins, or granted DCSync rights,
since) is found by the reads of step 7. It is refused after those reads and before any write.

**Why the target check precedes the kind check.** Refusing a known `tier0` target never depends on
the kind or on whether the provider's write support is complete. The guard can therefore be proven
from the first handler (T-0098, TM-F-T0GUARD in T-0066), before any kind exists. A provider with the
handler but no kind still reports `PLAN` and `APPLY` `UNSUPPORTED` (§4). Its calls fail with
`ACTIVATION_REFUSED_OVERPRIVILEGED`, `TIER0_REFUSED` or `INVALID_ARGUMENT`, never with success.
This is the one exception to "a call to an operation that is not `SUPPORTED` fails with
`CAPABILITY_UNSUPPORTED`": both answers refuse, and the refusal that names the reason wins.

**Idempotency without connector state.** The connector keeps no plan or step state. A retried
`Apply` (same step key, next `attempt`) is safe through the precondition. If the first attempt
wrote, the after-state is found and the answer is `ALREADY_APPLIED`. If someone else changed the
target, the answer is `TARGET_CHANGED`, which the pipeline records as `stale_state` (DM-42.I2) and
never overwrites. For Entra, which has no general If-Match, the precondition is the connector's
`state_digest`, read and compared immediately before the write. The window between read and write
is ADR-0005 rule 4's declared residual.

### 8.2 The write gate (TM-D1 inside the connector)

The connector holds, in memory, per connection and credential, the result of its latest completed
`VerifyConnection`: the verdict, each check's outcome, the fingerprints of the blocking findings, its
computed `tier0` set and `completed_at`, and, from v1.2, the epoch's ratchet (§8.3a). The result is
not persisted; only the shrink baseline of §8.3a is. After a restart the gate is
`NOT_VERIFIED` until the server runs a verification, and the server's write gate (DM-10.I11)
re-runs one automatically. The gate is **open** only when all of these hold. Each failure names its
`WriteGateState`:

| Condition | Otherwise |
| --- | --- |
| A completed run exists for the connection and its current credential | `NOT_VERIFIED` |
| The run is no older than the maximum verification age: 26 hours, which is the daily scheduled run (DM-24.I7) plus a margin (confirmed by T-0108, TM §6.2; twice-daily runs revisited when T-0096 measures a V7 run). A build-time constant (below) | `STALE` |
| No shrink record, shrink baseline or ratchet append has failed to become durable since the last run that completed with every local record durable (§8.3a) | `LOCAL_RECORD_FAILED` (v1.2) |
| V8 (AD) or EV4 (Entra) is not `FAIL`. Under-privilege is never overridable (FR-12) | `INSUFFICIENT` |
| The run's verdict is not `FAILED`, and V7 or EV3 is neither `COULD_NOT_VERIFY` nor `NOT_RUN` | `COULD_NOT_VERIFY` |
| V7 or EV3 is `PASS` or `WARN` (a warn is never acknowledged; the server's gates read it the same way, T-1245), or it is `FAIL` and every blocking V7 or EV3 fingerprint is in the request's `WriteGateOverride.acknowledged_fingerprints` | `OVERPRIVILEGED` (with the count of unacknowledged findings) |

**The limits are build-time constants (v1.2).** The maximum verification age (26 hours), the
maximum statement age (15 minutes, §8.3 F3) and the future-skew allowance (5 minutes, F3) are
constants compiled into the connector. No configuration file, registry value, environment
variable, command-line flag, `Describe` or request field, and no server-supplied value can set or
raise them; a server that wants a looser limit has no way to ask. Lowering a limit is a code change
that ships as a contract revision, like raising one, so v1.2 has no setting in either direction.
CC-WRITE-22 asserts that no such setting exists. The constants live in one Go file of the
connector (`internal/connector/tier0` or its successor, T-0098) and are the only source the gate
and F3 read.

This follows DM-10.I9 (b) and I11 for V7 and EV3, and adds conditions DM-10.I11 does not state:
`INSUFFICIENT` (I11 reads the V7 outcome only, so a failed V8 or EV4 does not close it) and `STALE`
(the server keeps the gate on `last_verification_id` and re-verifies on schedule, with no age limit
in I11), and it treats a `FAILED` verdict as closed. Every condition of I11 is also a condition
here, so the connector's gate is never open where the server's is closed; it can be closed where
the server's is open, which is the fail-closed direction. Aligning DM-10.I11's wording
with these two states is done (T-0107): DM-10.I11 now states the asymmetry. The server's gate is checked first, at Plan (ADR-0005 rule 7). The connector's gate is the
independent second check. `VerifyConnection` itself is never gated.

**The override comes from the server.** DM-25 is server state, guarded by step-up and audit. A
compromised server could forge an override and make the connector write with an over-privileged
identity. That is a residual (D11), and it is bounded: **an override bypasses TM-D1, never TM-D2.**
The Tier-0 refusal of §8.1 does not read the override, so every `tier0` target is still refused
(CC-WRITE-08). T-0108 confirmed this as TM-R15. Every admission by override is logged on the
connector host (§8.1, TM-D23 rule 9; CC-WRITE-19).

### 8.3 Tier-0 context from the server, and the fail-closed rule (decision D10)

**The problem.** A connector sees one directory. Two parts of `tier0` need more than that:
- C16 (an AD object correlated with an Entra `tier0` principal) and E5 (the reverse) need both
  directories and the DM-20 correlation, which only the server holds;
- customer designations are server state (TM §6.4).

The connector must still not trust the server blindly.

**Decision.** Every `Plan` and `Apply` carries a request-scoped `Tier0Context` (fitness-proto P8),
built by the server per step from DM-20 and the designations. The connector uses it only under these
rules:

| # | Rule | On violation |
| --- | --- | --- |
| F1 | **Mandatory, per touched object.** The `Tier0Context` is present and holds a `CorrelationStatement` whose `object` is each object of the touched set the connector derives from the typed change, the target included (an object the change creates has no GUID yet; its kind's touched-set rule names the existing objects that stand for it, such as the parent). Each such statement has `correlation` set (`no_hybrid_link` or `peers`) and `computed_at` set; an unset timestamp is never read as the epoch. Absence never means "no correlation". The target's statement is checked at step 3, the others' at step 6. Statements about objects outside the touched set are ignored and counted in the connector's log. Two statements about one object are merged additively; one saying `no_hybrid_link` and another listing `peers` are contradictory | `TIER0_REFUSED` `CONTEXT_MISSING`; the contradiction is `CONTEXT_CONTRADICTED` |
| F2 | **Additive only.** A designated GUID marks that object `tier0` (`CUSTOMER_DESIGNATED`). `designated` covers the whole touched set: every touched object that is designated and every designated group any touched object is a member of. A peer with `peer_tier0` marks the object its statement is about `tier0` (C16 for AD, E5 for Entra) **in every correlation state**: `candidate`, `matched` or `broken`, as TM §6.4 requires ("protection is wider than authority"). No field of the context can remove an object from the connector's own set, and none exists that could | `TIER0_REFUSED` `REQUEST_CONTEXT` |
| F3 | **Fresh, measured on the facts (v1.2, TM-D23 rule 7).** Each statement's `computed_at` is no older than the maximum statement age (**15 minutes**, confirmed by T-0108; Plan and Apply of one step are minutes apart, and a bulk chunk re-fetches) and no more than 5 minutes in the future of the connector's clock. **`computed_at` is an as-of time, not a print time:** it is the as-of time of the *oldest* fact the statement rests on, that is the minimum of the correlation's last evaluation for the object and the inventory as-of (DM-26 `data_as_of`) of each listed peer's `tier0` status. A fact the server reads live while assembling (the HybridLink configuration behind `no_hybrid_link`, a live peer re-read) counts at the time of that read. A server that stamps assembly time makes this rule test its cache, not the facts. Sync intervals may be up to 60 minutes (forest-connection spec FR-25), so when the server's inventory is older than the limit, `directory/client` re-reads those facts live for the touched objects (as DM-20.I5 already does for the target at Plan) or does not send the call (T-0109). **The connector's limits are build-time constants (§8.2): no setting, flag or server-supplied value can raise them to suit a slow sync interval** (CC-WRITE-22). **What freshness defends against:** an *honest but stale* server, for example one whose correlation job lags or that replays a cached context. It is no defence against a lying server, which simply stamps the current time; that case is F6 | `TIER0_REFUSED` `CONTEXT_STALE` |
| F4 | **Bound to its object.** Each listed peer's `evidence` matches the object its statement is about, as re-read in step 7. AD object: `source_anchor` equals its `objectGUID` or `ms-DS-ConsistencyGuid` bytes, or `security_identifier` equals its `objectSid`. Entra object: `source_anchor` equals the base64-decoded `onPremisesImmutableId`, or `security_identifier` equals `onPremisesSecurityIdentifier` (DM-20.I1, I1a, I1b). A statement made for another object cannot be replayed onto this one | `TIER0_REFUSED` `CONTEXT_CONTRADICTED` |
| F5 | **Unknown is `tier0`.** A peer is inconsistent, and counts as `tier0`, when its `state` is `CORRELATION_STATE_UNSPECIFIED`; its `peer_kind` is `PROVIDER_KIND_UNSPECIFIED` or the connection's own kind; its `evidence` oneof is unset; or it has `peer_tier0` with an empty basis, or a basis without `peer_tier0`. Checked at step 4 for the target and step 6 for the others, before F4 | `TIER0_REFUSED` `REQUEST_CONTEXT` |
| F6 | **Omission is the residual.** A server that leaves out a correlated `tier0` peer or a designation, for any touched object, cannot be detected by a single-directory connector. C16 and E5 are *defined* by DM-20 correlations, which only the server computes. That is why marker heuristics are not used (option d below). Detective control: the connector logs the context's `tier0_revision`, the statement count and the peer count with every `Plan` and `Apply`, so the customer's connector-side log shows what it was told. Accepted as residual R-T0CTX-1 by T-0108 (TM-R14), narrowed by F3's as-of rule and by the ratchet of §8.3a: an object the connector was already told about cannot be unprotected silently | none |

**Options considered.**
- **(a) Request-scoped server context, additive and fail-closed: chosen.** It is the only option
  that needs no new credential and no new trust path. It protects against a server that is
  *wrong or stale*, which F1, F3, F4 and F5 refuse. It does not protect against a server that
  *lies by omission* (F6). Everything C1 to C15 and E1 to E4 cover stays independent of the server.
- **(b) The connector queries the other directory itself: rejected.** An AD connector would need
  Graph credentials, and an Entra connector LDAP credentials. That doubles the blast radius of a
  connector compromise, breaks one credential per connection (DM-11), and gives remote AD connectors
  internet egress to Graph. It also still lacks DM-20: correlation needs both inventories and the
  tenant's takeover-protection state (DM-20.I4 (f)).
- **(c) The peer connector signs its `tier0` set and the server relays it: rejected for v1.1.** In
  every v1 deployment the Entra connector runs embedded in the server, so its signature adds nothing
  against a compromised server. Correlation, the part F6 is about, is server-computed and would stay
  unsigned anyway. To be revisited if Entra connectors ever run remote.
- **(d) Refuse every write to any object with a sync marker unless the server proves it safe:
  rejected.** `ms-DS-ConsistencyGuid` stays set on objects that left sync scope. On an AD-only
  deployment no correlation can exist, so C16 is empty by definition. This option would refuse
  ordinary writes on every hybrid customer's users with no gain over F6.

### 8.3a The connector's set ratchets within a verification epoch (v1.2, TM-D23 rule 8)

**Epoch.** A *verification epoch* of a connection and credential starts when a `VerifyConnection`
run completes (its stream ends with `completed`, whatever the verdict; this is the run §8.2's gate
rests on) and ends when the next one completes. An interrupted run neither ends an epoch nor
writes a shrink record.

**The ratchet.** During an epoch the connector's set, which step 4 and step 6 check as
`CONNECTOR_SET`, is the union of:
- the run's computed set (C1–C15 or E1–E4) and its `designated_tier0` and `correlated_tier0`
  inputs (§8.4), each with its bases; and
- every object that an **accepted** `Tier0Context` has marked `tier0` since the run: each GUID in
  `designated` (basis `CUSTOMER_DESIGNATED`), and each object whose statement lists a peer with
  `peer_tier0` set and a non-empty basis (basis C16 or E5). A statement is accepted when it passes
  F1 and F3 (present and fresh, steps 3 and 6); `designated` is accepted when the context is
  present. Marks from a missing or stale statement are not added, since that statement was refused
  before it was read. Peers that count as `tier0` only through F5 (malformed data, not a fact) are
  not added.

The ratchet adds marks when steps 4 and 6 read them, whatever the call's outcome: a call refused
`REQUEST_CONTEXT` because of a mark still adds it, and so does a statement that step 7 later finds
contradicted (F4), because adding protection is always the fail-closed direction. Nothing removes an entry before the epoch ends. A later request whose context
omits the object is therefore refused `CONNECTOR_SET` until the next completed run (CC-WRITE-18).
The ratchet lives in memory with the gate state of §8.2. It may reset when the connector restarts,
because the gate is then `NOT_VERIFIED` until a fresh run, so no write passes on a reset ratchet.
Each entry the ratchet adds whose basis is `CUSTOMER_DESIGNATED`, C16 or E5 is appended to the
persisted baseline (below) and made **durable (written and flushed to stable storage) before the
call returns**, whatever its outcome.

**The shrink record.** The connector keeps the **reported set** of the current epoch: every
`(GUID, basis)` entry whose basis is `CUSTOMER_DESIGNATED`, C16 or E5, from the run's inputs and
from the ratchet. When a run completes, the connector compares the new run's `designated_tier0` and
`correlated_tier0` inputs with the reported set **as sets**, not as counts, so swapping one object
for another is caught. Each reported entry missing from the new inputs is *dropped*. If any entry
is dropped, the connector writes one `tier0_set_shrink` record before the new epoch starts:
- connection, credential, the previous and the new `verification_id`, and the time;
- each dropped entry: GUID, basis, and whether it came from a run input or from a request
  context (with the `tier0_revision` of the first context that marked it);
- the counts of dropped entries per basis.

It is written to the connector's local log, and on Windows hosts also to the Windows event log
(the connector's own event source, Application log). It holds identifiers only. A shrink never fails
the run: de-designating an object and removing a correlation are legitimate. `completed` reports
the number of dropped entries in `tier0_inputs_dropped`, so an honest server can raise a health
finding (CC-VER-16). A compromised server can unprotect an object it has reported only by running a
smaller verification, and that run leaves a record on the connector host that the server cannot
erase. For the **embedded** transport the connector shares the server's host, so the record adds
nothing against a compromised server there (TM §6.2 "Who this defends against").

**The baseline survives a restart.** The reported set, as `(GUID, basis, source)` entries plus the
`verification_id` of the epoch's run, is persisted on the connector host after each completed run
and appended to when the ratchet adds an entry. It is not a secret and holds identifiers only; it
must be readable and writable by the connector's service identity only. **Two files, and the directory that holds them (T-0242,
T-0577):**

- **The ratchet append file** (`gate-ratchet.log`, `write.FileBaseline`) has the full control:
  mode 0600 on POSIX; on Windows an explicit, protected (non-inheriting) DACL granting full access
  to the service's token SID and SYSTEM only (`internal/platform/ownerfile`, typed
  security-descriptor API). An existing file is trusted only if it is a regular file (no symlink
  or reparse point) **owned by the service identity** (Windows: or SYSTEM or
  `BUILTIN\Administrators`; POSIX: the effective uid), because an owner can rewrite its own DACL
  at will. A file owned by anyone else is **refused**, never corrected in place:
  `LOCAL_RECORD_FAILED`, and the operator removes it. A file with more than one hard link is
  refused as not regular (`ErrNotRegular`). **Check-and-open is one handle (T-0331):**
  `OpenAppend` opens the path once (POSIX `O_NOFOLLOW`; Windows
  `FILE_FLAG_OPEN_REPARSE_POINT`, no `FILE_SHARE_DELETE`), and kind, link count, owner, access and
  every correction run on that handle (`fstat`/`fchmod`; `GetFileInformationByHandle`/
  `GetSecurityInfo`/`SetSecurityInfo`) and the same handle is returned. The path is never used
  again, so a swap after the open cannot redirect the check, the correction (which can no longer
  rewrite the DACL of a link's target) or the appends. A trusted-owner file with a wider DACL is
  **corrected** at open and the correction is **recorded** (`baseline_acl_corrected`): its content
  may have been written by someone else. A failure to correct or to record is
  `LOCAL_RECORD_FAILED`. The recorder is a required part of the baseline
  (`write.NewFileBaseline` refuses a nil one) and is checked **before** the file is touched: a
  recorder-less append fails and leaves the file as found, so the finding is never lost by
  narrowing the file first. The connector composition wires the slog recorder (local log). The
  Windows event-log sink for this event is **not yet implemented** (T-1686), so only the local-log
  half runs today.

  **POSIX hard-link guarantee and what it depends on (T-1218).** A link count read from a file
  handle is a point-in-time fact. A principal who can add and remove entries in the parent could
  link another euid-owned file (same filesystem) at the path, let `OpenAppend` open it (`Nlink` 2),
  and unlink the path name before the `fstat` (`Nlink` back to 1): every check passes and the
  `fchmod` and the appends land in the other file (shown against the T-0331 build with a
  link/unlink loop). So the `Nlink` refusal is defence in depth only, and the guarantee rests on
  the **checked parent directory**. `OpenAppend` and `ReadFile` open the parent once
  (`O_DIRECTORY|O_NOFOLLOW`; a symlinked parent is refused) and check it on that handle: owned by
  the effective uid, no group or other access (on Linux a POSIX.1e ACL entry shows in the group
  bits as the mask, so it is refused too). Otherwise the error wraps `ErrDirUnsafe` (for `ReadFile` also `ErrUnsafe`) and nothing is
  opened or created. The file is then opened with `openat(2)` relative to that handle, so the
  entry is looked up in the directory that was checked even if its path is renamed or replaced
  afterwards, and nothing but the service identity and root can add or remove an entry under the
  path. **Residual:** a process running as the same euid, or root, can still do this, and can also
  simply rewrite the baseline; neither is defended here. **Platform scope:** the mode-bit check is complete only where ACLs map
  onto the mode bits (Linux POSIX.1e). macOS extended ACLs and FreeBSD/NFSv4 ACLs can grant
  `add_file` on a `0700` directory without any mode bit changing, so on those platforms an extended
  ACL on the state directory is a residual this check does not see; the Linux server is the supported
  target for the connector and EnsureDir creates the directory without ACLs. The Windows handle has no
  `FILE_SHARE_DELETE`, so no other name of the open file can be removed while it is held and this
  window does not exist there. Callers must therefore pass a path inside the state directory made
  by `EnsureDir` (T-0596); a 0755 directory, such as the default of a test temp dir, is refused.
- **The persisted reported set** (`baseline.json`, the file compared after a restart): its writes go
  through `ownerfile.Dir.WriteFile` (owner-only temporary file from creation, no window under an
  inherited ACL, synced, renamed inside the held directory). **`Load` goes through
  `ownerfile.Dir.ReadFile` (T-0577, T-1339):** it opens the name relative to the held directory
  handle without following a link (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`), checks the kind, owner and access **on the
  open handle** (`fstat` / `GetSecurityInfo`) and reads from that same handle, so a path swapped for
  a link after any check is refused with no foreign byte read. `Load` never
  corrects a wider file: bytes a wider ACL allowed others to write are not trusted. A link, a
  non-regular file, a foreign owner (Windows: not the service identity, SYSTEM or
  `BUILTIN\Administrators`), mode wider than 0600, or a DACL that is unprotected or grants anyone
  but the service identity and SYSTEM is `ErrBaselineUnsafe`; the run treats it as unreadable
  (`tier0_baseline_missing`, reason `unsafe_acl`) and the next completed run replaces the file. A
  recorded `baseline_acl_corrected` for `baseline.json` is not needed (nothing is corrected).
- **The state directory** (T-0577, T-1339). The connector creates or verifies it at startup with
  `ownerfile.CreateDir` and refuses to start on error; the baseline and the records are opened
  through `ownerfile.OpenDir` on every use. Both verify the directory **and its parent** on open
  handles (T-1315): Unix mode 0700 owned by the euid with a parent owned by root or the euid and not
  group/other-writable; Windows owner = service identity and a PROTECTED DACL of the service identity
  and SYSTEM only, with a parent that is not a reparse point and that no other principal (besides
  `BUILTIN\Administrators`) can create in, delete from or re-ACL. A squatted `ProgramData` parent
  therefore cannot swap the directory (`ErrParentUnsafe`, `ErrDirUnsafe`, both surface as
  `ErrBaselineUnsafe` from the store and sink, and nothing is written). The parent must exist
  (installer-created; T-0596's parent-then-directory `EnsureDir` pair is superseded: startup runs `ownerfile.CreateDir(data_dir)` once in `compose/connector.ensureStateDir`, before `dial.Load`, the AD bind or the tunnel, and a `data_dir` with no parent of its own is refused with `ErrStateDirUnsafe`); an existing directory is never adopted or repaired. The path-based
  `EnsureDir`/`CheckDir`/`ReadFile` were removed.
- **The shrink-record file** (`records.log`, `rights.FileRecordSink`) is read and rewritten
  atomically through the same held directory (one short line per shrink event, so the file stays
  small). A file that is wider than owner-only, a link or foreign-owned is refused
  (`ErrBaselineUnsafe`, the run ends `LOCAL_RECORD_FAILED`); it is no longer corrected in place, so
  there is no `records_acl_corrected` line.

After a restart, the first
completed run compares against the persisted baseline, so a smaller verification issued right
after a restart still leaves its record. A missing or unreadable baseline file is itself recorded
(`tier0_baseline_missing`) in the local log and, on Windows hosts, the Windows event log. If the
connector has **not** restarted since the epoch began, it still holds the reported set in memory
and compares against that, so deleting the file does not skip the comparison. Only after a restart
with no readable baseline is that run's comparison skipped (the record says so). The completed run
then writes a fresh baseline. The persisted baseline never opens the gate and is never used as the
connector's set: D12 (the gate is in memory only) stands.

**When a local record cannot be written, the gate closes (fail closed).** The shrink record (in
the local log and, on Windows hosts, also the Windows event log), the new baseline and every
ratchet append are required writes. The connector writes the shrink record and the new baseline,
durably, before it sends `completed`, in that order. If either fails (disk full, permission, an
event-log error, a flush error):
- the stream ends with `LOCAL_RECORD_FAILED` (§7) instead of `completed`, so the run starts **no
  new epoch**; the server records the run `FAILED` like an interrupted one;
- the connector's write gate closes with `WriteGateState` `LOCAL_RECORD_FAILED`, whatever the
  previous epoch's state was (keeping the old epoch open would let a write pass on a gate whose
  newer run found something). The ratchet and the in-memory reported set are kept, never shrunk;
- the failure is recorded in whichever of the local log and the Windows event log still accepts
  it, and on the stream as above.

A ratchet append that cannot be made durable ends the call that added the mark with
`ACTIVATION_REFUSED_OVERPRIVILEGED`, gate state `LOCAL_RECORD_FAILED`, before any directory call
(the mark is read at step 4 or 6, which make none), and closes the gate the same way. The gate
reopens only when a `VerifyConnection` completes with its shrink record (if any) and its baseline
durable. A filled disk therefore stops writes (a denial of service the operator sees at once)
instead of erasing the evidence the record exists to keep (CC-VER-16).

### 8.4 `VerifyConnection`

`VerifyConnection(connection, run_kind, verification_id, enabled_families, managed_domains,
managed_roots, designated_tier0, correlated_tier0)` runs the forest-connection spec's V1–V9 (AD) or EV1–EV5 (Entra)
as the connector identity and streams:
- `header` (verification id, `check_list_version`, observed identity);
- `findings` chunks;
- `tier0_set` chunks (the connector's computed C1–C15 or E1–E4 set plus the designations and the
  correlated entries, each with its bases, so the server can compare it with its inventory-derived
  set; a difference is a server health finding and never shrinks the connector's set);
- exactly one `completed` (verdict, each check's outcome, counts, `write_gate_openable`, and from
  v1.2 `tier0_inputs_dropped`, §8.3a, and from v1.3 (T-0412) `directory_identity`).

**Check list on the wire (T-0684).** `header.check_list_version` is the decimal text of a positive integer (the client parses it; the verification row stores an integer). The AD stream's `completed.checks` always carries V5 (pass: the stream starts only once the connector's own account is read) besides V7–V9; the server accepts a pass only when V5, V7 and V8 are answered.

**`completed.directory_identity` (v1.3, T-0412).** The directory the run was answered against, as V5
(AD: objectGUID of the forest root domain NC head) or EV2 (Entra: the tenant id) read it. The
connector sets it on every run (the AD stream refuses to start without a bound directory). The
server's client requires it unless the verdict is `FAILED` or `COULD_NOT_VERIFY`: a missing identity
is `client.ErrIdentityMissing`, a malformed one or one of the other directory kind than the
connection is `client.ErrIdentityMismatch`, and in both cases the run yields no result (fail-closed).
The server transport is `client.GRPCVerifyTransport` over the connector source used for reads.

**`correlated_tier0` (v1.2, TM-D23 rule 8).** The server's C16 set (AD connection) or E5 set (Entra
connection) for the connection, in every correlation state, as `Tier0Member` entries. It is handled
like `designated_tier0`: added to the computed set and streamed back in `tier0_set`, intersected
with the identity's groups in V7 step 1, and covered by V7 steps 2 and 3, so rights on a
correlated object are excessive like rights on any `tier0` object. Each entry's basis is exactly C16
on an AD connection or E5 on an Entra connection. Another basis, an empty basis or an unset
`object` is `INVALID_ARGUMENT` before any directory call; no run starts and the gate keeps its
previous run. On an AD-only deployment the list is empty, which is correct (C16 needs a HybridLink).

**`pinned_c13` (T-0358, TM-D26 rule 10).** The C13 group GUIDs the server has pinned for the AD
connection (`connection_c13_pins`). The connector passes them to the classifier, so a pinned group
that was renamed stays C13 and stays in `tier0_set`. A malformed GUID is `INVALID_ARGUMENT` before
any directory call. The server pins at first discovery: on an onboarding run it persists the groups
whose `tier0_set` basis is C13; the pin set is add-only and a pin store that cannot be read or
written interrupts the run. The classifier raises `DNSADMINS_UNDETERMINED` (not silence) when no
DnsAdmins group is found and the DNS zone containers are unreadable (`InsufficientRights`).

A stream without `completed` is an interrupted run: the verdict is `FAILED` with `run_interrupted`
(DM-10.I10). The run is **read-only**. It never requests the SACL; step 3 uses the SD-flags control
for DACL, owner and group only, through the typed security-descriptor primitive (T-0028, T-0118).
It is never gated. Its findings hold identifiers only (DM-24.I3). They map the forest's Tier-0
exposure, so the server stores them under FR-16 and never copies one into an audit event (DM-24.I5).

The server's inputs can only shape *what is compared*. A smaller `enabled_families` list yields more
excessive findings. Smaller `managed_roots` hide V9 warnings, which do not block, and leave the
families on the omitted roots without evidence (never verified). A smaller
`designated_tier0` or `correlated_tier0` than the epoch reported is the F6 residual, and from v1.2
it leaves a `tier0_set_shrink` record on the connector host (§8.3a). V7 runs over the connector's
computed set whatever the inputs.

**Family evidence and root outcomes (M2b-F11, AD).** `completed.family_evidence` has one
`{family, root}` entry for each family and root whose expected rights the connector judged on the
root's DACL, pass or miss. A family with nothing to compare (the schema lacks every object it
expects) or with an unanswered lookup has no entry. `completed.root_evaluations` has exactly one
`{root, outcome}` entry per distinct managed root: `EVALUATED`, `TIER0_SKIPPED` (with the V9 warn
`v9.root_tier0_skipped`; the root is judged by V7), `UNREADABLE` (denied, unparsable, or the tier0
set could not be computed) or `NOT_FOUND`. A root that is not `EVALUATED` yields no evidence.
Absence of a missing finding is never proof; the reader needs the evidence entry. R9 is held on the
domain NC head, with no tier0 skip and no managed root needed: its entry names the head and is
written only when both the Reanimate-Tombstones check on the head DACL and the Deleted Objects List
Contents check were answered. R9 is judged only when it is in `enabled_families`.

**Proof of a family right (M2b-F11 S3 review).** A right counts as held only if the root's DACL grants it on
the objects concerned: create and delete child on the root itself (not inherit-only); writes, Reset-Password and
confidential reads inherited by every level below (container inherit, no no-propagate, `inheritedObjectType`
absent or the target class). A deny of the attribute or its property set takes from an untyped allow. Excess
findings stay as wide as before. A managed root must be an organizationalUnit or container, and a suspended,
decommissioning, removed or discarded connection reads every family `not_checked`. The F1 S4 write gate must
still check that the connection is active.

**V7e, the identity outside every managed root (M2b-F11, built).** With managed roots, the
connector reads its own object by SID and matches it and each ancestor up to the domain head with
the roots by `objectGUID`. Inside one: V7 `EXCESSIVE_RIGHT`, block, `v7e.identity_in_root`, object
the root, fingerprint qualifier the identity's `objectGUID`. An object or ancestor it cannot read
is `COULD_NOT_VERIFY`. No `Tier0Override` covers V7e: the connector's gate and every server gate
refuse a run that holds it, whatever its verdict.

**The ticket's "excessive[] and missing[] with object, right and source"** are the
`RightsFinding`s of kind `EXCESSIVE_RIGHT` and `MISSING_RIGHT`. Each has `object`, `right`
(`RightRef`) and `source` (`RightSource`). They are one list rather than two, because every finding
has the same DM-24 shape and fingerprint. **The "refused flag"** is `verdict = REFUSED`, and
`write_gate_openable` is the gate's view (§8.2).

**Each verification step and the fields that express it** (AC 2):

| Source | Step | `check`, `kind`, `severity` | `object` | `right` | `source` | Other |
| --- | --- | --- | --- | --- | --- | --- |
| TM §6.5 | 1 Group membership: `tokenGroups` ∩ C1, C13 and designated groups | V7, `TIER0_GROUP_MEMBERSHIP`, block | the Tier-0 group | unset | `membership`: hops from the identity to the group, `primary_group_edge`, SID-only hops for foreign security principals | `object_tier0_basis` C1, C13 or `CUSTOMER_DESIGNATED` |
| TM §6.5 | 2 Constructed effective rights on each `tier0` object | V7, `EXCESSIVE_RIGHT`, block | the `tier0` object | `ad`: `WRITE_PROPERTY` + attribute `schemaIDGUID` (`allowedAttributesEffective`); `CREATE_CHILD` + class (`allowedChildClassesEffective`); `WRITE_OWNER`, `WRITE_DAC`, `WRITE_SACL` (`sDRightsEffective`) | `effective_attribute` (which of the three) | `object_tier0_basis` |
| TM §6.5 | 3 DACL evaluation: extended rights, confidential read, validated writes | V7, `EXCESSIVE_RIGHT`, block | the `tier0` object | `ad`: `CONTROL_ACCESS`, `VALIDATED_WRITE` or `READ_PROPERTY` (confidential), with `rightsGuid` or `schemaIDGUID` in `object_type` and the raw `access_mask` | `ace`: `on_object`, `inherited`, `inherited_from`, `trustee` SID, `trustee_group` | `object_tier0_basis` |
| TM §6.5 / T-0237 | 3 DACL evaluation, broad principal: a dangerous right on a `tier0` object held by Everyone, Authenticated Users, Domain Users or another broad principal (the customer's own ACL, not the identity's right). Code `exposure.tier0_broad_principal` | V7, `EXCESSIVE_RIGHT`, **warn** | the `tier0` object | `ad`: the right found | `ace`: the broad trustee | the V7 outcome is `WARN` and the verdict stays `PASS`; the server activates and opens the write gate on it, and Health shows the count (T-1245) |
| TM §6.5 | 4 Excess in managed OUs | V9, `EXCESSIVE_RIGHT`, warn | the managed OU | `ad`: `GENERIC_ALL`, `GENERIC_WRITE`, `WRITE_DAC`, `WRITE_OWNER`, `DELETE_TREE`, or `WRITE_PROPERTY` on the R3/R7 never-delegate list | `ace` | `family` the mask is measured against |
| TM §6.5 | 5 Delegation configured on the identity | V7, `DELEGATION_CONFIGURED`, block | the identity, or the DC whose RBCD attribute lists it | `delegation`: `UNCONSTRAINED`, `CONSTRAINED`, `PROTOCOL_TRANSITION`, `RESOURCE_BASED` | `identity_attribute`, an `IdentityAttribute` enum: `USER_ACCOUNT_CONTROL`, `MS_DS_ALLOWED_TO_DELEGATE_TO`, `MS_DS_ALLOWED_TO_ACT_ON_BEHALF_OF_OTHER_IDENTITY` | |
| TM-D1 / §6.3 | Missing rights: R1 and R2 on each managed domain NC (V8, block); Read Property on `directReports` and `manager` for `user`, `contact` and `computer` on each managed root (V8, block, `missing.read_reports`, T-1749; with no managed root, the V8 info finding `v8.reports_not_checked`, kind `COULD_NOT_VERIFY`, which changes no outcome); missing rights of enabled write families (V9, warn) | V8 or V9, `MISSING_RIGHT` | the domain NC head or managed OU | `ad` with the expected right | `expected_by` the family | `family` |
| TM §6.3 R15 (b), TM-D33 rule 5 (T-1730) | `CN=Deleted Objects` of each managed domain, owner and DACL read with SD_FLAGS 0x5 through the typed primitive by the shared container-descriptor function of kind 6 step 7 (TM-F-RIGHTS (b2): base scope, `nTSecurityDescriptor` only; never inferred from a read): restore enabled and List Contents not proven for the identity; the grant present while restore is disabled; the identity holding anything on the container beyond List Contents and Read Control (Read Property, any write, create/delete child, generic rights, WRITE_DAC, WRITE_OWNER, ownership); Everyone, Authenticated Users, Domain Users, Domain Computers or Pre-Windows 2000 Compatible Access holding List Contents (code `exposure.deleted_objects_broad_principal`, the customer's own ACL); the owner not SYSTEM | V9, `MISSING_RIGHT` for the first (`missing.family_right`, fingerprint qualifier as for every missing family right, below), `EXCESSIVE_RIGHT` for the rest; all **warn**. Codes (T-1735, as built in `rights/ad_deleted.go`): grant present while restore is off `over.deleted_objects_grant_unused`; more than List Contents and Read Control, or ownership, `over.deleted_objects_beyond_list_contents`; broad principal `exposure.deleted_objects_broad_principal` (Pre-Windows 2000 Compatible Access included); owner not SYSTEM `over.deleted_objects_owner_not_system`. Qualifiers `trustee:<SID>` / `owner:<SID>`. Restore off and the descriptor unreadable is the default posture and yields no finding; an unreadable descriptor with restore on is the first row; any other read or decode failure is `COULD_NOT_VERIFY`. Inherit-only ACEs and denies never prove List Contents | the domain NC head the container belongs to: the (b2) read requests `nTSecurityDescriptor` alone, so the container's own `objectGUID` is not available to it | `ad`: `LIST_CONTENTS` (`AD_RIGHT_KIND_LIST_CONTENTS` = 14, 0x4) expected, or the excess mask | `ace`, or `expected_by` restore | `family` restore |
| FR-11 | An answer that could not be computed (unreadable object, unreachable domain or GC, ACL not returned) | V7, `COULD_NOT_VERIFY`, block | the object not decided | unset | unset | the check's outcome is `COULD_NOT_VERIFY`, never `PASS` |
| TM §6.6, TM-D5a | Deny-list application permission, matched on `value` on **any** resource (includes `full_access_as_app`, `Exchange.ManageAsApp`, `Sites.FullControl.All`, and the tenant-wide Graph mail, files and sites write permissions; implementation T-0302, T-0369) | EV3, `ENTRA_DENY_LIST_PERMISSION`, block | the service principal | `entra.app_permission` (`app_role_id`, `value`, `resource_app_id`) | `entra_assignment` (the appRoleAssignment id) | |
| TM §6.6 | Any directory role, active or PIM-eligible, held directly or through a role-assignable group the service principal belongs to (membership read; `[UNVERIFIED — lab G6]` that an SP member receives the role, so the conservative reading refuses) | EV3, `ENTRA_DIRECTORY_ROLE`, block | the service principal | `entra.directory_role` (`role_definition_id`, `ACTIVE` or `ELIGIBLE`, `directory_scope_id`) | `entra_assignment` | |
| TM §6.6 | Permission beyond the enabled rows | EV5, `EXCESSIVE_RIGHT`, warn | the service principal | `entra.app_permission` | `entra_assignment` | |
| TM §6.6 | Permission an enabled row needs and the app lacks | EV4, `MISSING_RIGHT`; block for the read rows the connection needs (tenant, user and group read and delta, admin pre-flight), warn for write rows | the service principal | `entra.app_permission` | `expected_by` the family | `family` |
| TM §6.6 | Extra key credential (not the certificate this connector holds; ours is recognised only by the SHA-1 of the public certificate in `key`, never by the caller-set `customKeyIdentifier`; `[UNVERIFIED — lab G7]` whether every read path returns `key`, and a key without it is extra) on the application **or** its service principal | EV5, `ENTRA_EXTRA_KEY_CREDENTIAL`, warn | the holder's object id | `entra.key_credential` (`key_id`, thumbprint, type, validity, `holder` = `APPLICATION` or `SERVICE_PRINCIPAL`; never key material) | unset | |
| TM §6.6, §6.2 (v1.2) | **Unexpired** password credential (client secret) on the application **or** its service principal: `end` unset or later than the connector's clock, whether or not `start` has passed. The connector authenticates with a certificate only, so every one is a spare bearer credential that carries every Graph permission of §6.6 from anywhere | **EV3**, `ENTRA_PASSWORD_CREDENTIAL`, **block**. Closes the write gate like any EV3 finding (`OVERPRIVILEGED`); acknowledgeable by a `Tier0Override` with step-up (DM-25) | the holder's object id | `entra.password_credential` (`key_id`, validity, `holder`; never `secretText`, `hint`, `displayName` or `customKeyIdentifier`) | unset | |
| TM §6.6, §6.2 (v1.2) | **Expired** password credential (`end` at or before the connector's clock) on either holder | EV5, `ENTRA_PASSWORD_CREDENTIAL`, warn | the holder's object id | as above | unset | the fingerprint differs from the EV3 finding's, because `check` is part of the DM-24.I4 recipe: an override acknowledging the unexpired secret does not carry over, and none is needed for the warning |
| TM §6.6 | Owner on the application or service principal | EV5, `ENTRA_OWNER`, warn | the application or service principal | `entra.owner` (owner object id) | unset | |

**Mapping to a DM-24 Finding.** `check`, `code`, `severity`, `object` → `object_guid` and
`object_domain_sid` are copied as they are. `qualifier` is derived per kind:
- membership: the first group hop's GUID, or its SID for a foreign security principal;
- AD rights: `right.ad.object_type`, else `source.ace.trustee_group`, else `source.ace.trustee`;
- delegation: empty;
- Entra permission: `app_role_id`;
- role: `role_definition_id`, with `@<group id>` appended when held through a role-assignable group;
- key or password credential: `key_id` (the holder is already `object`);
- owner: the owner id;
- could-not-verify: empty.

The connector computes `fingerprint` with the DM-24.I4 recipe over exactly these values, so the
server stores, and a Tier0Override acknowledges, the value the write gate later compares (§8.2).
One exception: for `missing.family_right` the fingerprint's qualifier is
`<family>/<right kind>/<object type GUID or empty>` (proto enum names, for example
`RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE/AD_RIGHT_KIND_CREATE_CHILD/<guid>`), so that two rights on one
object type, or one right needed by two families, are two findings; an identical repeat is one. The
stored qualifier is unchanged. Missing-right fingerprints are never acknowledged, so older stored
values need no migration. `v8.reports_not_checked` fingerprints the text `no_managed_root` with no
object.

### 8.5 Describe and the reserved test

`OPERATION_PLAN = 7` and `OPERATION_VERIFY_CONNECTION = 8` are new. `OPERATION_APPLY = 100` keeps
its number. The `Describe` rules are in §4. `reserved_test.go` (§3) is the compile-time and test-time
pin, and fitness-proto P6 and P8 enforce the rest in CI.

### 8.6 Reserved names and extension

`Operation` holds `READ_SECRET = 101` and `VERIFY_USER = 102`. `Describe` reports them `RESERVED` for
every provider. The named secret operations (LAPS, BitLocker), each with its own capability and audit
kind (safe-primitives §3.7), and `VerifyUser` add their RPCs and messages in later tickets as
additive changes. The named operations that safe-primitives §3.6 reserves for escape controls
(`GroupMembersExpand`, `ForestWideLookup`, `RecycleBinBrowse`, `RestoreDeleted`) are not part of
this version. Each gets an `Operation` value and a security-architect review when it is specified.
`ChangeFeed` **is** the `ChangeTracking` named operation: DirSync's control exists only inside it.

### 8.7 TM-D23 rules 7 to 11 in this contract (v1.2)

T-0108 accepted TM-R14 to TM-R17 only with these tightenings (TM §6.2). They must be implemented
before T-0098 is merged.

| TM-D23 rule | Where in this contract | Stage or outcome | Proto | Conformance | Implemented by |
| --- | --- | --- | --- | --- | --- |
| 7 `computed_at` is an as-of time | §8.3 F3 | `TIER0_REFUSED` `CONTEXT_STALE` (connector, steps 3 and 6); the server re-reads live or does not send | `CorrelationStatement.computed_at` comment | CC-WRITE-17, CC-WRITE-22 (limits are constants) | T-0109 (server builds it), T-0098 (connector checks it) |
| 8 Ratchet, `correlated_tier0`, `tier0_set_shrink` | §8.3a, §8.4 | `TIER0_REFUSED` `CONNECTOR_SET` (steps 4 and 6); the shrink record on the connector host; `completed.tier0_inputs_dropped`; `LOCAL_RECORD_FAILED` (stream and gate) when a record cannot be made durable | `VerifyConnectionRequest.correlated_tier0`, `VerificationCompleted.tier0_inputs_dropped`, `Tier0Member`, `ERROR_CODE_LOCAL_RECORD_FAILED`, `WRITE_GATE_STATE_LOCAL_RECORD_FAILED` | CC-WRITE-18, CC-VER-15, CC-VER-16 | T-0098 (ratchet), T-0096 and T-0097 (input, record, baseline), T-0109 (sends the sets) |
| 9 Override admissions logged | §8.1 "Override admissions are logged" | none (log line with `override_id` and counts) | none | CC-WRITE-19 | T-0098 |
| 10 C9 direct links live | §8.1 per-basis table, C9 rows | `TIER0_REFUSED` `LIVE_REREAD`, basis C9 (step 7) | `TIER0_REFUSAL_STAGE_LIVE_REREAD` comment | CC-WRITE-20; CC-WRITE-16 pins what remains | T-0098 with the T-0093 classifier's `gPLink` codec |
| 11 `tier0` after a write | §8.1 step 9, R-T0RACE-1 | `APPLIED` with `tier0_after_write` (an empty basis marks a failed re-read); the pipeline records `verify_failed` `tier0_after_write` and alerts | `ApplyResponse.tier0_after_write`, `Tier0Member` comment | CC-WRITE-21 | T-0098 (step 9), T-0129 (ADR-0005 rule 7, DM-42), T-0109 (maps it) |
| `ENTRA_PASSWORD_CREDENTIAL` severity | §8.4 | EV3 block (unexpired), EV5 warn (expired) | `FindingKind` and `VerificationCheck` comments | CC-VER-13 | T-0097 |

### 8.8 Where §8 is implemented (T-0098)

`internal/connector/write` holds the `Plan`/`Apply` handler (`Handler`), the write gate and ratchet
(`GateBook`, `FileBaseline`), the AD and Entra providers over the T-0093 and T-0095 classifiers, the
empty operation table (`ops.go`) and the gRPC wrapper (`Register`). The in-process transport calls
`Handler` directly; the remote transport registers it on a gRPC server; both return the same
`*Refusal`. Steps 1 to 4 and 7 run for an unwired kind too, so `TIER0_REFUSED` wins over
`CAPABILITY_UNSUPPORTED` (the K0 cases). Steps 5, 6, 8 and 9 are generic over the table and are
exercised by an injected test table until the first kind ticket adds a row. Fitness
(`fitness_test.go`): no LDAP or Graph write call exists under `internal/connector` outside
`internal/connector/write/ops/`, which only the guard may import; the three limits (§8.2) are
constants nobody reads from a setting. Known follow-ups: the Entra `AnchorReader` (F4 for Entra
statements with evidence is refused until it exists), live nested-membership of designated Entra
groups, and feeding `GateBook.Complete` from the `VerifyConnection` handlers (T-0096, T-0097).

### 8.9 The dynamic-group property guard in `Plan` and `Apply` (TM-D25 rule 7, amended by T-0230)

Step 4 of §8.1 gains one check, **`CheckPropertyWrite`**, which runs on both planes and both
transports and is not skippable by the override (D11): the override admits an operator's `tier0`
decision, it never admits a change to who is in a Conditional Access exclusion. T-0098's guard
must have it before the first write kind exists. T-0225 built the Entra half over `user` and
`device` property keys; the amendments below widen its input and its scope.

**Input: a typed `PropertyWrite`, not a key list.** `{plane: ENTRA | AD, kind: USER | DEVICE | GROUP,
op, keys[]}`. `op` is one of `UPDATE`, `CREATE`, `INVITE`, `ASSIGN_LICENSE`, `SET_MANAGER`,
`CLEAR_MANAGER`, `MOVE_OR_RENAME` (AD `ModifyDN`), `GROUP_MEMBERSHIP`, `DELETE` (T-1621). Each write kind declares its
`PropertyWrite` in its registration (a kind with none fails the build-time check in CC-WRITE-22's
harness), so a new kind cannot forget it. `keys` are Graph PATCH keys on the Entra plane and LDAP
attribute names on the AD plane, never rule-side names. **Keys must be canonical (T-0240)**; any
other key refuses the whole write, before every other check and whether or not a closure exists:
AD: an ASCII letter, then letters, digits or `-` (so no options such as `;binary`, no numeric
OID form, [RFC 4512 §2.5](https://www.rfc-editor.org/rfc/rfc4512#section-2.5), no whitespace, no
empty key); Entra: an ASCII letter, then letters, digits or `_`, with at most one `.` sub-key of
the same form. Character loops, no regex. Matching to `ruleprops v1` is case-insensitive.

**As built (T-0239).** `write.WriteOp.PropertyWrite` is a mandatory function of the typed change;
`validateOps` (run by `write.New` and over the shipped table in the unit tests) fails a kind that
has none. `Handler.guard` calls it at the end of step 4 through `Provider.PropertyGuard`
(`*tier0.Set` implements it; a provider with no snapshot returns the refuse-everything guard).
A refusal is `TIER0_REFUSED` basis `Designated`, stage `CONNECTOR_SET` or `LIVE_REREAD` (read
failure included); the override is consulted at step 2 only. A declaration for the other plane is
`INVALID_ARGUMENT`.

**Scope: the snapshot's `dynamic` set is the union over every dynamic group in a designated
closure** (TM §6.4 TM-D25 7a), carried in `designated_tier0` as `DynamicClosure{group_id, kind,
rule_hash}` entries. The connector re-reads `membershipRule` and `membershipRuleProcessingState` of
each per `Plan` and `Apply` (live, step 7); a changed `rule_hash` re-lexes. A read failure is
`TIER0_REFUSED` `LIVE_REREAD` basis `Designated`, fail closed.

**Decision table** (the closed mapping is `ruleprops v1`, TM 7g):

| `op` | Refused when |
| --- | --- |
| `UPDATE` | any of `keys` maps (7g, by plane) to a property in the merged rule scope; or `RefuseAll` and `keys` is not empty |
| `CREATE`, `INVITE` | **any** closure dynamic group of the same kind exists (7d); a new object matches by absence |
| `ASSIGN_LICENSE` | the scope holds `assignedPlans`, `mail` or `proxyAddresses`, or `RefuseAll`. Group-targeted calls too (7e) |
| `SET_MANAGER`, `CLEAR_MANAGER` | the scope holds `user.manager` (`Direct Reports for`, 7c), or `RefuseAll` |
| `MOVE_OR_RENAME` (AD) | the scope holds `onPremisesDistinguishedName`, or `RefuseAll` |
| `DELETE` (AD, T-1621) | `kind` is GROUP and the scope holds `memberOf`, or `RefuseAll`. Any other kind: never refused as DELETE (a deleted object only leaves a rule's scope). `keys` is empty and ignored. A delete of an object with `directReports` is **also checked as `CLEAR_MANAGER`** by the connector (T-1632 security review), because removing a manager clears its reports' `manager` |
| `GROUP_MEMBERSHIP` | the scope holds `memberOf`, `assignedPlans`, `mail` or `proxyAddresses`, or `RefuseAll` **for any cause** (7b, 7e; group-based licensing, T-0240). Any target group, either plane |

`RefuseAll` is set by an untokenisable rule, a rule property absent from `ruleprops v1`, an empty
scope that is no recognised whole-rule form, or a `memberOf` rule. An unknown `op` or `kind` is
refused. The AD plane applies to every user, inetOrgPerson and computer in a synced scope,
correlated or not (TM 7f); the connector does not know the customer's Connect scope and assumes
the default flows. Refusal reason `designated_dynamic_rule` (stage `CONNECTOR_SET`, or
`LIVE_REREAD` for the re-read cases) and the refused `op` and key names go into the audit-ready
refusal record. Key values are never recorded.

**Lexer obligations (T-0225's `Lex`, extended by the T-0230 build ticket).** It must emit the
dependency `user.manager` for the form `Direct Reports for "{id}"` (T-0225 already does), the
`assignedPlans` dependency for `user.assignedPlans -any|-all (...)` including the inner
`assignedPlan.*` tokens, `device.` and `user.` prefixes separately, `extension_<appId>_<name>`
as a property, and must mark `RefuseAll` on anything else, as above. No regex, no evaluation.

**Conformance (T-0066 writes them, drawn from the TM T-0230 table):** CC-WRITE-23 nested
dynamic group at depth 1 and 3, with and without the closure; CC-WRITE-24 `Direct Reports for`;
CC-WRITE-25 create and invite, including the null-match rule; CC-WRITE-26 licence on user and on
group, **plus `GROUP_MEMBERSHIP` into a licensed group under an `assignedPlans`, `mail`, `proxyAddresses` or RefuseAll scope on both planes (T0-DYN-LIC-GROUPMEMBER), and `ASSIGN_LICENSE` under `mail`/`proxyAddresses`**; CC-WRITE-27 AD-plane writes (`title`, `userAccountControl`, `ModifyDN`, `manager`, **and `preferredLanguage`, `countryCode`, `operatingSystem`, `operatingSystemVersion`**) on an
uncorrelated synced user or device; CC-WRITE-28 container keys, unknown property and unlexable rule, **and non-canonical keys (options, OIDs, whitespace, empty; T0-DYN-KEY)**; CC-WRITE-29
live rule edit. The Samba lab covers LDAP semantics; Entra Connect flows are `[UNVERIFIED — lab]`.

### 8.10 The first write kinds (v1.4, T-1581; kinds 11 to 13 added in v1.6, T-1899)

This section is the concrete `WriteKind` list for the M2b write-parity slice (ADM-008, ADM-033,
ADM-038) and the amendment of §8.1's "envelope only" rule. The proto is the source
(`write.proto`); if the two disagree the proto wins and this section is the bug. **T-1581 wired
no kind; T-1583 wired the first four** (`USER_PASSWORD_RESET`, `USER_UNLOCK`, `ACCOUNT_ENABLE`,
`ACCOUNT_DISABLE`, see "Wired kinds" below), so `Describe` reports `PLAN` and `APPLY` `SUPPORTED`
while the operation table is non-empty. Every other kind stays unwired until a build ticket
registers it with its operation-table row (`internal/connector/write.operations`)
and its `kindTable` row together. Every kind goes through §8.1 steps 1 to 9 unchanged: the Tier-0
guard, the write gate and the property guard (§8.9) run before the kind's own code.

**Parameterise, don't clone.** Thirteen kinds (ten in v1.4, three in v1.6), not one per class and verb. The object kinds take a
`DirectoryObjectClass`; attribute changes are one typed `AttributeEdit`. A new class (for example
`inetOrgPerson` as its own class, or a `msDS-GroupManagedServiceAccount`) is a new enum value and a
row in the class matrix below, not a new kind.

#### 8.10.1 The list

| # | `WriteKind` / `WriteChange` arm | Digest key | Classes | LDAP operation shape | Touched set | Reversibility (Descriptor worst case; Plan class) | TM-D28 class | Conformance |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `OBJECT_CREATE` / `object_create` | `ad.object.create` | user, group, computer, contact, OU | `AddRequest` at parent DN + RDN; entry-exists is the conditional | the parent (`target`) | Reversible (inverse: `OBJECT_DELETE` of the created GUID) | `none` (USER through `guarded.NewUser`) | CC-WK-01..04 |
| 2 | `OBJECT_UPDATE` / `object_update` | `ad.object.update` | user, group, computer, contact, OU | one `ModifyRequest`, delete-old + add-new per edit | the target | Reversible; Lossy when an edited attribute's before-value is unreadable | derived from the attributes (`rename_logon`, `set_spn` and the others are denied or classed, §8.10.4) | CC-WK-05..08 |
| 3 | `OBJECT_DELETE` / `object_delete` | `ad.object.delete` | user, group, computer, contact, OU (leaf only) | `DelRequest`; read-compare immediately before | the target | **Irreversible**; Plan: Lossy when the AD Recycle Bin is enabled, else Irreversible | `none` | CC-WK-09..11 |
| 4 | `OBJECT_MOVE` / `object_move` | `ad.object.move` | user, group, computer, contact, OU | `ModifyDNRequest` (same RDN, `newSuperior`, `deleteoldrdn` true — Samba refuses false when the RDN is unchanged; the RDN is identical so nothing is removed) within one domain NC | the target, its old parent, the new parent | Reversible (inverse: move back) | `move` | CC-WK-12..13 |
| 5 | `OBJECT_RENAME` / `object_rename` | `ad.object.rename` | user, group, computer, contact, OU | `ModifyDNRequest` (new RDN, no `newSuperior`, `deleteoldrdn` true) | the target | Reversible | `move` | CC-WK-14..15 |
| 6 | `OBJECT_RESTORE` / `object_restore` | `ad.object.restore` | user, group, computer, contact, OU | one `ModifyRequest` on the deleted object with the show-deleted control: delete `isDeleted`, replace `distinguishedName` | the deleted target, the new parent | Reversible (inverse: `OBJECT_DELETE`); the restore itself is never Lossy | `move` | CC-WK-16..18 |
| 7 | `USER_PASSWORD_RESET` / `user_password_reset` | `ad.user.resetPassword` | user | one `ModifyRequest`: replace `unicodePwd` (+ `pwdLastSet` = 0), policy-hints control, LDAPS only | the target | **Irreversible** (Plan: Irreversible) | `reset_password` | CC-WK-19..23, 36..40 |
| 8 | `USER_UNLOCK` / `user_unlock` | `ad.user.unlock` | user | read-compare, then `ModifyRequest` replace `lockoutTime` = 0 | the target | **Irreversible** (no inverse: the DC owns the lockout state) | `unlock` | CC-WK-24..25 |
| 9 | `ACCOUNT_ENABLE` / `account_enable` | `ad.account.enable` | user, computer | one `ModifyRequest`: delete old `userAccountControl`, add old with `ACCOUNTDISABLE` cleared | the target | Reversible (inverse: `ACCOUNT_DISABLE`) | `enable` | CC-WK-26 |
| 10 | `ACCOUNT_DISABLE` / `account_disable` | `ad.account.disable` | user, computer | the same with `ACCOUNTDISABLE` set | the target | Reversible (inverse: `ACCOUNT_ENABLE`) | `none` (tightening) | CC-WK-27, 36..40 |
| 11 | `GROUP_MEMBER_ADD` / `group_member_add` | `ad.group.addMember` | target: group; member: user, computer, contact, group (nesting) | one `ModifyRequest` on the group: `add member` of the one live member DN. The DC refuses a value already present, so the add is its own compare-and-set | the group (`target`) and the member | Reversible (inverse: `GROUP_MEMBER_REMOVE`) | `none` (guarded by TM-D18 on the Action's permission, not by a TM-D28 attribute class) | CC-WK-45..52, 62 |
| 12 | `GROUP_MEMBER_REMOVE` / `group_member_remove` | `ad.group.removeMember` | the same | one `ModifyRequest` on the group: `delete member` of the one live member DN; the DC refuses an absent value | the group and the member | Reversible (inverse: `GROUP_MEMBER_ADD`) | `none` | CC-WK-53..56, 62 |
| 13 | `COMPUTER_ACCOUNT_RESET` / `computer_account_reset` | `ad.computer.resetAccount` | computer | one `ModifyRequest`: `replace unicodePwd` with a value generated inside the connector, LDAPS only | the target | **Irreversible** (Plan: Irreversible) | `reset_computer` (new, TM-D28) | CC-WK-57..61 |

Reversibility is ADR-0005 rule 1's: the Descriptor of an Action using a kind states the worst case
across everything the Action can plan; Plan states the class per step, and an Action whose
Descriptor says `Reversible` and whose Plan returns `Irreversible` fails its contract test.
A row's reversibility is the kind's worst case **for the Action that uses it alone**; an Action
that combines kinds (create then reset then enable) takes the worst of its steps, so an Action that creates a user
and then resets its password is `Irreversible` at the Action level while its create step is
`Reversible`. The Descriptor bits for a kind (`StepUp`, `SecretInput`) are in §8.10.5.

**Class matrix.** `ClassNotAllowed` (`INVALID_ARGUMENT`, rule id) is returned when the target's live
class, or `ObjectCreate.object_class`, is not one of the kind's classes. The class is always read
live from `objectClass`; it is never taken from the request for an existing target. `inetOrgPerson`
counts as user. Everything else (a `msDS-ManagedServiceAccount`, a `foreignSecurityPrincipal`, a
container) answers `ClassNotAllowed`: "not in this slice" is a refusal, not a best effort.

#### 8.10.2 `kindTable`: digest keys map one to one (acceptance 3)

`internal/directory/client.kindTable` (filled for the four account kinds from `internal/directory/accountkind.Specs()`, with a `kindClass` row each) is the only map
from a plan-digest kind to a `WriteKind`. The rules:

1. **Exactly the thirteen keys of §8.10.1**, each to its own `WriteKind`. The map is injective (no two
   keys share a value) and total on the kinds that are wired: the value set is a subset of the thirteen.
   `WRITE_KIND_UNSPECIFIED` is never a value (today's check in `derive`).
2. **A row is `struct{Kind; Class}`**, not a bare kind: the TM-D28 class column above is part of the
   row, as `fitness-backing` B7 and TM §6.9 rule 4 already require ("every `kindTable` row carries an
   explicit class or `none`; an unclassified kind is refused at init"). The `none` of the USER
   create row means `guarded.NewUser` only.
3. **A digest naming any other kind is refused.** `client.Write` continues to return
   `ErrUnknownKind` before any transport call for every key not in the table, including a key
   that is spelled like a listed one (`"AD.object.create"`, `"ad.object.createUser"`), and a key that
   is in §8.10.1 but whose row has not been registered yet. Adding a kind is therefore a deliberate,
   multi-file change: a new `WriteKind` value and `WriteChange` arm, a new §8.10.1 row, a new
   `kindTable` row, an operation-table row, and CC-WK cases. `TestWriteKindList` (proto) pins the
   enum and arm numbers; `TestKindTableClosed` (client, new) fails when the table holds a key
   outside the list, two keys with one value, or a row without a class; the connector's
   `validateOps` already fails an operation row without `PropertyWrite`.
4. **The digest key is a compile-time constant** (fitness-backing B2). The object class of an
   `ad.object.*` kind, where it is not read live from the target, is part of the digest because the
   `ObjectCreate` fields are in the `Attrs` the constructor emits.
5. **`WriteOp` gains no wire field.** The `WriteChange` is derived from `Attrs` by one constructor per
   kind (as `write.go` already requires), never filled in by the caller; the constructors for kinds
   1 to 13 live with the kind's build ticket.

#### 8.10.3 Per-kind rules

Common to all kinds. Every `Apply` repeats `Plan`'s reads; the compare-and-set below is built from the
live re-read of step 7, after `state_digest` and `usn_changed` are compared to the `precondition`
(`TARGET_CHANGED` otherwise). A `Modify` is one `ModifyRequest`, atomic per
[RFC 4511 §4.6](https://www.rfc-editor.org/rfc/rfc4511#section-4.6): the planned old value is deleted and the new value added in
one request, so a concurrent change fails it (`noSuchAttribute` or `attributeOrValueExists`, mapped
to `TARGET_CHANGED`). `ModifyDN` ([§4.9](https://www.rfc-editor.org/rfc/rfc4511#section-4.9)) and `Delete` have no value to compare: the connector reads and compares
`uSNChanged` and the parent GUID immediately before sending, on the pinned DC, which is ADR-0005
rule 4's second bullet and a declared residual (the window between that read and the write). DNs
are built only by the DN type from a live parent DN and a value (safe-primitives §4); no request
field is a DN.

**1 `OBJECT_CREATE`.**
- `AddRequest` with: `objectClass` from the class (`user`, `group`, `computer`, `contact`,
  `organizationalUnit`); the RDN attribute (`cn`, or `ou`); `sAMAccountName` from `initial` (required
  for user, group and computer; computers must end in `$`); `userAccountControl` derived from
  `account_enabled` (user 512 or 514, computer 4096 or 4098; no other bit is ever set, and the
  sign-in flags are `signin_flags`-guarded, §8.10.4); `groupType` derived from `group_scope` and
  `group_is_security` (never an edit); and the other `initial` edits (`EDIT_OP_SET` only).
- A USER created with `account_enabled` carries the password in `ApplyRequest.secret_input` and sets
  `unicodePwd` in the same `AddRequest`, over LDAPS only (§8.10.5). `has_secret_input` must equal
  the presence of `secret_input` (`INVALID_ARGUMENT` `SecretInputMismatch`). An enabled USER without a
  password is refused at Plan (`INVALID_ARGUMENT` `EnabledNeedsPassword`); AD would refuse it anyway.
- Plan finds the parent live, evaluates the parent as the touched object, checks that no object has
  the planned RDN under it (`entryAlreadyExists` is then only a race), and records
  `plan_observed_at`.
- `ALREADY_APPLIED` ([ADR-0005](../decisions/0005-operation-pipeline-and-audit-trail.md) rule 4, "repeat after success"): an object exists at parent + RDN, its class matches, every
  planned `initial` value matches, and its `whenCreated` is at or after `plan_observed_at`. Anything
  else found at that name is `INVALID_ARGUMENT` `NameInUse`, not adoption.
- Reversibility: Reversible; the inverse deletes the created GUID. §8.9 `CREATE` is declared (a
  new object "matches by absence" of a dynamic rule).

**2 `OBJECT_UPDATE`.**
- Per edit, one change inside the single `ModifyRequest`: `SET` is delete(live old values) +
  add(new values), `CLEAR` is delete(live old values), `ADD_VALUE` is add, `REMOVE_VALUE` is delete of
  exactly those values. No `replace` change is ever sent for an attribute that has a readable
  old value (a `replace` is not a compare-and-set). An attribute the identity cannot read gives
  `ATTRIBUTE_NOT_ALLOWED`; there is no blind write. `ADD_VALUE` and `REMOVE_VALUE` on a single-valued
  attribute are `INVALID_ARGUMENT` `NotMultiValued`.
- Limits (constants, not settings): 64 edits per change, 1000 values per edit, `text` 32 KiB, and
  the attribute's schema range. Over a limit: `LIMIT_EXCEEDED`.
- `ALREADY_APPLIED` when every edit's after-state is already in place.
- A `manager` edit declares §8.9 `SET_MANAGER` or `CLEAR_MANAGER`, other edits `UPDATE`, with the
  canonical keys of the edits. The `objectRef` target of a `manager` edit is not written (the back-link
  `directReports` is the DC's), so it is not touched; it is read for existence.
- Reversibility: Reversible (the before-state is in `PlanResponse.before`). Lossy when an edited
  attribute's before-value could not be read, which Plan reports before anything runs.

**3 `OBJECT_DELETE`.**
- `DelRequest` on the live DN. No `Tree Delete` control in this slice: a non-leaf object is
  `INVALID_ARGUMENT` `NotLeaf` (LDAP `notAllowedOnNonLeaf`, [RFC 4511 §4.8](https://www.rfc-editor.org/rfc/rfc4511#section-4.8)). A subtree delete is a later kind with its
  own touched-set rule (every descendant), not a flag here.
- The connector never alters the DACL to make a delete succeed. An object protected from accidental
  deletion (deny Delete for Everyone) fails with `INSUFFICIENT_RIGHTS`.
- `ALREADY_APPLIED` when the object by GUID is found as a deleted object (`isDeleted` TRUE, read with
  the show-deleted control `1.2.840.113556.1.4.417`, `LDAP_SERVER_SHOW_DELETED_OID`, [Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ldap/ldap-server-show-deleted-oid); the control has no value; confirmed by the Samba rootDSE and used on the wire in [T-1628 Samba log](../runbooks/samba-lab-runs/T-1628-samba-write-semantics-20261105.log.txt)). It returns deleted objects only: an object with `isRecycled` TRUE needs `LDAP_SERVER_SHOW_RECYCLED_OID` `1.2.840.113556.1.4.2064` ([cifs-protocol thread quoting MS-ADTS](https://lists.samba.org/archive/cifs-protocol/2011-February/001816.html)), so `ALREADY_APPLIED` and the lifetime test read with 2064 and decide on `isRecycled` (T-1628).
- Reversibility: the Descriptor says `Irreversible`. Plan reads whether the AD Recycle Bin is enabled
  for the forest (`msDS-EnabledFeature` on the `Recycle Bin Feature`, [AD Recycle Bin](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-))
  and returns `Lossy` when it is (the object can be restored with `OBJECT_RESTORE` until
  `msDS-deletedObjectLifetime` ends, the loss being the non-replicated attributes and the window itself),
  `Irreversible` when it is not (a tombstone keeps few attributes; reanimation is not offered). The
  preview, the gate and the API show the class before anything runs (ADR-0005 rule 1).
- §8.9: `DELETE` (T-1621; `UPDATE` with no keys was **not** confirmed, §8.10.9 R1). A group delete under a
  `memberOf` rule can make its members match a negated rule by absence.

**4 `OBJECT_MOVE`.**
- `ModifyDNRequest(entry = live DN of the target, newrdn = its current RDN, deleteoldrdn = false,
  newSuperior = live DN of new_parent)`. `new_parent.nc_guid` must equal `target.nc_guid`;
  otherwise `INVALID_ARGUMENT` `CrossDomainMoveUnsupported` (a cross-domain move is a `crossDomainMove`
  rootDSE operation, a later kind).
- Three touched objects: the target, its **old parent** (read live), and the new parent. Each
  other than the target needs its own `CorrelationStatement` (step 6, F1/F3). A move into or out
  of a Tier-0 container is therefore refused (C3, C6, C7), whatever the identity may do.
- `ALREADY_APPLIED` when the target's parent GUID already equals `new_parent`.
- §8.9 `MOVE_OR_RENAME`, declared for **both** `kind` USER and DEVICE (the class is only known live, and an OU move changes the DN
  of every computer below it; refused if either refuses; same for kinds 5 and 6 — `WriteOp.AlsoDevice`, T-1624 security review).
  TM-D28 class `move`. Moving changes inherited ACEs and GPO scope; Plan
  shows the new parent's DN and warns when the new parent's `gPLink` or inheritance blocking differs
  from the old (display only; the decision is the technician's).

**5 `OBJECT_RENAME`.**
- `ModifyDNRequest(entry, newrdn = <rdn attribute>=new_rdn_value built by the DN type,
  deleteoldrdn = true)`, no `newSuperior`. `sAMAccountName` and `userPrincipalName` are **not** changed
  (they are `OBJECT_UPDATE` edits with the `rename_logon` class). A name already taken under the parent is
  `INVALID_ARGUMENT` `NameInUse` (`entryAlreadyExists`). `ALREADY_APPLIED` when the RDN already
  equals the value. §8.9 `MOVE_OR_RENAME`, class `move`.

**6 `OBJECT_RESTORE`.**
- Target is the deleted object's GUID, read with the show-deleted control. One `ModifyRequest`
  carrying `1.2.840.113556.1.4.417` **as a critical control**: delete `isDeleted` (remove the attribute;
  never set it to FALSE), replace `distinguishedName` with the DN built from `new_parent`'s live DN and
  `rdn_value`. The two changes together are what identifies an undelete ([MS-ADTS 3.1.1.5.3.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/4302a2eb-55c8-426c-b310-6791c6ae8307));
  [Microsoft's restore procedure](https://learn.microsoft.com/en-us/windows/win32/ad/restoring-deleted-objects)
  requires one LDAP operation with that control. The new RDN is the caller's `rdn_value`, never the
  delete-mangled `name\0ADEL:<guid>` ([MS-ADTS 3.1.1.5.5](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6c21dd2f-40cd-4963-90a2-a7f657f319a4)).
  Rights: the *Reanimate Tombstones* control access right on the NC root, plus child-create on the new
  parent and write on the RDN ([Win32 doc](https://learn.microsoft.com/en-us/windows/win32/ad/restoring-deleted-objects));
  the Plan rights check (§8) must test them, and a missing right is `INSUFFICIENT_RIGHTS`. Parent must be
  live (a deleted parent fails: "parent is either uninstantiated or deleted", [Ask the Directory Services Team](https://learn.microsoft.com/en-us/archive/blogs/askds/the-ad-recycle-bin-understanding-implementing-best-practices-and-troubleshooting)).
  An absent AD Recycle Bin is `CAPABILITY_UNSUPPORTED`: this is **our decision, not an AD limit**. Without
  the feature AD still reanimates a tombstone ([MS-ADTS constraints](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/76df255d-dc67-4c1f-adc6-1e5b60021304)),
  but link values are gone and only a subset of attributes remains ([MS-ADTS 3.1.1.1.6](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/538ec135-1465-4266-bb0a-777924f02846)).
  The gate is the Recycle Bin flag, **never try-and-see**: Samba reanimates a tombstone with the feature off
  and would give a false pass (T-1628 log). An object with `isRecycled` TRUE (past
  `msDS-deletedObjectLifetime`) cannot be undeleted when the feature is on (same constraints page) and is
  `OBJECT_NOT_FOUND`.
- Step 7 for the **deleted** target is replaced by a fixed read set (a deleted object has no
  `tokenGroups`): `objectSid`, every `sIDHistory` value, `userAccountControl`, `primaryGroupID`, the
  retained `memberOf` (link values are kept by the Recycle Bin, [source](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-))
  and `lastKnownParent`. The connector classifies on those: C1 by RID, C2 by the retained memberships
  against the connector's set, C5, C18, and C3/C6 by the original parent chain when the parent still
  exists. An unreadable value is `tier0` as at step 7. The new parent is a touched object, live.
  Step 9 then runs the ordinary live classification on the restored object.
- **Step 7 read mechanics for the deleted target (T-1730, TM-D33; evidence [T-1633](../domain/deleted-object-read-access.md)).**
  On Windows a non-administrator reads a deleted object only with List Contents on `CN=Deleted Objects` (TM §6.3 R15 (b));
  without it the DC answers `noSuchObject`, the same answer as "never existed". In order:
  1. **Grant check, before the target read.** Resolve the container of the *target's* domain through the domain head's
     `wellKnownObjects` (`GUID_DELETED_OBJECTS_CONTAINER_W`, `18E2EA80684F11D2B9AA00C04F79F805`,
     [WKGUID binding](https://learn.microsoft.com/en-us/windows/win32/ad/binding-to-well-known-objects-using-wkguid)), read its
     owner and DACL (SD_FLAGS 0x5, show-deleted control, base scope, attribute list exactly `nTSecurityDescriptor`, no
     paged-results control; the one shared container-descriptor function VerifyConnection's R15 (b) row also calls, TM-F-RIGHTS
     (b2)) through the typed security-descriptor primitive and
     evaluate List Contents for the connection identity's token (`objectSid` plus `tokenGroups`). Not proven, or the descriptor
     unreadable: `INSUFFICIENT_RIGHTS` with the right named "List Contents on Deleted Objects of <domain>", never
     `OBJECT_NOT_FOUND`. Never decide it by trying the target read. **Measured (T-1734, Windows Server 2025):** Read Control plus the show-deleted control returns the
     container's descriptor to a non-administrator, by WKGUID or DN; `RC` alone suffices for the read, `LC` alone does not return it, and
     the entry comes back **without** `nTSecurityDescriptor` and without an error when the identity lacks `RC` or when SD_FLAGS carries the
     SACL bit (0x8, 0xF). Request exactly 0x5; an entry with no descriptor is `INSUFFICIENT_RIGHTS`.
  2. **The target read** (the only caller of the deleted-target function, TM-F-RIGHTS (b1)). One base-scope search on
     `<GUID=…>` with the show-deleted control (`1.2.840.113556.1.4.417`,
     critical), **`LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID` (`1.2.840.113556.1.4.2065`)**, SD_FLAGS 0x7 (owner, group, DACL; never
     the SACL) and the extended-DN control, for the fixed R2 attribute list only. Without 2065 a deleted object's `memberOf` is
     **empty**, for any caller including a Domain Admin (measured, T-1633), and C2 would pass by absence. `noSuchObject` after
     the grant is proven: `OBJECT_NOT_FOUND`. `isRecycled` TRUE: `OBJECT_NOT_FOUND`. `isDeleted` absent: the live path
     (`ALREADY_APPLIED` rule below).
  3. **An absent attribute is unreadable, not unset, unless proven.** A deny in the retained descriptor returns the entry with
     **zero attributes**, not an error (measured, T-1633 v4), so absence alone never means "not set".
     *Must-be-present set:* `objectGUID`, `isDeleted`, `lastKnownParent`, `msDS-LastKnownRDN`, `nTSecurityDescriptor`; plus
     `objectSid` for user, computer and group; plus `userAccountControl` and `primaryGroupID` for user and computer. Any one
     absent makes the target `tier0`, basis `UNKNOWN`. (Measured on Windows Server 2025 for user, computer, group, contact and OU, T-1734: every class returned
     its set; contact and OU have no `objectSid` or UAC, as listed. CC-WK-35 W keeps it as a regression case.)
     *Optional set (T-1734: `msDS-AllowedToActOnBehalfOfOtherIdentity` and the computer's `isCriticalSystemObject` FALSE retained and readable; `sIDHistory` and `msDS-SecondaryKrbTgtNumber` retention `[UNVERIFIED — LAB: Windows]`, LDAP refuses to write either, so the lab cannot make the object):* `sIDHistory`, `memberOf`, `adminCount`, `msDS-AllowedToDelegateTo`,
     `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-SecondaryKrbTgtNumber`, `isCriticalSystemObject`, `sAMAccountName` (T-1757: retained across a native CN rename, so C14 `AZUREADSSOACC$` and C4 `krbtgt`/`krbtgt_*` match on it as well as on `msDS-LastKnownRDN`; absent and unproven is `tier0` `UNKNOWN`). An absent optional
     attribute is **unreadable, `tier0` basis `UNKNOWN`**, unless the retained `nTSecurityDescriptor` from the same response,
     evaluated with the classifier's effective-rights helper (the one C17 uses) for the connection identity's token, grants
     Read Property on that attribute (its `schemaIDGUID`, its property set's `rightsGuid`, or all properties; GUIDs from the
     forest's schema at run time) with no deny ACE that applies, no ACE the primitive flags `Unknown` and no callback ACE, and
     the attribute is not confidential (`searchFlags` 0x80) without Control Access. Only then is it "not set".
  4. **C2 from both sides.** The retained groups are the `memberOf` values (read with 2065) and the `primaryGroupID` group.
     Each is judged against the connector's set and by its own live `tokenGroups`, as at step 7 for a live group. Then a
     cross-check that needs no container grant: `member` of every group the connector's set holds as `tier0` by C1, C13 or
     designation, read with 2065 and ranged retrieval; a value whose extended-DN GUID equals the target's makes it `tier0`,
     basis C2, whatever `memberOf` said. A failed or partial read is `tier0`. The rule "drop `member` values under
     `CN=Deleted Objects`" (Samba ghost members, above) applies to ordinary member reads, **not** to this cross-check, where the
     deleted value is the point. Plan's list of re-granted memberships is the union of both sides.
  4a. **C2 from the SID side: live references to the target's SID (T-1751, TM-D33 rule 8).** An ACE stays on its object by
     SID after the trustee is deleted, and a restore re-arms it, so the group-link checks above cannot see a deleted account
     that is a *direct* trustee. Before any `member` or `memberOf` result is used, the target is checked against one
     **reference set** computed in the same step-7 snapshot, on the pinned DC, from facts read live (not from the connector's
     set or the request, CC-WRITE-15 rule): the SIDs of
     (i) **C17**: on each C17 object (§8.1; the domain head of every domain, Configuration head, Schema head, AdminSDHolder)
     the trustee of every allow ACE that the C17 rule counts (`WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL`, `GENERIC_WRITE`,
     all-properties or `gPLink` `WriteProperty`, all extended rights) **and, for this check only, every allow ACE for
     DS-Replication-Get-Changes, -Get-Changes-All or -Get-Changes-In-Filtered-Set taken singly** (the live C11 test needs the
     pair; a restore that re-arms one half is refused, because the other half may be one ACE away), plus the owner SID unless it is a C1
     principal; (ii) **C19**: the same for each C19 object (§8.1; this covers the DACLs of the C1 and C13 groups, `krbtgt`,
     DC computer objects, the Domain Controllers OU and each GPO C9 marks) with the TM-D27 rule 2 takeover rights per class
     and the owner; (iii) **C12**: every trustee SID of every allow ACE in the retained
     `msDS-AllowedToActOnBehalfOfOtherIdentity` descriptor of each DC in the set's DC list, and **C13**: the C13 pinned group
     GUIDs' own SIDs (so a deleted C13 group itself is caught by SID, not only by `memberOf`).
     The target's `objectSid` and **each** `sIDHistory` value (read in 7.2; an unreadable one is `tier0`, basis `UNKNOWN`) are
     compared to the set by binary SID equality. **Resolution is irrelevant:** a trustee SID that resolves to no live object
     (the usual case of a deleted account), to a tombstone, or to an object of another domain is compared exactly like any
     other; the unresolved-SID rule of the live classifier (`UNKNOWN`) is unchanged and is not a substitute for this match. A
     hit is `tier0` and `TIER0_REFUSED`, with the basis of the list that hit (**C17**, **C19**, **C12**; **C13** for the pinned
     group SID), every hit listed, plus the evidence (the object, the ACE's access mask and object type, or the owner role;
     never an SDDL string). Deny ACEs do not clear a hit (the target's token is gone and the allow is what a restore
     re-arms); a callback ACE counts as unconditional. **Fail closed:** any C17 or C19 object, any DC in the DC list, or any
     descriptor that cannot be read through the typed primitive, an ACE it flags `Unknown`, an empty or unobtainable DC list,
     or a snapshot that cannot say, makes the target `tier0`, basis `UNKNOWN`. This runs in `Plan` and again in `Apply`
     step 7, whatever the target's class (user, computer, group, contact) and whatever `memberOf` said; it needs no
     container grant beyond the target read. Plan shows the matched reference (object and right) to the technician. Samba
     can prove the match logic (unit and S fixtures with a deleted trustee SID); the retained-descriptor and
     deleted-object visibility half is W (CC-WK-41 to CC-WK-44).
  5. **Samba proves none of this.** Its deleted-object visibility differs and it keeps ghost members; steps 1 to 4 are
     tested on Windows (CC-WK-32 to CC-WK-35, W). A Samba pass of CC-WK-17's C2 refusal is not evidence for Windows.
- Step 7 read set amended by T-1621 (§8.10.9 R2). §8.9 `CREATE` (a restored object matches a dynamic rule by absence). `ALREADY_APPLIED` when the
  object by GUID is live (`isDeleted` absent) at the planned parent and RDN. Class `move`.
- Reversibility: Reversible (inverse: `OBJECT_DELETE`). **Link retention and attribute loss (T-1628).**
  With the Recycle Bin on, a deleted object "maintain[s] virtually all of their state" and link values to
  and from it are kept, so the restore re-grants every retained membership
  ([MS-ADTS 3.1.1.9.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e9482178-ee53-4b6c-841d-5259d6261985)).
  A forward link to a deleted object is kept but **invisible** to LDAP unless the request carries
  `LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID` (`1.2.840.113556.1.4.2065`, a search control with no value,
  [MS-ADTS 3.1.1.3.4.1.25](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/059e33fc-c7af-451e-92a9-fcb33d828f0f);
  semantics in [3.1.1.1.6](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/538ec135-1465-4266-bb0a-777924f02846)); after a restore they become visible
  again. **Samba divergence (measured):** with the Recycle Bin on, a plain `member` read of a group still
  returned the deleted user's delete-mangled DN; a member read that passes on Samba can therefore show
  ghost members on Samba only, and the connector must drop `member` values under `CN=Deleted Objects`. Recycled objects and tombstones lose their forward-link references. The exact set of attributes
  *not* kept by a deleted object is `[UNVERIFIED Windows]` (the spec says "virtually all"; CC-WK-16 W
  diffs the attribute set). Whether a restored user keeps `userAccountControl` (the Win32 text says a
  tombstone reanimation disables users, which predates the Recycle Bin) is `[UNVERIFIED Windows]`; step 9
  reads the live object, so the class is right either way.
  **Samba 4.22.11 (measured, [T-1628 log](../runbooks/samba-lab-runs/T-1628-samba-write-semantics-20261105.log.txt)):**
  Recycle Bin off: the delete leaves a tombstone with `isRecycled` TRUE, `member` and `memberOf` links gone,
  and the undelete modify above succeeds, memberships not restored. Recycle Bin on (enabled in-process, see
  §8.10.7): the deleted object keeps `memberOf` and `description`, but **the undelete modify fails**
  (`noSuchAttribute`, "attribute 'isRecycled': no such attribute for delete"), with or without 417, 2064,
  permissive-modify or an explicit `delete: isRecycled`. A Samba pass or fail therefore proves nothing
  about the Windows restore path.

**7 `USER_PASSWORD_RESET`.** See §8.10.5 for the secret. LDAP shape: one `ModifyRequest` with
`replace unicodePwd` (the quoted password as UTF-16LE, the administrative "set" form that needs the
Reset-Password control access right, [unicodePwd](https://learn.microsoft.com/en-us/windows/win32/adschema/a-unicodepwd)), plus `replace pwdLastSet 0` when
`must_change_at_next_logon`; the connector never writes `pwdLastSet = -1` (TM-D28; it keeps a
password the actor knows usable). The request carries `LDAP_SERVER_POLICY_HINTS_OID`
(`1.2.840.113556.1.4.2239`, flag `0x1`) so password history and minimum age apply (TM §6.3 R5,
confirmed on Windows Server 2025, [T-0076 lab log](../runbooks/windows-lab-runs/T-0076-ad-lab-confirmation-20261028.md)). It is refused over any
channel that is not TLS (`TRANSPORT_SECURITY`).
- **No compare-and-set exists for `unicodePwd`** (write-only). The precondition is the `state_digest`
  of `{uSNChanged, pwdLastSet, userAccountControl, lockoutTime, objectSid}`, read and compared on the
  pinned DC immediately before the write: ADR-0005 rule 4's second bullet, declared.
- **No `ALREADY_APPLIED`.** A retried `Apply` after a lost reply finds `uSNChanged` moved and answers
  `TARGET_CHANGED`; the pipeline records `stale_state` and the step's Verify reads `pwdLastSet` to tell
  the technician whether the reset landed. A secret is never regenerated or re-sent for a retry
  (ADR-0005 rule 9): a new password is a new operation.
- Allowed class: user only. A computer's machine password and a `krbtgt` are not in the slice (`krbtgt`
  is C1 and `tier0`, so refused first). A password-policy rejection (`constraintViolation`,
  `unwillingToPerform`) is `INVALID_ARGUMENT` `PasswordPolicy` with fixed text.
- §8.9 `UPDATE`, keys `unicodePwd`, `pwdLastSet`. TM-D28 class `reset_password`, permission
  `objects.user.reset_password`, also C16: a user with any DM-20 correlation to an Entra `tier0` principal is
  refused from the statement (TM-R14 residual stays).
- **Own identity (TM-D34, T-1643).** A reset of the connector's bound principal, of the bound gMSA or its retrieval-list computer accounts, or of a registered activeDIQ service identity is `TIER0_REFUSED` basis C20 (§8.1), before any directory call and before `ClassNotAllowed`. Without it an operator with `reset_password` could set a known password on the account the connector binds as and gain TM-A1 outside our RBAC and audit. Detail: [connector-own-identity-tm-d34.md](connector-own-identity-tm-d34.md).

**8 `USER_UNLOCK`.** Plan reads `lockoutTime`; `ALREADY_APPLIED` at Apply when it is absent or 0.
Otherwise the connector compares `uSNChanged` and `lockoutTime` on the pinned DC and sends
`replace lockoutTime 0`, the documented way to unlock ([KB 305144](https://support.microsoft.com/kb/305144), TM-D28). Whether the DC also accepts
the delete-old + add-0 compare-and-set form: **Samba 4.22.11 accepts it** (measured: `delete lockoutTime
<value read>` + `add lockoutTime 0` unlocks, and a stale old value fails `noSuchAttribute`, i.e. it is a real
compare-and-set; both unlock forms also reset `badPwdCount` to 0 and `msDS-User-Account-Control-Computed`
from 16 to 0, [T-1628 log](../runbooks/samba-lab-runs/T-1628-samba-write-semantics-20261105.log.txt)).
On Windows AD DS it stays `[UNVERIFIED Windows]`: MS-ADTS states the "replace with 0 only" rule for AD LDS
only ([constraints](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/76df255d-dc67-4c1f-adc6-1e5b60021304))
and says for AD DS that `lockoutTime` 0 forces `badPwdCount` 0 ([MS-SAMR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/85edb873-7549-401f-9108-01c128b875cb)),
and nothing in it settles the delete-old form on a Windows DC. CC-WK-24 W decides; the conservative form
above is the contract until it passes. **Samba divergence:** it also accepts a non-zero write
(`replace lockoutTime 133000000000000000` returned success and set the computed lock bit), whereas Windows
is reported to reject one `[UNVERIFIED Windows, community report]`; a "non-zero write is refused" test
would false-fail on Samba, and the connector never sends one. The UAC `LOCKOUT` bit is
computed and read-only on AD; the connector never writes it. Class `unlock`.
- Reversibility `Irreversible` because no inverse exists: lockout is set by the DC on bad passwords and a
  write of a non-zero `lockoutTime` is not an offered inverse. The consequence is mild (an unlock
  needs no undo), so the preview shows the class with the reason "the directory controls this
  state", not a destructive-action warning. Wording confirmed by security-architect with a required
  second line (§8.10.9 R3); `[product-manager to confirm the final copy]`.

**9 and 10 `ACCOUNT_ENABLE`, `ACCOUNT_DISABLE`.** One `ModifyRequest`: delete the live
`userAccountControl`, add the same value with `ACCOUNTDISABLE` (`0x0002`) cleared or set, computed by
the UAC codec (safe-primitives P3), so no other bit changes and a concurrent change to any bit fails the
compare. Allowed classes: user and computer. A group, contact or OU is `ClassNotAllowed` (they have no
`userAccountControl`). `ALREADY_APPLIED` when the bit is already in the requested state. Enable is class
`enable` (it re-opens an account); disable is a tightening and has no class. Both are Reversible, the
inverse being the other. UAC semantics: [KB 305144](https://support.microsoft.com/kb/305144).
**C20 applies to both (TM-D34).** Disable of the connector's own identity or its host computer account is a total outage, and enable re-opens a service account the customer disabled on purpose; both answer `TIER0_REFUSED` basis C20 before any directory call, whether or not the identity is Tier-0 by another basis. "Disable is a tightening" does not exempt it: the tightening exemption covers the *attribute class*, not the *object*.

**11 and 12 `GROUP_MEMBER_ADD`, `GROUP_MEMBER_REMOVE` (v1.6, T-1899).** One shape, two verbs, parameterised
by the member's class (parameterise, don't clone): there is no `NEST` kind and no per-class kind.

- **Typed GUID references only.** `ApplyRequest.target` is the **group** and `GroupMemberAdd.member` /
  `GroupMemberRemove.member` is the member's `objectGUID`. No field is a DN; the connector reads the
  member live by GUID and builds the member DN with the DN type (safe-primitives §4). The member must
  be in the group's domain NC; otherwise `INVALID_ARGUMENT` `CrossDomainMemberUnsupported` (a member in
  another domain is a `foreignSecurityPrincipal` value and a later kind, like `CrossDomainMoveUnsupported`).
- **The group is the authorisation target.** The server-side Action sets its authz `Target` to the
  group, never to the member, because TM-D18 and `rbac.GroupReach` ask which groups gain a member when
  *the target group* does (`ReachedFrom(target = group)`: the group and every group it is transitively
  in). For kind 11 the Action declares `objects.group.add_member` when `member_class` is USER, COMPUTER
  or CONTACT and `objects.group.nest` when it is GROUP; both are in `rbac.GroupMembershipPermissions`, so
  the guard runs and fails closed without a `GroupReach`. The Action cannot choose: the connector reads
  the member's class live and `member_class != live class` is `INVALID_ARGUMENT` `MemberClassMismatch`,
  so an Action holding `add_member` cannot nest a group. Kind 12 declares `objects.group.remove_member`,
  an ordinary object permission scoped to the group; it is not in `GroupMembershipPermissions` because
  removal cannot grow anyone's reach. **Residual for security-architect (R-GM-1):** removal widens access
  where the group is used in a *deny* ACE, a deny GPO filter or a "deny logon" right; the connector cannot
  see where a group is referenced. **Ruled (T-1918, TM-D36, [threat model §6.9a](threat-model.md)):** class `none`, no new permission; removal from a built-in restrictive group (Protected Users, Denied RODC Password Replication, by RID) or a tenant-designated one needs conditional step-up decided on the server; the preview carries the fixed deny-rule warning; the audit event carries `restrictive`.
- **Class matrix.** Target: `group` only (any other live class, `ClassNotAllowed`). Member: `user`
  (including `inetOrgPerson`), `computer`, `contact`, `group`. A `foreignSecurityPrincipal`, a
  `msDS-ManagedServiceAccount` and a container are `ClassNotAllowed`. A group of any `groupType`
  (security or distribution, any scope) is a valid target; the DC's scope rules (a global group may
  hold only global groups of its domain; a domain-local group is not a member of a global one) are
  enforced by the DC and surface as `INVALID_ARGUMENT` `GroupScopeRule` with fixed text
  (`unwillingToPerform`, `[UNVERIFIED Windows]` for the exact result code; Samba accepts the add (measured, T-1919), so only CC-WK-51 on Windows proves the DC refusal).
- **Tier-0, the group basis (§8.1 step 6, TM-D2).** Two touched objects, each needing its own
  `CorrelationStatement`: the **group** and the **member**. Either `tier0` is `TIER0_REFUSED` before any
  directory call, add or remove alike. The group is `tier0` by C1 or C13 identity (Domain Admins,
  Enterprise Admins, Schema Admins, Account Operators, Backup Operators and the rest of the closed set),
  by designation, by C19 (a group on which a non-Tier-0 trustee holds a takeover right or Self-Membership),
  and **by C2 through nesting**: a group that is itself transitively a member of a C1 group has the C1
  SID in its `tokenGroups` (the primary-group edge included), so adding a user to `GG-Helpdesk-Tier2`
  nested in Domain Admins is refused on the group's own read. This needs no walk by the connector:
  it is the same C2 read §8.10.9 R2 uses, and a failed or partial `tokenGroups` read is `tier0` basis
  `UNKNOWN`. The member is `tier0` when the connector's classification says so (C1 account,
  a C2 member, a DC computer, the connector's own identity under C20). **C20 (TM-D34)** also refuses a
  group that holds the bound gMSA's retrieval list (`msDS-GroupMSAMembership` is an attribute of the gMSA,
  so the group is refused by designation if the customer designates it, and any membership change of
  the gMSA's *computer accounts* by kind 11 or 12 is refused as C20 on the member).
- **§8.9 declaration.** `GROUP_MEMBERSHIP`, `kind` GROUP, no `keys` (the op is the declaration; keys are
  ignored), declared once per kind. A group in a designated dynamic closure with a `memberOf`,
  `assignedPlans`, `mail` or `proxyAddresses` scope (or `RefuseAll`) refuses the write on either plane
  for any target group (the row `GROUP_MEMBERSHIP` of §8.9's table). Reason `designated_dynamic_rule`.
- **Reads (both Plan and Apply step 7).** The group: `objectSid`, `groupType`, `objectClass`, `tokenGroups`
  (Tier-0 and cycle test) and `adminCount`. The member: `objectSid`, `objectClass`, `primaryGroupID`
  (user, computer) and `memberOf` (without `member;range`, so no group is ever read in full: a group with
  50,000 members is added to as cheaply as an empty one). The group's `member` list is never read by the
  kinds; membership is decided from the member's side.
- **`ALREADY_APPLIED`.** Kind 11: `memberOf` of the member holds the group **or the member's
  `primaryGroupID` equals the group's RID**. The second half matters: a primary group is not stored in
  `member` at all, so Domain Users (513) and Domain Computers (515) are "already a member" and the add
  writes nothing. Kind 12: the member's `memberOf` lacks the group and its `primaryGroupID` is not
  the group's RID. `ALREADY_APPLIED` is reported as `no_op` in Plan and with `read_back` in Apply.
- **Refusals.**

| Rule id (`INVALID_ARGUMENT`) | When | Why |
| --- | --- | --- |
| `SelfMembership` | the member is the group (kind 11) | product-side refusal, before the DC is asked; Samba accepts a group as its own member (measured, T-1919) and the docs do not show AD refusing it, so whether Windows refuses is `[UNVERIFIED Windows]` |
| `NestingCycle` | kind 11 with `member_class` GROUP and the member's SID is in the group's `tokenGroups` (the group already sits below the member) | closes a loop that would make every member of either a member of both, and make the C2 read of §8.1 step 7 ambiguous for a Tier-0 group. **Samba accepts a loop and a group as its own member (measured, T-1919, [findings](../domain/group-membership-and-computer-reset-findings.md))**, so this and `SelfMembership` are product-side refusals that Samba tests prove; whether Windows accepts a loop is `[UNVERIFIED Windows]`. Refusing is our decision, not an AD limit |
| `PrimaryGroupMember` | kind 12 and the member's `primaryGroupID` equals the group's RID | the membership is not in `member`; there is nothing to delete. Changing a primary group is `primaryGroupID`, which TM-D28 `denied` forbids in this slice (§8.10.4); the preview says "this is the account's primary group" |
| `MemberClassMismatch` | `member_class` differs from the live class | binds the permission to the class, above |
| `CrossDomainMemberUnsupported` | the member is not in the group's domain NC | later kind |
| `GroupScopeRule` | the DC refuses the scope combination (`unwillingToPerform` expected; the Win32 detail is 8514-8520 `ERROR_DS_GLOBAL_CANT_HAVE_LOCAL_MEMBER` and kin, [WinError](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--8200-8999-); the LDAP result code is `[UNVERIFIED Windows]`). **Samba never refuses (measured): a Samba pass cannot prove this rule** | fixed text, no DN |
| `ClassNotAllowed` | target not a group; member class outside the matrix | |

  `OBJECT_NOT_FOUND` for a member or group GUID that is not live. A member that is a ghost (a deleted
  object still listed in `member`, which Samba keeps, §8.10.3 kind 6) is not removed by kind 12: its GUID
  is not live, so the call is `OBJECT_NOT_FOUND` and a "clean dead members" kind is a later spec.
- **Compare-and-set and the precondition.** The value-level `add` and `delete` of one `member` value in one
  `ModifyRequest` is the compare-and-set: the DC fails an `add` of a present value
  (`attributeOrValueExists`) and a `delete` of an absent one (`noSuchAttribute` per the spec reading; **Samba returns `unwillingToPerform` 53, measured T-1919**, so accept either and resolve by the member-side read), mapped to
  `ALREADY_APPLIED` when the member's side confirms the target state on the pinned DC and to
  `TARGET_CHANGED` otherwise. **`state_digest` does not cover the group's `uSNChanged` or its `member`
  list**: every other membership change on a busy group moves them, and a two-technician race on
  different members must not fail. It covers `{group objectSid, groupType, group tokenGroups ∩ tier0 facts,
  member objectSid, member class, member parent GUID, member tier0 facts}`; `usn_changed` is unset for
  these kinds. The window between the Tier-0 re-read and the write is ADR-0005 rule 4's declared residual
  and `Apply` step 9 re-reads the group's tier-0 status after the write (TM-D23 rule 11) and lists it in
  `tier0_after_write`.
- **Rights.** The Plan rights check (§8) tests Write-property `member` on the group (`schemaIDGUID` of
  `member`, not the Self-Membership validated write, which allows only the caller's own SID and is never
  used). A missing right is `INSUFFICIENT_RIGHTS`. The connector never edits the group's DACL.
- **Reversibility: Reversible** (the inverse is the other kind). The preview states that an issued
  Kerberos ticket and a logged-on user's token carry the old membership until the next sign-in or
  ticket renewal (display only; the directory change is immediate).
- **`member` stays on the `OBJECT_UPDATE` deny-list** (§8.10.4): a membership change is a kind 11 or
  12, never an `AttributeEdit`. `memberOf` is a back-link and is not writable.
- **Entra** is `CAPABILITY_UNSUPPORTED`; Graph group membership is a separate kind in the Entra slice.

**13 `COMPUTER_ACCOUNT_RESET` (v1.6, T-1899).** Resets the password of a computer's account in the directory.
The classic symptom, "The trust relationship between this workstation and the primary domain failed", is a
machine password that the domain no longer accepts (the secure channel, [Detailed Concepts: Secure Channel
Explained](https://learn.microsoft.com/en-us/archive/technet-wiki/24644.detailed-concepts-secure-channel-explained)).
There is **one directory operation**; "password" and "trust relationship" are two views of it, not two
kinds or a mode. Machine-side repair is outside the connector: the account is made valid for a rejoin
(the object, its SID, group memberships and OU stay), but the machine must `Reset-ComputerMachinePassword`,
`Test-ComputerSecureChannel -Repair` or rejoin with credentials that have Reset Password on the object
(Microsoft documents `-Credential` only as "a user account that has permission", [Reset-ComputerMachinePassword](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/reset-computermachinepassword); the exact ACE stays `[UNVERIFIED Windows]`, T-1919). Running that on the machine is a later kind on the agent tier [M3], not an LDAP write.
- **No known value.** ADUC's *Reset Account* sets the password to the computer name
  ([Active Directory Cookbook, "Resetting a Computer"](https://www.oreilly.com/library/view/active-directory-cookbook/0596004648/ch08s08.html);
  the exact format is `[UNVERIFIED]`). A password derived from the account name is a credential anyone can
  compute, and until the machine rotates it the account is open to takeover. **Rejected.** The connector
  generates the new value from `crypto/rand` (at least 120 characters, the full printable set, no
  derivation from any attribute), encodes it as `unicodePwd` (quoted UTF-16LE) and sends it with a
  `replace unicodePwd` over LDAPS (`TRANSPORT_SECURITY` otherwise, before the value is generated). It is
  never returned, logged, persisted or available to anyone; nobody knows it, which is why the machine must
  repair or rejoin. `has_secret_input` must be false and `secret_input` absent (`SecretInputMismatch`), so
  kind 13 is not a `SecretValue` user and fitness P9 is unchanged. Zeroing follows §8.10.5.
- **Class matrix.** `computer` only (the class read live). `msDS-GroupManagedServiceAccount`,
  `msDS-ManagedServiceAccount`, user and contact are `ClassNotAllowed` (kind 7 refuses a computer in
  turn, so each secret kind has one class). A domain controller, an RODC, a C12 computer and a computer
  in a `tier0` OU are refused first (`TIER0_REFUSED`, C4, C12, C3, C6). **C20 (TM-D34)** refuses the
  connector's host computer account and the bound gMSA's retrieval-list computers before `ClassNotAllowed`.
  A failover-cluster name object (CNO) or virtual computer object (VCO) is `INVALID_ARGUMENT`
  `ClusterObject`: resetting it takes the cluster offline. Detection is the cluster SPN class
  `MSClusterVirtualServer` (Microsoft's own marker for CNO and VCO, [source](https://thewindowsupdate.com/2019/10/07/identifying-stale-cluster-computer-objects/)), `MSServerClusterMgmtAPI` or `MSServerCluster` on the object; which class sits on CNO vs VCO is `[UNVERIFIED Windows]`. A **prestaged, disabled** cluster account has no SPN yet and is not detected (the Plan says so). The filter is testable on Samba with hand-made SPNs; CC-WK-59 is W only for a real cluster ([findings](../domain/group-membership-and-computer-reset-findings.md)).
- **Plan** reads and shows `pwdLastSet`, `lastLogonTimestamp`, `userAccountControl` and the computer's
  `operatingSystem`; a computer seen in the last 14 days is shown with a warning that its sign-ins and
  services will fail until it repairs (display only; the decision is the technician's). A disabled
  computer is allowed.
- **Precondition.** No compare-and-set exists for `unicodePwd`. `state_digest` covers `{uSNChanged, pwdLastSet,
  userAccountControl, objectSid}`, read and compared on the pinned DC immediately before the write
  (ADR-0005 rule 4's declared second bullet, as kind 7). There is **no `ALREADY_APPLIED`**: a retry after a
  lost reply finds `uSNChanged` moved, answers `TARGET_CHANGED`, and the step's Verify reads `pwdLastSet` to say
  whether the reset landed. A second reset is a new operation.
- **§8.9** `UPDATE`, keys `unicodePwd`. **TM-D28 class `reset_computer`**, permission
  `objects.computer.reset_account`, added to the `guarded-v1` block as `unicodePwd[computer]` (the table key
  becomes the attribute and the target's object class; `unicodePwd[user]` stays `reset_password`, so kind 7
  cannot be aimed at a computer by renaming its class). Only `guarded.ComputerReset()` may build the
  attribute. The permission has no default grant and needs step-up.
- **Reversibility: Irreversible.** The previous password is write-only and not stored by us; an undo is a
  rejoin. Descriptor `StepUp = true`, `SecretInput = false`. Threat model §7.4 gains the row (below).
- **Entra** is `CAPABILITY_UNSUPPORTED`. Samba: supported.


#### 8.10.4 The attribute deny-list for `OBJECT_UPDATE` and `OBJECT_CREATE.initial`

An attribute that has its own kind, its own guard or a security meaning the kinds above do not carry is
`ATTRIBUTE_NOT_ALLOWED`, checked first. Nothing is decided by what the server's form allowed.

**How the check matches: as built and the delta (v1.5, §5.9 T2).**

*As built (T-1623, `internal/connector/write/denylist.go`, done, not yet on `main`).* `deniedAttrs`
is a set of lower-case ldapDisplayNames. `prepareEdits` (`kinds_object.go`) runs it for kinds 1 and
2 before any directory call, in this order:

1. It refuses an attribute description that carries any option (`attrBase`).
2. It refuses the name as given (`isDenied`).
3. It resolves the name with `ad.Session.EditableAttr`. That calls `ldapfilter.ParseAttrName`, which
   takes a `descr` case-insensitively or maps a numericoid through the schema's OID alias to its
   ldapDisplayName. It also refuses an unknown, secret or constructed attribute.
4. It refuses the resolved name (`isDenied`).

The list has the v1.4 names below plus static DC-maintained names (`whenCreated`, `uSNChanged`,
`adminCount`, `schemaIDGUID`, `tokenGroups` and others). A system-only attribute that is not on it is
left to the DC to refuse.

*Delta, each with its ticket:*
- **The `userParameters` row and an OID key** (**T-1738**, P1, lands right after T-1623 merges).
  As built, the check compares names only. A schema snapshot that gives OID 1.2.840.113556.1.4.138
  another ldapDisplayName would pass. The list gains an attributeID column, and step 4 refuses when
  the resolved attribute's OID **or** its lower-cased name is listed.
- **`write.CheckAttribute(desc, schema) (AllowedAttr, error)` and the token** (**T-1740, done**; the
  as-built list below is the pre-T-1740 shape, now behind `CheckAttribute` in `write/attr.go`;
  `isDenied` is unexported and called only from it; `prepareEdits` calls it; `edit` carries an
  `AllowedAttr`; the fixed system names the product writes itself stay literals inside `write/ops`,
  which is the LDAP-send layer and not a `WriteOp` body; TS2(e) is the `attrtoken` analyzer in
  `tools/analyzers`, fixtures in its `testdata`; there is no `psx` package yet, so its half of the
  rule is covered by fixture only). Steps
  1-4 move behind one entry point. `AllowedAttr` has only an unexported constructor, and a `WriteOp`
  body or a `psx` operation takes `AllowedAttr`, never a bare `string` (TS2(e) runs from T-1740).
  T-1740 also reconciles §8.10.9's "a numeric OID is `ATTRIBUTE_NOT_ALLOWED`" with the code, which
  resolves a numericoid through the schema and then applies the list.
- **Tests run live from T-1738 and are never skipped stubs:** `TestUserParameters_deny_listed`
  (the deny check alone, not through `EditableAttr`: name, other case, OID, `;binary`, and a schema
  that renames the OID) and `TestDenyList_userParameters_OID_row` (the row exists with OID
  1.2.840.113556.1.4.138). A skipped gate gates nothing.

Denied in v1.4 and v1.5:

`unicodePwd`, `userPassword`, `dBCSPwd`, `ntPwdHistory`, `lmPwdHistory`, `supplementalCredentials`,
`pwdLastSet`, `lockoutTime`, `userAccountControl`, `nTSecurityDescriptor`, `objectClass`,
`objectCategory`, `objectGUID`, `objectSid`, `sIDHistory`, `distinguishedName`, `name`, `cn`, `ou`
(rename), `isDeleted`, `isCriticalSystemObject`, `groupType` (create only), `sAMAccountType`,
`primaryGroupID`, `member`, `memberOf` (a membership change is kind 11 or 12, §8.10.3, never an edit; `memberOf` is a back-link), `msDS-KeyCredentialLink`,
`altSecurityIdentities`, `servicePrincipalName`, `msDS-AllowedToDelegateTo`,
`msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-AdditionalDnsHostName` and `msDS-AdditionalSamAccountName` (T-1646, TM-D28 `denied`: System-Only, set by rename, and they widen the SPN hostname rule; threat-model §6.9 rule 5), `msDS-SupportedEncryptionTypes`, `accountExpires`,
`logonHours`, `userWorkstations`, `gPLink`, `gPOptions`, `userParameters` (v1.5,
1.2.840.113556.1.4.138: read-only by design, §5.9 T2; no kind will ever return it, a writer needs its
own spec). Every constructed attribute of the schema snapshot is refused as well, at step 3. The
as-built DC-maintained names are listed above. These are the TM-D28 `map_credential`, `set_spn`, `signin_flags`
and `signin_limits` classes plus the identity attributes; each returns through its own kind when its
spec exists. `userPrincipalName`, `sAMAccountName` and (computers) `dNSHostName` **are** allowed:
they are class `rename_logon`, which the server's guard requires the Action to declare
(`objects.user.rename_logon`) and which, on a correlated object, needs the DM-36.I1 no-escalation
test. The deny-list is code in one place (`internal/connector/write`), shared by kinds 1 and 2, and
the connector's own list may only grow without a contract change.

**StepUp by attribute.** No attribute edit needs step-up on its own: TM-D16 §7.4 lists operations, and
the guarded attributes are gated by an object permission (TM-D28), not by a fresh MFA. Step-up
applies to the password reset kind (§8.10.5) only.

#### 8.10.5 Secret input and the Descriptor bits (acceptance 2)

**The shape.** `ApplyRequest.secret_input` (`SecretValue`, one `bytes material`) is the only place a
credential travels in this contract, and the only place `SecretValue` may appear (fitness P9, below).
It is set only for `USER_PASSWORD_RESET` and for `OBJECT_CREATE` of a USER with `has_secret_input`;
present on any other call, or absent on those, is `INVALID_ARGUMENT` before any directory call.
`PlanRequest` has no such field, so `Plan` can never carry a password (ADR-0005 rule 9:
the plan hash covers "a flag for each secret input", never the value; the connector recomputes the
digest from `has_secret_input` / the presence of `secret_input`).

How it gets there is ADR-0005 rule 9 unchanged: the console or API holds a `secret.Secret`
(safe-primitives §5.6); it is stored sealed in `operation_secret` with the 72-hour cap; the server
unseals it in `client.Write` and sends it inside `Apply` over the mTLS tunnel; the connector builds
the quoted UTF-16LE value, sends the `Modify`/`Add` over LDAPS, zeroes its own buffers, and persists,
logs and echoes nothing. The secret is not in `PlanResponse`, `ApplyResponse.read_back` (the
attribute is never read), the audit event, the error text or the `Tier0Context`. The "what zeroised
can mean" limits of safe-primitives §5.6 apply to the connector's copies as to the server's.

**The Descriptor bits, from this contract's side.**

| Kind | `StepUp` | `SecretInput` | Worst-case `Reversibility` | Why |
| --- | --- | --- | --- | --- |
| `USER_PASSWORD_RESET` | **true** | **true** | **Irreversible** | A reset gives the actor (or whoever they hand it to) a known credential for a sign-in account; safe-primitives §5.6 and ADR-0005 rule 1 name "setting a password" as the Irreversible example. `StepUp`: see below |
| `OBJECT_CREATE` (USER) | false | true when `has_secret_input` | Reversible (the inverse deletes the new account) | A new account backs no one yet (TM-D28 rule 3: create is outside the classes) |
| `COMPUTER_ACCOUNT_RESET` | **true** | false (the value is generated in the connector; no `secret_input`) | **Irreversible** | The old machine password cannot be restored and the machine falls off the domain until it repairs or rejoins (outage of a server or a workstation). No credential is handed to the actor, so this is not the §7.4 password-reset row; it has its own (below) |
| `GROUP_MEMBER_ADD` | false | false | Reversible | Authorised by the TM-D18 permission on the group, not by step-up |
| `GROUP_MEMBER_REMOVE` | **conditional** (true when the group is restrictive, TM-D36) | false | Reversible | Removal widens access where a group denies (R-GM-1, T-1918); the server decides `restrictive`, never the caller |
| all others | false | false | per §8.10.1 | |

**StepUp and TM-D16.** [Threat model §7.4](threat-model.md) (TM-D16 part 1) is a closed list of operations
that need a fresh MFA, and it **does not today list a directory password reset**; it lists LAPS and
BitLocker reveal, whose risk (a credential disclosure that outlives the session) is the same class
as a reset's. This spec therefore requires `StepUp = true` on every Action that uses
`USER_PASSWORD_RESET` and **amends §7.4 with the row**:

| Operation | Why |
| --- | --- |
| Directory password reset (`objects.user.reset_password`, TM-D28 `reset_password`; ADM-136, ADM-162) | Sets a credential the actor knows for a sign-in account; on a hybrid-synced account it reaches Entra through hash sync (C16, TM-R14); Irreversible (ADR-0005 rule 1) |

| Computer account reset (`objects.computer.reset_account`, TM-D28 class `reset_computer`; `COMPUTER_ACCOUNT_RESET`, T-1899) | Takes the machine off the domain until it repairs or rejoins, and cannot be undone; on a production server it is an outage. A technician's session alone does not authorise it |

The first §7.4 row **was added by T-1621** (threat-model §7.4, TM-D16 part 1, 2026-11-05), so
`fitness-operation` O-rules can check the bit against §7.4. `TestDescriptorStepUpMatrix` stays as the
second check against this section's table.
Help-desk resets (ENH-09 caller verification) are the same kind under the `helpdesk.*` Actions and
carry the same Descriptor bits; the technician's step-up is in addition to the caller's verification.

**Fitness P9 (new, in `fitness-proto`).** `SecretValue` is referenced by exactly one field in the
whole package: `ApplyRequest.secret_input`; its only field is `material`; no request message other than
`ApplyRequest` reaches it (so `PlanRequest` cannot); no response message reaches it; and P7's
name list keeps failing every other field named `password`, `unicode_pwd`, `credential` or
`secret`. The rule is added by the devops follow-up before any password kind is wired; until
then the build tickets for kinds 1 (USER) and 7 stay blocked.

#### 8.10.6 Errors the kinds add (no new code)

`INVALID_ARGUMENT` carries a fixed `rule_id` for: `ClassNotAllowed`, `NameInUse`, `NotLeaf`,
`NotMultiValued`, `CrossDomainMoveUnsupported`, `SecretInputMismatch`, `EnabledNeedsPassword`,
`PasswordPolicy`, `WriteChangeArmMismatch` (arm differs from `kind`); v1.6: `MemberClassMismatch`, `CrossDomainMemberUnsupported`, `SelfMembership`, `NestingCycle`, `PrimaryGroupMember`, `GroupScopeRule`, `ClusterObject`. `ATTRIBUTE_NOT_ALLOWED` for the
deny-list and unreadable attributes; `LIMIT_EXCEEDED` for §8.10.3 limits; `TRANSPORT_SECURITY` for a
password over a non-TLS channel; `INSUFFICIENT_RIGHTS` for a DC `insufficientAccessRights` (including
protected-from-deletion); `OBJECT_NOT_FOUND`; `TARGET_CHANGED`; `CAPABILITY_UNSUPPORTED` for restore without
the Recycle Bin and for any class or Entra target outside the slice. Error text is fixed per rule id and
contains no value, DN or directory response (CC-WRITE-13).

#### 8.10.7 Platform matrix

| Kind | Windows DC | Samba AD | Entra |
| --- | --- | --- | --- |
| 1 create, 2 update, 3 delete, 4 move, 5 rename | Supported (W) | Supported (S) | `CAPABILITY_UNSUPPORTED`; Entra provisioning is its own kinds (M2b Entra slice) |
| 6 restore | Supported with the Recycle Bin (W) | `CAPABILITY_UNSUPPORTED` (T-1628, measured on 4.22.11: controls 417 and 2064 are advertised, but the Recycle Bin cannot be enabled over LDAP (`enableOptionalFeature` is refused to a domain admin; only a system session enables it) and with it on the undelete modify fails on `isRecycled`; with it off a tombstone reanimates without links). Kinds 4-6 are wired (T-1624): the old parent of a move is read live (`WriteOp.TouchedLive`); kind 6 step 7 is `ADProvider.ClassifyDeleted` (`WriteOp.DeletedTarget`) with the TM-D33 mechanics: container grant check, one critical-417 + 2065 + SD 0x7 + extended-DN target read, the must-be-present and optional-proof rules, and the `member` cross-check. Not proven grant is `INSUFFICIENT_RIGHTS`, never `OBJECT_NOT_FOUND`. CC-WK-12, 14 (W), 16, 17 (partly) and 18 (W) **measured on dc1 (WS2025, Recycle Bin on) by T-1640** ([log](../runbooks/windows-lab-runs/T-1640-object-restore.log.txt)): move and rename pass; a deleted user restores to its last-known parent and to a new parent with `description`, `department` and the group link back, read-back confirmed, the repeat is `ALREADY_APPLIED`; restore is `TIER0_REFUSED` for a deleted Domain Admins member (C2), a deleted account with `userAccountControl` 8192 (C8 here, not C5), `TRUSTED_FOR_DELEGATION` (C12), `adminCount=1` (C3), and into the Domain Controllers OU; `OBJECT_NOT_FOUND` for an unknown GUID; with the container as found (owner SYSTEM) it is `INSUFFICIENT_RIGHTS`. Not exercised, because the Recycle Bin cannot be switched off and the lifetime is 180 days: "Recycle Bin off" and "past `msDS-deletedObjectLifetime`" of CC-WK-17, an RODC computer, and a truly unreadable `memberOf`. CC-WK-32..35 (W) remain T-1736 | `CAPABILITY_UNSUPPORTED` |
| 7 reset | Supported (W); policy hints confirmed on Windows Server 2025 (T-0076) | Supported, **hint ignored** (T-1628, measured on 4.22.11): `2239` is not in `supportedControl`, yet a reset carrying it, critical or not, succeeds, and with history 3 and minimum age 1 day the same password was accepted again; so history and minimum age are not enforced on an admin reset on Samba. A Samba pass proves nothing about CC-WK password policy: those cases are W | `CAPABILITY_UNSUPPORTED` (Graph `passwordProfile` is a separate kind, TM-Q14) |
| 8 unlock | Supported (W) | Supported (T-1628, measured): `replace lockoutTime 0` and delete-old + add-0 both unlock and reset `badPwdCount`; stale old value fails `noSuchAttribute`; a non-zero write is wrongly accepted (see §8.10.3 kind 8) | `CAPABILITY_UNSUPPORTED` |
| 9, 10 enable, disable | Supported (W, S) | Supported (S) | `CAPABILITY_UNSUPPORTED` (Graph `accountEnabled` is a separate kind) |
| 11, 12 group member add, remove | Supported (W, S) | Supported (S); a Samba pass proves the LDAP shape, not Windows scope rules or result codes (`GroupScopeRule` is `[UNVERIFIED Windows]`) | `CAPABILITY_UNSUPPORTED` (Graph group members is an Entra-slice kind) |
| 13 computer account reset | Supported (W) | Supported (S); Samba measured (T-1919): `replace unicodePwd` works, `pwdLastSet` advances, the old password stops binding, no complexity rule on a workstation account ([findings](../domain/group-membership-and-computer-reset-findings.md)) | `CAPABILITY_UNSUPPORTED` |

**Windows lab results, kinds 1-3 (T-1641, dc1, Windows Server 2025 build 26100, connector bound as the delegated `svc-activediq`, not an administrator; [log](../runbooks/windows-lab-runs/T-1641-wk-object-write-20261115.log.txt), two consecutive green runs).**

| Case | Result on Windows |
| --- | --- |
| CC-WK-01 (W) | Pass for user, global/universal/domain-local groups (security and distribution), computer (4096/4098), contact, OU: `objectClass`, `groupType`, `userAccountControl`, retry `ALREADY_APPLIED`, re-plan `NameInUse`. The lab delegation (`guest/dc.ps1`) omits class `contact`, so the test grants `svc-activediq` Create/Delete Child of `contact` on its scratch OU (lab content, not a product gap) |
| CC-WK-03 (W) | Pass: `EnabledNeedsPassword`, `SecretInputMismatch` both ways (nothing written), created disabled (514), the enabled user (512) logs on over LDAPS, canary absent from response and events. The non-TLS `TRANSPORT_SECURITY` half is not reachable on a LDAPS-only lab and stays a unit test |
| CC-WK-05 (W) | Pass for `SET`, `CLEAR`, `ADD_VALUE`, `REMOVE_VALUE` (single and multi-valued) and a second writer (`TARGET_CHANGED`, their value survives). The proxy-log half (one `ModifyRequest`, no `replace`) is the FI run, not W |
| CC-WK-09 (W) | Pass: leaf deleted; non-leaf OU `NotLeaf`; protected object `INSUFFICIENT_RIGHTS` with object and parent DACLs byte-identical. **Measured fact for the case:** "protected from accidental deletion" is *two* denies to Everyone, `Delete`+`DeleteTree` on the object **and `DeleteChild` on its parent** (`Set-ADObject -ProtectedFromAccidentalDeletion`). With only the object deny, a delegate holding Delete Child on the parent deletes it. The test builds both |
| CC-WK-10 (W) | **Half run.** Without List Contents on `CN=Deleted Objects` the retry is `TIER0_REFUSED` at the live re-read, nothing deleted twice, as §8.10.5 says. The `ALREADY_APPLIED` side needs the grant on dc1 and is **not run**: T-2183 |

Asymmetry is a decision: Samba is a CI lab, not a customer target of v1, so a Samba gap is recorded
here and in `Describe`, not hidden. A provider reports `PLAN` and `APPLY` `SUPPORTED` once at least
one kind of the table is wired; per-kind support is reported through a closed `Describe`
reason string until a per-kind capability is added by the first ticket that needs one (follow-up C, T-1623).

#### 8.10.9 Security review of T-1581 (T-1621, security-architect, 2026-11-05)

**Verdict: approved with the amendments below.** `SecretValue` (one `bytes material`, one use site,
`optional` on `ApplyRequest` field 12) and the `StepUp`/`SecretInput` Descriptor bits are approved.
P9 is approved as the **proto-shape** half only; the amendments S1 to S5 are binding on the P9 and
build tickets. Sources for the facts used: [unicodePwd](https://learn.microsoft.com/en-us/windows/win32/adschema/a-unicodepwd),
[RFC 4511 §4.6](https://www.rfc-editor.org/rfc/rfc4511#section-4.6), [AD Recycle Bin](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-),
[T-0076 lab log](../runbooks/windows-lab-runs/T-0076-ad-lab-confirmation-20261028.md).

**S. `SecretValue` and fitness P9**

| # | Amendment | Why |
| --- | --- | --- |
| S1 | P9 also requires: `ApplyRequest` is not a field of any other message (no envelope, queue record, audit record or fleet frame embeds it), `SecretValue` is never inside a `repeated`, `map`, `oneof` or `Any` (P3 already bans `Any`), and `ApplyRequest.secret_input` stays the only field with that type after codegen of `PlanRequest`'s and every response's closure | A containing message would reach the secret transitively while the "referenced by exactly one field" test still passes |
| S2 | New **P9b**, a Go analyser in `fitness-proto` scope: `ApplyRequest`, `SecretValue` and `secret_input` may not be an argument to `fmt`, `log`, `log/slog`, the project logger, `protojson`, `prototext`, `proto.Clone` into a log field, an error wrap, or a span attribute; gRPC payload-logging interceptors and OpenTelemetry payload capture are denied on the connector and fleet services. Failing fixtures for each | Generated `String()` prints `bytes` fields. P9 on the `.proto` cannot see a `%v`. CC-WK-26 is a runtime test; P9b is the static one |
| S3 | `material` is validated **first** in `Apply`, before any directory call: non-empty, valid UTF-8, no NUL, at most 256 Unicode code points ([unicodePwd](https://learn.microsoft.com/en-us/windows/win32/adschema/a-unicodepwd) allows up to 256 characters), at most 1,024 bytes on the wire. Otherwise `INVALID_ARGUMENT` `SecretInvalid` with fixed text, never the length or position of the offending byte | Bounds the buffer, and a malformed value must not reach the encoder. The wire cap is checked by a per-message limit on this RPC so a large frame never lands in a log buffer |
| S4 | The connector decodes `ApplyRequest` without aliasing the transport buffer, converts straight to the UTF-16LE form in a `secret.Secret`-style buffer, and clears both the decoded `material` and the encoded buffer in a `defer` that runs on every path. The gRPC and protobuf buffers are outside its control: this is the §5.6 limit, declared as **residual TM-R-SV1** (a memory dump of the connector or server process during an in-flight reset can hold the password; lifetime is one RPC on the connector and at most 72 hours sealed on the server). Crash dumps of the connector must not include heap contents; the windows-engineer sets the dump type `[UNVERIFIED: setting to be confirmed on the Windows lab]` | Honest residual, not a claim of zeroisation |
| S5 | `ApplyResponse` and every error carry no echo of the request. The `PasswordPolicy` text is fixed. A TLS-less LDAP channel returns `TRANSPORT_SECURITY` **before** the value is encoded | Already specified; made a test: CC-WK-23 asserts the secret never appears in the response, the audit event or the connector's log with a canary value |

**What stays as specified:** no `PlanRequest` field; the plan hash covers the flag only; no
`ALREADY_APPLIED` and no retry that re-sends a secret; LDAPS only (stricter than LDAP with sealing, kept);
`USER_PASSWORD_RESET` `StepUp = true`, `SecretInput = true`, `Irreversible`; `OBJECT_CREATE` of a USER
with a password `StepUp = false` (TM-D28 rule 3). That create exception depends on the tenant's
hard/soft-match blocking being attested (TM-TB7-T9 (f)); a create Action must be refused while it is not,
for any Entra-correlated forest.

**R1. Kind 3 `OBJECT_DELETE` §8.9 op: not `UPDATE` with no keys; `DELETE` is added (table above).**
Exploit sketch: a group delete removes the group from every member's `memberOf`; an Entra dynamic
rule of the form `NOT memberOf …` (a `memberOf` rule is already `RefuseAll`) then matches those members
by absence, adding them to a Conditional Access exclusion group. `UPDATE` with empty `keys` is never
refused, so the guard would wave it through. A delete of a user, computer, contact or OU only removes the
object from scopes; the `Direct Reports for` whole-rule form can only shrink. Required: the T-0239
`PropertyWrite` registration for kind 3 returns `DELETE`, with `kind` from the live class; a conformance
case CC-WRITE-30 (group delete under a `memberOf`/RefuseAll closure rule refused; user delete allowed).
The Tier-0 guard, which refuses a `tier0` target and any C16-correlated object, runs before this and is
unchanged. Kind 3's other rules (`NotLeaf`, no DACL change, Recycle Bin Lossy/Irreversible) are approved.
The show-deleted control OID `1.2.840.113556.1.4.417` is confirmed (T-1628, §8.10.3 kind 3).

**R2. Kind 6 `OBJECT_RESTORE` step-7 read set: not sufficient; amended.** A restore re-creates the
object's retained attributes **and its group links**, so it re-grants every retained membership.
Add to the fixed read set: `msDS-AllowedToDelegateTo` and `msDS-AllowedToActOnBehalfOfOtherIdentity`
(C12), `msDS-SecondaryKrbTgtNumber` and `msDS-LastKnownRDN` (C4, and C14 by the pre-deletion name, since a
deleted object's `name` is mangled), `sAMAccountName` (**amended T-1757**: C4 and C14 also match the retained account name, because a native rename of the CN before deletion changes the last known RDN but not `sAMAccountName`, which the live rules c4 and c14 match), `adminCount`, the `isCriticalSystemObject` flag, and the retained
`nTSecurityDescriptor` (the owner and the callback ACEs of C17/C18 on the object itself, read as
a typed descriptor, never SDDL). C5 is judged on `userAccountControl` alone when `nTDSDSA` is unreadable
(`SERVER_TRUST_ACCOUNT` or `PARTIAL_SECRETS_ACCOUNT` is `tier0` without corroboration). Any item
unreadable is `tier0` (fail closed, as step 7). Plan lists the retained memberships the restore will re-grant,
by group, so the technician sees them; a retained group that is `tier0` refuses (C2). Re-granting a
non-`tier0` membership the object held before deletion is accepted as **residual TM-R-RS1**: the actor
needs Reanimate-Tombstones (R9, JIT only), which is not an entitlement to add members.
**Conflict resolved (T-1730, TM-D33, 2026-11-07).** The lab (T-1633, Windows Server 2025) found no per-object grant: the classification read of a deleted target works only with List Contents on `CN=Deleted Objects` of the target's domain, and List Contents alone is enough ([finding](../domain/deleted-object-read-access.md)). Kind 6 ships with that grant as an **optional, customer-applied prerequisite**: one non-inheritable `LC`|`RC` ACE on the container, trustee a dedicated group whose only member is the connection identity (the identity of every step-7 read); never to the Reanimate holder (R9), never Read Property, standing because Plan must classify before approval (TM §6.3 R15 (b), TM-D33 rules 1-2). The connector proves the grant from the container's DACL and answers `INSUFFICIENT_RIGHTS` with the named right when it is missing, never `OBJECT_NOT_FOUND` (TM-D33 rule 4); the read is base scope by GUID only (rule 3). Step 7's read mechanics, control 2065 and the absent-attribute rule are in §8.10.3 kind 6. Without the grant kind 6 is refused and restore stays manual; the build (T-1624) still must not classify on server-supplied attributes. Residual TM-R28. Step 9 stays, but it is detection after the fact, not a gate. **Amended (T-1751, 2026-11-12):** the C2 cross-check of step 4 saw only group links, so a deleted account that was a *direct* trustee of a root of trust (an ACE on the domain head, AdminSDHolder, a GPO linked to Domain Controllers, a C13 group or a DC) or is named in a DC's `msDS-AllowedToActOnBehalfOfOtherIdentity` classified as non-`tier0` (no `memberOf`, RID >= 1000, `adminCount` 0) and the restore re-armed that right, with step 9 reporting only afterwards. Step 4a now checks the target's `objectSid` and each `sIDHistory` value against the trustee, owner and RBCD SIDs of the C17, C19, C12 and C13 snapshot, unresolved SIDs included; a hit is `tier0` with that basis and a snapshot that cannot say is `tier0` (`UNKNOWN`). Residual: a right granted to a SID after the Plan and before the Apply is caught by the Apply step-7 re-read; a right held through a *group* the target will re-join is C2 as before.

**R3. Kind 8 `USER_UNLOCK` wording: approved with a second line.** `Irreversible` with the reason "the
directory controls this state" is correct and is not a destructive-action warning. The preview must also
say: "Clears the lockout only. The password is not changed. If this account is under attack, the
directory can lock it again." (An unlock during a password-spray is the case a technician needs to
know about; the text must not suggest the account is now safe.) The replace-`lockoutTime`-0 form with a
`uSNChanged`/`lockoutTime` compare on the pinned DC is accepted as the contract; the
delete-old + add-0 form is not an alternative until CC-WK-24 passes on the Windows lab. A `tier0` or
`adminCount = 1` target is refused by the guard before the kind runs, so a help-desk role cannot unlock
a protected account. `[product-manager to confirm the final copy; the second line is required]`.

#### 8.10.10 Wired kinds (T-1583)

`internal/directory/accountkind` is the one definition of the four account kinds: digest keys
(`ad.user.resetPassword`, `ad.user.unlock`, `ad.account.enable`, `ad.account.disable`), the typed
change derived from the digested attributes (server, `ChangeFromAttrs`) and the attributes recomputed
from the typed change (connector, `AttrsOf`). The connector recomputes the plan digest with the leaf
package `internal/platform/operation/digest` (the connector binary must not link `store`) and
refuses a mismatch before any directory call, so an unlock digest replayed against a disable payload
fails in `client.Write` (`ErrDigest`) and, if it reached the connector, in the guard. The only LDAP
request builders are `internal/connector/write/ops/account.go`; they run through
`ad.Session.ModifyAccount` (fresh read on the bound DC, precondition check, modify by objectGUID).
Unlock replaces `lockoutTime` with 0; enable/disable delete the old and add the new
`userAccountControl` (compare-and-set); reset sets `unicodePwd` over a verified TLS session only,
plus `pwdLastSet` 0 when must-change is set, with the non-critical policy-hints control. Entra is not
an `AccountProvider`, so these kinds are `CAPABILITY_UNSUPPORTED` there. Samba cannot prove the
policy-hints control, the `lockoutTime` and `userAccountControl` modify forms or Windows reset
semantics; those are `[UNVERIFIED]` until the Windows-lab ticket for CC-WK-19, 21, 24 and 26 runs.

**Kinds 11 to 13 as built (T-1913, directory-engineer, 2026-11-13).** Operation-table rows and `kindTable` rows are wired together.
- Kinds 11 and 12 live in `internal/connector/write/kinds_group.go`; their digest codec is `writechange` (`ad.group.addMember`, `ad.group.removeMember`; attributes `~member` = the member's objectGUID as canonical text and `~memberClass`; the target is the group and the **digest carries no class**). **Amended (T-2214, ADR-0017, 2026-11-16):** `WriteOp.Target.Class` for kinds 11 and 12 must be empty or exactly `group`; the value is the kernel's authz class (`Descriptor.TargetClass=group`, GM1 text-identity) and is an unhashed assertion, never put on the wire or in the digest. The connector's live `objectClass` read of the group is the enforcement. Fitness GM5. They run through `ad.Tx`: two base-scope GUID reads (group: `objectClass`, `objectSid`, `groupType`, `tokenGroups`, `adminCount`; member: `objectClass`, `objectSid`, `primaryGroupID`, `memberOf`, `adminCount`), one `ModifyRequest` built by `ops.ModifyObject` (`add` or `delete` of the one member value, addressed `<GUID=group>`), and a read-after-write on the same DC. The group's `member` is never read. `state_digest` is `{group objectSid, groupType, group adminCount, member objectSid, member class, member parent DN, member adminCount}`; Tier-0 facts are not hashed because the guard re-reads them at step 7 on Apply (`TIER0_REFUSED` is the stronger answer), and the member's parent is hashed as its DN rather than its GUID (a rename of the parent OU fails the compare and re-plans, the conservative direction). `CrossDomainMemberUnsupported` compares the `DC=` suffix of the two DNs. A DC `unwillingToPerform` is `GroupScopeRule`; `attributeOrValueExists`/`noSuchAttribute` re-reads the member and answers `ALREADY_APPLIED` or `TARGET_CHANGED`.
- Kind 13 is a fifth `accountkind` spec (`ad.computer.resetAccount`, class computer, rights family R5): `accountOp` is reused with its own `state_digest` (`{uSNChanged, pwdLastSet, userAccountControl, objectSid}`), preview (`pwdLastSet`, `lastLogonTimestamp`, `userAccountControl`, `operatingSystem`), `ClusterObject` test (SPN class `MSServerClusterMgmtAPI` or `MSClusterVirtualServer`) and sender `resetComputer`, which checks the verified-TLS proof first and only then draws 128 printable characters from `crypto/rand` (rejection sampling) and sends `replace unicodePwd` through the kind 7 sender without `pwdLastSet`. `ad.AccountState` gains `LastLogonTS`, `OperatingSystem` and `SPNs`, read for every account kind.
- **Not done here, and why.** `guarded.ComputerReset()` and the `[object class]` key of the `guarded-v1` table (B1, B3, B4, GM3) have no code to extend: no `internal/directory/guarded` package exists in the tree. Follow-up T-1925 (backend-engineer) filed. The CC-WK-45..62 S cases are written as unit cases over a fake `groupTx` and the real refusal, digest and request code (`kinds_group_test.go`, `account_computer_test.go`); the lab (`-tags lab`) cases were not run because this worktree has no Docker, so the Samba proof of CC-WK-45..48, 50..53, 55..57 and 62 is still owed and T-1926 (test-engineer) carries the lab run and the Windows cases CC-WK-47, 51, 56 (ghost), 57, 58 and 59.
- **Samba lab run (T-1913, `groupkinds_lab_test.go`, `-tags lab`).** Passed on Samba: CC-WK-45, 46, 48, 49, 53, 54, 55, 56 (remove race and Tier-0 nesting between Plan and Apply), 47 (Domain Admins, Account Operators, nested group), 52 (1,600-member group, unrelated membership change between Plan and Apply), 57 (`pwdLastSet` advances, `SecretInputMismatch`), 58 (user and contact target `ClassNotAllowed`; a DC target `TIER0_REFUSED` when `CN=DC1` exists). The lab found a bug fixed here: a contact has no `objectSid`, so the member read refused every contact member. **Not provable on Samba:** `NestingCycle` (Samba returns no `tokenGroups` for a group object) and `GroupScopeRule` (Samba's LDAP path accepts a domain-local group in a global group); both are unit cases and are Windows-lab cases for T-1926. Not run: CC-WK-59 (W), the proxy-log assertions of CC-WK-45/52, CC-WK-61 retry, CC-WK-62 dynamic-group guard, the old-machine-password secure-channel bind of CC-WK-57.

#### 8.10.8 Follow-ups this section creates

**Kinds 11 to 13 (T-1899, solution-architect, 2026-11-13).** Build, one ticket per group: directory-engineer for kinds 11 and 12 and for kind 13 (operation-table rows, `kindTable` rows with class, reads), with `guarded.ComputerReset()` and the `[object class]` key in the guarded table (B1 parser); backend-engineer for the Actions (`objects.group.*`, `objects.computer.reset_account`, authz `Target` = the group, `Descriptor` bits, RBAC catalogue and `GroupMembershipPermissions` unchanged); devops-engineer for GM1-GM4 below; test-engineer for CC-WK-45..62; ad-expert for the `[UNVERIFIED Windows]` items (scope-rule result code, loop acceptance, cluster SPN detection, machine-side repair rights, Samba computer reset); security-architect review of R-GM-1 and the TM §6.9a / §7.4 edits. Fitness added in v1.6:

| ID | Fails CI when |
| --- | --- |
| GM1 | an Action registered with `ad.group.addMember` or `ad.group.removeMember` declares a permission outside `{objects.group.add_member, objects.group.nest, objects.group.remove_member}`, or its authz `Target` is not the argument that becomes `target` (the group). A fixture that targets the member must fail |
| GM2 | the `kindTable` omits a row for kind 11, 12 or 13 once the kind is wired, or `TestKindTableClosed` accepts a key outside the thirteen |
| GM3 | `guarded-v1` and the Go table differ, including the `unicodePwd[computer]` key (B1), or an Action reaches `guarded.ComputerReset()` while declaring another permission (B4) |
| GM4 | `WriteKind` has a value with no `WriteChange` arm of the same number, or the kind list in `reserved_test.go` differs from §8.10.1 (`TestWriteKindList`, now 13 kinds) |


Registered as tickets: (A, T-1621) security-architect: **done** (§7.4 row, `SecretValue` review, §8.9 `DELETE` op, restore read set, unlock wording; §8.10.9); (B, T-1622) devops-engineer: fitness P9 and
`TestKindTableClosed`; (C, T-1623 to T-1626) directory-engineer, one build ticket per group, each wiring its operation-table
row and `kindTable` row together: object create/update/delete, move/rename/restore, account
enable/disable/unlock, password reset; (D, T-1627) test-engineer: the CC-WK cases of §9.8; (E, T-1628) ad-expert: clear
the `[UNVERIFIED]` items (unlock compare-and-set form, restore controls, Samba behaviour). **Done (T-1628, ad-expert, 2026-11-05):** restore controls, OIDs, link retention, Samba restore, policy hints and Samba `lockoutTime` are now sourced or measured; what remains is Windows-only and is carried by CC-WK-16, CC-WK-18 and CC-WK-24 (W): the delete-old unlock form, the exact attribute loss on a deleted object, and the restored user's `userAccountControl`. **T-1730 (security-architect, 2026-11-07):** R2 conflict resolved by TM-D33; follow-ups T-1734 (ad-expert, Windows lab: ACE after owner reset, Read Control descriptor read, per-class retention and readability), T-1735 (directory-engineer: §8.4 R15 (b) findings and the hardening-wizard plan), T-1736 (test-engineer: CC-WK-32..35); T-1624 builds steps 1-4 of the kind 6 step-7 mechanics.

#### 8.10.9 As built for kinds 1 to 3 (T-1623)

Amendments the implementation fixed; the connector (`internal/connector/write/kinds_object.go`,
`kinds_create.go`, `denylist.go`) and the client (`internal/directory/client/write.go`) agree on them
through `internal/directory/writechange`, which owns the digest codec (`ad.object.create|update|delete`
keys, attribute names `set:`, `add:`, `del:`, `clr:` and the typed value prefixes).

- **Class is not in the digest for kinds 2 and 3.** The target class is read live; `WriteOp.Target.Class`
  must be empty for them (the client refuses otherwise). Kind 1 digests class, parent (lower-case
  target GUID), RDN and NC.
- **Step 1 shape checks.** `WriteChangeArmMismatch` (kind and arm disagree, or an arm with a
  non-matching kind) and `SecretInputMismatch` (a secret iff `create` of a USER with `has_secret_input`,
  or kind 7) run first, before any directory call (CC-WK-29). A second arm is not expressible (`oneof`).
- **Vet runs before the property guard.** Deny-list, limits and shape of the edits are checked from the
  typed change alone (`WriteOp.Vet`), so a denied attribute is `ATTRIBUTE_NOT_ALLOWED` and never a
  Tier-0 or rule refusal that would disclose designation state. An option (`;binary`) is
  `ATTRIBUTE_NOT_ALLOWED`. *Amended by T-1740:* a numeric OID is **not** refused as such. `CheckAttribute`
  resolves it through the schema snapshot's OID alias to the ldapDisplayName and applies the list to
  the name and to the OID, so a listed attribute is refused in either spelling and an OID the snapshot
  does not know is refused as unknown. The code was right and the earlier wording was the shorthand.
- **No `isSingleValued` in the schema snapshot,** so `NotMultiValued` is the DC's refusal and surfaces
  as `INVALID_ARGUMENT` `DirectoryRefused`, not as a connector pre-check.
- **Kind 3 and the guard.** The target is removed by the write, so step 9 (re-evaluation after the
  write) skips it; step 7 has a `TargetGone` exemption: a delete retried after success finds the object
  deleted by the show-deleted read and answers `ALREADY_APPLIED` instead of a live-classification
  failure. Delete addresses the live DN read in the same transaction; update addresses `<GUID=...>`.
- **Delete retry needs Deleted Objects rights.** The `ALREADY_APPLIED` answer of a retried delete rests
  on a show-deleted read by GUID, which the DC allows only to accounts that can read
  `CN=Deleted Objects`. Without that right the retry is refused fail-closed (`TIER0_REFUSED`, step 7;
  never a second delete, never a false success) and Verify settles the step. Samba proves both sides
  (`TestWKDelete`, `TestWKDeleteRetryWithoutDeletedObjectsRights`); the rights grant to the connector's
  account is a deployment item for the setup runbook. `isDeleted` joined the read-only default schema.
- **Delete declares `DELETE`, the body repeats it with the live class (T-1632, CC-WRITE-30).** The typed
  change names no class, and only a group delete can change another object's properties (§8.9), so step 4
  declares `{AD, USER, DELETE}` (never refused) and `readForDelete`, the single read shared by `Plan` and
  `Apply`, calls `deleteRecheck` with the live class (GROUP, DEVICE for a computer, USER otherwise)
  before the `NotLeaf` check and before anything is sent. A refusal is `TIER0_REFUSED` basis `Designated`
  at `CONNECTOR_SET`. An object already deleted (`ALREADY_APPLIED`) writes nothing and is not re-checked.
  **A delete of an object with `directReports` is also checked as `CLEAR_MANAGER` (T-1632 security
  review):** removing a manager clears every report's `manager` (MS-ADTS 3.1.1.1.6), so the same read
  fetches `directReports` (any value, a ranged first page included) and `deleteRecheck` asks the guard for
  `{AD, USER, CLEAR_MANAGER}` whatever the class. A read error refuses. If the bound identity lacks Read on
  `directReports` the DC omits it and the check sees no reports, so the connector's account needs that
  Read right, which V8 verifies (T-1749): for each managed root (with none, nothing is read in its place and the run records `v8.reports_not_checked`), the root's DACL must hold an allow for the identity's token that is inheritable to `user`, `contact` and `computer` and covers `directReports` and `manager` (all properties, the attribute, or its property set) with no applicable deny, else `MISSING_RIGHT` `missing.read_reports` naming the attribute (block); an unreadable DACL is `COULD_NOT_VERIFY`. The delegated Read right is "Read all properties" (or Read `directReports`, `manager`) on the managed OUs, applied to descendant user, contact and computer objects. The default Authenticated Users read-all inherited from the domain head already grants it; a deny ACE or a broken inheritance removes it. The refusal carries its audit record like step 4's:
  `Reason` (`designated_dynamic_rule`, or `property_guard_unavailable` at stage `LIVE_REREAD`), the
  declared kind and op. CC-WRITE-30 pins this: tier0 `TestCCWrite30DeleteGroupUnderMemberOfAndRefuseAll`,
  the declaration, recheck, body (`TestKind3BodiesRecheckBeforeAnyDelete`, a fake session, no lab) and
  audit units in `kinds_object_test.go`, and `TestCCWrite30DeleteUnderMemberOfRule` and
  `TestCCWrite30DeleteOfAManagerUnderRules` on Samba.
- **Manager edits.** `manager` declares `SET_MANAGER` or `CLEAR_MANAGER` at step 4; the other edits (and
  the computer case) are re-checked in the body against the live class (`editsRecheck`). The live class
  is the last `objectClass` value, so gMSA and MSA objects are `ClassNotAllowed`.
- **Create secret.** The password is encoded as `unicodePwd` (UTF-16LE of the quoted value) in the same
  `AddRequest`; a non-sealed channel is `TRANSPORT_SECURITY`. Strings handed to the LDAP library cannot
  be zeroed; the connector clears its own copies and records this as a residual.
- **Rule ids added** (all `INVALID_ARGUMENT`): `DuplicateAttribute`, `EditShape`, `ValueSyntax`,
  `RdnRequired`, `RdnInvalid`, `CreateFields`, `TargetRequired`.
- **Plan class (v1.7, T-1642).** `PlanResponse.plan_class` (`PlanClass`: UNSPECIFIED, REVERSIBLE, LOSSY,
  IRREVERSIBLE; field 9) and `plan_class_reason` (field 10) are an additive minor revision. Only kind 3
  sets them: `LOSSY` / `recycle_bin_enabled` when the Recycle Bin Feature object
  (`CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,<configNC>`)
  has a value in `msDS-EnabledFeatureBL`; `IRREVERSIBLE` / `recycle_bin_disabled` when it has none or the
  object is absent (Samba); `IRREVERSIBLE` / `recycle_bin_unknown` when the read fails (fail closed:
  never promise a restore that was not confirmed). Every other kind leaves it UNSPECIFIED and its
  Descriptor worst case stands. Server-side consumption (preview, gate, API) is a separate ticket.

Follow-ups: (F, T-1641) Windows-lab run of the W cases (CC-WK-01, 03, 05, 09, 10 on a Windows DC);
(G, T-1642) proto minor revision for the Plan class of kind 3 plus the Recycle Bin read
(`msDS-EnabledFeatureBL` on `CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,<configNC>`).

## 9. Provider conformance suite

**Where it lives:** `internal/connector/conformance` (a Go package, `conformance.Run(t, Target)`),
built by the first connector ticket (T-0081 for the embedded transport). A `Target` is a running
provider plus the transport it is reached over. **Both transports run every case** against the
Samba lab on every merge (blueprint §7.2), unless the column says otherwise. The embedded target
calls `connector/service` in-process; the remote target dials a `cmd/connector` through a
`fleet` tunnel. Cases tagged **S** run in CI on Samba. **W** cases are written and tagged
`windowslab` so CI skips them loudly (ad-lab runbook §6); they are `[UNVERIFIED]` until the Windows
lab runs them (ticket in §10). **E** cases need the Entra test tenant. **2dc** and **scale** need the
lab tiers of T-0049. **FI** cases use a fault-injecting LDAP proxy in front of the lab DC (test-engineer
owns it): the directory behaviour is real, only the injected fault is synthetic.

**As built (T-1463).** `internal/connector/conformance` holds `Target`, `Run(t, Target)`, `Check` and the
`Lab` (the administrator's independent direct LDAP view, the per-run keytab identity, a cuttable DC
proxy). The targets are in `internal/compose/connector/conformance_lab_test.go`: *embedded* is
`OpenBackend` and `connector/service` behind an in-process gRPC listener; *remote* is the production
`connector.Run` path dialling out over mTLS (`tunnelclient.Run`) to a real fleet gateway whose `Hub` is
the client. Only the enrolment load is substituted. Subtests are named `<target>/<case>`, so a failure
names the target. `make fitness-p3` is the P3 command: it runs `lab-up` first and fails, never skips, when
the lab is unreachable. Ported: CC-DESC-01..07 and CC-SCH-01; the rest of §9 is ported by T-2602 to T-2611.
Known remote gap: the tunnel does not carry the `ConnectorError` detail (T-2612), so CC-DESC-04 and 05 are
checked by gRPC status on that target until it does (`Target.CarriesErrorDetail`). CC-DESC-04 on both targets is held to gRPC `InvalidArgument`, what the connector answers today; §7 says `FAILED_PRECONDITION` (T-2613, tripwire `TestConformanceRemoteIdentityMismatchStatus`). Every §9.1 clause of CC-DESC-01..07 and CC-SCH-01 is asserted, except where the lab cannot: the stale-owner `validFSMOs` cross-check (Samba refuses it, CC-DESC-09, Windows). Separately, `VERIFY_CONNECTION` is asserted `SUPPORTED` now that it is wired.

Seed facts used (ad-lab runbook §2): about 5,000 users, `GG-Big` with 3,000 members, `GG-Cycle-A` to
`GG-Cycle-C`, a 6-deep nesting chain, specials and Unicode in CNs (commas, `+`, `"`, `*`, `(`, `)`),
disabled, expired and locked accounts.

### 9.1 Describe and DescribeSchema

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-DESC-01 | `Describe` on the lab | `provider_kind = AD`, contract `activediq.connector.v1`, `contract_minor` ≥ 1, directory identity equals the lab forest root GUID and SID; the six read operations `SUPPORTED`; `READ_SECRET` `VERIFY_USER` `RESERVED`; `VERIFY_CONNECTION` `SUPPORTED` once T-0096 lands; `PLAN` and `APPLY` `SUPPORTED` (the four account kinds wired by T-1583, §8.10.10) | S |
| CC-DESC-02 | Topology | domain, configuration and schema NCs with GUIDs and the domain SID; `forest_settings` reflects what is read, with an absent `tombstoneLifetime` left **unset** (no default applied) | S |
| CC-DESC-03 | DC facts | the lab DC has `dsa_guid`, `invocation_id` equal to its NTDS Settings object, site, `is_pdc_emulator = TRUE` after the `validFSMOs` cross-check; every fact Samba does not expose is `UNKNOWN`, never `FALSE` or `0` | S |
| CC-DESC-04 | Wrong directory identity | `DIRECTORY_IDENTITY_MISMATCH`; no read was issued | S |
| CC-DESC-05 | No DC reachable (closed port) | `UNREACHABLE_DC` with an attempt per DC and its cause; for a previously described connection, `Describe` answers from cache with `health = UNAVAILABLE` and the per-DC errors | S |
| CC-DESC-06 | Features | `FEED_DELETIONS` is `UNVERIFIED`, never `SUPPORTED`, on AD; `FEED_FULL_START` is `UNSUPPORTED` on AD; each feature carries its `source` | S |
| CC-DESC-07 | Limits | `max_page_size` equals the DC's `lDAPAdminLimits` value; `max_value_range` equals MaxValRange or the documented default when unreadable | S |
| CC-DESC-08 | DC topology completeness | a DC known from the configuration NC but stopped appears with `reachable = false` and an error; nothing is dropped | 2dc |
| CC-DESC-09 | RODC and `fSMORoleOwner` staleness | `is_rodc` from the nTDSDSA object; a stale role owner is not reported as PDC after the cross-check | W |
| CC-DESC-10 | Write-group capability consistency (v1.1) | `PLAN` and `APPLY` always share one state; `SUPPORTED` only with `VERIFY_CONNECTION` `SUPPORTED` and at least one `WriteKind` wired; neither is ever `RESERVED`; a provider without the handlers answers `CAPABILITY_UNSUPPORTED` (UNIMPLEMENTED on the wire) and writes nothing | S |
| CC-SCH-01 | `DescribeSchema` | streams to `last = true`; `objectGUID` kind `GUID`, `member` linked with a link id, `msDS-User-Account-Control-Computed` constructed, `unicodePwd` secret; fingerprint equals `Describe`'s | S |
| CC-SCH-02 | Schema-driven secrets (LF-38) | every `attributeSchema` with `searchFlags` & (`0x80` or `0x200` or `0x1000`) is `secret = true`, including a seeded custom attribute flagged `0x200` only; each is refused in a filter and in an attribute list with `SECRET_ATTRIBUTE` | S (needs seed addition, §10) |
| CC-SCH-03 | `if_fingerprint_differs_from` equal | a single empty chunk with `last = true` | S |

### 9.2 ScopedSearch

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-SRCH-01 | Paged read of every user under the NC head, `page_size = 100` | every seeded user exactly once; more than one `SearchBatch`; the stream ends with `SearchCompleted`; no `sizeLimitExceeded` | S |
| CC-SRCH-02 | Root-bounded | with an OU root and `SUBTREE`, no entry is outside the OU's subtree; with `ONE_LEVEL`, only direct children; the root itself is returned when it matches | S |
| CC-SRCH-03 | Several roots, one nested in another | each object once; `RootCompleted` for each root | S |
| CC-SRCH-04 | Deleted root (delete an OU, then search it) | `DELEGATION_ROOT_GONE`, no entries, no fallback to a wider root (LF-31) | S |
| CC-SRCH-05 | Moved root | the search still resolves it by GUID and returns its subtree | S |
| CC-SRCH-06 | Hostile values as data: `Eq(cn, "*)(uid=*")`, a literal `*`, backslash, a comma-and-plus DN value, `"Zoë 😀"`, a GUID as `Guid` | each returns exactly the seeded object or nothing, never a widened set (LF-01 to LF-09, LF-16) | S |
| CC-SRCH-07 | Rejected inputs | unknown attribute and constructed attribute in a filter: `ATTRIBUTE_NOT_ALLOWED`; secret in a filter or an attribute list: `SECRET_ATTRIBUTE` (LF-22, 34, 37); `*` as attribute, no filter, no roots: `INVALID_ARGUMENT`; empty `And`, a 10,000-deep `Not`, a 20,000-character value: `FILTER_REJECTED` (LF-25, 28, 29) with no crash | S |
| CC-SRCH-08 | Filter widening attempts | `Substring` on a DN-syntax attribute, an `Eq` with an empty value, a bit match on a text attribute: `FILTER_REJECTED` with the rule id (LF-12, 15) | S |
| CC-SRCH-09 | Ranged attribute in a search | `member` of `GG-Big` returns `complete = false`, the first range (1,500 values on Samba with the explicit range request), and the entry is not completed by following ranges | S (Samba returns all 3,000 on a plain read: assert the request, not only the result) |
| CC-SRCH-10 | Referral | an injected continuation reference ends the stream with `UNEXPECTED_REFERRAL`, a count and no URL; no `SearchCompleted`; no page returned as complete (LF-32) | FI |
| CC-SRCH-11 | Global Catalog | a connection bound to port 3268 or 3269: `GLOBAL_CATALOG_NOT_ALLOWED` (LF-33) | S |
| CC-SRCH-12 | Typed decoding | for the seeded accounts: `accountExpires` ZERO, `MAX` and a timestamp; `pwdLastSet` ZERO; `lastLogonTimestamp` and `whenCreated` timestamps; `groupType` negative for security groups; `userAccountControl` flags; `objectGUID` and `objectSid` equal the canonical text from `ldbsearch` (rule 9) | S |
| CC-SRCH-13 | Pinned DC that answers with another DSA GUID (or a pin naming no DC of the forest) | `DC_PIN_MISMATCH` (`dc` names the DC observed), not `UNREACHABLE_DC`; no silent switch to another DC | S |
| CC-SRCH-14 | Cancel after the first batch | the connector releases the LDAP search and its pinned connection within 2 s; a second search succeeds; the open-operations gauge returns to 0 | S |
| CC-SRCH-18 | Page-size normalisation | `page_size` 0 pages at `Limits.max_page_size`; `page_size` 1,000,000 is clamped to it; neither returns an error and both return every seeded user exactly once | S |
| CC-SRCH-15 | Memory bound | reading 5,000 and 50,000 users with `objectGUID` only, peak heap growth does not depend on the result size (streaming, no buffering) | S, scale |
| CC-SRCH-16 | DC dies mid-stream | `UNREACHABLE_DC` with `dc.dsa_guid` set to the bound DC's, no `SearchCompleted`; a cancelled call is `CANCELLED` instead | S |
| CC-SRCH-17 | Unreadable root | a root under a deny ACE: `INSUFFICIENT_RIGHTS` or `OBJECT_NOT_FOUND`, and the harness's caller-side mapping treats both the same (LF-36) | S (needs seed addition); W for the exact DC behaviour |
| CC-SRCH-18 | `nTSecurityDescriptor` in the attribute list | `CAPABILITY_UNSUPPORTED` until T-0118 | S |
| CC-SRCH-19 | Failover to a second DC | with the pinned DC stopped and no pin, the search restarts on the other DC from the start of the unfinished root, with no duplicate entries in the final set | 2dc |

### 9.3 Read

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-READ-01 | `member` of `GG-Big` | the header has `complete = false` and the first range (0 to 1,499); chunks follow in order; the last has `terminal`; 3,000 distinct values; the connector issued explicit range requests (assert on the request, not only the result) | S |
| CC-READ-02 | `max_values_per_attribute = 2000` | 2,000 values, `member` in `truncated_attributes` | S |
| CC-READ-03 | Nested and circular groups | `GG-Cycle-A` returns its direct members only; no recursion, no hang | S |
| CC-READ-04 | Constructed attributes | `tokenGroups`, `tokenGroupsGlobalAndUniversal` (granted to the R1 identity through Windows Authorization Access Group, TM §6.3 R1) and `msDS-User-Account-Control-Computed` read on a base read, with the R1 identity and not an administrator; the same names in a `ScopedSearch` attribute list: `ATTRIBUTE_NOT_ALLOWED`. The locked seeded account shows the lockout bit from the computed attribute, not from `userAccountControl` | S where Samba computes it; W otherwise |
| CC-READ-05 | Not found | a random GUID and a deleted object's GUID: `OBJECT_NOT_FOUND` (no show-deleted) | S |
| CC-READ-06 | DN specials | an object whose CN has a comma, `+` and Unicode: `display_dn` parses back with P2 to the same RDNs; `object_guid` is stable across a rename | S |
| CC-READ-07 | Secrets and the SD | `unicodePwd`, `msDS-ManagedPassword`, `ms-Mcs-AdmPwd`: `SECRET_ATTRIBUTE`; `nTSecurityDescriptor`: `CAPABILITY_UNSUPPORTED` | S |
| CC-READ-08 | Absence is not emptiness | an attribute the identity cannot read is omitted exactly like an unset one; the harness documents that no caller may infer "not set" from omission for a security decision | S, W for confidential attributes |
| CC-READ-09 | A 50,000-value attribute | streamed in chunks each within `max_message_bytes`; no message above the limit; memory bounded | scale |
| CC-READ-10 | `include_child_count` (v1.6) | an OU with 0, 3 and 1,200 children; a non-container; an OU with a child the identity cannot read | `count` 0, 3 and 1,000 with `capped`; `ClassNotAllowed`; the unreadable child is not counted and `OBJECT_DELETE` of the OU still returns `NotLeaf` from the DC (a connector that decides leaf-ness from the count fails). `ScopedSearch` has no such field | S |

### 9.4 ReadPerDC

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-PDC-01 | Single-DC lab | one `PerDcResult` for the lab DC; `PerDcSummary` is `1/1 COMPLETE`; `lastLogon` of a never-logged-on seeded user is `ZERO`, not "never" | S |
| CC-PDC-02 | Typed values | `logonCount`, `badPwdCount` integers; times as `TimeValue` | S |
| CC-PDC-03 | A DC down | `PARTIAL`, the stopped DC listed with an error result, never dropped; the maximum over answered DCs is flagged a lower bound by the harness's reference reader | 2dc |
| CC-PDC-04 | The exact maximum | logons on different DCs: the maximum over a `COMPLETE` result equals the latest | 2dc |
| CC-PDC-05 | Object not yet replicated | the lagging DC answers `OBJECT_NOT_FOUND` as its result, the call still ends in a summary | 2dc |
| CC-PDC-06 | RODC | included with `ALL`, excluded with `WRITABLE`; its `lastLogon` is its own | W |
| CC-PDC-07 | Concurrency cap | with 20 DCs in scope the connector never runs more than `max_concurrent_ops_per_dc` against one DC and the requested `max_concurrency` is lowered | 2dc, scale |

### 9.4a ReadReplicationStatus and the decoder (v1.3)

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-REPL-01 | Single-DC lab | one `ReplicationDcResult`; summary `1/1 COMPLETE`; every requested attribute has an `AttributeOutcome` | S |
| CC-REPL-02 | Samba omits what Windows returns | an attribute the DC does not return is `NOT_RETURNED` with unset fields, never `0` and never `RETURNED` with an empty list that reads as healthy | S |
| CC-REPL-03 | Two-DC lab, one stopped | `PARTIAL`, the stopped DC has an error result and is counted in `dcs_in_scope`, the other is read | 2dc |
| CC-REPL-04 | Neighbour values | on Windows, partition GUID, source DSA GUID, last attempt, last success, failure count and Win32 result equal `repadmin /showrepl /csv` for the same DC | W |
| CC-REPL-05 | Failure injected | stop replication to one partner: `consecutive_failures` > 0 and `last_result_win32` equal the DC's own; `last_success` unchanged | W |
| CC-REPL-06 | Right withheld | an account without the replication-monitoring right: `PERMISSION_DENIED` per attribute, summary still `COMPLETE` for DCs read, no write attempted | W |
| CC-REPL-07 | More than 100 DCs | `LIMIT_EXCEEDED` before any directory call | S (fake `Describe`) |
| CC-REPL-08 | Concurrency | never more than `max_concurrent_ops_per_dc` against one DC | 2dc, scale |
| CC-REPL-09 | Binary form | no request reaches the DC with `;binary` (FI proxy asserts the attribute list on the wire) | FI |
| CC-REPL-10 | Entra | `CAPABILITY_UNSUPPORTED` | E |
| CC-REPL-11 | Wrong attribute | an unspecified or unknown `ReplicationAttribute` value is `INVALID_ARGUMENT`; a DN-shaped partition is unrepresentable | S |
| CC-REPLXML-01 | Captured fixtures | each `Decode*` returns the expected typed values from XML captured on Windows Server 2016, 2022 and 2025 (fixtures committed under `testdata/`, capture runbook in T-1519) | W |
| CC-REPLXML-02 | Hostile DC | FI proxy returns a billion-laughs, an external-entity and a 64 KiB+1 value for `msDS-ReplAllInboundNeighbors`: the result is `DECODE_FAILED`, the process memory stays under the X6 bound, no outbound connection is made (network namespace check) | FI |
| CC-REPLXML-03 | Unknown field | a document with an added element decodes; the element is counted, not exposed | S |
| CC-REPLXML-04 | Time and GUID formats | malformed time is `bad_time`, never zero or now; GUID byte order matches rule 9 | S |
| CC-REPLXML-05 | Metadata without values | `DecodeAttrMetaData` on an object with a changed `unicodePwd` returns name, version, time, DSA, USN and no value bytes | W |

### 9.4b `userParameters` and `attr/tsprops` (v1.5, T-1567)

The decoder's own cases are spec reports-terminal-services AC-TS04, -05, -10 and -11 and the FF-TS1
properties. AC-TS07 runs end to end as TS8 (T-1733). These are the contract-level cases.

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-TS-01 | Windows fixtures | `Read` of each T-1565/T-1890 fixture user (TSP-W01 to TSP-W18) returns `TsPropertiesValue` whose fields equal the fixture's expected file, which was checked against ADUC (spec V4) | W |
| CC-TS-02 | Never raw | `Read`, `ScopedSearch` and `ChangeFeed` (once served) asking for `userParameters`, `userparameters`, `userParameters;binary` and the OID return only `TsPropertiesValue`, never `octets` or `text`. This holds with the live schema (syntax 2.5.5.12, which would otherwise route to `text`), with `DefaultSchema`, and with a schema that lacks the attribute. A value forced across a `ValueChunk` boundary is typed too, and so is `wirevalue.Of` called directly the way the `Plan` before-image calls it. A wire capture (FI proxy) of each response has no byte of the fixture's `ReservedData` sentinel | S, FI |
| CC-TS-03 | Absent and gated | `Read`, with readability proved, of a user with no `userParameters`, one with signature "Q", and one without `CtxCfgPresent`: each gives `state: NOT_CONFIGURED` with no field `UNREADABLE` (FR-TS03, AC-TS04). A `Read` that names the attribute **by OID** (`1.2.840.113556.1.4.138`) for a user whose blob is set gives `CONFIGURED`. The DC returns the value under the name `userParameters`, so a builder that filters returned attributes by the requested string would drop it and fall into the absent path | S |
| CC-TS-04 | Read right withheld | The connection identity is denied `READ_PROPERTY` on `userParameters` by (a) a per-object deny ACE on one user and (b) an OU-inherited deny on the property set. `Read` gives `NOT_CONFIRMED`, `read_denied` for both, never `NOT_CONFIGURED`. An identity that cannot read the DACL, and a connection with no clean rights check in the current epoch, give `NOT_CONFIRMED`, `readability_unknown`. So do: a session bound as an identity other than the rights check's; a target user in another domain of the forest; and a base read served by an RODC. A deny ACE on (c) Everyone or Authenticated Users, (d) a SID in the identity's `sIDHistory`, and (e) a domain-local group of the target's domain gives `read_denied`, never `NOT_CONFIGURED`. An ACE with (f) the user class GUID as object type applies, and one with (g) an object-type GUID the snapshot cannot resolve gives `readability_unknown`. A user with the attribute absent in `ScopedSearch` gives `NOT_CONFIRMED`, `readability_not_evaluated`. On Windows, each `sd.Grants` answer equals the DC's own (an LDAP read as that identity). Samba rows do not count as evidence of the access check | S, W |
| CC-TS-05 | Hostile DC | The FI proxy returns a 65,536-unit value, a lone surrogate, `TSPropertyCount` 65,535 with no data, and 1,000 duplicate properties. Each gives a typed `UNREADABLE` with the spec §4 reason, the call finishes within the spec §4 rule 10 budget, and connector memory stays inside T6 | FI |
| CC-TS-06 | Not filterable | A `ScopedSearch` filter naming `userParameters` (by name, other case and OID) in each node type (equality, substring, presence, ordering, approximate, extensible, in-chain) is `INVALID_ARGUMENT`. So is a sort or VLV key naming it. The proxy shows no search | S |
| CC-TS-07 | Not writable | `OBJECT_UPDATE` and `OBJECT_CREATE.initial` naming it by name, other case and OID, and with `;binary`, each give `ATTRIBUTE_NOT_ALLOWED` and no directory write (a CC-WK-07 row). So does a schema that gives OID 1.2.840.113556.1.4.138 another name, edited under that name. Runs live from T-1738 | S |
| CC-TS-08 | Entra | The Entra provider's `DescribeSchema` does not list it, and a `Read` naming it is `INVALID_ARGUMENT` | E |
| CC-TS-09 | Feed | `ChangeFeed` after (a) a value set: `SET` with `TsPropertiesValue`; (b) the value cleared: `SET` with one `NOT_CONFIRMED`, `readability_not_evaluated`, never `CLEARED`; (c) Windows only: a deny-read ACE for the connection identity added after the cookie does not surface as a clear of `userParameters`. Only a Windows pass of (c) lets a contract amendment change (b) to `NOT_CONFIGURED`, `absent` (§5.9.5) | S, W |
| CC-TS-10 | Flag survives reload | After `DescribeSchema` replaces `DefaultSchema`, after `With` adds an entry for the attribute without the flag, and against an FI schema that maps the name `userParameters` to another OID or that gives OID 1.2.840.113556.1.4.138 another name: `AttributeSchema.not_filterable` is true and CC-TS-06 still holds | S, FI |

### 9.5 ChangeFeed

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-FEED-01 | `prime` | exactly one batch, `cycle_complete`, zero changes; the cookie's issuer equals the DC from `Describe` (`dsa_guid`, `invocation_id`); `highest_committed_usn_before` and `issued_at` set; no object data on the wire | S |
| CC-FEED-02 | Create, modify, rename, move, delete a user after a prime, then `resume` | the changes arrive with the right `state` (`LIVE`, then `DELETED` for the delete); the delete carries the tombstone DN and the GUID; applying them to a reference inventory gives the directory's state | S |
| CC-FEED-03 | `resume` with nothing changed; the same cookie resumed twice | an empty batch with `cycle_complete` and a newer `issued_at`; the same cookie yields the same changes (replay-safe) | S |
| CC-FEED-04 | One member added to and removed from `GG-Big` | one `VALUES_ADDED` of that single value and later one `VALUES_REMOVED`, never a 3,000-value `SET`; the decoder is not the range loop | S (the Samba `0-0` removal form); W (T-1257: Windows sends the same `member;range=0-0` removal and `;range=1-1` addition; `decodeIncrementalName` accepts both unchanged; removing two members in one cycle gives one `VALUES_REMOVED` of two values) |
| CC-FEED-05 | Password reset after a prime | `pwdLastSet` changes; no `unicodePwd`, `ntPwdHistory`, `lmPwdHistory`, `supplementalCredentials` or `dBCSPwd` appears in any batch under any name; `secret_attributes_dropped` is reported | S |
| CC-FEED-06 | The bind account lacks Get-Changes | the feed works (object-security mode); the harness proves the account holds no replication right | S |
| CC-FEED-07 | Edited `issuer.invocation_id` | `STALE_COOKIE` `INVOCATION_ID_CHANGED` before any batch | S (synthetic cookie edit on a real DC) |
| CC-FEED-08 | `highest_committed_usn_before` raised above the DC's | `STALE_COOKIE` `USN_ROLLBACK` before any batch | S |
| CC-FEED-09 | Edited `issuer.dsa_guid` | `STALE_COOKIE` `ISSUER_MISMATCH` | S |
| CC-FEED-10 | `issued_at` set to the smaller lifetime minus the margin, and just inside it | `COOKIE_TOO_OLD` at and beyond the boundary, a normal batch just inside | S |
| CC-FEED-11 | Corrupted `provider_state` | `STALE_COOKIE` `SERVER_REJECTED` (result 2 or 12 on both; Windows puts `0000203D` in the diagnostic text only, never the result code); classified on the result code | S; W for the Windows code |
| CC-FEED-12 | Unknown `format_version` | `STALE_COOKIE` `COOKIE_FORMAT_UNKNOWN` | S |
| CC-FEED-13 | The issuing DC is down | `UNREACHABLE_DC` (retry the same DC), not `STALE_COOKIE`; no silent switch | S |
| CC-FEED-14 | Cut-off stream | kill the stream after a batch: the caller's last committed cookie resumes, and the union of both runs equals an uninterrupted run (property test) | S |
| CC-FEED-15 | Rename a parent OU | its children are **not** in the feed (DM-19.I5); the harness's reference applier re-derives their DNs from the parent | S measured; W |
| CC-FEED-16 | Apply order | shuffling the apply order of the changes in a cycle gives the same final inventory | S |
| CC-FEED-17 | `start = full` on AD | `CAPABILITY_UNSUPPORTED` | S |
| CC-FEED-18 | `attributes = ["*"]` | `INVALID_ARGUMENT`; the mandatory set is present on every change | S |
| CC-FEED-19 | Restore the DC from a backup | `INVOCATION_ID_CHANGED` on the next call | W (**not yet run**: needs a snapshot rollback of the shared dc1; the primitive does not read `invocationId` yet, T-1257 follow-up) |
| CC-FEED-20 | A non-administrator identity: does the feed show tombstones? | the observed answer is recorded (Samba, T-2056: invisible without read on `CN=Deleted Objects`, visible with `LCRPRC` there; that read right is the one the account is documented to need, alongside Replicating Directory Changes on Windows `[UNVERIFIED]`, T-2185), and `Describe`'s `FEED_DELETIONS` state is made consistent with it; a missing delete is caught by the reconcile in the harness's reference loop | W |
| CC-FEED-21 | A cycle with `MoreResults` and the byte limit | a mid-cycle `cookie_after` resumes correctly; batch boundaries hold | W (T-1257: 2,500 changes with 900-byte descriptions arrived in 6 pages, `More` set on page 1; resuming from the page-1 cookie returns the same set) |
| CC-FEED-22 | ACL change that hides, then re-exposes, an object; an inheritable-ACE change on a parent | the feed's behaviour is recorded; the reconcile finds the difference (§6.5) | W (T-1257: a deny ACE for the connector identity, on the object or inherited from the parent, stops all changes to it reaching the feed, with no delete-like entry; removing the ACE does **not** replay the changes made while hidden or announce the object, so only the reconcile recovers them, as §6.5 item 2 says; a control modify before each deny was seen) |
| CC-FEED-23 | DirSync request on the wire | the DirSync control is sent critical with flags exactly `0x1 \| 0x80000000`, base is the NC root, show-deleted is attached, and the extended-DN control (flag 0, so link-value DNs carry `<GUID=…>`; **non-critical**, T-2056) is the only other control (captured by the proxy). The decoder takes the plain DN from the extended form (`plainDN`) and the member target GUID from it, so an add/remove patch can name its edge without a resync | FI |
| CC-FEED-24 | Entra delta | `prime` and `full` work; `@removed` gives `DELETED`; `members@delta` gives added and removed; an expired token and `410` give `DELTA_TOKEN_EXPIRED`; a 429 gives `THROTTLED` with `retry_after` | E |
| CC-FEED-25 | Secret named in a feed request | `unicodePwd`, the seeded `0x200`-only attribute and a LAPS attribute each fail the call with `SECRET_ATTRIBUTE` before any DirSync call (the harness's DC-side operation counter shows none); the same request without them succeeds | S (needs seed addition, §10) |

### 9.6 Cross-cutting

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-ERR-01 | The same cause on both transports | the same `ErrorCode`, `retry` and detail type for each of the typed failures of §7 | S |
| CC-ERR-02 | Canary scan | known canaries (a bind password, a filter value, an attribute value, a cookie) never appear in any `message`, log line or span of any failure above | S |
| CC-ERR-03 | Reserved and unsupported operations | `Describe` lists them; no RPC exists for the two reserved names (`ReadSecret`, `VerifyUser`) | S |
| CC-TR-01 | Message size | no message of any operation exceeds `max_message_bytes` on either transport | S |
| CC-TR-02 | Tenant | the remote target rejects a call whose certificate names another tenant before any provider code runs; no message has a tenant field (P2) | S (remote only) |
| CC-TR-03 | Cancellation over the tunnel | cancelling a stream on the remote transport releases the connector's DC resources as the embedded one does | S |
| CC-TR-04 | Deadline | a deadline that expires gives `DEADLINE_EXCEEDED`, the DC resources are released, and no partial result is reported as complete | S |
| CC-DATA-01 | Codec round trip | for the GUID, SID and time codecs of §5.4, every value of the P3 corpus round-trips through the contract on both transports, including the `0`, `MAX` and out-of-range FILETIMEs | S |

### 9.7 Samba and Windows coverage

| Behaviour | Samba lab | Needs |
| --- | --- | --- |
| Paging, ranges (explicit), codecs, filters and rejections, referrals (injected), GC refusal, error mapping, DirSync object-security basics, cookie pre-checks, secret stripping, streaming and cancellation | yes (S, FI) | n/a |
| Unranged reads | **false-pass**: Samba returns all values. Cases assert the request | the explicit-range assertions in CC-READ-01 and CC-SRCH-09 |
| `MoreResults` and the byte limit | cannot be exercised (Samba never sets it) | W (CC-FEED-21) |
| Tombstone visibility to a non-admin in an object-security feed; ACL-driven visibility; removal encoding of link values; restore and `invocationId` | Samba's code path differs; a Samba pass proves nothing | W (CC-FEED-04, 19 to 22) |
| Multiple DCs: failover, per-DC maxima, partial coverage, replication lag | no (one DC) | 2dc tier (T-0049), then W |
| RODC behaviour, `fSMORoleOwner` staleness | no | W |
| Windows diagnostic text (`0000203D`, `00000057`); the result codes (2, 12) are proven on both | partial | W |
| Entra delta, throttling, token expiry | no | E (Entra test tenant) |
| 50,000-user and 50,000-member scale | partial | scale tier (T-0049) |

### 9.8 VerifyConnection and the write group (v1.1, v1.2)

`VerifyConnection` cases land with T-0096 (AD) and T-0097 (Entra). Cases marked **K0** run as soon as
the `Plan`/`Apply` handlers exist (T-0098), with no `WriteKind`, because steps 1 to 4 of §8.1 come
before the kind check. Cases marked **K1** need the first concrete kind and are written with it. All
TM-F-RIGHTS and TM-F-T0GUARD proofs (T-0066) are drawn from this table. v1.2 adds CC-VER-15,
CC-VER-16 and CC-WRITE-17 to -22 for TM-D23 rules 7 to 11 and the constant limits, and changes CC-VER-13 and CC-WRITE-16
(the "Proof additions to TM-F-T0GUARD" of TM §6.2). **R** marks a case that restarts the
connector process inside the test.

| ID | Case | Expectation | Lab |
| --- | --- | --- | --- |
| CC-VER-01 | Correctly delegated identity | `header` first, `completed` last; verdict `PASS`; V7 `PASS`; no block finding; a `MISSING_RIGHT` for each enabled family whose rights were deliberately not granted | S |
| CC-VER-02 | Identity in Domain Admins directly, through a nested group, and through its primary group | `REFUSED`; one `TIER0_GROUP_MEMBERSHIP` per path with `object` = Domain Admins, basis C1, hops in order, `primary_group_edge` on the primary-group path | S |
| CC-VER-03 | Identity in Account Operators | `REFUSED`, `TIER0_GROUP_MEMBERSHIP`, basis C1 | S |
| CC-VER-04 | GenericAll on the Domain Controllers OU | `EXCESSIVE_RIGHT` on the OU, basis C6, `GENERIC_ALL`, `ace` source | S; W for exact ACE semantics |
| CC-VER-05 | Write property `member` on a C1 group | `EXCESSIVE_RIGHT`, `WRITE_PROPERTY` with `member`'s `schemaIDGUID`, source `allowedAttributesEffective` | S |
| CC-VER-06 | Reset-Password inherited onto AdminSDHolder-protected users | `EXCESSIVE_RIGHT`, `CONTROL_ACCESS` with the Reset-Password `rightsGuid`, `ace` source with `inherited` | W (SDProp) |
| CC-VER-07 | Constrained delegation to `ldap/<DC>`; listed in a DC's RBCD attribute | `DELEGATION_CONFIGURED` `CONSTRAINED`; `RESOURCE_BASED` with `object` = the DC | S |
| CC-VER-08 | A `tier0` object the identity cannot read (deny ACE); a second domain unreachable | V7 `COULD_NOT_VERIFY`, verdict `COULD_NOT_VERIFY`, a `COULD_NOT_VERIFY` finding naming the object, `write_gate_openable = false`; never `PASS` (FR-11) | S (seed T-0158), FI |
| CC-VER-09 | WRITE_DAC on a managed, non-`tier0` OU | V9 `EXCESSIVE_RIGHT` warn with `family`; verdict stays `PASS` | S |
| CC-VER-10 | Fingerprints | two runs give identical fingerprints for the same exposures; a different right or group path gives a different one; each equals the DM-24.I4 recipe recomputed by the harness | S |
| CC-VER-11 | Read-only run | the proxy sees no add, modify, delete or modDN during the run; the SD-flags control never asks for the SACL | FI |
| CC-VER-12 | Stream cut before `completed` | the harness's caller records `FAILED` (`run_interrupted`); the connector's gate does not change | S |
| CC-VER-13 | Entra: `Directory.ReadWrite.All` granted; a directory role active and one eligible; a second certificate on the app; a certificate on the service principal; an **unexpired** client secret on the app and one on the service principal; a secret with no `end`; a secret whose `start` is in the future; an **expired** secret on the app; an owner on the app; `User.Read.All` missing; a permission beyond the rows. Then a second tenant fake with the unexpired secrets only | EV3 block for the permission and both roles; `ENTRA_EXTRA_KEY_CREDENTIAL` EV5 warn with `key_id`, once with `holder` `APPLICATION` and `object` = the application id, once with `SERVICE_PRINCIPAL` and `object` = the service principal id; `ENTRA_PASSWORD_CREDENTIAL` **EV3 block** for each unexpired secret (both holders, the no-`end` secret and the future-`start` secret) and **EV5 warn** for the expired one, each with `key_id`, validity and the right `holder`; the expired secret's fingerprint differs from the one the same `key_id` gives under EV3. Second fake: verdict `REFUSED`, EV3 `FAIL`, `write_gate_openable = true`; a `Plan` is refused `OVERPRIVILEGED` (count 2) until an override acknowledges both secret fingerprints. The fake's `secretText` and `hint` values appear in no message, log line or span; EV5 warn with the owner; EV4 `MISSING_RIGHT` block; EV5 `EXCESSIVE_RIGHT` warn | Graph fake in CI; E |
| CC-VER-14 | `tier0_set` | includes the lab's C1 groups and their transitive members, `krbtgt`, the DC and its OU, AdminSDHolder and the NC heads, each with its bases; `designated_tier0` inputs appear as `CUSTOMER_DESIGNATED` | S |
| CC-VER-15 | `correlated_tier0` (v1.2, rule 8): an AD run with a user and a group listed with basis C16, the identity being a member of that group; separately an entry with basis C1, one with no basis, one with no object; an Entra run with an E5 entry | the AD entries appear in `tier0_set` with basis C16; V7 `TIER0_GROUP_MEMBERSHIP` with `object` = the group and basis C16; each malformed entry is `INVALID_ARGUMENT` before any directory call and the gate keeps its previous run; the Entra entry appears with E5 | S; Graph fake |
| CC-VER-16 | Shrink record (v1.2, rule 8): run 1 with `designated_tier0` {A, B} and `correlated_tier0` {C}; a `Plan` whose context designates D; run 2 with {A} and {}; run 3 with {A, E}; run 3' instead with {E} only; restart, then run 4 with {} | after run 2: one `tier0_set_shrink` record on the connector host listing B (`CUSTOMER_DESIGNATED`, run input), C (C16, run input) and D (`CUSTOMER_DESIGNATED`, request context, with its `tier0_revision`); `tier0_inputs_dropped = 3`; the run's verdict is unchanged. Run 3 writes none; run 3' lists A (a swap is compared as a set). Run 4 after the restart lists the previous epoch's entries from the persisted baseline. A baseline file deleted after a restart gives `tier0_baseline_missing` and no comparison; deleted **without** a restart, run 2 still writes its record from the in-memory set and `tier0_baseline_missing` is also recorded. On a Windows host the same records, `tier0_baseline_missing` included, are in the Windows event log. **Record failures (sub-cases):** (i) the baseline path made unwritable (or the volume full) before run 2: run 2's stream ends with `LOCAL_RECORD_FAILED`, no `completed`; the next `Plan` is `ACTIVATION_REFUSED_OVERPRIVILEGED` `LOCAL_RECORD_FAILED` even though run 1's gate was open; after the path is restored a new run completes and reopens the gate. (ii) On Windows, the event source made unwritable: the same outcome. (iii) The baseline made unwritable after run 1, then a `Plan` whose context designates F: the call is `ACTIVATION_REFUSED_OVERPRIVILEGED` `LOCAL_RECORD_FAILED` with no directory call, and the gate stays closed. (iv) Kill the process right after a call that designates G returns: after restart, a run omitting G lists G (the append was durable before the call returned). Identifiers only (CC-WRITE-13 canary) | S, R; W for the event log |
| CC-WRITE-01 | TM-F-T0GUARD, server guard off: `Plan` and `Apply` on a Domain Admins member, Domain Admins, the DC computer, a GPO linked to the DC OU, AdminSDHolder | `TIER0_REFUSED` stage `CONNECTOR_SET`; the DC-side operation counter shows **no directory call** | S, K0 |
| CC-WRITE-02 | A user added to Domain Admins after the last `VerifyConnection` | `TIER0_REFUSED` stage `LIVE_REREAD`; reads only, no write | S, K1 |
| CC-WRITE-03 | `Tier0Context` absent; no statement for the target (only one for another object); `correlation` unset; `computed_at` unset; `computed_at` 16 minutes old or 6 minutes in the future; two statements for the target, one `no_hybrid_link` and one `peers` | `TIER0_REFUSED` `CONTEXT_MISSING` (absent, no statement, `correlation` unset, `computed_at` unset), `CONTEXT_STALE` (old, future) or `CONTEXT_CONTRADICTED` (the pair); no directory call | S, K0 |
| CC-WRITE-04 | C16: statement lists a peer with `peer_tier0`, once each as `candidate`, `matched` and `broken` | `TIER0_REFUSED` `REQUEST_CONTEXT` with basis C16; no directory call | S, K0 |
| CC-WRITE-05 | A peer whose evidence matches neither the target's anchor nor its SID | `TIER0_REFUSED` `CONTEXT_CONTRADICTED`, no write | S, K1 |
| CC-WRITE-06 | Inconsistent peer, one per case: `UNSPECIFIED` state; `peer_tier0` with no basis; `peer_kind` `UNSPECIFIED`; `peer_kind` equal to the connection's own kind; `evidence` unset with `peer_tier0` false. And a designated target | `TIER0_REFUSED` `REQUEST_CONTEXT` for each, before any directory call; basis `CUSTOMER_DESIGNATED` for the designation | S, K0 |
| CC-WRITE-07 | Write gate: no run since start; run older than the maximum age; V8 fail; V7 `COULD_NOT_VERIFY` with an override; V7 fail with an override missing one fingerprint; V7 fail fully acknowledged | `ACTIVATION_REFUSED_OVERPRIVILEGED` with `NOT_VERIFIED`, `STALE`, `INSUFFICIENT`, `COULD_NOT_VERIFY`, `OVERPRIVILEGED` (count 1); the last passes the gate | S, K0 |
| CC-WRITE-08 | A fully acknowledging override and a `tier0` target | still `TIER0_REFUSED`: an override never opens TM-D2 | S, K0 |
| CC-WRITE-09 | Entra: targets holding a role (E1), a role-assignable group, its member and its owner (E2), the owner of a privileged app (E3), a Directory Synchronization Account (E4), and an object correlated with AD `tier0` through the statement (E5) | `TIER0_REFUSED` before any Graph call (the fake's call log is empty after the gate's reads) | Graph fake, K0; E |
| CC-WRITE-10 | `WRITE_KIND_UNSPECIFIED` on a non-`tier0` target with an open gate | `INVALID_ARGUMENT`; `Describe` still reports `PLAN` and `APPLY` `UNSUPPORTED` | S, K0 |
| CC-WRITE-11 | `Apply` without a precondition; with a wrong `plan_digest`; after the target changed; retried after a successful write | `INVALID_ARGUMENT`; `INVALID_ARGUMENT` `PlanDigestMismatch` with no directory call; `TARGET_CHANGED` with nothing written; `ALREADY_APPLIED` with `read_back` | S, K1 |
| CC-WRITE-12 | Both transports, every refusal above | the same code, stage and gate state (extends CC-ERR-01); the remote connector's local log has the step key, attempt, acting principal and plan digest of each call, refusals included (TM-TB6-T5) | S |
| CC-WRITE-13 | Canary scan of the write group and `VerifyConnection` | no credential, attribute value, key material or peer list appears in any `message`, log line, span, `tier0_set_shrink` record or persisted baseline (extends CC-ERR-02) | S |
| CC-WRITE-14 | Touched set beyond the target (first kind with a second touched object, for example add-member: the user and the group): (a) the group's statement lists a `candidate` peer with `peer_tier0` (Entra E2 group); (b) the context has a statement for the user only; (c) the group is in `designated`; (d) the group's statement is 16 minutes old | (a) `TIER0_REFUSED` `REQUEST_CONTEXT`, basis C16, `object` = the group; (b) `CONTEXT_MISSING`, `object` = the group; (c) `REQUEST_CONTEXT`, `CUSTOMER_DESIGNATED`; (d) `CONTEXT_STALE`. All before any directory call (step 6) | S, K1 |
| CC-WRITE-15 | A target that became `tier0` through a **live** basis after the last `VerifyConnection`: (a) granted Get-Changes and Get-Changes-All on the domain head (C11); (b) `TRUSTED_FOR_DELEGATION` set (C12); (c) an OU into which a DC computer was moved (C6); **(d) C17 (TM-D26): a user granted `WRITE_DAC` on the domain head, and separately a user made the owner of `CN=AdminSDHolder`, with no `VerifyConnection` in between; (e) C18: a user who had a foreign `-512` SID added to `sIDHistory`, and separately a group that had one added with an ordinary user as member (C2 through C18); (f) fail closed: the head DACL made unreadable, and a request on a target whose `sIDHistory` read errors** | `TIER0_REFUSED` `LIVE_REREAD` with basis C11, C12, C6, **C17, C18 or `UNKNOWN` for (f)**; reads only, no write. Cases (d) and (e) also assert that nothing is read from the connector's set or the request context to reach the verdict (the pre-write answer is the same with the set emptied) | S, K1 |
| CC-WRITE-16 | Residual R-T0SET-1 (TM-R16) after v1.2: after the last `VerifyConnection`, (a) a GPO newly linked to an OU that holds a Domain Admins member's account and is not a C6 OU; (b) a GPO that reaches a DC only through loopback processing; then each GPO is written | the connector does **not** refuse either (C9 other reach is **set**), and the case asserts that; after the next `VerifyConnection` the same writes are `TIER0_REFUSED` `CONNECTOR_SET`, basis C9. The test pins the residual so that narrowing it is a deliberate change. The direct-link case moved to CC-WRITE-20 | S, K1 (the first kind that can target a GPO) |
| CC-WRITE-17 | Rule 7, `computed_at` as-of, run through `directory/client` with the server's inventory frozen: the correlation was last evaluated 16 minutes ago and the statement is assembled now; then the same with the live re-read enabled | without the live re-read, `computed_at` is the evaluation time 16 minutes ago and the connector refuses `TIER0_REFUSED` `CONTEXT_STALE`; with it, `computed_at` is the re-read time and the call passes the Tier-0 steps. The harness asserts that `computed_at` is never later than the as-of of any fact the statement used | S (server and connector), K0 |
| CC-WRITE-18 | Rule 8, ratchet: request 1's context marks target X `tier0` through a C16 peer (refused `REQUEST_CONTEXT`) and designates Y; request 2 on X with a statement saying `no_hybrid_link`, and on Y without the designation; then a `VerifyConnection` whose inputs omit X and Y; then request 3 on X. Separately, a request 1 whose statement for X is 16 minutes old | request 2 is `TIER0_REFUSED` `CONNECTOR_SET`, basis C16 for X and `CUSTOMER_DESIGNATED` for Y, before any directory call; the verification writes the `tier0_set_shrink` record listing X and Y as request-context entries; request 3 passes the Tier-0 steps. The stale request 1 is refused `CONTEXT_STALE` and adds no mark | S, K0 |
| CC-WRITE-19 | Rule 9, override logging: V7 `FAIL` with two blocking findings; a `Plan` with a fully acknowledging override on a `tier0` target (admitted at step 2, refused at step 4); a `Plan` with the same override after a run whose V7 is `PASS` | the first call's local log line carries `override_id`, acknowledged count 2 and listed count 2, beside the step key, attempt, acting principal, plan digest and refusal stage, and no fingerprint value; the second carries no override fields. Both transports | S, K0 |
| CC-WRITE-20 | Rule 10, direct C9 links live: after the last `VerifyConnection`, a new GPO linked (a) to the Domain Controllers OU; (b) there with the link disabled (`0x1`); (c) to the domain head; (d) to a C15 site; (e) to the Domain Controllers OU after that OU was renamed; (f) the fault proxy returns a malformed `gPLink` on the Domain Controllers OU; (g) the fault proxy returns the target GPO with a `cn` that does not parse as a GUID | each write on the GPO is `TIER0_REFUSED` `LIVE_REREAD`, basis C9, before the next verification; (e) is found through `wellKnownObjects`; (f) and (g) count as `tier0` ((g) with no `gPLink` read). The proxy log shows `gPLink` read with base scope on exactly the SOMs of §8.1. Codec unit tests cover GUID case, `LDAP://` prefix case, two links to one GPO and a `cn` that is not a GUID | S, FI, K1 (the first kind that can target a GPO) |
| CC-WRITE-21 | Rule 11, `tier0` after the write: the fault-injection proxy holds the modify on user X after step 7; during the hold X is added to Domain Admins; then the modify is released | `Apply` returns `APPLIED` with `tier0_after_write` = X, basis C2; the connector's local log has the entry; the pipeline's Verify records the step `verify_failed` with reason `tier0_after_write` and raises the security alert above the `scope_changed` alert; with step 9 disabled in a test build, the server's own Verify still records it (T-0129). **Sub-case, step-9 read fails:** the same hold, with no membership change, and the fault proxy drops (then, separately, errors) every read after the released modify: `Apply` returns `APPLIED` with `tier0_after_write` = X with an **empty basis**; the local log (and the Windows event log on W) has the entry; the pipeline records `verify_failed` `tier0_after_write` and raises the same alert | S, FI, K1; W for the event log |
| CC-WRITE-22 | The limits are build-time constants (§8.2): (a) the harness enumerates the connector's configuration schema, flags, environment variables read and (on Windows) registry values, and the request and `Describe` messages; (b) it starts the connector with every candidate name for the three limits set to large values (`max_statement_age`, `max_verification_age`, `clock_skew` and their spellings) and sends a statement 16 minutes old and runs a gate check on a 27-hour-old run; (c) a source check finds the three values defined once as constants and referenced by the gate and F3 only | (a) no setting, field or flag names any of the three limits; (b) the statement is `CONTEXT_STALE` and the gate `STALE` whatever is set; (c) passes. (c) runs in the connector's unit tests on every merge (T-0098) | S, K0 |

**Write kinds (v1.4, T-1581).** Every case below needs its kind wired, so all are **K1**. Each
kind of §8.10.1 has at least one case; the `Lab` column says where it runs. **FI** is the
fault-injection proxy. Every case also runs the §8.1 guard first: a `tier0` target of each kind
is `TIER0_REFUSED` before the kind's code (CC-WK-28).

| ID | Kind | Case | Expectation | Lab |
| --- | --- | --- | --- | --- |
| CC-WK-01 | create | user, group (each scope, security and distribution), computer, contact and OU under a non-Tier-0 OU | each object exists with the derived `objectClass`, `groupType`, `userAccountControl` (user 512 or 514, computer 4096 or 4098) and only the planned attributes; `read_back` equals the plan | S, W |
| CC-WK-02 | create | the same step retried after success; a pre-existing identical object created before `plan_observed_at`; a different object at the name | `ALREADY_APPLIED` with `read_back`; `INVALID_ARGUMENT` `NameInUse` (not adopted); `NameInUse` | S |
| CC-WK-03 | create | enabled user with `secret_input`; enabled user without; disabled user without; `has_secret_input` true with no value | the first logs on in the lab and the password never appears in any log, span, error or response (canary, CC-WRITE-13); `EnabledNeedsPassword`; created disabled; `SecretInputMismatch`. Over a non-TLS channel: `TRANSPORT_SECURITY`, nothing written | S, W |
| CC-WK-04 | create | the parent is a Tier-0 container (the Domain Controllers OU, AdminSDHolder's container), is designated, or its statement is missing | `TIER0_REFUSED` (step 6 for the touched parent) before any directory call | S |
| CC-WK-05 | update | `SET`, `CLEAR`, `ADD_VALUE`, `REMOVE_VALUE` on single- and multi-valued attributes | the proxy log shows one `ModifyRequest` with delete-old + add-new and no `replace`; the after-state is read back | S, FI |
| CC-WK-06 | update | the value changes between Plan and Apply (a second writer) | `TARGET_CHANGED`, nothing written; the second writer's value survives | S, FI |
| CC-WK-07 | update | every deny-listed attribute, by name, other case, OID and `;binary` option; an unreadable attribute; an unknown attribute | `ATTRIBUTE_NOT_ALLOWED` for each, no directory write; a limit overrun (65 edits, 1001 values) is `LIMIT_EXCEEDED` | S |
| CC-WK-08 | update | retried after success; `manager` set and cleared; an edit that changes a key in a designated dynamic-rule scope | `ALREADY_APPLIED`; `directReports` appears on the manager; the §8.9 refusal (CC-WRITE-27) holds | S |
| CC-WK-09 | delete | a leaf object; a non-leaf OU; an object protected from accidental deletion | deleted; `NotLeaf`, nothing deleted; `INSUFFICIENT_RIGHTS`, the DACL unchanged | S, W |
| CC-WK-10 | delete | retried after success | `ALREADY_APPLIED` (found deleted by GUID) | S, W |
| CC-WK-11 | delete | Plan with the Recycle Bin on and off | class `Lossy` and `Irreversible` respectively, with the reason; the Descriptor worst case is `Irreversible` | W |
| CC-WK-12 | move | within one domain between two non-Tier-0 OUs | parent GUID changes, RDN unchanged; the old parent, new parent and target all had statements checked | S, W |
| CC-WK-13 | move | into the Domain Controllers OU; out of a Tier-0 OU; to another domain's OU; retried after success | `TIER0_REFUSED` (new parent, then old parent); `CrossDomainMoveUnsupported`; `ALREADY_APPLIED` | S |
| CC-WK-14 | rename | a user, group, computer and OU; a name taken under the parent | RDN changes, `sAMAccountName` and `userPrincipalName` do not; `NameInUse` | S, W |
| CC-WK-15 | rename | a name with `,` `+` `"` `\` `<` `>` `;` `=` and a leading `#` or space; retried after success | built by the DN type and stored as the literal value; `ALREADY_APPLIED` | S |
| CC-WK-16 | restore | an object deleted with the Recycle Bin on, restored to its old and to a new parent | restored with its attributes and links; the restored object is live | W |
| CC-WK-17 | restore | the Recycle Bin off; past `msDS-deletedObjectLifetime`; a deleted object that was a member of Domain Admins; a new parent that is Tier-0 | `CAPABILITY_UNSUPPORTED`; `OBJECT_NOT_FOUND`; `TIER0_REFUSED` (retained `memberOf`, C2); `TIER0_REFUSED` | W, S for the refusals except the C2 one (a Samba pass of the retained-`memberOf` refusal is not evidence, §8.10.3 kind 6 step 5; CC-WK-34 W) |
| CC-WK-18 | restore | retried after success; Samba | `ALREADY_APPLIED`; the supported or `CAPABILITY_UNSUPPORTED` outcome is recorded in §8.10.7 | W, S |
| CC-WK-19 | reset | a user with and without `must_change_at_next_logon`; the policy-hints control sent | the new password works; `pwdLastSet` 0 or the current time (never -1); history and minimum age enforced (`PasswordPolicy`) | W; S for the write |
| CC-WK-20 | reset | the call over a non-TLS channel; `secret_input` absent; `secret_input` on a `PlanRequest` fixture | `TRANSPORT_SECURITY`; `SecretInputMismatch`; the proto has no such field (P9) | S |
| CC-WK-21 | reset | a retried `Apply` after the first wrote and its reply was lost | `TARGET_CHANGED`, no second write, Verify reads `pwdLastSet` | S, FI |
| CC-WK-22 | reset | a computer, a group, `krbtgt`, a Domain Admins member, a user correlated to an Entra role holder (C16) | `ClassNotAllowed`; `ClassNotAllowed`; `TIER0_REFUSED`; `TIER0_REFUSED`; `TIER0_REFUSED` `REQUEST_CONTEXT` | S |
| CC-WK-23 | reset | canary scan of the connector's log, spans, errors, persisted files and a process dump taken after the call | the password and its UTF-16LE form appear nowhere the connector writes; the server-side checks are in the `operation_secret` tests | S |
| CC-WK-24 | unlock | a locked-out user after bad passwords; already unlocked; delete-old + add-0 compare-and-set accepted or not | `lockoutTime` 0; `ALREADY_APPLIED`; the outcome fixes §8.10.3 kind 8 | W, S |
| CC-WK-25 | unlock | a computer, a Tier-0 user | `ClassNotAllowed`; `TIER0_REFUSED` | S |
| CC-WK-26 | enable | a disabled user and computer; other `userAccountControl` bits changed by a second writer between Plan and Apply; a group | `ACCOUNTDISABLE` cleared and no other bit changed; `TARGET_CHANGED`; `ClassNotAllowed` | S, W |
| CC-WK-27 | disable | an enabled user and computer; retried after success; the connector's own identity | disabled; `ALREADY_APPLIED`; `TIER0_REFUSED` basis C20 **always** (not only when the identity is Tier-0 by another basis), no write | S |
| CC-WK-28 | all | for each of the ten kinds, a Tier-0 target (Domain Admins member, DC computer object) with the server guard off | `TIER0_REFUSED` stage `CONNECTOR_SET`, the proxy shows no write | S | **TM-F-SELFID (T-1643):** the same loop also targets the bound principal, a gMSA retrieval-list computer account and a context-designated service identity, each `TIER0_REFUSED` basis C20 with zero writes on the proxy |
| CC-WK-29 | all | `kind` and `change` arm disagree; a second arm set; no arm; `secret_input` on every kind but the two | `INVALID_ARGUMENT` `WriteChangeArmMismatch` or `SecretInputMismatch` before any directory call | S |
| CC-WK-30 | all | `Describe` before any kind is wired and after the first | `PLAN`/`APPLY` `UNSUPPORTED`, then `SUPPORTED` (CC-DESC-10 holds); the kinds not wired answer `CAPABILITY_UNSUPPORTED` | S |
| CC-WK-31 | `kindTable` | a digest naming `"ad.object.createUser"`, `"AD.object.create"`, a listed key not yet registered, and an empty key | `client.Write` returns `ErrUnknownKind` before any transport call; the empty table of T-0098 behaves the same | unit, every merge |
| CC-WK-32 | restore, grant check | a deleted user, the connection identity without the R15 (b) ACE; then with it; then with it and the user's GUID that has been recycled | `INSUFFICIENT_RIGHTS` naming List Contents on Deleted Objects (never `OBJECT_NOT_FOUND`), with no target read issued; Plan succeeds with the R2 set; `OBJECT_NOT_FOUND`. Also: the Read Control half returns the container's owner and DACL; the ACE survives the owner reset to SYSTEM | W |
| CC-WK-33 | restore, absent attributes | before deletion, a Deny Read Property for the connection identity on, in turn, each optional R2 attribute (`sIDHistory`, `memberOf`, `adminCount`, the two delegation attributes, `msDS-SecondaryKrbTgtNumber`, `isCriticalSystemObject`), then Deny RP+RC on the object; and an untouched user with none of them set | each denied case: `TIER0_REFUSED` basis `UNKNOWN`; the untouched user plans as not `tier0` (absent and proven readable = not set) | W, unit for the effective-rights evaluation |
| CC-WK-34 | restore, C2 | a user in a C1 group deleted; Plan with control 2065 on the target read, then with the target's `memberOf` denied before deletion | both `TIER0_REFUSED` basis C2: the first from `memberOf`, the second from the group-side `member` cross-check; a test build that drops 2065 must fail the first case (proves the control is sent) | W |
| CC-WK-35 | restore, classes and retention | a group, a computer, a contact and an OU deleted; a user with `sIDHistory`, `msDS-AllowedToActOnBehalfOfOtherIdentity` and `isCriticalSystemObject` set; an OU with an inheritable deny for the identity set before a child's deletion; a computer with a LAPS password | the must-be-present set holds for each class (a missing one refuses); each optional value is retained and read; the deleted child is no more readable than it was live; the LAPS attribute is not returned without its live right. A failure of the last two triggers TM-D33 rule 7 | W |
| CC-WK-36 | reset, enable, disable | the connector's bound principal (a `user` placed in a delegated OU with Reset Password inherited onto it), as Plan and as Apply | `TIER0_REFUSED` basis C20, stage `CONNECTOR_SET` or `LIVE_REREAD`; the proxy shows no write; fixed text carries no identity name; the OU delegation is proved effective by a control account that the same OU lets reset | S, W |
| CC-WK-37 | all account kinds | a computer account in the gMSA's `msDS-GroupMSAMembership`; a principal designated `ACTIVEDIQ_SERVICE` in the context; the same context with the designation missing | C20; C20; the third is not refused by the connector (R-T0CTX-1) and is refused by the server guard (server test) | S, W |
| CC-WK-38 | update, rename, move, delete, restore | the bound principal; a user whose `sIDHistory` holds the bound principal's SID (seeded by directory restore on the lab) | `TIER0_REFUSED` C20 for each kind; no write | S |
| CC-WK-39 | all account kinds | Who am I fails, returns a `u:` form, a `dn:` form, an ambiguous match, and no match | `u:` and `dn:` resolve to the one object and then CC-WK-36 holds; failure, ambiguity and no match give `TIER0_REFUSED` basis `UNKNOWN` for every account write; reads still work | S, W |
| CC-WK-40 | VerifyConnection V7e | the identity inside a `managed_root`; outside it with Reset Password, `WRITE_DAC` or an all-properties write on itself; outside it with none; its own object unreadable | Fail (not overridable, an override request is ignored); Warn with fix; Pass; Could not verify. Status (M2b-F11 S1b): the inside-root Fail, Pass outside and Could not verify are built; the self-rights Warn is not built | S, W |
| CC-WK-41 | restore, SID reference (C17) | a deleted user with no group membership, `adminCount` 0, RID >= 1000, holding an explicit allow ACE for DS-Replication-Get-Changes-All (and, separately, only Get-Changes; separately `WRITE_DAC`; separately the owner of AdminSDHolder) on the domain head; Plan and Apply | each `TIER0_REFUSED` basis **C17** naming the object and right, the user not restored; the same user with the ACE removed plans as not `tier0` | W (descriptor retention, SID left unresolved after the delete), S and unit for the match |
| CC-WK-42 | restore, SID reference (C19, C12, C13) | a deleted user holding an allow ACE with a takeover right on a C13 group, on a DC computer object, on the Domain Controllers OU and on a GPO linked to it (one case each); a deleted user named in a DC's `msDS-AllowedToActOnBehalfOfOtherIdentity`; a deleted C13 group itself | `TIER0_REFUSED` basis C19, C19, C19, C19, C12 and C13 respectively | W, unit for the set builder |
| CC-WK-43 | restore, `sIDHistory` and unresolved SIDs | a deleted user whose `sIDHistory` holds a SID that is a trustee on the domain head; a trustee SID of a deleted user from another domain that resolves to nothing; a deleted computer; a deleted contact with the same ACE by SID | `TIER0_REFUSED` basis C17 for each by SID equality, resolution never consulted; the contact and computer cases are refused identically | W, unit |
| CC-WK-44 | restore, fail closed | the domain head DACL unreadable; a callback ACE for the target's SID; a C19 object unreadable; the DC list empty; an `Unknown`-flagged ACE; the C17 ACE added between Plan and Apply | `TIER0_REFUSED` basis `UNKNOWN` for the first, third, fourth and fifth, C17 for the callback case (unconditional), C17 at Apply for the last; never a restore | W, unit for the fail-closed paths |
| CC-WK-45 | group member add (11) | a user, a computer and a contact added to an ordinary group in the lab | the proxy log shows one `ModifyRequest` on the group with one `add member` and no `replace`; no search reads the group's `member`; `read_back` shows the group in the member's `memberOf`; the member DN was built by the DN type from a live read | S, W |
| CC-WK-46 | group member add, nesting | a group added to a group with `member_class` GROUP; a group with `member_class` USER; a user with `member_class` GROUP | the first succeeds; the other two `MemberClassMismatch`, no write. Server test: an Action holding `objects.group.add_member` cannot produce the first | S |
| CC-WK-47 | group member add, Tier-0 group | the target is Domain Admins (C1), Account Operators (C13), a designated group, and `GG-Helpdesk` nested in Domain Admins (C2 through `tokenGroups`); `tokenGroups` unreadable | `TIER0_REFUSED` basis C1, C13, `CUSTOMER_DESIGNATED`, C2 and `UNKNOWN`; no directory write; the Action's authz `Target` in the audit event is the group's GUID | S, W |
| CC-WK-48 | group member add, Tier-0 member | the member is a C1 user, a DC computer, and the connector's own bound principal; the group is ordinary | `TIER0_REFUSED` basis C1, C4, C20; no write | S |
| CC-WK-49 | group member add, `ALREADY_APPLIED` | the member is already in the group; the member's `primaryGroupID` is the group's RID (Domain Users); the member is added by another technician between Plan and Apply | `no_op` at Plan; `ALREADY_APPLIED` with `read_back`; `ALREADY_APPLIED` at Apply, never `TARGET_CHANGED` | S |
| CC-WK-50 | group member add, refusals | the group as its own member; a group whose `tokenGroups` holds the member (loop); a member in another domain; a `foreignSecurityPrincipal`, a gMSA and an OU as member; a user as the target | `SelfMembership`; `NestingCycle`; `CrossDomainMemberUnsupported`; `ClassNotAllowed` for the next three; `ClassNotAllowed` for the target; nothing sent | S |
| CC-WK-51 | group member add, DC scope rule | a domain-local group added to a global group | `GroupScopeRule` with fixed text, no DN or DC message in the response, audit event or log. The result code is `[UNVERIFIED Windows]`: the Windows run records it. **Samba accepts the add (measured), so the S column proves only the product-side path; W is the real proof** | S, W |
| CC-WK-52 | group member add, large group | add to `GG-Big` (3,000 members) and to an empty group | both succeed; the proxy log shows no `member` read and no ranged read of the group; `state_digest` is equal across an unrelated membership change on `GG-Big` between Plan and Apply (no `TARGET_CHANGED`) | S, FI |
| CC-WK-53 | group member remove (12) | remove a user, a computer and a nested group; then the inverse `GROUP_MEMBER_ADD` | one `delete member` request; the member's `memberOf` loses the group; the inverse restores it | S, W |
| CC-WK-54 | group member remove, `ALREADY_APPLIED` and primary | the member is not in the group; the group is the member's primary group | `ALREADY_APPLIED` (`no_op`); `PrimaryGroupMember`, nothing sent | S |
| CC-WK-55 | group member remove, Tier-0 | a member removed from Domain Admins, from a group nested in it, and a C1 user removed from an ordinary group | `TIER0_REFUSED` basis C1, C2 and C1; no write (the refusal covers a removal too) | S |
| CC-WK-56 | group member remove, race | the member removed by another technician between Plan and Apply; the group becomes nested under Domain Admins between Plan and Apply; a ghost member (deleted object still listed) | `ALREADY_APPLIED`; `TIER0_REFUSED` basis C2 at Apply; `OBJECT_NOT_FOUND`, nothing removed | S, FI (W for the ghost) |
| CC-WK-57 | computer account reset (13) | a domain-joined lab computer; Plan then Apply with step-up | `unicodePwd` replaced over LDAPS; `pwdLastSet` advances; a secure-channel bind with the old machine password now fails; the value sent is not derivable from `sAMAccountName` (two resets differ; assert on length and entropy of the encoded value in the proxy); the response, audit event and connector log hold no value (canary, CC-WRITE-13) | S, W |
| CC-WK-58 | computer account reset, class and Tier-0 | a user, a contact and a gMSA as target; a DC, an RODC, a C12 computer and a computer in the Domain Controllers OU; the connector host's computer account and a gMSA retrieval-list computer | `ClassNotAllowed` ×3; `TIER0_REFUSED` basis C4, C4, C12, C3; C20 ×2 before `ClassNotAllowed`; no write | S, W |
| CC-WK-59 | computer account reset, cluster object | a CNO and a VCO of a lab failover cluster; a plain computer with a lookalike name | `ClusterObject` for the first two; the plain computer is reset. Detection by SPN class: the filter is S-testable with hand-made SPNs; a real CNO/VCO's SPN set is `[UNVERIFIED Windows]` | S, W |
| CC-WK-60 | computer account reset, input and transport | `has_secret_input` true; a `secret_input` present; a non-TLS channel | `SecretInputMismatch` twice; `TRANSPORT_SECURITY` before any value is generated (assert no `crypto/rand` call in the test build) | S |
| CC-WK-61 | computer account reset, retry and Descriptor | the same step retried after a lost reply; an Action for kind 13 declaring `objects.user.reset_password`; the Descriptor of the Action | `TARGET_CHANGED` with Verify reading `pwdLastSet` (no `ALREADY_APPLIED`); `ErrGuardedUndeclared`; `StepUp = true`, `SecretInput = false`, `Irreversible` (`TestDescriptorStepUpMatrix`) | S, unit |
| CC-WK-62 | kinds 11 and 12, dynamic-group guard | a designated dynamic closure whose scope holds `memberOf`, then `mail`, then `RefuseAll`; a closure whose scope holds only `department` | kinds 11 and 12 refused `designated_dynamic_rule` for any target group in the first three (either plane); not refused in the fourth. Not skippable by the override (D11) | S |

## 10. Decisions for review and follow-ups

Decisions made in this spec, flagged for the reviewers:

- **D1. Authorisation and counts live in `directory/client`.** Safe-primitives §3.3 rule 8 and LF-39 say
  authorisation is checked per returned object and counts follow it. In the remote case the technician
  and RBAC are on the server, so the connector cannot do it. The contract returns root-bounded entries
  and carries no counts; `AuthorisedPage` is built server-side. solution-architect to confirm and align
  safe-primitives §3.1's `scope.ScopedSearch(... ) -> AuthorisedPage` wording.
- **D2. A sixth RPC, `DescribeSchema`**, beyond the blueprint §7.1 sketch. The server-side filter builder
  needs the schema allowlist (§3.3 rule 1) and a 1,700-attribute schema does not fit `Describe`'s message.
- **D3. Prime, search, resume** for the initial sync, and `full` unsupported on AD (§6.1).
- **D4. Deletions are never feed-only** (§6.5): `FEED_DELETIONS` is `UNVERIFIED` and the reconcile pass is
  mandatory. T-0065 owns the schedule.
- **D5. No resume cursor on `ScopedSearch`** (an LDAP paging cookie is per connection and DC); checkpoint
  granularity is the root.
- **D6. GUID byte order and time sentinels** (§2 rule 9, §5.4).
- **D7. Cookie age margin** (§6.3) is provisional `[OPEN → T-0065]`.
- **D8. `ReadPerDC` attributes are a closed enum.**
- **D10. (v1.3) `ReadReplicationStatus` is its own read RPC, not a `ReadPerDC` mode** (per DC, not per object; different result shape and bounds, §5.6). The XML the DCs construct is parsed by one decoder (§5.7), enforced by fitness RX1 to RX6 (section "Fitness functions added in v1.3" below).
- **D9. Entra `ScopedSearch` is `UNSUPPORTED` in v1.** Entra reads are `Read` by object id and the feed. The
  Entra provider's spec may add it.

Follow-up tickets created (backlog) with this spec: T-0156 (Windows-lab proof of the W-cases), T-0157
(proto code generation and the `internal/proto` package) and T-0158 (lab seed additions: a custom
attribute flagged `0x200` only, and an OU with a deny ACE for the bind account, for CC-SCH-02 and
CC-SRCH-17).

**v1.1 decisions (T-0091), for the reviewers:**

- **D10. Cross-directory Tier-0 context reaches the connector in the request, additive and
  fail-closed** (§8.3 F1 to F6; options a to d). Omission by a compromised server is residual
  R-T0CTX-1. The security-architect confirms or tightens it in T-0108.
- **D11. The connector's write gate mirrors DM-10.I11 and accepts the server's override** (§8.2).
  A forged override opens TM-D1 only, never TM-D2. Also in T-0108.
- **D12. The gate state is in memory, not persisted.** A restart closes the gate (`NOT_VERIFIED`)
  until the next run, which the server's I11 gate triggers. The alternative, a persisted signed
  verification, would add key management to the connector for a few minutes of availability after
  a restart.
- **D13. The target's Tier-0 refusal precedes the kind and capability checks** (§8.1 steps 4 to 5),
  so the guard is provable before any `WriteKind` exists (K0 cases) and never depends on the kind.
- **D14. `TARGET_CHANGED` is a new code**, beyond the two the ticket named. ADR-0005 rule 4's
  conditional write needs a typed "precondition failed, nothing written" answer, so the pipeline can
  record `stale_state` without classifying on text.
- **D15. `VerifyConnection` streams** (header, findings, Tier-0 set, completed), because findings are
  bounded by the Tier-0 set and the managed OU count, not by one message (DM-24.I7). It also returns
  the connector's own Tier-0 set, so the server can detect a divergence from its inventory-derived set.
- **D16. Limits:** a maximum statement age of 15 minutes and a maximum verification age of 26 hours,
  both confirmed by T-0108 (TM §6.2 TM-D23); v1.2 makes the statement age measure the facts (D23)
  and makes both limits, and the 5-minute skew, build-time constants with no setting in either
  direction (§8.2, CC-WRITE-22).
- **D17. fitness-proto gains P8** (write-group requests carry a `Tier0Context` holding repeated `CorrelationStatement`s), and P6 no longer
  reserves `Apply` but still requires `OPERATION_APPLY`.

**v1.1 rework (T-0091 review, 2026-10-22):**

- **D18. One `CorrelationStatement` per touched object.** The first draft bound one statement to the
  target, so C16 and E5 for the other objects of the touched set had no field. `Tier0Context.statements`
  is repeated, `designated` covers the whole touched set, and F1 refuses `CONTEXT_MISSING` for any
  touched object without a statement (§8.3; CC-WRITE-14). Field 1 (`correlation`) is reserved.
- **D19. Step 7 re-reads named facts per basis** (§8.1 table). C1–C8, C10–C12, C14, C15, E1, E2 and E4
  are re-read live, so a target granted DCSync rights or delegation since the last run is refused
  (CC-WRITE-15). C9, the C13 groups without a well-known RID, C12's DC list and E3's privileged-app list
  rest on the connector set: residual **R-T0SET-1**, bounded by the maximum verification age, pinned
  by CC-WRITE-16 and routed to T-0108.
- **D20. The step-7-to-write window is declared** as residual **R-T0RACE-1**, the same window as
  ADR-0005 rule 7's: a conditional modify on the target does not see a membership, DACL or ancestry
  change elsewhere.
- **D21. Entra credentials cover both holders and both kinds.** `EntraKeyCredential` and the new
  `EntraPasswordCredential` (key id and validity only) carry an `EntraCredentialHolder`, and a new
  finding kind `ENTRA_PASSWORD_CREDENTIAL` reports client secrets (EV5 warn; severity to confirm in
  T-0108; v1.2 makes an unexpired secret EV3 block, D29). `RightSource.identity_attribute` is an `IdentityAttribute` enum (field 4 reserved).
- **D22. Unset fields fail closed.** An unset `computed_at` is `CONTEXT_MISSING`; an unset `evidence`
  or an unspecified or same-directory `peer_kind` makes a peer count as `tier0` (F1, F5; CC-WRITE-03,
  -06). F3 states it defends against an honest-but-stale server only.
- The connector's write gate is described as stricter than DM-10.I11 (§8.2), with the DM-10.I11
  alignment routed to T-0107.

v1.1 follow-ups: T-0108 (security-architect: TM §6.2, §6.4 and §16.1 amendments, and confirmation of
D10, D11 and D16), T-0109 (backend-engineer: `directory/client` builds the `Tier0Context` and the
override, and maps the new errors), T-0107 (solution-architect: align blueprint §7.1, DM-24 and DM-25).
The existing build tickets implement the rest: T-0096 (AD `VerifyConnection`), T-0097 (Entra
`VerifyConnection`), T-0098 (`Plan`/`Apply` handlers), T-0093 and T-0095 (classifiers), T-0100
(activation gate), T-0066 (the TM proofs, drawn from §9.8).

**v1.2 decisions (T-0122, TM-D23 rules 7 to 11 from T-0108), for the reviewers:**

- **D23. `computed_at` is an as-of time** (§8.3 F3). The server, not the connector, is bound by the
  definition; the connector cannot tell a print time from an as-of time, so CC-WRITE-17 runs through
  `directory/client`. The 15-minute limit stays; a slow sync interval is answered with a live
  re-read, never a longer limit.
- **D24. The ratchet is in memory; the shrink baseline is persisted** (§8.3a). Persisting the
  ratchet itself would add nothing, because a restart closes the gate until a fresh run (D12).
  Persisting the baseline is what lets a smaller verification right after a restart still leave its
  record (T-0108 review note). The comparison is a set difference, not the count comparison of the
  TM wording, because a swap keeps the count. The baseline includes the epoch's request-context
  marks, so an object the server ever reported in the epoch is covered, not only run inputs. Cost: a wrong mark from an honest
  server blocks writes to that object until the next run (a manual run clears it at once); that is
  the fail-closed direction.
- **D25. `correlated_tier0` is `repeated Tier0Member`**, not `repeated Guid` like
  `designated_tier0`, so the shrink record can name each dropped entry's basis (C16 or E5) and the
  server cannot send another basis through this field (CC-VER-15). `Tier0Member` moved from
  `verify.proto` to `tier0.proto`; the package and Go names are unchanged.
- **D26. Override admissions log counts, never fingerprints** (§8.1). The fingerprints are FR-16
  data; `override_id` and two counts are enough to correlate with DM-25 on the server.
- **D27. Direct C9 links count whatever the link's options** (§8.1). A disabled link is one write
  away from enabled; fail closed. Matching uses the GPO's `cn` against the GUID in the link's first
  RDN, per DM-23.I1 (the DN names the GPO by `cn`, never by `objectGUID`), with the same codec as
  the inventory, so there is one `gPLink` parser.
- **D28. `Apply` step 9 re-classifies after the write** and returns `tier0_after_write`
  (`ApplyResponse` field 9). This gives the detective control of rule 11 a connector-side record
  that a compromised server cannot erase on a remote host. The server's own Verify check (T-0129)
  stays independent of it.
- **D29. An unexpired client secret is EV3 block; an expired one is EV5 warn** (§8.4). "Unexpired"
  includes a secret with no `end` and one whose `start` is in the future. The EV3 finding is
  overridable with step-up like every EV3 finding.
- **D30. A failed step-9 re-read is reported, not swallowed** (§8.1 step 9). The object goes into
  the same `tier0_after_write` list with an empty `basis`, rather than into a separate field: a
  server that maps the list maps the failure too, so it cannot fail open by forgetting a second
  field. An attacker who can block the reads after a write therefore triggers the alert.
- **D31. A local record that cannot be made durable closes the gate** (§8.3a). The run that could
  not write its shrink record or baseline ends with `LOCAL_RECORD_FAILED` and starts no epoch; the
  previous epoch's gate is not kept, because the newer run may have found something. Ratchet
  appends are durable before the call returns. New wire values: `ERROR_CODE_LOCAL_RECORD_FAILED`
  (52) and `WRITE_GATE_STATE_LOCAL_RECORD_FAILED` (6), both additive. Cost: a full disk stops writes
  on that connector until it is fixed; that is the fail-closed direction, and visible at once.

v1.2 follow-ups: T-0129 (solution-architect: `tier0_after_write` as a `verify_failed` reason and its
alert in ADR-0005 rule 7 and DM-42). The implementing tickets carry the rest, each noted with what
changed: T-0098 (ratchet, override log line, C9 live links, step 9), T-0109 (`computed_at` as-of and
live re-read, `correlated_tier0` sent with every run, `tier0_after_write` mapped), T-0096 and T-0097
(`correlated_tier0` handling, shrink record and baseline; T-0097 also the password-credential
severity), T-0093 (the `gPLink` codec shared with step 7), T-0066 (CC-VER-13, -15, -16 and
CC-WRITE-16 to -22 in TM-F-T0GUARD and TM-F-RIGHTS).

## Fitness functions added in v1.3 (T-1124)

Job `fitness-connector-repl` (owner `devops-engineer`, follow-up ticket below). Every check has a failing fixture.

| ID | Kind | Fails when | Enforces |
| --- | --- | --- | --- |
| RX1 | static (import graph) | any package under `internal/connector/**` or `internal/**` other than `internal/connector/ad/replxml` imports `encoding/xml` and reads a DC-supplied value with it; the one allowed list is in `tools/fitness/connectorrepl/xmlusers.txt` and a new entry needs this page amended | §5.7: one decoder |
| RX2 | static | `replxml` imports a package from the X6 deny list (`net`, `os`, `net/http`, `io/ioutil`, `os/exec`, `plugin`, `unsafe`, `reflect`), calls `xml.NewDecoder` without setting `Strict` true, sets `CharsetReader` or `Entity`, or does not return on an `xml.Directive` token | X1, X6 |
| RX3 | test | `Test_replxml_hostile_corpus`: every file in the committed corpus decodes within X2 to X6 or fails with a `DecodeError`; a `testing.AllocsPerRun`-style byte bound and a 100 ms deadline hold | X2, X3, X8 |
| RX4 | CI + nightly | the five fuzz targets are missing, skipped, or the 60-second per-target PR run finds a failure; nightly runs 10 minutes per target; a crash input is committed to the corpus before the fix merges | X8 |
| RX5 | proto (`fitness-proto` P9) | `ReadReplicationStatusRequest` has a `string`, `bytes` or `Dn` field, an `Any`, a `bool` named like a binary or raw switch, or `ReplicationAttribute` loses a value or reuses a number; the RPC is not server-streaming; `OPERATION_READ_REPLICATION_STATUS` is not 9; `reserved_test.go` RPC count is not ten | §5.6 rules 3, 9; contract rules 1, 2, 4, 5 |
| RX6 | test | `TestReadReplicationStatus_no_repsFrom`: the attribute names the LDAP layer may request for this call are exactly the four in `ReplicationAttribute`; `repsFrom` and `repsTo` appear in no non-test file of `internal/connector/**` | §5.6 rule 3 |

**RX1 allow-list (T-1724).** `tools/fitness/connectorrepl/xmlusers.txt` currently names four files outside `replxml` that import `encoding/xml`, none of which reads an `msDS-Repl*` value: `internal/agentmodules/addc/render.go` (Windows event XML from `EvtRender` on the agent host), `internal/platform/authn/sso/saml/document.go` (SAML assertions, FIT-SSO-1), and `internal/platform/chartimg/draw.go` (writes chart SVG for the HTML export with `xml.Encoder` tokens so every value is escaped; it parses nothing, T-2135) and `internal/migrationparser/formats/xlsxxml.go` (reads the XML parts of an uploaded XLSX inside the sandboxed parser process, which has no network and no file-system write; it refuses every directive and bounds depth and token size, M2c-F5 S3). RX1 fails when a file is listed there but not named on this page, when a file outside the list imports `encoding/xml`, and when a listed file no longer does. The job also runs RX2 to RX4 and RX6 statically and through bound tests; RX5 is in `fitness-proto` (rule `RX5`). `make fitness-connector-repl` is part of `make fitness`; `make fitness-connector-repl-fuzz` (60 s per target) is part of `make ci`; `make fitness-connector-repl-nightly` (10 min per target) runs in `.github/workflows/fitness-nightly.yml`.


## Fitness functions added in v1.5 (T-1567)

The job is `fitness-connector-tsprops`, a step of `make ci`. Its fuzz part runs in the nightly job.
The owner is `devops-engineer` (T-1728). Every check has a committed failing fixture. **FF-TS1** in
spec reports-terminal-services §4 is TS1 here. Spec FR-TS02/AC-TS10's **no-write lint** is TS2,
**together with** TS6: the lint covers constants and APIs, and the runtime deny-list covers names
that arrive as data. Until T-1566 lands `internal/directory/attr/tsprops`, TS1, TS3 and TS4 fail
because the target is missing. The job never passes vacuously. Each check starts on its own ticket:
TS1, TS3-TS5 and the provider tests of TS6 on T-1566; TS6's deny-list tests on T-1738; TS2(e) on
T-1740; and TS7 on T-1739.

| ID | Kind | Fails when | Enforces |
| --- | --- | --- | --- |
| TS1 (FF-TS1) | CI + nightly fuzz | It fails in five cases. (1) `FuzzUserParameters` is missing or skipped. (2) The per-PR seed-corpus run fails. The seed corpus is the T-1565 Windows fixtures plus the spec §4 hostile set. (3) The nightly 60-second run finds a failure. (4) A property is violated: no panic, ≤ 256 KiB allocated per call, the run-time budget, every `Value` within its spec §3 range, determinism, no `ReservedData` marker in the output, and agreement with the naive reference parser in `tsprops_test.go` on every input the reference accepts. (5) A crash input is not committed to the corpus before its fix merges. T-1566 may close only after ≥ 1 M executions with no finding | spec §4 rules 2-10, T5, T6 |
| TS2 (no-write lint) | static. Go parts: analyzer `tspropswrite` in `tools/analyzers`, run by `go vet -vettool` and in-process like FF-SP2. Non-Go part: a text scan in `tools/fitness/connectortsprops` | **(a)** A string constant equal to `userParameters` (case-insensitive, with or without an option) or to `1.2.840.113556.1.4.138` appears in a non-test product file outside the allowlist `tools/fitness/connectortsprops/attrname.txt`. The allowlist starts with the wire-value builder's identity gate (`internal/connector/wirevalue`), `DefaultSchema`, the `filterdeny` and `denylist.go` rows, and the D16 sync attribute list (the server must name the attribute to request it). A new entry needs this page amended. **(b)** A go-ldap `ModifyRequest` (`Add`, `Replace`, `Delete`, `Increment`) or `AddRequest.Attribute` whose attribute argument is such a constant. **(c)** A package other than `internal/connector/wirevalue` (and `tsprops`' own tests) imports `internal/directory/attr/tsprops`. **(d)** Under `sidecars/**` (`.cs`, `.ps1`, `.psm1`), `internal/agentmodules/**`, and Windows-native agent, filter and credential-provider sources (`.c`, `.cpp`, `.h`, `.cs`): any of `IADsTSUserEx`, `WTSSetUserConfig` (W or A), `InvokeSet`/`.Put(` with an `IADsTSUserEx` property name (`TerminalServicesProfilePath`, `TerminalServicesHomeDirectory`, `TerminalServicesHomeDrive`, `TerminalServicesWorkDirectory`, `TerminalServicesInitialProgram`, `AllowLogon`, `EnableRemoteControl`, `MaxConnectionTime`, `MaxDisconnectionTime`, `MaxIdleTime`, `ReconnectionAction`, `BrokenConnectionAction`, `ConnectClientDrivesAtLogon`, `ConnectClientPrintersAtLogon`, `DefaultToMainPrinter`), or the attribute name in a `-Replace`/`-Add`/`-Clear`/`-Remove` argument. Reading through LDAP is the only path. **(e)** A `WriteOp` body parameter, or an exported field of a `psx` operation type, carries an attribute name as `string` rather than `write.AllowedAttr`. It runs from T-1740, and until then the job reports it as failing, not as passed. **(f)** `write.TestLabAdminImportedOnlyByTests` is missing. `_test.go` files and `internal/connector/labadmin` are exempt from (a) and (b) only, and only while that test exists | T2, T3, blueprint §7.4 narrowing |
| TS3 | static (go/types) | `tsprops` exports a function or method whose name starts with `Encode`, `Marshal`, `Append`, `Set`, `Write` or `Format`. Also fails when any exported type implements `encoding.BinaryMarshaler`, `encoding.TextMarshaler`, `json.Marshaler` or `fmt.Formatter`, when an exported function returns `[]byte`, or when an exported type contains a `map`, `[]byte`, `any` or interface field | T1, spec §4 rules 1 and 8 |
| TS4 | static (import graph) | `tsprops` imports anything outside the T6 tsprops import allowlist (`unicode/utf16`, `unicode/utf8`, `encoding/binary`, `errors`, `math`, `strings`, `internal/directory/attr/codec`). The check reads that list from one file, `tools/fitness/connectortsprops/imports.txt`, which this page and §5.9.7 quote | T6 |
| TS5 | proto (in `fitness-proto`) | `TsPropertiesValue` or any `TsField*` message has a `bytes` field, a `map`, or an `Any`. Also fails when `TsReason` or `TsState` loses a value or reuses a number, when `AttributeSchema.not_filterable` is removed or renumbered, or when a second message carries a field named like `user_parameters` or `ts_raw` | T3, T4, rule 12 |
| TS6 | test | Any of these fails or is missing. **Provider level, live from T-1566:** `TestUserParameters_never_raw` (CC-TS-02 at the provider seam against a fake DC, including the live-syntax, `DefaultSchema`, unknown-schema, `ValueChunk`, `Plan` before-image and feed rows); `TestUserParameters_not_filterable` (CC-TS-06 and CC-TS-10 at the `ldapfilter` level, through `Render` with an AST, an admin text filter and a builder-made filter, plus `ParseSortKey`, and `checkAttrs` still accepting the attribute in a request); `TestUserParameters_not_confirmed` (CC-TS-04 rows against fixture DACLs and token sets); `TestUserParameters_feed_clear` (CC-TS-09(b)). Before T-1566 these are reported as failing, never as passed. **Deny-list, live from T-1738, never skipped:** `TestUserParameters_deny_listed` (CC-TS-07 through the deny check alone, not through `EditableAttr`: name, case, OID, `;binary`, a schema that renames the OID) and `TestDenyList_userParameters_OID_row` (the row with OID 1.2.840.113556.1.4.138 exists). A skipped gate gates nothing | T2, T3, T4, §5.9.4, §5.9.5 |
| TS7 | static (AST) | A composite literal of `connectorv1.AttributeValue_Octets` or `AttributeValue_Text` appears in non-test code outside `internal/connector/wirevalue`. `internal/directory/client/clienttest` is allowlisted as test support. Type assertions, such as those in `internal/directory/sync`, are reads and do not count. It fails today on `read/handler.go` and, once T-1623 merges, on `write/kinds_object.go` `attrValue`. Both are removed by T-1739, from which TS7 is required. It also fails a second builder for `ChangeFeed` or for `Plan` | T3, §5.9.1, §5.9.5 |
| TS8 (AC-TS07) | lab end-to-end | A `ReservedData` sentinel seeded through `labadmin` appears, in UTF-8, UTF-16LE or hex form, in a DB table dump, a log line, a USR-10a/10b export (CSV, XLSX, PDF, HTML) or an API response after a full sync. The owner is `test-engineer` (T-1733) | spec AC-TS07, FR-TS07 |

## Sources

- DirSync: [Polling for changes using the DirSync control](https://learn.microsoft.com/en-us/windows/win32/ad/polling-for-changes-using-the-dirsync-control) · [MS-ADTS DirSync](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/2213a7f2-0a36-483c-b2a4-8574d53aa1e3) · [MS-DRSR ProcessDirSyncSearchRequest](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/0e61ce24-eac7-40d1-a014-37854e932b43) · [MS-DRSR cycle start](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/eb6876c5-6997-4541-8165-3844e46b464d) · [MS-ADTS LDAP extended controls](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3c5e87db-4728-4f29-b164-01dd7d7391ea)
- Ranges and paging: [Attribute range retrieval](https://learn.microsoft.com/en-us/windows/win32/adsi/attribute-range-retrieval) · [RFC 2696](https://www.rfc-editor.org/rfc/rfc2696) · [LDAP policies](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3f0137a1-63df-400c-bf97-e1040f055a99)
- Directory facts: [MS-ADTS rootDSE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/96f7b086-1ca3-4764-9a08-33f8f7a543db) · [invocationId](https://learn.microsoft.com/en-us/windows/win32/adschema/a-invocationid) · [KB 892806, viewing Deleted Objects](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/non-administrators-view-deleted-object-container)
- Samba: [CVE-2023-4154](https://www.samba.org/samba/security/CVE-2023-4154.html) · [dirsync.c](https://github.com/samba-team/samba/blob/master/source4/dsdb/samdb/ldb_modules/dirsync.c)
- Entra: [delta query](https://learn.microsoft.com/en-us/graph/delta-query-overview) · [throttling](https://learn.microsoft.com/en-us/graph/throttling)
- v1.1, write group and rights check: [allowedAttributesEffective](https://learn.microsoft.com/en-us/windows/win32/adschema/a-allowedattributeseffective) · [sDRightsEffective](https://learn.microsoft.com/en-us/windows/win32/adschema/a-sdrightseffective) · [Entra Connect source anchor design](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/plan-connect-design-concepts) · [Graph user resource (onPremisesImmutableId, onPremisesSecurityIdentifier, onPremisesSyncEnabled)](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0) · [application addKey](https://learn.microsoft.com/en-us/graph/api/application-addkey?view=graph-rest-1.0) · [passwordCredential resource (hint, secretText, keyId)](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0) · [servicePrincipal resource (keyCredentials, passwordCredentials)](https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0) · [tokenGroups](https://learn.microsoft.com/en-us/windows/win32/adschema/a-tokengroups) · [memberOf is a back-link](https://learn.microsoft.com/en-us/windows/win32/adschema/a-memberof) · [RFC 4511 §4.6 Modify](https://www.rfc-editor.org/rfc/rfc4511#section-4.6). Internal: threat-model §6.2 to §6.6 and §6.8, domain-model DM-10.I8 to I11, DM-20, DM-24, DM-25, ADR-0005 rules 2, 4, 5 and 7, forest-connection spec §7 (V1 to V9, FR-10 to FR-13, FR-35).
- v1.2 (T-0122): [Binding to well-known objects using WKGUID (wellKnownObjects, Domain Controllers)](https://learn.microsoft.com/en-us/windows/win32/ad/binding-to-well-known-objects-using-wkguid) · [gPLink](https://learn.microsoft.com/en-us/windows/win32/adschema/a-gplink) · [MS-GPOL Domain SOM Search (gPLink format and options)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/08090b22-bc16-49f4-8e10-f27a8fb16d18) · [passwordCredential (endDateTime, startDateTime)](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0). Internal: threat-model §6.2 TM-D23 rules 7 to 11 and the `ENTRA_PASSWORD_CREDENTIAL` severity, §6.4, §16.1 TM-R14 to TM-R17; domain-model DM-23.I1, DM-26; forest-connection spec FR-25.
- v1.3 (T-1124): [MS-ADTS 3.1.1.3.2.28 msDS-ReplAllInboundNeighbors, msDS-ReplConnectionFailures, msDS-ReplLinkFailures, msDS-ReplPendingOps](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b4a0b2bf-95f9-40b4-9301-834ccadea40c) · [MS-ADTS rootDSE attributes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/96f7b086-1ca3-4764-9a08-33f8f7a543db) · [MS-DRSR IDL_DRSGetReplInfo structures](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/0597aff6-0177-4d52-99f2-14a5441bc3c1). Internal: spec reports-2-second-slice §7.3, §10 D10/D14.
- v1.5 (T-1567): [MS-TSTS userParameters](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/15f8b01d-900d-4f89-a3fa-1681e55f383d) · [MS-TSTS TSProperty](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/0bd1a91d-3cd6-4e97-b5fa-5cf35d90f005) · [MS-ADA3 userParameters](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/8710a141-a607-4b14-9d7c-f6370bff9b96). Internal: spec reports-terminal-services §2-§4, §7 (T-1122); fixtures T-1565; build T-1566; fitness T-1728; safe-primitives and blueprint alignment T-1729. · round 2: [IADsTSUserEx](https://learn.microsoft.com/en-us/windows/win32/api/tsuserex/nn-tsuserex-iadstsuserex) · [WTSSetUserConfigW](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtssetuserconfigw) · [MS-ADTS 5.1.3.3.3 Checking Object-Specific Access](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3da5080d-de25-4ac8-9f2b-982709253dfb) · round 3, internal: as-built write code on branch `factory/T-1623` (`denylist.go`, `kinds_object.go` `prepareEdits`/`attrValue`, `ad/objtx.go` `EditableAttr`); `internal/connector/rights/ad.go` (`implicitNetworkLogonSIDs`, `adCheck.tokens`); `ldapfilter/render.go` `renderer.attr`; `ad/search.go` `checkAttrs`. Follow-ups: T-1738 (deny-list row and OID key), T-1739 (`wirevalue` extraction), T-1740 (`CheckAttribute`/`AllowedAttr`), T-1741 (rights `TokenSet`), T-1731 (object-type tree, class-rooted)
- Internal: `knowledge/development/domain/ad-change-notifications.md` (T-0018), `knowledge/development/runbooks/ad-lab.md` §6, and the ad-expert consult recorded in the T-0064 notes. The Samba statements in the consult (no `MoreResults`, `;range=0-0`, skipped removed links) come from a reading of the source, not a run, and are `[UNVERIFIED lab]` until CC-FEED-04 and CC-FEED-21 run.

## DACL write path (T-0743, T-0726)

The AD connector has one directory write, the `nTSecurityDescriptor` DACL replace:
`write.ApplyDACL` → `ad.Session.WriteDACL` → `write/ops.ReplaceSD`. `ApplyDACL` refuses unless the guard's
token (a) is valid, (b) was issued for a kind whose `PropertyWrite` declared `nTSecurityDescriptor`
(`Authorised.DeclaresProperty`; the token records the declared keys at step 4, so a token for another kind
cannot reach it), (c) targets the object the plan was made for, and (d) is bound to the DC the session is on.
`WriteDACL` re-reads the DACL-only SD, runs `VerifyBase` (`sd.stale_base` sends nothing), then sends one
Modify. After a successful Modify `ApplyDACL` re-reads the DACL-only SD through `Session.ReadDACL` (same
session, same DC) and calls `DACLWrite.VerifyAfter` (SD-R10). A mismatch is `sd.write_diverged`: the
`DACLAuditor` receives a `DACLDiverged` record (object, DC, base, planned and actual digests, ACE count, PD bit, the planned and actual DACL kind (Null = everyone full access, distinct from an empty List = nobody), and the stored ACEs as typed fields — type, flags, mask, trustee SID, object GUIDs — bounded to 256 with a `Truncated` flag; no SDDL, no raw bytes), the error is returned and the write is **not** retried. A read-back that fails is `ErrReadBack`
(stored state unknown, no retry). Samba proves the mechanics; Windows re-sorting and SDProp are windows-lab.

## Cannot Change Password read (T-1019)

`ad.Session.ReadPasswordChange(ctx, ref)` returns `(objectGUID, sd.PasswordChange, error)`: a DACL-only
`ReadDACL` on the session's DC, classified by `sd.SD.PasswordChange` (two explicit, non-inherited
User-Change-Password deny ACEs for Everyone and SELF; four states, see safe-primitives-security-descriptor
§14). The state is `NotConfirmed` exactly when the error is non-nil; the sync records "Not confirmed" and
continues. One base read per user: `nTSecurityDescriptor` is not searchable in bulk (`constructedReadOnly`).

### As served to the sync (T-1551)

`ReadRequest.include_password_change` (field 17) asks for `ReadHeader.password_change`, a
`PasswordChangeVerdict{state, object_guid, error_code}`. The connector classifies; **no descriptor byte
crosses the contract**. A failed, withheld, malformed or out-of-order descriptor is not an error of the
call: it is `state = NOT_CONFIRMED` with a fixed `error_code` (`read.PasswordChanger` is an optional
`Source` half; without it the code is `CAPABILITY_UNSUPPORTED`). The AD sync (`directory/sync`,
`engine_pwchange.go`) asks once per live `user`/`inetOrgPerson` of the main pass, pinned to the DC of the
pre-scan, and stores `password_change_state` + `password_change_at` for **every** such user:

- any failure (transport, status, no verdict, second header, `NOT_CONFIRMED`) stores `not_confirmed`
  *with* the as-of time, never the previous value and never `no_deny_ace`;
- a verdict whose `object_guid` is not the observed object (or a definite state without one) is refused
  the same way, so a foreign state is never stored for the object;
- the report counts outcomes by fixed key (`DomainReport.PasswordChange`) and the domain log line carries
  `password_change.<outcome>` counts with the connector's error-code name, no descriptor and no message.

Cost: one extra Read per user per full read, sequential in the main pass. A bounded-concurrency read is a
follow-up. Samba proves the mechanics and the decode of what it stores; the Windows ACE shape and ACL
ordering remain a Windows-lab test (T-1484).

## User search path (retired)

The live-LDAP user search (`GET /api/v1/directory/users` -> `client.UserSearch` -> `ScopedSearch`) was retired by T-1474 (ADR-0011 rule 2): search answers from the inventory only. `ScopedSearch` stays: duplicate checks, operation planning and the sync engine use it.

## Lab fixture seam: `internal/connector/labadmin` (T-0519)

Lab-test support only. It holds an administrator LDAPS session that creates and deletes throw-away
OUs and users on the lab DC, so lab tests outside `internal/connector` need not import go-ldap
(fitness O2, ADR-0005 rule 2). It is not a product write path. The single-write-path guard
(`write.TestNoWriteCallOutsideTheGuard`) carries one exact-path allowance for this directory, and
`write.TestLabAdminImportedOnlyByTests` fails if any non-`_test.go` file imports it.
