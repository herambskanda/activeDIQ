---
title: "Spec: Object page and history timeline (ADM-005, ADM-003 link-through)"
date: 2026-12-09
updated: 2026-12-13
status: draft
owner: heramb
author: solution-architect
ticket: T-2467
epic: E-007
milestone: M2a
parity: [ADM-005, ADM-003]
scope: locked
---

# Spec: Object page and history timeline

> An admin searches for any user, group, computer or contact, clicks the hit and lands on one page for
> that object: who it is, what state it is in, and what has changed on it, newest first. Every field
> comes from the synced inventory, is trimmed by the same scope renderer as search and reports, and an
> object the caller may not read looks exactly like one that does not exist.

Plan: `/home/khushi/AD/workflow/plans/M2a-F4.md` (sections 3 to 10 are the source of this spec). Demo sentence:
"Search any object across domains and see its history" (`knowledge/business/scoping/roadmap-skeleton.md:154`).
Inputs: [IA section 6](../design-system/information-architecture.md) (object page anatomy, lines 331 to 444),
[ADR-0011](../../development/decisions/0011-universal-search-over-inventory-pg-trgm-one-scope-renderer.md) (one scope renderer),
[ad-explorer-read-api.md](ad-explorer-read-api.md) (404 and GUID rules this spec copies), migrations `0078_inventory_object_changes.sql`
and `0118_inventory_change_detail.sql` (the tables read), [design-system tokens](../../../web/src/ds/tokens.css) (Harbor Teal, `--diq-*`).

This spec delivers T-2467 (spec: object read and history APIs). The build work of T-2468 and T-2469 is slices S2 to S7 (section 15).

## 1. Scope

**Built (M2a):** an object read, a paged history read and a group members read; an object page for users, groups, computers
and contacts with tabs Overview and Attributes (Members first for a group) and a History tab with a filter box and a type facet;
the not-found and Stale states; links from search results and the command palette.

**Not built (CEO, 2026-12-08), each with where it goes:**

| Not built | Goes to |
| --- | --- |
| Home, directory browser, AD Explorer | M2b (ADM-004, `ad-explorer-read-api.md`) |
| Preview and undo, every header action and the More menu, editing from the page | 2b (writes are Actions, ADR-0005) |
| Actors for native changes ("who") | M3 (DC event collection, IA line 222) |
| OUs and other kinds (search does not return them) | M2b with the Explorer |
| Tabs Groups, Devices, Cloud, Member of, Who can manage | later: no read exists, so no dead tab is shown |
| `/go/` resolver (IA line 185) | later |

## 2. Personas and jobs to be done

| Persona | Needs here |
| --- | --- |
| Help-desk technician | Find the object, see at a glance whether it is enabled, locked or deleted, and whether the data is fresh |
| AD admin | "What changed on this object, and when?" without opening a second tool; see a group's members and their nesting path |
| Security/SOC analyst | Tell activeDIQ-made changes from native ones, and see plainly that a native change has no recorded "who" |
| Compliance auditor | A timeline that never invents a "who" and never shows a value of a credential |

- When a user says "my access changed yesterday", I want to open their object and read what changed and when, so I can answer without running a report. (Pain: the change record is split across tools in the ME suite, see the parity matrix enhancement 5, `knowledge/business/competitive-analysis/feature-parity-matrix.md:480`.)
- When a group looks wrong, I want its direct and effective members with the path each came through, so I can see why someone is in it.

## 3. Parity

| Parity ID | What ME does | Our answer | Gap |
| --- | --- | --- | --- |
| ADM-003 Global object search | Search opens a result | Search rows and palette hits for all four kinds open this page (slice S6) | none |
| ADM-005 Object change history (`feature-parity-matrix.md:207`) | History of changes to an object | Timeline of observed ChangeRecords with the IA wording | Audit events in the timeline (cut 1); "who" for native changes (M3) |

**Parity ID note.** The plan, and `ad-explorer-read-api.md:36`, cite ADM-005 as "object page" and ADM-008 as "history". The parity matrix
(`feature-parity-matrix.md:207-208`) lists ADM-005 as *Object change history* and ADM-008 as *Create single user*. This spec and the contract use
the matrix: the history is ADM-005; the object page itself has no matrix row of its own and rides on ADM-003 and ADM-005. ADM-008 is not claimed.
A research ticket for an "object detail view" row is a follow-up (section 16). ManageEngine behaviour is not described here; nothing is claimed about it.

## 4. What we do better

| Enhancement | Target | Proof |
| --- | --- | --- |
| Hidden equals missing, with one calm message, so the URL cannot probe the directory | 100% of hidden, missing, other-tenant and wrong-kind reads return one body | AC2, AC3, AC5 |
| The timeline says what it does not know ("who: not recorded", never blank; "observed", never a DC clock) | 0 rows with an empty actor | AC10, AC30 |
| From a search hit to the object's history in 2 interactions (click the hit, open History) | 2 interactions, tab in the URL so it is a deep link | AC17, AC14 |

No comparative claim about ManageEngine is made beyond the cited matrix row.

## 5. Decisions

Made in the plan, adopted here. D1 to D3 and the not-found deviation carry the security review in section 11.

| # | Decision | Why |
| --- | --- | --- |
| D1 | **One scope path, no hand-written scope SQL.** The history is built by a new `CompileObjectHistory` in `internal/platform/store/reportsql/object_history.go` (a fixed template over `planScope` and `scopePredicate`, values bound, identifiers checked once, like `CompileSearch` and `CompileTree`), because `Compile` has no keyset and the change dataset has no `t` anchor. The object read uses `reportsql.Compile` over the existing per-kind datasets with a private unregistered definition and the GUID as subject; `Datasets()` does not change. A deleted object falls back to the object row from the history statement (header plus state deleted). A source scan fails the build if any other package forms scope SQL. No new permission | One renderer decides who sees what (ADR-0011) |
| D2 | **Scope-miss equals missing.** Out of scope, nonexistent, another tenant and wrong kind in the URL all return the same 404 problem. Equal means equal once the per-request `instance` and `traceId` are removed | No existence oracle (LF-39) |
| D3 | **History trims by the object's current row**, as the change dataset does (`datasets_changes.go:37`), not by ancestry recorded at change time. A moved object that is now out of scope hides all its history. A deleted object keeps its last ancestry, so a caller who lost scope loses it. **A stored historical DN is trimmed further** (user decision, 2026-12-13): an object moved into a caller's scope brings its earlier rows, but a moved or renamed row's `dn` is given only to an estate-wide caller, one who holds the object's whole domain (naming context) with no exclude in every scope layer (assignments, automation policy, API token). Everyone else gets `dn` null and `q` does not match it; a subtree or one-level root never counts, even on the domain head (fail closed). The rows, the header's current DN and the counts do not change | One rule is safer than two; migration 0078 says rows are shown only through the object's current scope anchor. An old DN names folders the current row does not, so the current row cannot admit it |
| D4 | **No actor for native changes.** `actor` is `{kind: notRecorded}` for native rows and `{kind: activediq, principal}` for linked rows. The screen says "Made outside activeDIQ (the directory does not record who)" | DM-18.I3 |
| D5 | **Attribute names only.** Credential and permission rows show names, never values | The table stores no values |
| D6 | **Cursor paging**, newest first on `(observed_at DESC, change_id DESC)`. The cursor is opaque, signed with the existing cursor key under the purpose label `directory.object-history`, and bound to tenant, object, filters and the scope fingerprint. Page 50, maximum 100 | A search cursor cannot be replayed as a history cursor, nor the reverse |
| D7 | **Addressing.** `/directory/{kind}/{guid}[/{tab}]` with kind in users, groups, computers, contacts and an optional `?connection=`. A search hit carries no connection id, so search is untouched. Without `connection`, when two admitted live rows share the GUID the newest is chosen and `ambiguous: true` is returned; the page shows a one-line note. Four prefix routes (the router has only a trailing `/*` form). A URL kind that does not match the stored kind is a 404 (`users` covers `user` and `inetorgperson`) | Same rule as `getExplorerNode` |
| D8 | **Reads are not audited**, like search | Volume, and no secret is shown |
| D9 | **No migration.** `directory_object_changes_by_object` serves the query; S3 adds one index migration only if its plan check shows a sort node on a large object | |
| D10 | **No previous DN.** A moved or renamed row shows "Moved to `<dn>`" or "Renamed; now `<dn>`" from the one stored DN, or just "Moved" or "Renamed" when `dn` is null (D3). Nothing is computed with LAG | The first move after the baseline has no earlier row; a column is a migration and a new ticket |
| D11 | **Deviation from the plan: the type facet is `changeKind`, not `kind[]`.** `kind` is already the path parameter of both routes, and the contract dialect has no `style` or `explode` keyword, so a repeatable `kind[]` cannot be expressed. The facet is the repeatable query parameter `changeKind` (values of `ObjectChangeKind`; an unknown value is 400 `kind_invalid`). `DirectoryObject.locked` is required and nullable (null: the kind has no such state or the sync did not read the inputs), because the dialect bans an optional nullable member | The plan text and the contract differ in one name; this records which one is built (S1 review, minor) |

## 6. API

Contract: `api/openapi/modules/directory.yaml` (tag `directory`, `x-permission: directory.read`, `x-activediq-stability: preview`, class read).
Generated: `internal/modules/directory/api/*.gen.go`, `web/src/api/schema.gen.d.ts`.

| operationId | Route | Answers |
| --- | --- | --- |
| `getDirectoryObject` | `GET /directory/objects/{kind}/{objectGuid}?connection=` | 200 `DirectoryObject`: kind, guid, connection (id, name), state live or deleted, display name, name, sAMAccountName, UPN, mail, SID, last DN as text, enabled, locked, password and account expiry, parent container name, last synced time, per-kind fields (user title, department, office, manager name when in scope; group scope and type; computer operating system; contact company), `asOf`, `stale` (connection names from the freshness label), `ambiguous` |
| `listDirectoryObjectHistory` | `GET /directory/objects/{kind}/{objectGuid}/history?connection=&cursor=&limit=&changeKind=&q=` | 200 `ObjectHistory`: `object` header (kind, state, name, last DN), `items` of `ObjectChange`, `nextCursor`, `retention`, `ambiguous` |
| `listDirectoryGroupMembers` | `GET /directory/objects/groups/{objectGuid}/members?connection=&view=direct\|effective` | 200 `GroupMembers`: `directCount`, `effectiveCount` (both in scope; both null, with no `items`, when the membership is too large to list), first 100 `items` (name, kind, enabled, `viaPath`), `more`, `asOf`, `ambiguous` |

Notes on the contract against the plan:

- The type facet is the query parameter **`changeKind`** (repeatable), not `kind[]` as the plan wrote: `kind` is already the path parameter, and the contract dialect has no `style` or `explode` keyword. Values are the `ObjectChangeKind` enum; an unknown value is 400 `kind_invalid`.
- `ObjectChange` has `changeId`, `source` (`change` now; `audit` reserved, cut 1), `changeKind`, `attributesChanged` (names), `observedAt`, `actor`, `dn` (after the change, moved and renamed rows of an estate-wide caller only (D3), else null), and four member counts: `membersAdded`, `membersRemoved`, `membersAddedOutOfScope`, `membersRemovedOutOfScope` (the last two are counts, never names).
- `retention` is `{policy: sinceFirstSync, since}`: the screen words it "History is kept from the first sync of this domain" (retention partitioning is not built, migration 0078).
- Optional fields are absent, not null (the contract bans optional-and-nullable); the exceptions are required and nullable: `locked` (D11) and the group members' `directCount` and `effectiveCount` (too large to list). The page shows "Not set" for an absent field.
- Errors, all problem+json: 400 with `errors[].code` in `cursor_invalid`, `limit_invalid`, `kind_invalid`, `guid_invalid`, `connection_invalid`; 401; 403 without `directory.read` or for a token principal (same refusal as search); 404 `not_found` (D2); 429; 503 with a trace ID. The GUID is parsed to a UUID, never concatenated. A GET has no body, so no Idempotency-Key.
- Each response carries only fields the page renders.

## 7. IA section 6 mapping

| IA section | In this spec | Where |
| --- | --- | --- |
| 6.1 Regions | Breadcrumb, identity header, banner slot (one banner at a time), tabs, tab body. Sheet layer not built (2b) | section 8 |
| 6.2 Identity header | Name, type, sAMAccountName, UPN or mail, DN with Copy, "More identifiers" (GUID, SID). Chips from stored facts only: Enabled or Disabled, Locked, Password expires, Account expires, Deleted. **No** Tier 0, Protected, Synced to Entra chip (no source in M2a). Primary actions and More: not built | 8.1 |
| 6.3 Contextual actions | Not built (2b). Nothing is rendered that does nothing | cut 7 |
| 6.4 Side sheet | Not built (2b) | |
| 6.5 Tabs per kind | User, computer, contact: Overview, Attributes, History. Group: Members, Attributes, History. Tab in the URL. Other tabs: not shown | 8.2 to 8.5 |
| 6.6 History, two streams | One stream (ChangeRecords) now; AuditEvents are cut 1; wording rules that need data we have | 8.5, 9 |
| 6.7 Who can manage | Not built | cut 2 |
| 6.8 States | Loading, Stale, Not readable or not found, Deleted, History empty, Error. Lockout source, Tier 0, Readable-not-writable: not shown (they gate writes or need M3) | 8.6 |

## 8. Screens

Built from `web/src/ds/` and `--diq-*` tokens (Harbor Teal); no literal colour, size or duration. Strings live in
`web/src/modules/directory/messages.ts` (i18n in `web/src/app/i18n/`). Two new design-system pieces are built in S2:
**Tabs** (roving focus, `tablist`, `tab`, `tabpanel`, `aria-controls`, `aria-labelledby`, arrow keys) and **Breadcrumb**
(`nav` with `aria-label`, `aria-current="page"` on the last item). Teal is the one signal colour; status chips carry a word and a glyph.
The mockups below are layout contracts; every name, count and time in them is sample text, labelled as such.

### 8.1 Identity header and tab bar (all kinds)

```
 Directory > Users > corp.example.test                               [sample data]
 +----------------------------------------------------------------------------+
 | Pat Example                                                                |
 | User . pexample . pat.example@corp.example.test                            |
 | [* Enabled]  [! Locked]                                                    |
 | DN  CN=Pat Example,OU=Staff,DC=corp,DC=example,DC=test           [ Copy ]  |
 | > More identifiers                                                         |
 |     objectGUID 3f9c1e52-...   SID S-1-5-21-...                  [ Copy ]   |
 +----------------------------------------------------------------------------+
 | [ Overview ]  [ Attributes ]  [ History ]                                  |
 +----------------------------------------------------------------------------+
```

- The page title is the display name. Identifiers are mono. Copy copies text and says "Copied" for 2 s.
- The header skeleton shows after 300 ms. Breadcrumb: Directory, kind in plural, domain name (the connection).
- `ambiguous: true` adds one line under the header: "This object exists in more than one connection; showing the most recently synced."
- Computers show OS instead of mail; contacts show mail and company.

### 8.2 Overview (user, computer, contact)

```
 +- Sign-in and password ----------+  +- Account -------------------------+
 | Enabled          Yes            |  | Logon name   pexample             |
 | Locked           No             |  | UPN          pat.example@corp...  |
 | Password expires 19 Dec 2026    |  | Account expires  Not set          |
 +---------------------------------+  +-----------------------------------+
 +- Organisation ------------------+  +- Directory ------------------------+
 | Title        Analyst            |  | Container    Staff                 |
 | Department   Finance            |  | Last synced  14 Nov 09:11          |
 | Manager      Sam Sample         |  +-----------------------------------+
 | Office       Not set            |
 +---------------------------------+
 +- Recent changes ----------------------------------------------------------+
 |  o Edited: title, department -- via activeDIQ by CORP\operator . 09:10    |
 |  o Moved to OU=Sales,DC=corp,DC=example,DC=test -- who: not recorded      |
 |                                                  [ See all history ]      |
 +---------------------------------------------------------------------------+
```

Only stored facts. Computer: OS and enabled. Contact: mail and company. **Recent changes** is the last 5 rows of the history read
(`limit=5`), and "See all history" opens the History tab. Licences, the lockout panel source, inline editing of Account expires, Cloud and Devices are not shown (cut 2).

### 8.3 Attributes

```
 +- Attributes ---------------------------------------------------------------+
 | Display name     Pat Example                                                |
 | Logon name       pexample                                                   |
 | objectGUID       3f9c1e52-7a4b-4d0e-9b1a-0c5e8d2a6f10              [ Copy ]|
 | SID              S-1-5-21-...                                       [ Copy ]|
 | Distinguished    CN=Pat Example,OU=Staff,DC=corp,...                [ Copy ]|
 | Description      Not set                                                    |
 +-----------------------------------------------------------------------------+
 Stored in activeDIQ at the last sync. This is not a live directory read.
```

The inventory's stored attribute columns for the kind. "Not set" when empty. DN, GUID and SID in mono with Copy. It **never** shows a secret key
(`inventory.SecretKey`). Read-only.

### 8.4 Members (group default tab)

```
 [ Members ]  [ Attributes ]  [ History ]
 Direct (12)  Effective (31)                 <- toggle, both counts in scope
 +----------------------+----------+----------+-------------------------+
 | Name                 | Type     | State    | Via                     |
 +----------------------+----------+----------+-------------------------+
 | Pat Example          | User     | Enabled  |                         |
 | Sam Sample           | User     | Disabled -- still counts           |
 | Ravi Sample          | User     | Enabled  | Finance Team            |
 +----------------------+----------+----------+-------------------------+
 Showing 100 of 312
```

Direct or Effective toggle with both counts. Effective rows show the via path. Disabled members are marked. First 100 by name, the true scoped counts and
"Showing 100 of N" when `more`. Members outside the caller's scope are neither named nor counted in the list. Circular nesting display, well-known SID
labels and ranged retrieval for 3,000+ members are not built (cut 3).

Too large: when the group's closure is over the row budget, `directCount` and `effectiveCount` are null and `items` is empty. The tab says
"Membership is too large to list" and shows no toggle, count or row, so nothing is claimed.

### 8.5 History

```
 [ Overview ]  [ Attributes ]  [ History ]
 Filter [______________]  Type [ All v ]
 +----------------------------------------------------------------------------+
 |  o Moved to OU=Sales,DC=corp,DC=example,DC=test                            |
 |    observed 10:42 -- who: not recorded (needs DC event collection, M3)     |
 |  o Edited: title, department                                               |
 |    via activeDIQ by CORP\operator -- observed 09:10                        |
 |  o Group changed: 3 members added, 1 removed (1 not shown)                 |
 |    observed 14 Nov 08:30 -- Made outside activeDIQ (the directory does    |
 |    not record who)                                                         |
 |                                                  [ Load older changes ]    |
 | History is kept from the first sync of this domain.                        |
 +----------------------------------------------------------------------------+
```

Wording (IA 6.6, the rows we have data for):

| Case | Row reads |
| --- | --- |
| Operation linked (actor activediq) | "`<what>` -- via activeDIQ by `<principal>` -- observed HH:MM" |
| Native (actor notRecorded) | "`<what>` -- observed HH:MM -- who: not recorded (needs DC event collection, M3)" |
| created, deleted | "Created" or "Deleted in the directory" |
| edited | "Edited: `<attribute names>`" |
| moved, renamed | "Moved to `<dn>`" or "Renamed; now `<dn>`" (D10); "Moved" or "Renamed" when `dn` is null (D3) |
| credential, permissions | "Credential changed: `<attribute names>`" and "Permissions changed: ...". Names only (D5) |
| unknown | "Change not classified: `<attribute names>`" |
| Group row | "N members added, M removed (K not shown)" from the four counts |

The time is "observed", never a DC clock. The filter box and type facet are server-side. A timeline is a list with headings. "Load older changes" pages by the
cursor and disappears at the end. Rows that need replication metadata ("originated on DC02", "possibly more than once between 09:00 and 09:15") are not built (cut 6).

### 8.6 States

| State | What the page does | Mockup |
| --- | --- | --- |
| Loading | Header skeleton after 300 ms, tabs load on demand, three skeleton timeline entries | grey bars in the header and 3 rows |
| Not readable or not found | One message for both: **"You do not have access to this object"** with **Back to search**. Same text and same 404 for missing, hidden, other tenant, wrong kind. No "Your access" link (cut 4) | below |
| Stale | Banner "Data from the last sync (09:11): `<connection>` unreachable", from `asOf` and `stale`. No write actions exist to disable | below |
| Deleted | Banner "Deleted in the directory" and a Deleted chip. Overview shows last known name and DN. Attributes: "Attributes are not retained after deletion". History kept. "What is restorable" waits for the restore preview in 2b (cut 5) | below |
| History empty | "No changes recorded since the first sync of this domain." with the retention line. With a filter set: "No changes match" and a **Clear filter** button | |
| Error | Problem title, trace ID and one **Try again**. Other tabs stay usable | |
| Tier 0, Readable-not-writable, Lockout source | Not shown: they gate writes (2b) or need M3 data | |

```
 Not readable / not found              Stale                               Deleted
 +--------------------------------+   +-------------------------------+   +-------------------------------+
 |  You do not have access to     |   | ! Data from the last sync     |   | ! Deleted in the directory    |
 |  this object                   |   |   (09:11): corp.example.test  |   | Pat Example      [Deleted]    |
 |  [ Back to search ]            |   |   unreachable                 |   | Last known DN  CN=Pat...      |
 +--------------------------------+   +-------------------------------+   | Attributes are not retained   |
                                                                          +-------------------------------+
```

Banner slot shows one banner at a time: deleted outranks stale. Colour never carries meaning alone.

### 8.7 Links and keyboard

Search rows and palette hits for all four kinds open `/directory/{kind}/{guid}` (S6; the `?q=` rule and its tests are deleted in S6). Tabs are arrow-key
navigable, Copy buttons are real buttons, focus is visible, and the page meets WCAG 2.2 AA (axe: no serious or critical violation).

## 9. Which rows each caller sees

| Caller | ChangeRecords (observed by sync) | AuditEvents (DM-80) |
| --- | --- | --- |
| Holds `directory.read` on the object's whole domain with no exclude in every scope layer (estate-wide), object in scope | All rows of the object, trimmed by the object's current row (D3). Moved and renamed rows carry their DN and `q` matches it. Rows made through activeDIQ show the principal; native rows show "not recorded". Group rows count in-scope members and count out-of-scope members without naming them | **Not shown** (cut 1): audit read is a separate permission and scope. `ObjectChange.source` carries `audit` in the contract so rows can be added without a breaking change |
| Holds `directory.read`, object in scope through anything narrower (OU root, exclude, narrower policy or token) | The same rows and counts, but moved and renamed rows have `dn` null and `q` does not match a DN (D3) | **Not shown** (cut 1) |
| Holds `directory.read`, object out of scope or moved out of scope | Nothing: the same 404 as a missing object (D2, D3) | Nothing |
| Lacks `directory.read`, or a token principal | 403 on the route; no object information | Nothing |
| Another tenant | The same 404 | Nothing |

Operations made through activeDIQ already appear as ChangeRecords with the actor line, so "via activeDIQ by X" works. Secret reveal rows ("LAPS password
shown") do not exist yet: there is no reveal feature in M2a. Credential and permission changes never show a value.

## 10. Functional requirements

| FR | Requirement | Parity |
| --- | --- | --- |
| FR-01 | The object read MUST return the object by objectGUID with the fields of section 6, from the inventory, never live LDAP | ADM-005 |
| FR-02 | A missing, out-of-scope, other-tenant or wrong-kind object MUST return the same 404 (D2) | ADM-005 |
| FR-03 | The history read MUST page newest first by `(observed_at, change_id)` with a signed cursor bound to tenant, object, filters and scope (D6) | ADM-005 |
| FR-04 | The history MUST be trimmed by the object's current row through `CompileObjectHistory` (D1, D3) | ADM-005 |
| FR-05 | Every row MUST carry an actor; native rows MUST be `notRecorded` and MUST name no one (D4) | ADM-005 |
| FR-06 | No attribute value and no previous DN MUST be returned (D5, D10), and a historical DN MUST be returned or matched by `q` only for an estate-wide caller (D3) | ADM-005 |
| FR-07 | Members out of scope MUST be counted, never named | ADM-005 |
| FR-08 | The group members read SHOULD return the first 100 with scoped counts and `more` | ADM-005 |
| FR-09 | The page MUST show Loading, Stale, Deleted, Not readable or not found, History empty and Error as in 8.6, with no control that does nothing | ADM-005 |
| FR-10 | Search rows and palette hits for the four kinds MUST open the page | ADM-003 |
| FR-11 | The page MUST meet WCAG 2.2 AA and be fully keyboard operable | enhancement |
| FR-12 | A GUID live in two connections MUST return `ambiguous` and the newest, or the one named by `connection` (D7) | ADM-005 |

## 11. Security review (decisions D1 to D3 and the not-found deviation)

**Security review, S1, 2026-12-09.** Performed in the security-architect role by the S1 slice agent (all agents are Sonnet, user 2026-12-09), by reading
the plan, the change dataset (`internal/directory/inventory/datasets_changes.go:37-76`), migrations 0078 and 0118, the problem renderer
(`internal/platform/apihost/render.go:54-61`) and the module's freshness code (`internal/modules/directory/module.go:148-161`). No code exists yet to test. **Conditional sign-off**:
D1, D2, D3 and the not-found deviation are accepted provided the conditions below hold. The reviewer for S2 and S3 re-checks each condition against code and tests; an independent human or a second review of this record is advised before the spec leaves draft.

| Item | Verdict | Reasoning |
| --- | --- | --- |
| D1 one scope path | Accepted | A new compiler on the scope path is the highest-risk code in the feature, so it is mandatory-review (S3) and constrained to call the shared `planScope` and `scopePredicate`. The source-scan fitness test (AC32e) makes a second renderer a build failure |
| D2 scope-miss equals missing | Accepted | `writeProblem` sets `instance` to the request path and `traceId` per request, so the only differences are those two; the test strips them. The 404 must not depend on a branch that costs different time: one statement, scope in the statement, and no separate "exists?" lookup |
| D3 current-row trim | Accepted | Fail closed: a move out of scope hides all history, and a deleted object keeps its last ancestry. It matches the report dataset and migration 0078, so there is one rule. Cost: a caller who loses scope also loses history recorded while it was in scope, which is the safe direction. **Added 2026-12-13:** the move-in direction was not examined at S1: an object moved into scope showed earlier DNs naming folders outside it. Fixed by the DN gate of D3, decided in the compiler from the scope plan. Not covered by this gate: the change report dataset and its export still show stored DNs under the current-row rule |
| Not-found deviation (IA line 443) | Accepted for object deep links only | "You do not have access to this object" for a missing object is slightly untrue but reveals nothing, and stops a URL probing the directory. The permission-level 403 (no `directory.read`) stays, because it says nothing about any object. The deviation is not extended to lists or search |

Conditions the build must meet (each becomes a named test):

1. **C1, freshness is scoped to the object.** `asOf` and `stale` are computed from the object's own connection only. The banner and `connection.name` must not name a connection the object is not in, so the freshness read is not the caller's whole scope as search does.
2. **C2, no parent read outside scope.** `parentName` comes from the object's own stored row (its parent RDN), never from a join to the parent row, which scope may hide. `manager` is returned only when the manager's own row is in scope.
3. **C3, `ambiguous` counts admitted rows only.** A second row the caller may not read must not set the flag. An out-of-scope or foreign `connection` value returns the same 404.
4. **C4, DN is text from the object's own row.** A DN contains its ancestors' names. It is shown for an in-scope object, as every existing dataset does for in-scope rows; it is never used to look anything up and never logged. No ancestor name beyond the stored DN is added.
5. **C5, logs.** No GUID-to-name mapping, DN or filter text in a log line; trace IDs only. Errors never echo `q`, a cursor or a DN.
6. **C6, cursor.** Purpose-bound signature, tenant, object, filters and scope fingerprint; a mismatch is 400 `cursor_invalid` and reads nothing (AC7, AC24).

Threat notes the build tests: existence oracle (AC2), history leak after a move (AC8, AC38), DN leak (C4), credential values (AC11), cursor forgery or replay (AC7, AC24), cross-tenant (AC3), deleted object loses scope (D3), group members through `Compile` (AC33), filter text is a bound `LikePattern` (AC31).
Safe primitives: SQL only through `reportsql` and parameter binding; the GUID is parsed to a UUID; no LDAP filter or DN is built (the page reads the inventory).
Secrets: none touched. Privilege: `directory.read` only, and no AD right is needed because nothing is read live.

## 12. Platform matrix

| FR | Samba AD (lab) | Windows AD (dc1) | Entra | Notes |
| --- | --- | --- | --- | --- |
| FR-01 to FR-04, FR-12 | ✓ | ✓ | ✗ no object page for Entra objects in M2a; search does not return them (M2b) | Reads the inventory |
| FR-05 | ✓ | ✓ | n/a | Native rows are `notRecorded` on both |
| FR-06, FR-07 | ✓ | ✓ | n/a | |
| FR-08 | ✓ | ✓ | n/a | Reads `inventory_group_members` |
| FR-09, FR-10, FR-11 | ✓ | ✓ | n/a | UI |
| History rows from the incremental feed | ✓ (proof S7) | ◐ proven by one hand run on dc1 (S7) | n/a | Sync reads the forest root domain only: "across domains" here means across connections (audit row A2 gap, not fixed) |

Deployment profiles are provisional until ADR-0001 and ADR-0002 are ratified.

## 13. Cuts, awaiting the user's approval

The plan lists these for orchestrator approval; the user's approval is still open. This spec is built to the plan as written, with all of them in.
Each costs more than about half a day or needs something not built.

1. **AuditEvents in History (DM-80).** About 2 days plus a second security review (separate permission and scope, target-scoped audit read, one keyset across two sources).
2. **Overview sections that need unstored data:** Licences, lockout source (M3), inline Account expires, Cloud, Devices, Member of, Who can manage. Member of alone is about 1 day.
3. **Group Members paging past 100.** `Compile` has no keyset; a second keyset compiler is about 1.5 days.
4. **"Your access" link on the not-found screen.** No such page exists, so the link would be dead.
5. **Deleted object restore preview.** Waits for 2b.
6. **"originated on DC02" and "possibly more than once" rows.** Need replication metadata and a two-observation record the sync does not keep.
7. **Header actions, More menu, keyboard accelerators.** Writes (2b).
8. **Recent items and record-on-open (T-1697).** Moved to M2b with the palette (orchestrator, 2026-12-08).

## 14. Acceptance criteria

Copied from plan section 10. T-2467 AC1 to AC3 are 26 to 28; T-2468 AC1 to AC3 are 13, 16 and 29; T-2469 AC1 to AC3 are 14, 30 and 31.
Test paths are repo-relative; "pg" tests need Postgres. S1 delivers 26 to 28 and the contract tests of 12.

| # | Given, when, then | Test |
| --- | --- | --- |
| 1 | A user in scope, `GET /directory/objects/users/{guid}`: 200 with the kind fields | `TestReadObject_InScope` (`internal/directory/inventory/object_test.go`, pg) |
| 2 | An object outside scope: 404 whose body, without `instance` and `traceId`, equals that of a missing GUID | `TestReadObject_ScopeMissEqualsMissing` (pg, Strict) |
| 3 | A GUID of another tenant: the same 404 | `TestReadObject_ScopeMissEqualsMissing`, case `other_tenant` (pg, RLS) |
| 4 | A token principal: 403 as search | `TestGetDirectoryObjectRefusesBeforeTheServiceIsReached` (`internal/modules/directory/object_handler_test.go`) |
| 5 | A group GUID under `/users/`: 404 | `TestReadObject_ScopeMissEqualsMissing`, cases `wrong_kind` and `computer_url` |
| 6 | 120 changes, limit 50: three pages, newest first, no repeat, no gap, including rows sharing one `observed_at` | `TestCompileObjectHistory_KeysetNoGap`, `TestListObjectChanges_Paging` (pg) |
| 7 | A cursor from caller A presented by caller B with another scope: 400 `cursor_invalid`, nothing read | `TestListObjectChanges_CursorBoundToScope` (Strict) |
| 8 | An object moved out of scope: history 404, no earlier row | `TestListObjectChanges_MovedOutOfScope` (Strict) |
| 9 | A deleted object still in scope: its changes ending in `deleted`, header says deleted | `TestListObjectChanges_Deleted` |
| 10 | Native row: actor `notRecorded`; operation row: actor `activediq` and the principal | `TestListObjectChanges_ActorRule` |
| 11 | A credential change: names, no values | `TestListObjectChanges_CredentialNamesOnly` |
| 12 | The contract lints and generated code is unchanged | OpenAPI lint and drift checks (`make ci`); `TestObjectOperationsExist`, `TestObjectParametersAreTypedOnly`, `TestObjectKindParameterIsClosed`, `TestObjectChangeShape`, `TestObjectResponsesCarryAmbiguityAndFreshness` (`internal/modules/directory/object_contract_test.go`) |
| 13 | A user's page loads: Overview and Attributes show only API values; skeletons while loading; on a 500 the error with trace ID and a working Try again | `object-page.test.tsx` (Vitest) |
| 14 | An object with changes: History shows one timeline with the IA wording and observed times from the API | `object-history.test.tsx` |
| 15 | 60 changes: Load older changes appends the next page and disappears at the end | `object-history.test.tsx` |
| 16 | A hidden or missing object URL: the one "You do not have access to this object" screen with Back to search and no Your-access link | `object-page.test.tsx` |
| 17 | A group, a computer and a contact hit clicked: the object page for that kind opens | `web/e2e/object-page.spec.ts` (real server) |
| 18 | Every path in `OBJECT_DESTINATIONS`: a registered prefix route | `search-results-model.test.ts` |
| 19 | A palette hit for a computer: opens the object page, not `/search` | `palette-wiring.test.ts` |
| 20 | Samba lab: an edit, a move and a rename of a user, then the incremental sync: the timeline shows three changes, move and rename with the DN after the change and no old DN | `lab/e2e/object-history.sh` driving `object-page.spec.ts` |
| 21 | dc1: a user edited and moved: `edited` and `moved` (new DN) with "who: not recorded" | hand run, evidence in `factory/demos/evidence/M2a-F4/` |
| 22 | axe: no serious or critical violation; tabs by keyboard; breadcrumb `nav` and `aria-current`; named `tablist` with `tab`, `tabpanel`, `aria-controls`, `aria-labelledby` | `object-page.spec.ts` axe; `ui-qa-checklist.md` walk |
| 23 | Stored kind `inetorgperson` read under `/users/` is found; a change of kind `unknown` shows "Change not classified" | `TestReadObject_KindMapping`, `TestListObjectChanges_UnknownKind` |
| 24 | A search cursor presented to history (and the reverse): 400 `cursor_invalid` | `TestListObjectChanges_CursorPurpose` |
| 25 | A moved row with no earlier change row: the new DN, never an empty or wrong old DN | `TestListObjectChanges_FirstMoveNoPrevious` |
| 26 | This spec defines the object read and paged history by objectGuid with fields, errors and paging, and a hidden object answers as a missing one (T-2467 AC1) | this file; `TestGetDirectoryObject_ContractMatchesSpec` |
| 27 | The spec says which ChangeRecord and AuditEvent rows each caller sees, including native changes with no who (T-2467 AC2) | section 9; cut 1 in section 13 |
| 28 | The S2 to S7 slices are the build work for T-2468 and T-2469 (T-2467 AC3) | section 15 |
| 29 | Loading, stale, deleted and ambiguous states each show as in 8.6, no control that does nothing (T-2468 AC3) | `object-page.test.tsx`, `object-page.spec.ts` screenshots |
| 30 | A native change: the row says who is not recorded and names no one (T-2469 AC2) | `object-history.test.tsx` |
| 31 | The filter box and the type facet: results and states correct, every control works (T-2469 AC3) | `object-history.spec.ts`; `TestCompileObjectHistory_Filters` binds text and kinds as parameters |
| 32 | Scope trimming on `CompileObjectHistory`, one test per mechanism: (a) in scope returns rows and out of scope none for each grant shape (include, include plus exclude, policy layer, token layer, tenant-wide, empty scope is FALSE); (b) the statement contains the same `scopePredicate` text as `Compile` and binds every value; (c) an out-of-scope member is counted and never named; (d) no grants renders FALSE; (e) a source scan fails the build if `inventory` or the module builds a scope predicate or string-formatted SQL | `TestCompileObjectHistory_ScopeGrantShapes`, `TestCompileObjectHistory_SameScopeSQLAsCompile`, `TestCompileObjectHistory_MemberCountsOutOfScope`, `TestCompileObjectHistory_EmptyScopeIsFalse` (`internal/platform/store/reportsql/object_history_test.go`), `TestObjectHistory_NoHandWrittenScope` (`tools/fitness`) |
| 33 | A group page: Members is the default tab with counts, a Direct or Effective toggle and "Showing 100 of N" when more exist | `object-page.test.tsx`, `TestReadGroupMembers_ScopeAndCap` (pg) |
| 34 | A GUID live in two connections: `ambiguous: true` and the newest without `connection`; with it, that row and no flag | `TestReadObject_Ambiguous`, `TestListObjectChanges_Ambiguous` |
| 35 | A group change with 3 members added, 1 out of scope: counts 2 and 1 not shown, no name out of scope | `TestListObjectChanges_MemberCounts` |
| 36 | A stale connection: the Stale banner names it and shows the last sync time | `object-page.test.tsx` |
| 37 | Security conditions C1 to C3: freshness scoped to the object, parent name from the object's own row, `ambiguous` counts admitted rows only | `TestObjectServiceFreshnessIsScopedToTheObject` (`object_handler_test.go`), `TestReadObject_ParentNameNotFromHiddenParent`, `TestReadObject_Ambiguous` (its last case: one admitted connection is not ambiguous) (pg) |
| 38 | An object moved into a caller's scope: a caller narrower than the whole domain (OU root, exclude, policy or token) gets the earlier moved and renamed rows with `dn` null and `q` on the old folder matches nothing; an estate-wide caller sees both DNs and finds them (D3). The rows read "Moved" and "Renamed" | `TestListObjectChanges_HistoricalDNHiddenFromScopedCallers` (pg), `TestCompileObjectHistory_HistoricalDNGate`, `object-history.test.tsx` |

## 15. Slices and tickets

| Slice | Delivers | Ticket |
| --- | --- | --- |
| S1 | This spec, the contract, regenerated models, the security review | T-2467 (all three AC) |
| S2 | Object read (`internal/directory/inventory/object.go`), handler, Tabs and Breadcrumb, the users page with Overview, Attributes and the states | T-2468 (users) |
| S3 | `CompileObjectHistory`, `ListObjectChanges`, handler, signed cursor, filters, counts, fitness scan. API only | T-2467 (the backend ticket its AC3 asks for) |
| S4 | History tab, wording, filter box, type facet, paging, group count rows, Recent changes | T-2469 |
| S5 | Groups, computers, contacts and their routes | T-2468 (rest) |
| S6 | Links from search and the palette; delete the `?q=` rule | none |
| S7 | Samba and dc1 proof, Playwright, UX review, demo evidence | none |

The slices merge in order; nothing links to the page until S6, so unfinished work is unreachable. S2 and S3 decide who may see which object and are Strict level.

## 16. Out of scope and open questions

Out of scope: section 1 and section 13. Follow-ups: a research ticket for an object-detail row in the parity matrix (section 3 note); if the CEO wants "from" in
a move, a previous-DN column is a new ticket (D10); exact-domain links from search are a later change to the hit after F2 lands.

| Open question | Owner | Blocks |
| --- | --- | --- |
| Approve or change cuts 1 to 8 (section 13). Cuts 1 and 3 are the two a reviewer is most likely to question | orchestrator and the user | nothing in S1; S4 and S5 scope |
| Independent confirmation of the section 11 review | security-architect (S2 review) | spec leaving draft |
| Plan items correcting the parity IDs (section 3 note) | director | the T-2467 ticket text |

## Sources

All repo files cited inline. No external claim is made. [Range retrieval](https://learn.microsoft.com/en-us/windows/win32/adsi/attribute-range-retrieval) is the
source of the IA's 3,000-member guidance (cut 3).

## Changelog

- 2026-12-09: first draft (M2a-F4 S1).
- 2026-12-13: historical DNs of moved and renamed rows are shown to estate-wide callers only (user decision): D3, D10, sections 6, 8.5, 9, 10, 11, acceptance 38.
