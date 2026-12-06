---
title: "Module: directory"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `directory`

**Purpose.** Read-only directory queries for the console (`searchDirectoryUsers`, `searchDirectory`) with the TM-D17 hybrid classification, trimmed to the caller's `directory.read` read scope (T-0875).
**Owner:** backend-engineer. **Capabilities required:** none declared: the package has no `Module` value yet, so it is not in `modules.gen.go` (see Contributions). **Platform matrix:** windows / linux-oci / saas: same. **Owns the OpenAPI tag** `directory`; the `searchDirectory` HTTP mapping lives here although the logic is in [`search`](../platform/search.md).

## Owned tables

None. Read-only; it queries through the connector and the inventory.

## Contributions (what `Register` registers)

This package has handlers and a classifier but **no `Module` and no `Register`** today: its routes are mounted by `compose/server` from the generated API (`internal/modules/directory/api`). Wrapping it in a Module is a follow-up; until then it contributes nothing through EP-1.

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| API (EP-2, mounted by compose) | tag `directory` | `api/openapi/modules/directory.yaml`: `searchDirectory`, `searchDirectoryUsers` |
| Permission | `directory.read` | not step-up; also used by `search` |

## Dependencies

- **`platform.Deps` fields used:** n/a (no `New` with Deps yet).
- **`directory.Services` fields used:** the connector (queries) and the classifier's connection findings.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** none.
- **Third-party libraries:** none beyond the kernel.

## Web module

`web/src/modules/directory/` (exists).

## Security notes

Nothing here builds a directory query from client text: the text is a value in a typed filter tree (`ldapfilter`). Results are trimmed by `ReadScope.Admits`; with no `ReadScopes` producer nothing is answered (fail closed).

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
