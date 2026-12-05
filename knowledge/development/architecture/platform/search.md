---
title: "Module: search"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `search`

**Purpose.** Universal directory search (ADR-0011, T-1096): classify the typed text, take the caller's read scope from the one producer, ask the inventory index with that scope, return permitted hits grouped in rank order.
**Owner:** backend-engineer. **Capabilities required:** none declared: library package with no `Module` value (not in `modules.gen.go`). **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None. It reads the inventory index.

## Contributions (what `Register` registers)

No Registrar contributions. The HTTP mapping of `searchDirectory` is in [`directory`](../modules/directory.md), which owns the tag. Ports the composition root implements: `ReadScopes`, `Index`, `Tenants`, `Freshness`.

## Dependencies

- **`platform.Deps` fields used:** none; it takes ports.
- **`directory.Services` fields used:** none; `inventory.Searcher` is reached through the `Index` port.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** none.
- **Third-party libraries:** none beyond the kernel. Uses `platform/searchkey` and `platform/store/reportsql`.

## Web module

none yet (no `web/src/modules/search/` exists today).

## Security notes

Fitness `search` SE1: the package never renders a scope, calls `ReadScope.Admits` or `SearchRoots`, builds SQL or touches the directory; the scope goes to `inventory.Searcher.Search`, whose one statement trims before ranking, counting and paging. Search text is never logged or echoed (rule 15).

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
