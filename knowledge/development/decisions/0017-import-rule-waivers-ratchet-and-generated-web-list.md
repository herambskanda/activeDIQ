---
title: "ADR-0017: Known import violations are a closed, shrinking waiver list; modules.gen.ts is the one web file that names modules"
date: 2026-11-15
updated: 2026-11-15
status: accepted
ratified_on: 2026-11-15
ratified_by: solution-architect
owner: heramb
author: solution-architect
kind: technical
ticket: T-2179
amends: 0003 (rules 2 to 5 enforcement), blueprint §2.2, §2.7, §2.8
fitness: W1 in tools/fitness/modules (in make ci via fitness-modules)
---

# ADR-0017: Known import violations are a closed, shrinking waiver list

## Context

`fitness-modules` was red on main with 34 violations that predated the check. A red gate that people
learn to ignore is how PatchIQ died; a gate we switch off hides new violations. Each violation needed a
decision.

## Decision

1. **Fixed in code (no waiver).** `cmd/connector` linked `platform/store` through `platform/operation/step`,
   which imported it only for the `store.Tx` method set. `step.Tx` now declares that shape locally (a test
   asserts both directions of assignability), so the connector binary, which runs near a DC, carries no
   store (§2.7). Four packages (`platform/searchkey`, `directory/accountkind`, `directory/writechange`,
   `connector/replstatus`) got their §5 rows (M7).
2. **Rule clarified (§2.8).** `web/src/app/modules.gen.ts` is the generated list and is the one web file
   that names web modules; the checker no longer flags it. Every other app or ds file still fails.
> Update: main has since retired all waived imports; the waiver list is empty and the ratchet remains.
3. **Waived with a ratchet (§2.2, §2.4, §2.5).** The 25 remaining violations are real structural debt:
   modules `directory`, `search`, `connections` are wired by hand in `compose/server`; `ad`, `directory`
   and `search` share types directly; report-library tests sit in `directory/inventory`. Fixing them is
   module refactors, not a gate fix. They are listed in `tools/fitness/modules/waivers.go`, each row naming
   the ticket that removes it (T-2186, T-2187, T-2188). A waiver matches one (rule, file, imported
   package), so a new violation anywhere fails; a waiver whose violation is gone fails the build (**W1**),
   so the list only shrinks. Adding a row needs an ADR amending this one.

## Options rejected

- **Fix all 34 here:** three module refactors in a gate-repair ticket; unreviewable.
- **Disable or downgrade the rules:** loses the protection for every other file.
- **A baseline file of counts:** a count lets one violation be traded for another.

## Consequences

The gate is green and strict for everything new. Debt is visible, owned and ticketed.

## Fitness function

`go run ./tools/fitness/modules`: W1 (stale waiver) plus `TestWaivers`. Runs in `make ci` (fitness-modules).
