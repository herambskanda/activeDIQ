---
title: "Module: inventory"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `inventory`

**Purpose.** Customer-facing writes to the directory inventory: the customer's Tier-0 designations (DM-16.I8).
**Owner:** backend-engineer. **Capabilities required (`Requires()`):** none (designations apply to either directory kind). **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None. The module owns no table (F1); it writes through `directory/inventory`'s Go API inside the runner's transaction.

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| Action (EP-3) | `inventory.tier0_designation.set` | permission `inventory.tier0_designation.manage`; StepUp; reversible; target store |
| Permission (EP-6) | `inventory.tier0_designation.manage` | |
| AuditKind (EP-7) | `inventory.tier0_designation.changed` | |

## Dependencies

- **`platform.Deps` fields used:** none through `New`.
- **`directory.Services` fields used:** none through `New`; writes through `directory/inventory`.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** `directory/inventory` (designations) through its Go API.
- **Third-party libraries:** none beyond the kernel.

## Web module

none yet (no `web/src/modules/inventory/` exists today).

## Security notes

A designation widens or narrows what counts as Tier-0, so the Action is step-up gated and audited by the runner.

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
