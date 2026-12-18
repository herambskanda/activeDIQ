---
title: "Module: compliance"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `compliance`

**Purpose.** Place and lift legal holds on personal subjects (ADR-0005 rule 11), so a hold change is permission-checked, step-up gated, human-only and audited.
**Owner:** backend-engineer. **Capabilities required (`Requires()`):** none (holds live in activeDIQ's own store). **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None. The module owns no table (F1); it writes through `personal.Store` inside the runner's transaction. The hold registry table `personal_hold` is owned by `platform/personal` (migration `0049_personal_hold_registry.sql`).

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| Action (EP-3) | `compliance.hold.set` | permission `compliance.hold.set`; StepUp; target store; undone only by the release Action |
| Action (EP-3) | `compliance.hold.release` | permission `compliance.hold.release`; StepUp; human-only; the only product path that releases a hold |
| Permission (EP-6) | `compliance.hold.set`, `compliance.hold.release` | control-plane (`authz.NeverCrosses`): personal to an account, never a group, token, automation policy or hybrid correlation; of the built-in roles only tenant-owner holds them (DM-34.I1) and may delegate them to a custom role |
| AuditKind (EP-7) | `compliance.hold.set`, `compliance.hold.released` | |

## Dependencies

- **`platform.Deps` fields used:** none today (`New` discards both arguments); the Actions run in the runner's transaction.
- **`directory.Services` fields used:** none.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** the hold registry, through `platform/personal`'s `Store` (the owner's Go API).
- **Third-party libraries:** none beyond the standard library and the kernel.

## Web module

none yet (no `web/src/modules/compliance/` exists today).

## Security notes

Releasing a hold is irreversible in effect for the data it protects, so it is reachable only through this Action. The runtime database role could DELETE a hold row directly and nothing in the database can tell that from a release; that gap is accepted and recorded in the Action's package comment.

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
