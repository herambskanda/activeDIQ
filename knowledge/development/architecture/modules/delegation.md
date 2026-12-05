---
title: "Module: delegation"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `delegation`

**Purpose.** Access administration: create and edit custom roles, grant and revoke assignments, with the no-escalation proof (DM-36.I1) committed in the same transaction as the change and its audit event.
**Owner:** backend-engineer. **Capabilities required (`Requires()`):** none. **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None. The module owns no table (F1); it writes through `rbac.Grants` inside the runner's transaction. DM-34 to DM-36 are owned by [`platform/rbac`](../platform/rbac.md).

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| API (EP-2) | tag `delegation` | `api/openapi/modules/delegation.yaml` |
| Action (EP-3) | `delegation.role.create` | StepUp; ControlPlane; irreversible (roles are never deleted) |
| Action (EP-3) | `delegation.role.update` | StepUp; ControlPlane; reversible |
| Action (EP-3) | `delegation.assignment.grant`, `delegation.assignment.revoke` | StepUp; ControlPlane; irreversible |
| Permission (EP-6) | `delegation.role.create`, `delegation.role.update`, `delegation.assignment.grant`, `delegation.assignment.revoke` | |
| ScopeEvaluator (EP-6) | root kinds `naming_context`, `ou_subtree`, `ou_one_level` | the directory root kinds; other kinds contribute no directory read scope |
| AuditKind (EP-7) | `delegation.role.created`, `.role.updated`, `.assignment.granted`, `.assignment.revoked` | |

## Dependencies

- **`platform.Deps` fields used:** `Access` (`*rbac.Grants`): the write path for roles and assignments.
- **`directory.Services` fields used:** none.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** `platform/rbac` through `rbac.Grants`.
- **Third-party libraries:** none beyond the kernel.

## Web module

none yet (no `web/src/modules/delegation/` exists today).

## Security notes

Privilege-escalation surface: the module decides nothing about who may call it (the runner checks each Action's permission) and every grant is checked for containment. ADR-0015 TG3 lists `delegation` on the allowlist of modules that wire `platform/rbac` (`tools/fitness/modules/tg3-allowlist.txt`).

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
