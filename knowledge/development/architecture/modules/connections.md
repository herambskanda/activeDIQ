---
title: "Module: connections"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `connections`

**Purpose.** Change a directory connection's configuration safely: the Tier-0 override acknowledgement (TM-D1), correlation reconfirmation, the HybridLink confirm/declare/remove (DM-21.I2) and the TM-D17 takeover attestation.
**Owner:** backend-engineer. **Capabilities required (`Requires()`):** none (useful with either directory kind). **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None. The module owns no table (F1); it writes through `directory/connection`'s Go API inside the runner's transaction. It writes DM-10, DM-24 and DM-25, which `directory/connection` owns.

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| API (EP-2) | tag `connections` | `api/openapi/modules/connections.yaml` (`listConnections`, `listConnectionHealth`, `getConnectionSummary`, takeover attestation routes); the attestation route is mounted by `compose/server` until the builder moves into the module (ADR-0013) |
| Action (EP-3) | `connections.tier0_override.acknowledge` | StepUp; ControlPlane; irreversible (evidence, DM-25.I5) |
| Action (EP-3) | `connections.correlation.reconfirm` | StepUp; ControlPlane; irreversible; owners via `rbac.Owners` |
| Action (EP-3) | `connections.hybrid_link.confirm`, `.declare`, `.remove` | irreversible; two steps, one per side; permission `connections.hybrid_link.confirm` |
| Permission (EP-6) | `connections.takeover.attest`, `connections.read`, `connections.tier0_override.acknowledge`, `connections.correlation.reconfirm`, `connections.hybrid_link.confirm` | |
| AuditKind (EP-7) | `connections.tier0_override.acknowledged`, `connections.correlation.reconfirmed` and the attestation kinds | |

## Dependencies

- **`platform.Deps` fields used:** none through `New`; the attestation builder takes a config (DB, Audit, Authz, StepUp, IdP, Graph) from `compose/server`.
- **`directory.Services` fields used:** none through `New`; it calls `directory/connection` and `directory/inventory` Go APIs directly.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** `directory/connection` (DM-10, DM-24, DM-25) through its Go API.
- **Third-party libraries:** none beyond the kernel.

## Web module

none yet (no `web/src/modules/connections/` exists today).

## Security notes

Tier-0 override and attestation are step-up gated; the attestation callback acts as `system:attestation-callback`. Every Action is auditable evidence, hence irreversible. Uses typed `authz`/`operation` primitives only; no filters or DNs are built here.

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
