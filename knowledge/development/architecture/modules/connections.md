---
title: "Module: connections"
date: 2026-11-15
updated: 2026-12-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `connections`

**Purpose.** Change a directory connection's configuration safely: the Tier-0 override acknowledgement (TM-D1), correlation reconfirmation, the HybridLink confirm/declare/remove (DM-21.I2) the TM-D17 takeover attestation and the managed roots.
**Owner:** backend-engineer. **Capabilities required (`Requires()`):** none (useful with either directory kind). **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None. The module owns no table (F1); it writes through `directory/connection`'s Go API inside the runner's transaction. It writes DM-10, DM-24 and DM-25, which `directory/connection` owns.

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| API (EP-2) | tag `connections` | `api/openapi/modules/connections.yaml` (`listConnections`, `listConnectionHealth`, `getConnectionSummary`, takeover attestation routes, `getConnectionManagedRoots`, `setConnectionManagedRoots` with its preview and undo pair); the attestation route is mounted by `compose/server` until the builder moves into the module (ADR-0013) |
| Action (EP-3) | `connections.tier0_override.acknowledge` | StepUp; ControlPlane; irreversible (evidence, DM-25.I5) |
| Action (EP-3) | `connections.correlation.reconfirm` | StepUp; ControlPlane; irreversible; owners via `rbac.Owners` |
| Action (EP-3) | `connections.hybrid_link.confirm`, `.declare`, `.remove` | irreversible; two steps, one per side; permission `connections.hybrid_link.confirm` |
| Action (EP-3) | `connections.managedroots.update` | StepUp; ControlPlane; irreversible; permission `connections.manage`. See Managed roots |
| Action (EP-3) | `connections.managedroots.restore` | always refuses; registered so the undo routes can answer `irreversible` |
| Permission (EP-6) | `connections.takeover.attest`, `connections.read`, `connections.tier0_override.acknowledge`, `connections.correlation.reconfirm`, `connections.hybrid_link.confirm`, `connections.manage` | |
| AuditKind (EP-7) | `connections.tier0_override.acknowledged`, `connections.correlation.reconfirmed` the attestation kinds and `connection.managed_roots_changed` | |

## Dependencies

- **`platform.Deps` fields used:** none through `New`; the attestation builder takes a config (DB, Audit, Authz, StepUp, IdP, Graph) from `compose/server`.
- **`directory.Services` fields used:** `Roots` (the live root probe) among others; it calls `directory/connection` and `directory/inventory` Go APIs directly.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** `directory/connection` (DM-10, DM-24, DM-25) through its Go API.
- **Third-party libraries:** none beyond the kernel.

## Managed roots (M2b-F11)

The subtrees, by objectGUID, activeDIQ may write in. A root widens what the product may write and never grants a right.

- **One writer.** `directory/connection.Store.ReplaceManagedRoots` takes a `step.Step`; only the Action calls it.
- **Probe, then plan.** The PUT and preview handlers read every root with `ProbeRoots` outside any transaction (the connector source opens its own). The results travel on the context, bound to tenant, connection and set, never in the Action input. Plan refuses a root without a result.
- **Replay:** the PUT's operation ID comes from the `Idempotency-Key`. A repeat of an accepted request is answered from that operation and writes nothing; another set under the same key is 422. A refused request records no operation, so its repeat runs again.
- **Refused:** unknown, Tier-0, not an OU or container, unreadable, more than 64 roots, a connection that is not a live AD forest, or a stored set that changed since the plan.
- **After the commit** a verification starts. Until it completes the write families read `not_checked`.
- **Step-up:** the host asks it on every `connections.manage` route, so preview and undo need it too.
- **Known limit, fail-closed:** an approval re-plans without the probe results, so a held change is refused and nothing is stored. No `Gate` or approval setting is wired today; F11 S2c (probe results in the replan) must land before either is.
- **Name:** the Action is `connections.managedroots.update` because an HTTP Action ID takes no underscore in its noun and A15 binds a family's undo pair to its create or update permission. The audit kind and tables keep `managed_roots`.

## Web module

none yet (no `web/src/modules/connections/` exists today).

## Security notes

Tier-0 override and attestation are step-up gated; the attestation callback acts as `system:attestation-callback`. Every Action is auditable evidence, hence irreversible. Uses typed `authz`/`operation` primitives only; no filters or DNs are built here.

## Changelog

- 2026-12-15 · M2b-F11 S2b · managed roots: Action, routes, fail-closed probe.
- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
