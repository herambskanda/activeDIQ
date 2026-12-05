---
title: "Module: addc"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: agent
---

# Module `addc`

**Purpose.** Domain-controller agent module (`activediq.addc.v1`): the password rule engine (a pure function from a verified policy and a candidate password to a verdict) and the Security / Directory Service event collector that hands records to the host's outbox.
**Owner:** windows-engineer. **Spec:** [agent-host-addc-contract](../agent-host-addc-contract.md). **Platform matrix:** windows only (runs on a domain controller); linux-oci / saas: not applicable (it runs on a domain controller; ADR-0006 gives the agent its identity).

## Owned tables

None on the agent. Persistence is the host's named blobs only.

## Contributions (what `Register` registers)

Agent modules contribute through the host module interface, not `module.Registrar`:

| Item | Value | Notes |
| --- | --- | --- |
| Service | `activediq.addc.v1.Addc` | `UnimplementedAddcServer` embedded |
| Kind | `addc` | equals `fleet.KindADDC`; `compose/agent` tests hold the two equal; `modules.gen.go` switches on it |
| Policy | `agentpolicy.AddcPolicy` | `Validate` (event catalogue), `Activate` (compile rules, apply events) |
| Event source | host `hostapi.EventSource` | read-only; event IDs come from a compiled-in catalogue a signed policy can only select from |

## Dependencies

- **Host dependencies (`hostapi.ModuleDeps`):** `Events`, `Blobs`, `Log`, `Now`; `Start` fails if incomplete.
- **Imports:** `agenthost/hostapi`, `platform/agentpolicy` and generated proto only; it may not import `platform/fleet`.
- **Writes to other owners:** none; the only way out is the host's event sink.
- **Third-party libraries:** none beyond the generated gRPC code.

## Web module

none.

## Security notes

Runs on a DC: no listener, process, file, registry, service-control, LDAP, SMB, RPC or SSPI use (agent-host-addc-contract §1, ADR-0006 decision 4). `Rules()` is read only by the M4 password-filter IPC. Password candidates never leave the process.

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
