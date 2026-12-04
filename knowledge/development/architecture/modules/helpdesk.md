---
title: "Module: helpdesk"
date: 2026-11-15
updated: 2026-11-15
status: review
owner: heramb
author: solution-architect
ticket: T-2178
tier: server
---

# Module `helpdesk`

**Purpose.** Help-desk caller verification (ENH-09, ADM-136, DM-38): a technician with no AD rights issues a one-time code to a contact factor the directory holds, and a verified challenge satisfies the StepUp of reset and unlock Actions in place of the technician's own MFA (TM-D16).
**Owner:** backend-engineer. **Spec:** [enh-09-otp-and-totp-enrolment](../../../product/specs/enh-09-otp-and-totp-enrolment.md). **Capabilities required:** none declared: engine package with no `Module` value yet (not in `modules.gen.go`); HTTP routes and the sheet are follow-ups. **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

| Table | Entity | Migration | Partitioned | Retention |
| --- | --- | --- | --- | --- |
| `helpdesk_caller_verifications` | DM-38 | `0079_helpdesk_caller_verification.sql` | no | per the migration; one open challenge per (tenant, connection, object GUID) |

## Contributions (what `Register` registers)

No Registrar contributions yet. Audit kinds used by the engine: `authenticator.challenge.issued`, `.refused`, `.failed`, `.verified`, `.consumed`. A `Module`, its Actions and permissions arrive with the HTTP follow-up; this page is updated in that change.

## Dependencies

- **`platform.Deps` fields used:** none; the engine takes ports (`Destinations`, `Authorizer`, `Sender`, `MACKey`) from `ports.go`.
- **`directory.Services` fields used:** none directly; the caller's destination is read through the `Destinations` port.
- **Other modules' Actions called by ID:** none; a `Grant` binds to an `operation.Request` and satisfies StepUp of reset and unlock.
- **Datasets consumed:** none.
- **Writes to other owners:** none.
- **Third-party libraries:** none beyond the kernel.

## Web module

none yet (no `web/src/modules/helpdesk/` exists today).

## Security notes

Tier-0 adjacent: it substitutes for a technician's MFA. Every limit lives in PostgreSQL, never in memory, so all nodes share it; `Verify` charges the attempt before it looks at the code; `Authorise` consumes a verified challenge once for one operation. Never builds an LDAP filter, DN or message string from caller input.

## Changelog

- 2026-11-15 · T-2178 · page written from the code as it stands (M3a baseline); earlier tickets created the module.
