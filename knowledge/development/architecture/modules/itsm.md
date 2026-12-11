---
title: "Module: itsm"
date: 2026-12-09
updated: 2026-12-09
status: review
owner: heramb
author: backend-engineer
tier: server
---

# Module `itsm`

**Purpose.** The ServiceNow integration (E2.10, spec [e2-10-servicenow](../../../product/specs/e2-10-servicenow.md)). Today it holds only the safe primitive below.
**Owner:** backend-engineer. **Capabilities required:** none declared: no `Module` value yet (not in `modules.gen.go`). **Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None yet.

## Contributions (what `Register` registers)

No Registrar contributions yet.

## Dependencies

- **`platform.Deps` fields used:** none.
- **`directory.Services` fields used:** none.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** none.
- **Third-party libraries:** none.

## Web module

none yet.

## Security notes

`querybuilder` is the only builder of a ServiceNow encoded query (`sysparm_query`): closed field list, fixed operators, values limited to 32-hex sys_ids, integers and UTC timestamps, no escaping because none is possible. `fitness-safeprim` rule `sysparm-query-literal` bans the parameter name elsewhere in product code.
