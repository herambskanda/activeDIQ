---
title: "Module: uiprefs"
date: 2026-11-23
updated: 2026-11-23
status: draft
owner: heramb
author: api-engineer
ticket: T-2081
tier: server
---

# Module `uiprefs`

**Purpose.** Per-account UI preferences (the home dashboard's widget layout first). One row per account
and key, optimistic `revision`. Spec: [home-report-widgets](../../../product/specs/home-report-widgets.md) §2.
**Owner:** backend-engineer (implementation, T-2082). **Epic:** E-007. **Parity:** ADM-002.

## Status

Contract only (T-2081, ADR-0004): `getUiPreference`, `putUiPreference`, `deleteUiPreference` on
`/me/preferences/{key}`, tag `uiprefs`, `x-permission: uiprefs.self`, session cookie plus CSRF only.
No parameter names a tenant or an account; the principal is the session. The module package holds the
contract tests; its registrar, table and handlers land in T-2082, which also moves the `uiprefs.self`
permission from `kernelPermissions` into `Registrar.Permission` and grants it to every built-in role.

## Contract

| Operation | Behaviour |
| --- | --- |
| `getUiPreference` | 200 the stored preference; 404 when unset |
| `putUiPreference` | body `{ifRevision, value}`; 409 `/problems/preference-revision-conflict` carries `Problem.current` |
| `deleteUiPreference` | 204, idempotent |
