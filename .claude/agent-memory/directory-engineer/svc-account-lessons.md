---
name: svc-account-lessons
description: T-1476 probable_service_account legs — fragment slot route for tenant text, test-run traps
metadata:
  type: project
---

A Rel cannot project text, so tenant text reaches a dataset fragment through a slot (`{svc_patterns}`) filled from a typed `reportsql.Inputs` field and bound as one text[]; read it with `ILIKE ANY (...)` because fragcheck forbids `FROM <non-rel>` (unnest) and backslash in fragments.
**Why:** fragments are constant SQL; this keeps patterns out of SQL text.
**How to apply:** the run path loads the list in its tenant tx (run.Service.Patterns); other Compile callers pass none (empty = leg off).
Test traps: a `chr(0)` CHECK errors at insert (drop it, Postgres text has no NUL); running the whole inventory/platform suites under load times out at 10 m — run the dataset tests by name with `-timeout 40m`; tools/fitness/api fails here only for a missing node `ajv` module.
Merge trap: main moved run.Service construction from compose/server/reports.go into modules/reports/wiring.go; Patterns wiring lives there now. At load ~45 storetest Postgres containers reset connections ("did not become ready") — retest when quiet.
