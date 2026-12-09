---
title: "Threat note: help-desk caller verification (F-M2b-3)"
date: 2026-12-09
updated: 2026-12-09
status: review
owner: heramb
ticket: M2b-FIX0
sources_last_checked: 2026-12-09
---

# Help-desk caller verification: what the database enforces, and what it does not

A code-factor (email or SMS) caller verification becomes `verified` only through the `SECURITY DEFINER` function `public.helpdesk_cv_verify`. The runtime role cannot UPDATE a code challenge to `verified` (the guard requires `activediq_owner`), cannot read `code_mac`, and cannot set the verified window except in that transition, so a Go bug that skips the comparison, the attempt charge or the expiry check, or a SQL injection limited to SELECT or to UPDATE on this table, cannot verify a code challenge; each guess through the function is charged, three at most. A TOTP challenge is not covered: the database does not check a TOTP code, and the guard's same-row proof columns are all written by the application, so an injection that can UPDATE this table can verify any issued TOTP row. Do not claim database-enforced proof for TOTP in any CEO-facing text. Does NOT defend an attacker with full app-role SQL or the app process: they can insert their own challenge with a chosen `code_mac` (the insert guard `0079:64-81` checks only state, attempts, times and that `code_mac` is 32 bytes, `:25`), or cancel the open row (`issued -> cancelled` is allowed, `:100`, which frees the one-open index `:49-50`) and insert a fresh one, or insert a `totp` row, then call the function with their own MAC and verify it. That is inherent while the application issues and delivers the codes: whoever mints the code can always pass the check. It is the documented trust boundary of F3 §8a, now narrowed from "any app UPDATE" to "deliberate issue-and-verify by a fully compromised app role". The forged path still leaves an `.issued` row and an audit trail under a technician identity. Only a separate delivery trust domain would close it; that is an architecture change, not this fix. New residual: the `EXECUTE` grant lets a SELECT-only injection that knows a valid challenge id and its technician id call `helpdesk_cv_verify` with junk and charge attempts, failing the challenge on the third call, and failed challenges count toward the technician pause (`verifier.go`, `TechFailedPerHour`). That is a denial of service, never a forgery; the mitigation is detection (an alert on a burst of `wrong` outcomes without a matching HTTP verify request), not a fix here.
