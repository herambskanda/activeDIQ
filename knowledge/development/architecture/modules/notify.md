---
title: "Module: notify"
date: 2026-10-30
updated: 2026-10-30
status: review
owner: heramb
author: backend-engineer
ticket: T-0950
tier: server
---

# Module `notify`

**Purpose.** The one door through which an administrator changes the tenant's mail settings: the allowed
recipient domains (what counts as an internal address) and the SMTP relay. Everything else about mail
(sending, the DM-84 Delivery record, the address parser) is the library `internal/platform/notify/…`, not
this module.
**Owner:** backend-engineer. **Epic:** E-002. **Spec:** [reports-2a](../../../product/specs/reports-2a.md) §8.4, [reports.md](reports.md) §7.2 and §8.
**Parity:** ADM-101 (scheduled report mail transport), ADM-205 (mail settings).
**Capabilities required (`Requires()`):** none; the settings are activeDIQ's own, whichever directory is connected.
**Platform matrix:** windows / linux-oci / saas: same.

## Owned tables

None (F1). The tables belong to the library packages that read and write them, and `modules/notify`
writes through `settings.Store` inside the runner's transaction.

| Table | Entity (DM-nn) | Migration | Owner package | Retention |
| --- | --- | --- | --- | --- |
| `notify_settings` | DM-82 (smtp channel + allowed domains) | 0062 | `platform/notify/settings` | life of the tenant |
| `notify_deliveries` | DM-84 | 0062, 0066 | `platform/notify/delivery` | no delete path; immutability trigger on identity columns (ENABLE ALWAYS since 0066) |

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| Action (EP-3) | `notify.settings.update` | permission `notify.settings.update`; **StepUp** and **ControlPlane** (TM-D30 SX-7; the permission is in `authz.neverCrossPrefixes`, so no group, token, automation policy or hybrid correlation carries it); reversible (inverse = before-image); optimistic `version`, a concurrent change gives `ErrStaleState`; input `#/components/schemas/NotifySettingsUpdate` |
| AuditKind (EP-7) | `notify.settings.updated` | changes: `allowed_domains`, `smtp_host`, `smtp_port`, `smtp_security`, `smtp_from`, `smtp_plaintext_opt_in`, before and after; no secret exists in the settings |
| API (EP-1) | `PUT /api/v1/notify/settings` (`updateNotifySettings`) | tag `notify`, `api/openapi/modules/notify.yaml`; `x-permission: notify.settings.update`; a `policy.yaml` `stepUp` row (ref TM-D30), so the apihost chain answers 401 `/problems/step-up-required` before the Action runs. `Handlers` (T-1003) only maps the request to `Runner.RunStore` and the runner's errors to problems; session principals only, a token is 403. Answers 200 `{version}` and `ActiveDIQ-Operation-Id`. The read `GET /api/v1/notify/settings` (`getNotifySettings`, permission `notify.settings.read`, no step-up) reads `settings.Store` in the principal's tenant transaction (session principals only) and answers no secret. `notify.settings.read` is listed by the built-in `platform-administrator`; the tenant owner holds every permission. |

## Library behind it (`internal/platform/notify/…`)

| Package | Job |
| --- | --- |
| `mailaddr` | the one strict addr-spec parser; IDNA ToASCII canonical form; the string classified is the string on `RCPT TO` |
| `settings` | `Settings`, `Update.Normalize`, `Classify` (exact match, no subdomains, empty list ⇒ all external), `Store.Get/Set` |
| `mail` | `Sender.Send` over `egress`: STARTTLS required (no downgrade), implicit TLS, plaintext only with opt-in, one recipient per SMTP transaction, typed `*mail.Error` |
| `mailtest` | in-process SMTP catcher for tests (plain, STARTTLS, implicit TLS, stripped STARTTLS, rejections, down) |
| `delivery` | DM-84: `Deliveries.Enqueue/ForSource/Get`, `Dispatcher.DispatchDue` (lease claim; each Delivery re-reads the settings and renews its lease just before its send and is skipped if another worker took it; `Lease` must exceed the sender timeout by `LeaseSlack`; per-recipient outcome, backoff 1m/5m/30m/2h, `given_up` with a reason), audit `notify.delivery.queued|sent|given_up` |
| `dispatchjob` | T-1004: job kind `notify.dispatch` (ModeManagedTx, 4 min timeout, below the 5 min lease so a stalled run is cancelled before a Delivery is re-claimed). Runs `Dispatcher.DispatchDue` per tenant, 50 per batch, at most 10 batches per run, self-rescheduling every 30 s (interval-bucket unique key, like `authn/throttlejob`). The caller supplies the `Dispatcher` with its `Renderers` per purpose and `Accounts`; a purpose without a Renderer is given up `no_renderer`. Registered by `compose/server` (`notifydispatch.go`, T-1875): the `mail.Sender` dials only through the install's `egress.Client`; `notifyRenderers()` is empty until a purpose (first: `reports.schedule.delivery`, T-0965) adds its Renderer, so every Delivery is given up `no_renderer` today; `Accounts` is nil (account recipients give up `no_address`). The cadence is seeded for the install tenant at boot. The egress policy is the install default (`egress.Config{}`: private/loopback relays are refused until an operator allow-list exists) The composition root (`compose/server.buildNotify`) gives the dispatcher `accountMail` (active accounts with an address, read under the delivery tenant's RLS) and the renderers by purpose: the AN-8 owner alert always; the two schedule purposes only when `ACTIVEDIQ_PUBLIC_URL` is set (links are built on it). Without a blob directory the paused notice and link mode still send. |

## Dependencies

- **`platform.Deps` fields used:** none yet (`New` accepts and ignores them; the Action is stateless).
- **`directory.Services` fields used:** none.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** none. `settings.Store.Set` takes the Action's `step.Step`.
- **Third-party libraries:** `golang.org/x/net/idna` (BSD-3-Clause) for the canonical domain form. No goroutines, timers or listeners.

## Web module

None yet.

## Security notes

- Widening the allowed domains turns external addresses internal and so lifts the external-recipient restrictions of report delivery; changing the relay re-points every outbound mail. Hence StepUp + ControlPlane (TM-D30 SX-7, [reports-schedules-security-review.md](../reports-schedules-security-review.md) §4).
- SMTP AUTH credentials are not held yet; when they are, they are sealed under the tenant DEK (backlog).
- Egress policy applies to the relay connection; a denial gives up the Delivery at once (`destination_denied`) and is audited.
- No message body, subject or address is written to the audit trail (DM-84.I1).

## Changelog

- 2026-10-30 · T-0950 · created: `notify.settings.update`.
- 2026-11-04 · T-1003 · HTTP operation `updateNotifySettings`, `NotifySettingsUpdate` schema, catalogue entry and `stepUp` policy row.

## Consumers (T-2147)

The help desk module's caller verification (`internal/modules/helpdesk/live.go`) is the first consumer of the
mail sender outside the dispatcher. It reads the tenant relay (`settings.Store`) and sends the fixed-text code
through `platform.Deps.Mail`, the egress-guarded `mail.Sender` the composition root builds, over TLS only
(`helpdesk.NewMailTransport`). There is no SMS transport; an SMS send is `ErrDelivery`. Until the operator
egress allow-list is configured in compose, a relay on a private address is refused by egress and the
challenge is cancelled as a delivery failure.
