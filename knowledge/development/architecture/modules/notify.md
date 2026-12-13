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
| `notify_settings` | DM-82 (smtp channel + allowed domains; AUTH user name + `sealed_smtp_password`) | 0062, 0129 | `platform/notify/settings` | life of the tenant |
| `notify_deliveries` | DM-84 | 0062, 0066 | `platform/notify/delivery` | no delete path; immutability trigger on identity columns (ENABLE ALWAYS since 0066) |

## Contributions (what `Register` registers)

| Kind (Registrar method) | ID | Notes |
| --- | --- | --- |
| Action (EP-3) | `notify.settings.update` | permission `notify.settings.update`; **StepUp** and **ControlPlane** (TM-D30 SX-7; the permission is in `authz.neverCrossPrefixes`, so no group, token, automation policy or hybrid correlation carries it); reversible (inverse = before-image); optimistic `version`, a concurrent change gives `ErrStaleState`; input `#/components/schemas/NotifySettingsUpdate` |
| AuditKind (EP-7) | `notify.settings.updated` | changes: `allowed_domains`, `smtp_host`, `smtp_port`, `smtp_security`, `smtp_from`, `smtp_plaintext_opt_in`, `smtp_username`, before and after; `smtp_password` appears only as a `Secret` change (the runner blanks its values). `clearCredentials` removes the AUTH identity; any change of host, port or security, or removing the relay, clears it too |
| Action (EP-3) | `notify.settings.credentials.set` | same permission, **StepUp**, **ControlPlane**; **SecretInput** (T-1002, DM-82.I1): input `{username}`, the password is the request's Secret for item 0, handed to the step in memory (`RunStore` does not persist it) and sealed by `settings.Store.SetCredentials` under the tenant DEK (AAD: tenant, table, row = tenant id, column, version); irreversible (the old password is not kept); refused without a relay or on a plaintext relay. It is separate from `notify.settings.update` because a secret-input Action needs a secret on every submission |
| AuditKind (EP-7) | `notify.settings.credentials.set` | changes: `smtp_username`, `smtp_password` (Secret, no values) |
| API (EP-1) | `PUT /api/v1/notify/settings` (`updateNotifySettings`) | tag `notify`, `api/openapi/modules/notify.yaml`; `x-permission: notify.settings.update`; a `policy.yaml` `stepUp` row (ref TM-D30), so the apihost chain answers 401 `/problems/step-up-required` before the Action runs. `Handlers` (T-1003) only maps the request to `Runner.RunStore` and the runner's errors to problems; session principals only, a token is 403. Answers 200 `{version}` and `ActiveDIQ-Operation-Id`. The read `GET /api/v1/notify/settings` (`getNotifySettings`, permission `notify.settings.read`, no step-up) reads `settings.Store` in the principal's tenant transaction (session principals only) and answers no secret. `notify.settings.read` is listed by the built-in `platform-administrator`; the tenant owner holds every permission. | `clearCredentials` on the write removes the relay login; the read answers the user name and `passwordSet` only.
| API (EP-1) | `PUT /api/v1/notify/settings/credentials` (`setNotifyCredentials`) | `x-permission: notify.settings.update` (same `stepUp` row), limit class `secret`; session principals only; the password is a `SecretInput`, handed to the Action as the request's Secret and destroyed after the call. |

## Library behind it (`internal/platform/notify/…`)

| Package | Job |
| --- | --- |
| `mailaddr` | the one strict addr-spec parser; IDNA ToASCII canonical form; the string classified is the string on `RCPT TO` |
| `settings` | `Settings`, `Update.Normalize`, `Classify` (exact match, no subdomains, empty list ⇒ all external), `Store.Get/Set/SetCredentials/ForSend` (`Get` reports `Relay.Username` and `PasswordSet`, never the password; `ForSend` is the sender's door: relay and password from one read, used by the dispatcher and the helpdesk code mail) |
| `mail` | `Sender.Send` over `egress`: STARTTLS required (no downgrade), implicit TLS, plaintext only with opt-in, one recipient per SMTP transaction, typed `*mail.Error` |
| `mailtest` | in-process SMTP catcher for tests (plain, STARTTLS, implicit TLS, stripped STARTTLS, rejections, down) |
| `delivery` | DM-84: `Deliveries.Enqueue/ForSource/Get`, `Dispatcher.DispatchDue` (lease claim; each Delivery re-reads the settings and renews its lease just before its send and is skipped if another worker took it; `Lease` must exceed the sender timeout by `LeaseSlack`; per-recipient outcome, backoff 1m/5m/30m/2h, `given_up` with a reason), audit `notify.delivery.queued|sent|given_up` |
| `dispatchjob` | T-1004: job kind `notify.dispatch` (ModeManagedTx, 4 min timeout, below the 5 min lease so a stalled run is cancelled before a Delivery is re-claimed). Runs `Dispatcher.DispatchDue` per tenant, 50 per batch, at most 10 batches per run, self-rescheduling every 30 s (interval-bucket unique key, like `authn/throttlejob`). The caller supplies the `Dispatcher` with its `Renderers` per purpose and `Accounts`; a purpose without a Renderer is given up `no_renderer`. Registered by `compose/server` (`notifydispatch.go`, T-1875): the `mail.Sender` dials only through the install's `egress.Client`; The cadence is seeded for the install tenant at boot. The egress policy is the operator's (`egressConfig`: `ACTIVEDIQ_EGRESS_ALLOW` and `ACTIVEDIQ_EGRESS_CA_FILE`, see "Operator settings" below); with neither set it is the install default (private and loopback relays are refused). The composition root (`compose/server.buildNotify`) gives the dispatcher `accountMail` (active accounts with an address, read under the delivery tenant's RLS) and the renderers by purpose: the AN-8 owner alert always; the two schedule purposes only when `ACTIVEDIQ_PUBLIC_URL` is set (links are built on it). Without a blob directory the paused notice and link mode still send. |

## Dependencies

- **`platform.Deps` fields used:** none yet (`New` accepts and ignores them; the Action is stateless).
- **`directory.Services` fields used:** none.
- **Other modules' Actions called by ID:** none.
- **Datasets consumed:** none.
- **Writes to other owners:** none. `settings.Store.Set` takes the Action's `step.Step`.
- **Third-party libraries:** `golang.org/x/net/idna` (BSD-3-Clause) for the canonical domain form. No goroutines, timers or listeners.

## Web module

`web/src/modules/settings`: the Mail settings screen at `/settings/mail` (nav and palette, `notify.settings.read`). It reads `getNotifySettings`, saves with `updateNotifySettings` and then, only when a password was typed, `setNotifyCredentials`; both behind the step-up prompt. The password is held only while the drawer is open. The report schedule sheet (reports module) shows a note with a link here when the read says no relay is set.

## Security notes

- Widening the allowed domains turns external addresses internal and so lifts the external-recipient restrictions of report delivery; changing the relay re-points every outbound mail. Hence StepUp + ControlPlane (TM-D30 SX-7, [reports-schedules-security-review.md](../reports-schedules-security-review.md) §4).
- SMTP AUTH (PLAIN only; LOGIN and XOAUTH2 are not implemented) is sent by `mail.Sender.SendAuth` only on an encrypted connection: after STARTTLS and the re-read extension list, or on implicit TLS. `plainAuth.Start` refuses otherwise, and a plaintext relay with credentials is refused before dialling. Failures: `auth_unavailable` and `auth_failed` are permanent (no retry loop against a relay that may lock the account); `credentials_unavailable` (the sealed password could not be opened) is transient. `Deps.Keys` supplies the key source to the module; the dispatcher and the helpdesk code mail are given the same source. The operation runner is given none: a Store Action's secret input stays in memory until `settings.Store` seals it.
- Egress policy applies to the relay connection; a denial gives up the Delivery at once (`destination_denied`) and is audited.
- No message body, subject or address is written to the audit trail (DM-84.I1).

## Changelog

- 2026-10-30 · T-0950 · created: `notify.settings.update`.
- 2026-11-04 · T-1002 · `notify.settings.credentials.set`, sealed SMTP AUTH password (migration 0129), `mail.Sender.SendAuth`; `RunStore` accepts a Store Action's secret input in memory.
- 2026-12-13 · M2a-F5 S5 · HTTP operation `setNotifyCredentials`, `clearCredentials`, login in the read; the dispatcher and the helpdesk code mail authenticate (`Store.ForSend`).
- 2026-11-04 · T-1003 · HTTP operation `updateNotifySettings`, `NotifySettingsUpdate` schema, catalogue entry and `stepUp` policy row.

## Consumers (T-2147)

The help desk module's caller verification (`internal/modules/helpdesk/live.go`) is the first consumer of the
mail sender outside the dispatcher. It reads the tenant relay (`settings.Store`) and sends the fixed-text code
through `platform.Deps.Mail`, the egress-guarded `mail.Sender` the composition root builds, over TLS only
(`helpdesk.NewMailTransport`). There is no SMS transport; an SMS send is `ErrDelivery`. Unless the operator
lists the relay's range in `ACTIVEDIQ_EGRESS_ALLOW`, a relay on a private address is refused by egress and the
challenge is cancelled as a delivery failure.

## Operator settings for outbound mail (M2a-F5 S4)

| Environment variable | Meaning | Unset |
| --- | --- | --- |
| `ACTIVEDIQ_EGRESS_ALLOW` | Comma-separated CIDR ranges the server may call although they are loopback, private or similar (a relay on the local network, the lab sink at `127.0.0.1/32`). A range that covers a cloud-metadata address is refused at start-up, as is anything that is not a CIDR. | Public addresses only |
| `ACTIVEDIQ_EGRESS_CA_FILE` | Absolute path of a PEM bundle of CA certificates trusted for outbound TLS **in addition to** the system roots (an internal relay with a private CA). A missing, unreadable or empty file refuses start-up. | System roots only |

The linux-oci image is `FROM scratch`, so it carries the pinned Mozilla root bundle at
`/etc/ssl/certs/ca-certificates.crt` (`packaging/linux-oci/cacert.pem`, source, date and SHA-256 in
`cacert.pem.pin`; checked at image build and by `packaging/linux-oci/mail_image_test.sh`). A public relay verifies
with no setting; a private CA is added with `ACTIVEDIQ_EGRESS_CA_FILE`. STARTTLS stays required: a relay that does
not offer it, or whose certificate does not verify, is never used in plain text.

A Delivery is checked again at every attempt, not only when it was queued. It is given up (state `given_up`, no
retry) with one of these codes, besides the sender's `mail.Code*` values and the delivery codes above
(`recipient_external`, `invalid_address`, `no_address`, `no_renderer`, `render_failed`):

| Code | Meaning |
| --- | --- |
| `schedule_gone` | The report schedule was deleted. |
| `schedule_not_paused` | A paused notice was queued but the schedule is no longer paused. |
| `owner_changed` | The schedule now belongs to another owner than the one the Delivery was queued for. |
| `recipient_removed` | The recipient was removed from the schedule. |
| `delivery_mode_changed` | The schedule switched between link and attachment since queueing. |

The lab sink is Mailpit (`lab/docker-compose.yml`, service `mail-sink`, pinned by digest). `lab/e2e/boot-lab-server.sh up`
starts it, writes a per-run CA (`lab/bin/mail-sink-tls.sh`) and puts the two settings above, `ADIQ_MAIL_SMTP_HOST`,
`ADIQ_MAIL_SMTP_PORT` and `ADIQ_MAIL_API` in the env file it prints; `lab/e2e/mail-sink.sh` reads and clears the mailbox.
- 2026-12-13 · M2a-F5 S6 · web module `settings` (Mail settings screen).
