---
title: "Spec: Mail settings, export out of the box and scheduled e-mail (M2a-F5)"
date: 2026-12-09
updated: 2026-12-09
status: draft
owner: heramb
author: builder (M2a-F5 slice S1)
milestone: M2a
parity: [ADM-100, ADM-205]
scope: proposed
sources_last_checked: 2026-12-09
---

# Spec: Mail settings, export out of the box and scheduled e-mail

> An admin exports a report to CSV, XLSX or PDF, schedules it by e-mail, and the mail arrives, with no
> setup beyond one screen: **Settings > Notifications > Mail**.

Plan: `/home/khushi/AD/workflow/plans/M2a-F5.md` (sections 3, 4, 6, 7). Builds on [reports-2a.md](reports-2a.md) FR-16 to FR-29 and
[modules/notify.md](../../development/architecture/modules/notify.md). This slice (S1) writes this spec, the contract
(`getNotifySettings`, `notify.settings.read`) and the licence rows. It builds no screen.

## 1. Who and why

| Persona | Job to be done |
| --- | --- |
| Tenant owner | Point activeDIQ at the company mail relay once, so scheduled reports and security alerts reach people. |
| Platform administrator | See which relay and recipient domains are in force (read-only; cannot change them). |
| Helpdesk operator, Tier 0 administrator | No access to mail settings. |

## 2. Screen: Mail settings

Route `/settings/mail` in a new web module `settings`, nav entry **Settings > Notifications**. Navigation placement follows
[information-architecture.md](../design-system/information-architecture.md) (Settings has "Notifications" as a child; `/settings/notifications`
is the section route, so Mail is its first and, in M2a, only page and the nav entry lands on it). Tokens are `--diq-*` (Harbor Teal, D-0032); no literal colour, size or duration.

### 2.1 Configured (read)

```
Settings > Notifications > Mail
Mail settings                                                   [ Edit ]
-----------------------------------------------------------------------
Outgoing mail (SMTP relay)
  Server           smtp.example.test             Port   587
  Security         STARTTLS (required)
  From address     activediq@example.test
  Sign-in          Not set        (or:  svc-mail, password set)
Recipient domains (addresses treated as internal)
  example.test   corp.example.test
-----------------------------------------------------------------------
```

"Sign-in" shows the user name and "password set" only when the contract serves `username` and `passwordSet` and a login exists (the
read always serves `passwordSet`; the password never). The Sign-in row and the password field exist in the UI only if the credential
operation exists (decision 9); until then the row is omitted.
There is no status or last-delivery line: no API serves it, and it is not faked.

### 2.2 Edit drawer

Fields: Server, Port (optional), Security (STARTTLS, TLS, None), From address, "Allow unencrypted mail (not recommended)" checkbox with a
warning (enabled only when Security is None), editable list of recipient domains. **Save keeps the domains:** `PUT /notify/settings`
replaces the whole state and `allowedDomains` is required, so the drawer loads the domains read by the GET, shows them, and sends them
back with the relay; a relay-only edit sends exactly the domains that were read, never an empty list. Buttons: **Save** (asks for
step-up), **Cancel**. Esc cancels; focus returns to Edit.

### 2.3 States (each is built and tested)

| State | What the user sees |
| --- | --- |
| Loading | Skeleton rows in the two cards; Edit disabled. |
| Empty (no relay) | "No mail server is set. Reports and security alerts are not e-mailed until you add one." Primary button **Set up mail** opens the drawer. |
| Error | Problem title, trace ID, a working **Try again**. |
| Forbidden, partial | Holds `notify.settings.read` but not `notify.settings.update`: values read-only, no Edit button, a line "Only the tenant owner can change these settings." |
| Forbidden, none | "You do not have access to mail settings." No values. |
| Saving | Save disabled with a progress label; fields locked. |
| Validation | Per-field messages: port 1 to 65535; security mode; address syntax; Security None without the opt-in; the opt-in with TLS or STARTTLS (as `notify.yaml`). |
| Step-up | The existing step-up prompt (reports schedule sheet pattern) on 401 `step-up-required`; never an error toast. After success the save is retried once by the user's confirm, not automatically. |
| Conflict | 409 "Someone changed these settings. Reload." with a Reload button. |
| Saved | A status line in the page ("Saved", version), not a toast alone. |

Related edits (built in S6, not here): the export button shows the 503 problem's human text when the blob directory is unset; the report
schedule sheet shows a note with a link to Mail settings when no relay is set. No dead buttons: password field and test-send button
appear only when their operations exist.

## 3. Requirements

| ID | Requirement |
| --- | --- |
| FR-M1 | Export to CSV, XLSX and PDF MUST work with no operator setting beyond a packaged install (decision 1); PDF is proven by a real run (decision 12). |
| FR-M2 | Scheduled report mail and the paused notice MUST send once a relay is set and `ACTIVEDIQ_PUBLIC_URL` is configured. |
| FR-M3 | The AN-8 owner security alert MUST send by e-mail. Its text MUST NOT contain a password, token or session id. |
| FR-M4 | `GET /notify/settings` MUST need `notify.settings.read` and MUST return no secret. |
| FR-M5 | A user without `notify.settings.update` MUST see the values read-only. |
| FR-M6 | Saving MUST need a fresh step-up. |
| FR-M7 | STARTTLS MUST verify the relay certificate; a stripped STARTTLS MUST NOT fall back to plaintext. |

## 4. Contract (this slice)

| Operation | Route | Permission | Notes |
| --- | --- | --- | --- |
| `getNotifySettings` | `GET /notify/settings` | `notify.settings.read` | 200 `NotifySettings` (`allowedDomains`, optional `relay` with `host, port, security, from, plaintextOptIn, username?, passwordSet`). No `policy.yaml` stepUp row: a plain read. |
| `updateNotifySettings` | `PUT /notify/settings` | `notify.settings.update` | Unchanged; step-up. |

`notify.settings.read` is registered as a permission by the notify module and is granted to `platform-administrator` in slice S3
(`rbac.BuiltInRoles`); the tenant owner already holds every permission. The handler is built in S3; until then
Existing tenants receive the grant at the next start through `rbac.SeedBuiltIns`.

## 5. Decisions 1 to 12 (recorded from the plan, section 3)

| # | Decision | Status |
| --- | --- | --- |
| 1 | Blob dir: no hidden default in config; lab boot sets it; `compose.tls.yaml` gets a named volume `blobs`; the image creates `/var/lib/activediq/blobs` owned by 10001 mode 0700; start-up warning and a 503 text that names the setting; documented. | Recorded |
| 2 | One blob store, two readers (module and renderer open the same absolute path); the renderer returns an error when its blob store is nil. | Recorded |
| 3 | Link origin is `cfg.PublicURL`; schedule renderers are not registered when it is empty. | Recorded |
| 4 | Renderers by purpose (`schedule` two purposes, `alertjob` one); `buildNotifyDispatch` moves after `startAN8Alert`. | Recorded |
| 5 | Account recipients resolve through the existing `accountMail` inside the tenant transaction (RLS); no new SQL. | Recorded |
| 6 | `ACTIVEDIQ_EGRESS_ALLOW` (CIDR list, default none), operator-only, metadata ranges stay refused. | Recorded; security sign-off requested (section 6) |
| 7 | `ACTIVEDIQ_EGRESS_CA_FILE`: pool is the system pool plus the file, never the file alone; a bad file refuses start-up; the image ships a pinned Mozilla bundle. | Recorded; security sign-off requested (section 6) |
| 8 | Sink: Mailpit, separate unmodified process, never shipped, pinned by digest. Upstream licence read: MIT (licence register). Fallback not needed. | Recorded |
| 9 | T-1002 (SMTP login) is reused only after the user's yes; until then no password field and the Sign-in row is omitted. Nothing of T-1002 is touched in S1. | Recorded |
| 10 | Step-up on the screen through the existing prompt. | Recorded |
| 11 | No secret in logs, audit or responses; a test greps both for a marker password. | Recorded; security sign-off requested (section 6) |
| 12 | PDF is proven in S2; a defect is fixed inside the plan. | Recorded |

## 6. Security review (strict level for credentials and alerts)

Sign-off status: **requested from security-architect on decisions 6, 7 and 11; not yet signed.** This slice was built by the builder
agent, which does not hold that role, so no sign-off is claimed. Builder analysis for the reviewer:

- **6, egress allow-list.** Risk SSRF through the relay host. Default is empty (loopback and private ranges stay refused); only an
  operator environment value, never a tenant or API setting, widens it; parsed as CIDR; the cloud metadata ranges stay refused even when
  listed (test in S4).
- **7, CA file.** Verification is never disabled. Using the system pool plus the file keeps public relays working; an unparsable file refuses
  start-up. The shipped bundle is data, pinned with hash, refreshed by a dated change, never fetched at build time.
- **11, secrets.** The read contract carries `passwordSet` only. Audit lists field names only (the `updateNotifySettings` description now
  says so). Test planned in S5 (marker password in logs and audit rows).
- **Tenancy.** The read goes through the tenant transaction; tenant B never sees tenant A's settings (test in S3).

## 7. Acceptance (S1)

| Given | When | Then | Test |
| --- | --- | --- | --- |
| The contract adds `getNotifySettings` | `make gen-api-check` runs | no generated file is stale | `make gen-api-check` |
| The module registers `notify.settings.read` | the server catalogue is built | the catalogue holds it | `TestPermissionCatalogueIsComplete` |
| The read (S3) | `GET /notify/settings` is called by each built-in role | owner and platform administrator 200 without a secret; others 403 | `TestGetNotifySettings_RBAC` |
