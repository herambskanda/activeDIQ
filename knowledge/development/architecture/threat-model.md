---
title: "Threat model v0 — activeDIQ security architecture"
date: 2026-10-02
updated: 2026-12-09
status: review
owner: heramb
author: security-architect
ticket: T-1730, T-1621, T-1142, T-1137, T-1125, T-0893, T-0212, T-0544, T-0495, T-0388, T-0359, old T-0007, T-0032, T-0044, T-0051, T-0055, T-0108, T-0179, T-0111, T-0227, T-0230, T-0235, T-0240, T-0395, T-0178, T-0623, T-0633, T-0631, T-0738
binding_sources: ADR-0001 (ratified), ADR-0002 (ratified), blueprint v0 (review), safe-primitives.md (review)
sources_last_checked: 2026-10-02
---

# Threat model v0 — activeDIQ security architecture

activeDIQ holds delegated write authority over a customer's Active Directory and Entra ID. This
document says what an attacker gains by compromising it, where the trust boundaries are, which
control stops each threat, and which test proves the control. It also fixes the service-account
model: the minimum AD rights and Graph permissions per feature family, and the Tier-0 object set.

Short names used throughout:

| Name | Document |
| --- | --- |
| ADR-0001 | [`../decisions/0001-technology-stack.md`](../decisions/0001-technology-stack.md) (ratified) |
| ADR-0002 | [`../decisions/0002-deployment-model.md`](../decisions/0002-deployment-model.md) (ratified) |
| BP | [`blueprint.md`](blueprint.md) — architecture blueprint v0 (review) |
| SP | [`safe-primitives.md`](safe-primitives.md) — safe-primitives spec (review) |
| FEAS | [`build-feasibility/ad-technical-feasibility.md`](build-feasibility/ad-technical-feasibility.md) |
| DM | [`../domain/domain-model.md`](../domain/domain-model.md) — entity and invariant IDs (`DM-16.I8`) |
| ME-SEC | [`../../business/market-research/manageengine-ad-customer-voice-and-security.md`](../../business/market-research/manageengine-ad-customer-voice-and-security.md) — the competitor's security record. CVE IDs in this file are cited from ME-SEC §4.1–4.4, never from memory |
| SB | `.claude/skills/security-baseline/SKILL.md` and its `reference/checklists.md` (checklists A–G) |

---

## 0. How to use this document

**What is binding.** The ratified ADRs bind this document, as they bind the blueprint. Where this
file and a ratified ADR disagree, the ADR wins and this file is the bug. Inside those limits, the
items marked **DECISION** (IDs `TM-D*`) are security-architect decisions. A spec, ADR or ticket may
not contradict one without a recorded security-architect review that changes this file first.
Everything else is design direction for the spec that owns the feature.

**IDs.** Everything carries an ID so tickets and reviews can cite it ("violates TM-TB3-T2").

| Prefix | Meaning | Section |
| --- | --- | --- |
| `TM-O*` | security objective | §1 |
| `TM-A*` | asset | §2 |
| `TM-X*` | attacker | §3 |
| `TB*` | trust boundary | §4 |
| `TM-TBn-Tk` | threat k on boundary n (STRIDE row) | §5 |
| `TM-D*` | decision taken in this document | §6–§13 |
| `TM-F-*` | proof (test or fitness function) this document demands | §15 |
| `TM-R*` | residual risk | §16 |
| `TM-Q*` | open item | §17 |

**Notation.** `[OPEN → T-xxxx / spec]` means the item is decided there, under the constraint
written next to it. `[M3]` / `[M4]` marks a later milestone; it is drawn now so v1 code does not
block it. `[UNVERIFIED]` marks an external claim not yet confirmed; `[LAB]` marks a behaviour that
needs the Windows or Samba lab. Proof names that exist already: `FF-SP1`–`FF-SP9` (SP §8,
`tools/fitness/safeprim`), `fitness-tenancy` T1–T5 (ADR-0002; `tools/fitness/tenancy`), `fitness-profiles` P1–P7 (ADR-0002,
`tools/fitness/profiles`), `fitness-api` A1–A14 (ADR-0004; T-0011, T-0017, T-0018) and the operation/audit fitness of ADR-0005 (`make fitness-operation`: O1, O2, O4 and O9 are live with `tools/ci/proof.sh` cases; O3 → T-0391, O5–O7 → T-0392, O8 → T-0393; T-0133 for A1–A9).

**Ticket IDs.** The board was re-cut on 2026-10-21 (T-0031). A bare `T-xxxx` names a live
ticket whose title matches the purpose given here (each checked against the board by T-0055).
`old T-xxxx` is an earlier-board number that no longer names
that work; do not look it up on the live board. T-0080 maps the remaining old owners to live tickets.

**Who updates it.** Any ticket that adds a trust boundary, listener, process, privilege, credential,
anonymous route or outbound destination type updates this file in the same change (§14). A ticket
that does not is a review reject. security-architect owns the file; the owning engineer writes the
change, security-architect reviews it.

**Relation to ADRs.** This is a living spec, not an ADR. Decisions here that would be expensive to
reverse and that cross several modules (e.g. TM-D2, TM-D6) may later be lifted into an ADR with a
fitness function. Until then the proof table (§15) is their enforcement.

---

## 1. Security objectives

**What an attacker gains.** A management tool for AD is the shortest path to a domain. When the
competitor's self-service product was exploited through CVE-2021-40539, CISA's remediation for a
compromise that reached NTDS.dit was **domain-wide password resets plus a double Kerberos TGT
(krbtgt) reset** ([AA21-259A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-259a);
ME-SEC §4.2). Attackers injected KdcSponge into LSASS on DCs to harvest credentials (ME-SEC §4.2,
Unit 42). Horizon3 found "highly privileged" AD credentials in another of the competitor's
product databases (ME-SEC §4.4). The buyer's inference is ours too: **a compromise of activeDIQ must
be scoped as an AD incident** (ME-SEC §4.4). The objectives below exist so that, in a default
install, it is not a *forest* incident.

| ID | Objective | Holds when | Where | Main proofs |
| --- | --- | --- | --- | --- |
| TM-O1 | **A compromise of the management plane never yields Tier 0.** | All four conditions of ADR-0002 rule 9 hold: (1) the connector's AD identity holds delegated rights only, with no write or control right on any `tier0` object or DC; (2) the Entra app holds no permission to manage privileged roles; (3) the server never runs on a DC; (4) control-plane components never share a process with a management-plane role and accept only signed, typed, allow-listed messages | §6, §12 | TM-F-RIGHTS, TM-F-T0GUARD, P1, TM-F-HOST |
| TM-O2 | **No anonymous path reaches a privileged operation.** | Deny-by-default router; the anonymous routes equal a reviewed allow-list; every RPC except `Enroll` requires a client certificate | §7, §8 | TM-F-ANON, TM-F-FLEET, `fitness-api` A3/A4 (T-0017, T-0018) |
| TM-O3 | **Directory credentials exist only inside the connector.** | Only `internal/connector/` names, unseals or uses them; no API response, log, error or audit record carries one | §6.1, §9 | P3, FF-SP1/SP2, TM-F-SECRETOUT |
| TM-O4 | **Tenants are isolated.** | Tenant comes only from an authenticated principal; RLS + FORCE; sealed values bound to their tenant and row | §9, §13 | T1–T5, P4, TM-F-SEAL |
| TM-O5 | **Every change activeDIQ makes is attributable and tamper-evident.** | Same-transaction audit of success, failure and denial; append-only; hash-chained per tenant; checkpoints anchored outside the host | §11 | TM-F-AUDIT, T-0133 fitness |
| TM-O6 | **Only skenzeriq-signed code runs.** | Every artefact and update is signed in CI and verified before unpack; the server can push to agents only release-signed artefacts | §10 | TM-F-UPDATE, P5 |
| TM-O7 | **DC-resident code cannot take down a DC or run server-supplied code.** | Closed command set; policy is data; no network I/O in LSASS; fail mode decided explicitly | §12 | TM-F-AGENTCMD, T-0142, T-0145 |
| TM-O8 | **Internet exposure happens only through `edge`, which is assumed compromised.** | The server is never published; edge holds no directory credential, tenant key or database; the tunnel lands on a router that mounts only the self-service routes | §8 | TM-F-EDGE, P1 |

---

## 2. Assets

Tier is the Enterprise Access Model plane the asset belongs to when activeDIQ is deployed as
designed (FEAS §2.1;
[Enterprise Access Model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model)).
"Mgmt" is the management plane. An asset marked *Tier 0 if mis-delegated* becomes Tier 0 the moment
a customer grants more than §6.3 allows.

| ID | Asset | Where it lives | Tier | What compromise gives the attacker |
| --- | --- | --- | --- | --- |
| TM-A1 | **Directory write authority** — the connector identity's delegated rights | AD ACLs on delegated OUs; the Entra app's granted permissions | Mgmt; Tier 0 if mis-delegated | Reset, unlock, modify, move or delete every in-scope object; change group membership (and so access to everything those groups guard). With any right on a `tier0` object: the forest |
| TM-A2 | **Directory credentials** — gMSA (no stored secret), AES keytab, AD password fallback, Entra certificate private key | gMSA: KDS-derived, host-bound; keytab: file on the connector host; password fallback and Entra key: sealed in PostgreSQL (embedded) or on the remote connector host (TM-D8) | Mgmt | Everything in TM-A1, from anywhere the attacker can reach a DC or Graph, without passing our RBAC or audit |
| TM-A3 | **KEK and per-tenant DEKs** | KEK: profile key provider (DPAPI-NG/TPM, TPM2/KMS/Vault/passphrase, KMS); DEKs: wrapped in PostgreSQL (DM-02), plaintext in memory only | Mgmt | Opens every sealed value: Entra keys, password fallbacks, MFA seeds, integration credentials |
| TM-A4 | **Console sessions, API tokens, MFA enrolments** | Session and token hashes in PostgreSQL (DM-31, DM-32); seeds sealed (DM-37) | Mgmt | Act as a technician or administrator within their RBAC; with an admin's: change RBAC itself |
| TM-A5 | **Audit-trail integrity** | Append-only tenant table, hash chain, checkpoints (DM-80, DM-81); SIEM copy | Mgmt | Hide what was done; frame a technician; defeat the evidence auditors ask for |
| TM-A6 | **Inventory** — PII and the reconnaissance map (memberships, `tier0` set, delegations, stale and privileged accounts, last logons) | PostgreSQL, blobs, exports | Mgmt | Privacy breach; a ready-made attack-path map of the forest |
| TM-A7 | **Secrets in transit** — new passwords, OTP codes, LAPS passwords, BitLocker keys being revealed | Request bodies, connector memory, TLS/LDAPS buffers; never stored (SP §3.7) | Mgmt (LAPS on servers: the server's tier) | Account takeover of the reset user; local admin on the LAPS-managed machine |
| TM-A8 | **Release-signing keys and the update channel** | skenzeriq CI and HSM/KMS (T-0140/T-0141); public keys pinned in every install | skenzeriq supply chain | Code execution in every customer, including on DCs [M3] — the SolarWinds pattern ([AA20-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a)) |
| TM-A9 | **DC-resident code** [M3/M4] — `cmd/agent` + `addc`, `native/passfilt` in LSASS, `native/credprov` in LogonUI | DCs; endpoints | Tier 0 (DCs); endpoint tier (credprov) | Code on a DC is the forest; a crash in LSASS reboots the DC (SB checklist D) |
| TM-A10 | **Agent-policy signing key** [M3] | Management plane, sealed under the tenant DEK (BP §12) | Mgmt, bounded by TM-D14 | Sign policies DC agents accept; bounded to policy *data* within schema (§12) |
| TM-A11 | **Fleet enrollment CA keys and enrollment tokens.** Two kinds ([ADR-0008](../decisions/0008-fleet-gateway-server-ca-installation-scope.md)): the per-tenant **client CA** key (`fleet_ca`) and the installation **server CA** key (`fleet_server_ca`) | Server (sealed); tokens hashed (DM-12.I2) | Mgmt | Client CA key: mint connector/agent identities for one tenant; impersonate a connector to receive operations. Server CA key: impersonate the gateway to every component of every tenant (token capture, tunnel plaintext, commands) but mint no identity (TM-TB6-T15) |
| TM-A12 | **End-user verification and SSPR enrolment data** — v1 TOTP seeds (FD-05, DM-37); [M4] SSPR factors | Sealed in PostgreSQL | Mgmt | Pass caller verification (ENH-09) or SSPR as the victim → password reset → account takeover |
| TM-A13 | **Platform configuration** — hostname bindings (DM-04), IdP metadata and signing certificates, trust anchors (DC CAs, fleet CA), listen addresses, update ring | Config file and platform tables | Mgmt | Re-point SSO to an attacker IdP; accept a rogue DC certificate; expose a listener |

---

## 3. Attackers

| ID | Attacker | Position and capabilities | Typical goal | Boundaries |
| --- | --- | --- | --- | --- |
| TM-X1 | **Internet, unauthenticated** | Reaches whatever is published: `edge` [M4], and the server only if the customer publishes it against our guidance | Pre-auth RCE or auth bypass (the CVE-2021-40539 class, ME-SEC §4.1) | TB11, TB1, TB10 |
| TM-X2 | **LAN, unauthenticated** | On the network path: MITM, NTLM relay, authentication coercion, rogue DHCP/DNS, spoofed DCs or RADIUS clients | Capture or relay our service identity; downgrade transport; forge RADIUS answers | TB1, TB3, TB6, TB12, TB19 |
| TM-X3 | **Low-privilege AD user** | Writes the attributes the estate lets users write on their own object (by default SELF write on the Personal-Information, Email-Information and Web-Information property sets, confirmed on Windows Server 2025: `telephoneNumber`, `mobile`, `l`, `wWWHomePage`, `msDS-SupportedEncryptionTypes` and `msDS-ExternalDirectoryObjectId` write; `homeDirectory`, `profilePath`, `scriptPath`, `userPrincipalName`, `mail`, `description` are denied, so a UNC attribute is writable only where an estate delegation allows it — [T-0076 lab log](../runbooks/windows-lab-runs/T-0076-ad-lab-confirmation-20261028.md)); can create computer accounts while `ms-DS-MachineAccountQuota` allows `[UNVERIFIED — estate]`; can trigger failed logons | Stored XSS or CSV formula injection in admin views and exports; a UNC `homeDirectory`/`profilePath` that coerces our identity; lock other users out through our flows | TB1, TB3, TB15 |
| TM-X4 | **Malicious or compromised technician** | Valid console account with a role and a delegation scope | Escape the scope; escalate their own RBAC; harvest LAPS/BitLocker secrets; act without trace | TB1, TB2 |
| TM-X5 | **Compromised activeDIQ administrator** (`tenant-owner`) | Full tenant-scope RBAC through the API | Use activeDIQ to reach Tier 0. **Goal of this model: they still cannot** (TM-O1) | TB1, TB2, TB3, TB7 |
| TM-X6 | **Code execution on the server host** (or a host administrator) | Process memory, config, keytab, KEK provider access as the service | Directory credentials, DEKs, audit tampering | TB4, TB5, TB16 |
| TM-X7 | **SaaS cell insider or cell compromise** [SaaS] | skenzeriq operations access or code execution in the cell | Every tenant's Entra certificate and data | TB17, TB5, TB7 |
| TM-X8 | **Supply chain** — a dependency, CI, a signing key, the update channel | Code into our build or our updates | Code execution in every customer, the SolarWinds pattern ([AA20-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a)): a malicious DLL entered the build and was signed with the vendor's own code-signing certificate | TB10, TB14, TB16 |
| TM-X9 | **Rogue enrolled connector or agent host** | Owns a host with a valid fleet certificate | Read or influence another tenant; feed false data; receive secrets | TB6, TB12 |
| TM-X10 | **Compromised edge** [M4] | Full control of the `edge` process and its host | Pivot inward through the tunnel; read SSPR traffic | TB11 |
| TM-X11 | **Another tenant** [SaaS] | A valid tenant of the same cell | Cross-tenant read, write or credential use | TB17, TB4, TB6 |
| TM-X12 | **Compromised integration peer** — IdP, HR source, ITSM, SIEM, SMTP/SMS gateway, [M4] RADIUS client (VPN concentrator or other NAS, often internet-facing) | Controls a system we trust for input or send data to; a RADIUS client holds a valid shared secret | Forge sign-ins (IdP); drive provisioning (HR); create requests (ITSM); read what we send; guess passwords and OTPs through RADIUS | TB8, TB9, TB19 |
| TM-X13 | **Compromised or hostile migration source** — a ManageEngine server, its database, or an export file handed to us | Controls the bytes our importers parse and the results our comparator reads | Code execution through a parser or an imported script; escalation through imported roles; false parity results | TB18 |

---

## 4. System model and trust boundaries

### 4.1 Self-hosted (`windows`, `linux-oci`)

Same roles and binaries in both profiles; only adapters differ (BP §3.3). Numbers in brackets are
the trust boundaries of §4.3.

```
 Admins / technicians        Scripts, ITSM, [M3] PowerShell/MCP     End users: v1 TOTP enrolment page;
   (browser)  [TB1]               [TB2]                              [M4] SSPR, credprov [TB13]
        | HTTPS                     | HTTPS + API token                   | internet: only via edge
        v                           v                                     v
+--------------------- customer server host (never a DC) [TB16] ----+   +--- DMZ host -----------+
|  cmd/server (Windows service under gMSA / non-root container)      |   | cmd/edge [M4] alone    |
|   apihost: console/API listener   fleet gRPC listener [TB6/TB12]   |<==| [TB11] no creds, no DB |
|   [M4] edge tunnel client [TB11]: dials OUT ---------------------->|==>| L7 TLS, schema checks  |
|   [M4] radius UDP listener <-- customer NAS / VPN [TB19]           |
|   modules -> platform kernel (authn, authz, audit, keys, jobs)     |   +------------------------+
|   migration importer, scanner, comparator <-- ADMP source [TB18]   |
|   embedded connector: provider/ad, provider/entra, custody         |
|   sidecars [M3] over stdio [TB14]                                  |
+----+-------------+---------------+-------------+------------+------+
     |             |               |             |            |
 [TB3] LDAPS /  [TB7] HTTPS    [TB4] SQL     [TB5] key     [TB9] SMTP, SMS, SIEM, ITSM, HR/DB,
 Kerberos+CBT;  Graph + token  + blob        provider      [M3] webhooks; [TB8] IdP (SAML/OIDC)
 SMB (ADM-023)  endpoint         |             |           [TB15] exports, backups, SIEM stream
     v             v             v             v           [TB10] update courier (online/offline)
+-----------+  +----------+  +-----------+  +-----------------------+
| Domain    |  | Entra ID |  | PostgreSQL|  | DPAPI-NG / TPM / TPM2 |
| controllers| | / Graph  |  | + blob fs |  | KMS / Vault / passphr.|
| [M3] agent |  +----------+  +-----------+  +-----------------------+
|  --fleet--> server [TB12]; [M4] passfilt --pipe--> agent [TB12]
+-----------+
 Optional remote cmd/connector (other forest, DMZ, branch, redundancy) dials OUT to fleet [TB6]
 [M3] File servers: cmd/agent + fileserver module dials OUT to fleet [TB12]
```

### 4.2 SaaS (designed, CI-only; not shipped in v1)

```
+--------------------------- skenzeriq cell (per region) [TB17] -------------------------+
|  N x cmd/server (stateless) + embedded connector: provider/entra ONLY (P1)             |
|  KMS (per-tenant DEK wrap, tenant encryption context) [TB5]   managed PostgreSQL [TB4] |
|  edge (ours) [TB11]                                                                    |
+------------^------------------------------------------------^--------------------------+
             | mTLS, dialled OUT by the customer [TB6/TB12]    | HTTPS Graph [TB7]
+------------+---------------- customer site ---------------+  +-----------------+
| cmd/connector (provider/ad), gMSA or keytab; AD creds      |  | Entra ID / Graph|
|   stay here; computes tier0 locally (TM-D2)                |  +-----------------+
| [M3] cmd/agent on DCs                                      |
+------------------------------------------------------------+
```

### 4.3 Trust boundaries

| TB | Boundary | Crosses | Protocol and authentication | Milestone |
| --- | --- | --- | --- | --- |
| TB1 | Browser ↔ server | Technicians, admins; end users on the v1 TOTP enrolment page (DM-04 hostname binding) | HTTPS (TLS from first boot); SSO/OIDC/SAML + MFA; `__Host-` session cookie | v1 |
| TB2 | API / automation clients ↔ server | Scripts, ITSM inbound, [M3] PowerShell module, MCP | HTTPS; API token (ADM-141) | v1 (+M3) |
| TB3 | Connector ↔ DC | LDAP reads/writes, password sets, SMB for home folders (ADM-023), later MS-RPC | LDAPS or StartTLS with verification; SASL GSSAPI (Kerberos) + signing + channel binding; Kerberos-only SMB | v1 |
| TB4 | Server ↔ PostgreSQL and blob store | All state | pgx over TLS; runtime role ≠ owner; RLS; tenant-prefixed blob keys | v1 |
| TB5 | Server ↔ key provider | KEK unwrap of DEKs | OS API (DPAPI-NG, TPM), KMS/Vault over TLS, passphrase keystore | v1 |
| TB6 | Remote connector ↔ server `fleet` | Connector operations multiplexed over a connector-initiated stream; enrollment | gRPC over mTLS dialled out by the connector; tenant + component in certificate SAN; single-use enrollment token | v1 |
| TB7 | Connector ↔ Graph and the Entra token endpoint | Entra reads/writes | HTTPS; app-only certificate credential (client assertion) | v1 |
| TB8 | Server ↔ customer IdP | Console SSO | SAML 2.0 or OIDC; signed assertions/ID tokens | v1 |
| TB9 | Server → outbound integrations | SMTP, SMS, SIEM, ITSM (both directions), HR/DB sources, [M3] webhooks | TLS; sealed per-integration credentials; SSRF guard | v1 (+M3) |
| TB10 | Update channel | Release manifests and artefacts, online courier and offline bundle | TUF-style signed metadata; Authenticode, container signatures | v1 |
| TB11 | Internet ↔ edge, and server → edge tunnel | SSPR end-user flows | Public TLS at edge; mTLS tunnel dialled out by the server | M4 |
| TB12 | DC agent and file-server agent ↔ `fleet`; passfilt ↔ agent | Event collection, policy, password checks; file-server ACL reads and writes (`fileserver` module) | mTLS dial-out (agent); local named pipe ACL'd to the agent's service SID (passfilt) | M3 / M4 |
| TB13 | Credential provider (LogonUI) ↔ SSPR API | Forgot-password at the logon screen | Pinned TLS, through edge or direct | M4 |
| TB14 | Sidecars ↔ launcher | `sidecars/exchange`, `sidecars/gpmc` | stdio typed messages, constant argv (FF-SP8/SP9) | M3 / FD-04 |
| TB15 | Data leaving | Exports, scheduled report delivery, audit export, DB backups (ADM-158), SIEM stream | Encoders (T-0150); delivery via TB9; backup files on the host | v1 |
| TB16 | Host and installer | MSI/OCI install, service identity, file ACLs on config, keytab and keys; host admins | OS ACLs; Authenticode; container user | v1 |
| TB17 | SaaS cell | Tenant ↔ tenant; operations staff ↔ tenant data; cell ↔ on-site connector | RLS, KMS policy, break-glass access, fleet mTLS | SaaS (not v1) |
| TB18 | ManageEngine source ↔ `migration` (importers, discovery scanner, parallel-run comparator) | ADMP export files and, second, a read-only ADMP database or API read; AD reads for discovery | Uploaded files over TB1; DB/API over TLS through the egress client with a sealed read-only credential, Kerberos-only for Windows authentication | M2 (ENH-02, E2.11) |
| TB19 | RADIUS clients (VPN, NAS) ↔ `radius` | Network-access authentication: password and OTP checks | UDP RADIUS with a per-client shared secret and mandatory `Message-Authenticator`; RADIUS/TLS preferred | M4 |

**Not modelled in v0.** `fpolicy` [M5] (BP §3.1; NetApp FPolicy for NAS auditing) and `t0-connector` [post-v1, FD-11]. Each is out of scope for this version. Specifying either is an RT-6 trigger (§14): it adds its boundary, STRIDE table and §8.1 line before build.

---
## 5. STRIDE per trust boundary

One table per boundary. **STRIDE**: S spoofing · T tampering · R repudiation · I information
disclosure · D denial of service · E elevation of privilege. Each row names the attacker (§3), the
asset (§2), the control, the proof that must exist (§15) and what is left over. A control without a
proof is direction, not a control; the proof table says which ticket builds each one.

### 5.1 TB1 — Browser ↔ server (console; v1 end-user TOTP enrolment page)

| ID | STRIDE | Threat (attacker → asset) | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB1-T1 | S | X1/X4 phish or stuff console credentials → A4 | SSO (OIDC preferred, SAML) and MFA for every console user; WebAuthn/passkeys preferred, TOTP allowed; local accounts only for break-glass, always MFA, alert on use (§7) | TM-F-SSO, TM-F-SESSION | Real-time phishing proxies beat TOTP; WebAuthn resists them |
| TM-TB1-T2 | S | X2 signs in with a default account or sniffs first-run HTTP (the competitor shipped `admin`/`admin`, ME-SEC §4.1 Rapid7 note) → A4 | TLS from first boot with a per-install generated certificate whose fingerprint is shown; one-time setup secret; no default account (DM-30.I3, ADM-145) | TM-F-HOST | Admin ignores the fingerprint on first connect |
| TM-TB1-T3 | T | X1 forges a state-changing request from another site (CSRF) → A1 | `SameSite=Strict` cookie, CSRF token on every mutation, strict `application/json` only | TM-F-SESSION | — |
| TM-TB1-T4 | T/E | X3 writes script into an attribute they control; an admin views it (stored XSS) → admin session | Framework auto-escaping; no `dangerouslySetInnerHTML` (FF-SP3, ESLint `react/no-danger`); CSP without `unsafe-inline`; output encoders (T-0150) | FF-SP3, T-0150 encoder corpus | Low |
| TM-TB1-T5 | R | X4 denies having made a change → A5 | Audit in the same transaction: actor, session, factor, client IP, operation ID (§11) | TM-F-AUDIT | — |
| TM-TB1-T6 | I | X1/X3 steals a session token (script, logs, URL) → A4 | `__Host-` cookie, `HttpOnly`, `Secure`; tokens never in URLs; session ID stored hashed (DM-31); HSTS | TM-F-SESSION | — |
| TM-TB1-T7 | I | X4 reads a secret from an API response (the CVE-2022-24978 pattern, ME-SEC §4.1) → A2, A7 | Secret fields write-only in the OpenAPI schema; response linter; LAPS/BitLocker only through the reveal endpoint with step-up (§7) | TM-F-SECRETOUT | — |
| TM-TB1-T8 | I | X4 sees objects outside their scope in search, reports or counts → A6 | RBAC trimming in queries; counts and pages after authorisation (SP LF-39); report compiler injects scope (BP §10) | TM-F-AUTHZ, FF-SP4 | — |
| TM-TB1-T8a | I | X4 (scoped technician) reads the **refine state** of universal search (ADR-0011 rule 12) to learn about objects outside their scope → A6 | `refine: true` is computed from `ceil`, the unscoped class cut, and depends only on tenant, normalised query and which gated kinds' permissions the caller holds (M4). Never on any scope's extent. No counts, `more` flags or cursor in that state. The classes ranked above the ceiling class are answered from admitted rows only. **What it reveals, exactly:** the tenant holds more than W (`MaxSearchMatches`, 7,000, measured by T-1303 from the T-1102 sweep, ADR-0011 rule 13) key rows of that class matching the query text. The value is the same for every caller holding the same permissions. It names no object and no OU, and a hidden OU cannot flip it for a scoped caller alone. The type facet is applied after the cut, so it does **not** lower the ceiling (a UX note for T-1094/T-1100, not a leak) | SE3 (invariance: add or remove hidden matches without crossing W gives identical scoped responses; `refine` equal for unscoped and scoped callers with the same permissions; world below, at and above W). Proof owner: SE3 (T-1126) | Any same-permission caller learns "the tenant has more than W matching keys for this text", i.e. a coarse tenant-wide volume bit. **Accepted** (T-1137 AC2): it is caller-independent, so it is not a scope leak. An attacker who could add objects (X3 who controls attributes in AD) can drive the bit but gains nothing about hidden objects. Explorer has two bits of the same class, also accepted (M2b-F10 S1 security review): a short children page with `more: true` shows that a container the caller may see holds 5,000 or more child rows, and `hasChildren: true` can mean 50 or more hidden children |
| TM-TB1-T8b | I | X4 times fuzzy search to learn about hidden objects → A6 | The fuzzy class reads the tenant's postings for the query's trigrams in full, then one key lookup per candidate (rule 13). Response time therefore grows with the **tenant-wide** volume of keys matching the query's trigrams, never with the caller's scope: scope is applied only to `hits`, at most 3(W + 1) rows after the cut. Work is bounded by the tenant's own postings, the 3-32 rune rule (at most 48 posting lists) and the 2 s `statement_timeout` (generic 503, no count). Platform 429 rate limit on `directory.search` | SE5 (`Test_search_work_is_bounded`: scoped technician with H in {0, W-10, W+10, 20,000} hidden matches, plan shape, 32-rune worst case from the tenant's most frequent trigrams, posting rows read recorded for SE6). Proof owner: SE5 (T-1126; T-1335 AC6 measures the worst case; T-1102 sets the numbers) | Timing reveals tenant-wide matching volume to anyone with `directory.read`. A caller in a tenant can learn roughly "how many keys in this tenant look like this text", not which objects or where. **Accepted** (T-1137 AC2) as the same class as T8a, at finer resolution |
| TM-TB1-T8c | I | X4 repeats rate-limited **exact-identifier** queries and compares timings to confirm that a named hidden object exists → A6 | An exact match on a hidden object adds 1-3 key rows to `m_exact`, one primary-key join to `directory_objects` and one scope check that then rejects it, against a query with no match. The difference is microseconds, far below network and scheduler noise. Controls: the 429 rate limit (T-1094 AC4); only same-tenant `directory.read` holders can probe at all; the response body is identical (zero hits, no count); search text never reaches logs (rule 15), so an operator cannot be used as an oracle. Not mitigated by padding: a constant-time search is not built | SE3 proves the body is identical. The timing difference itself is **not yet measured**: T-1102 measures per-sample cost and noise. Proof owner: SE5/T-1102 | In principle a per-identifier existence oracle. Samples needed per decision: `[UNVERIFIED]` until T-1102 measures it. **Accepted** (T-1137 AC2) on these grounds: the attacker must already be an authenticated same-tenant reader, must already know the identifier (the oracle confirms, it does not enumerate), and is rate-limited. If T-1102 finds a distinguishable signal at the 429 limit, reopen with a ticket against ADR-0011 rule 13 |
| TM-TB1-T8d | I | X4 learns something from the **Postgres-shared** state that their own tenant's search touches (multi-tenant database: SaaS cell or MSP) → another tenant's data | Rule 16 / rev 3: the posting B-tree and the `(tenant_id, key_id)` index lead with `tenant_id`, so every stage reads only the tenant's own entries (the cross-tenant GIN-timing residual of rev 2 is **closed by construction**, see TM-TB17-T9). Four residuals remain and are listed in TM-TB17-T9 because they exist only in a multi-tenant database | Rule 16 proof, T-1335 AC5. Proof owner: T-1335 | Self-hosted profiles hold exactly one tenant row (ADR-0002), so this row has no residual there |
| TM-TB1-T8e | I | **Forged trigram postings.** Runtime-role SQL in tenant A (SQL injection elsewhere in the product, or a compromised service path) holds INSERT/DELETE on `inventory_search_trigrams` (ADR-0011 rule 5a, needed by the SECURITY INVOKER triggers), so it can write postings `(A, t, key_id)` that name the `key_id` of tenant B's name key, to make B's key a candidate of A's fuzzy search → other tenants' object names | The posting is only a candidate. The m_fuzzy recheck reads the key by `(tenant_id, key_id)` through a correlated LATERAL lookup that carries the explicit `k.tenant_id = current tenant` qual, under FORCE row security on `inventory_search_keys`; the later `hits` join to `directory_objects` has its own tenant qual and policy. Postings for another tenant (`WITH CHECK`), UPDATE and TRUNCATE are refused to the runtime role (migration 0073). `key_id` never leaves a statement (`Test_search_template_never_outputs_key_id`) | `Test_search_forged_postings_never_surface_another_tenants_key` (T-1386; PG16+18): forges every trigram of B's key for A, asserts the forged key_id is among A's candidates for exact, typo and prefix forms, runs the m_fuzzy stage alone and the full Searcher (zero rows, no hit from B), positive control in A; run again with the policy removed from the key table so the explicit tenant qual is the only guard. `Test_search_postings_refuse_cross_tenant_writes_and_update_truncate` (SQLSTATE 42501). Proof owner: T-1386 | Forging postings inside the tenant is **not prevented** (rule 5a trade-off); it can only add A's own candidates, never read B's data. Pollution cost: A can bloat its own postings and slow its own search. A change that reads the key table by `key_id` alone would leak B's names through the m_fuzzy stage; the later stages are a second line, not the first |
| TM-TB1-T9 | D | X3 locks AD users out through AD-identity sign-in or the enrolment page | Our per-account failure counter stops below the domain lockout threshold; per-IP limits; generic errors (SB §6) | TM-F-ABUSE | Domain threshold 0 or very low: we refuse AD sign-in rather than risk lockouts |
| TM-F-AMPLIFY | A derived table built from directory links, parentage or policy-apply values has no row in the TM-D32 table (§5.4a), or lacks a row fan-out test or a decision-cost test; stored rows exceed the declared budget; the decision step on the hub-fan, big-group-in-containers or deep-chain/cycle shape exceeds its time or memory ceiling; an oversize input fails or rolls back a sync cycle instead of producing a marker and an Unknown value; a privileged group (RID 512, 516, 518, 519, 521, 526, 527, BUILTIN 544, 548-551) is displaced by attacker-filled budget; tenant B's cycle time changes with tenant A's oversize input | Go + PostgreSQL integration (closure tests of T-0961 as the template); `EXPLAIN` plan checks | T-0961 (closure, built); T-1528 (gaps: dirty set, 16k-write decision shape, PSO applies, ancestry rewrite, CTE depth/cycle); T-1073 (policy CTE) | TB3-T13, TB4-T11 |
| TM-TB1-T10 | D | X4 exhausts the server with huge bodies or bulk jobs | Body-size caps, per-principal rate limits, job quotas, per-DC concurrency | `fitness-api` A12 (T-0017; limits declared per operation); default numbers TM-D22 (§7.8) | — |
| TM-TB1-T11 | E | X4 grants themself a stronger role (the CVE-2024-24409 class, ME-SEC §4.1; DM-36.I1) → A1 | No-escalation rule: a grantor must hold every privilege of the role over the whole scope; role and scope changes need step-up and are audited | TM-F-AUTHZ | — |
| TM-TB1-T12 | E | X4 acts on an object just outside their OU, or moves it between check and write → A1 | Authorisation on the **target**, server-side, per bulk item; Plan re-reads the live parent chain (BP §11, DM-35.I2) | TM-F-AUTHZ | — |
| TM-TB1-T13 | S | X3 enrols a TOTP factor for a victim on the v1 enrolment page, then passes caller verification (ENH-09) and gets the victim's password reset → A12, A1 | Enrolment requires the end user's own AD authentication (connector `VerifyUser` or SPNEGO); re-enrolment requires the existing factor or a technician-verified reset; every enrolment notifies contact data already held and is audited `[OPEN → ENH-09 spec]` with this constraint | TM-F-ABUSE | An attacker who already has the user's password can enrol first; the notice shortens the window |

### 5.2 TB2 — API and automation clients ↔ server

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB2-T1 | S | X1 guesses or X4 steals an API token → A4 | CSPRNG ≥ 128 bits; prefix `adq_` so secret scanners find leaks; stored hashed; expiry mandatory; scoped; shown once; owner and `last_used` recorded (DM-32, ADM-141) | TM-F-SESSION | Token leaked in a script repository is valid until expiry or revocation |
| TM-TB2-T2 | S/E | X1 reaches an operation without authentication (CVE-2021-40539, CVE-2026-75791 class, ME-SEC §4.1, §4.3 "REST API authentication") | Deny-by-default router; every operation declares `x-permission`; a route without one fails startup; anonymous routes = reviewed allow-list (§7.6) | TM-F-ANON, `fitness-api` A3/A4 (T-0017, T-0018) | — |
| TM-TB2-T3 | T | X4 smuggles fields (mass assignment) or a tenant ID | Strict JSON, unknown fields rejected; generated handlers; no `tenant_id` in any tenant-scope operation (ADR-0002 T5) | `fitness-api` A7 (T-0017, T-0018), T5 | — |
| TM-TB2-T4 | T | X4 injects LDAP/SQL/PowerShell through API input → A1 | Safe primitives only (SP P1–P5) | FF-SP1–SP9 | — |
| TM-TB2-T5 | R | Script actions cannot be traced to a person | Token has an owner; audit actor chain records principal + token + automation policy (DM-80) | TM-F-AUDIT | — |
| TM-TB2-T6 | I | Token in a URL, query string or log line | `Authorization` header only; query-string credentials rejected; log redaction | TM-F-SECRETOUT | — |
| TM-TB2-T7 | D | X4 floods the API or the DCs through automation | Per-principal rate limits by class, tokens counting against their owner (TM-D22, §7.8); bulk caps; per-DC concurrency | `fitness-api` A12 (T-0017), limiter T-0054, TM-F-SESSION | — |
| TM-TB2-T8 | E | A token outlives or exceeds its owner's authority | Effective = owner's current authority ∩ token subset; a disabled owner kills the token (DM-32.I1) | TM-F-AUTHZ | Within sync freshness for directory-group-based roles (DM-36.I2) |
| TM-TB2-T9 | E | X12 (ITSM) creates a direct directory write | An inbound ticket creates only a Request, which goes through approval (DM-85.I1); writes only via `Action.Apply` | `make fitness-operation` O1/O2 (landed); O8 T-0393; `connection_cannot_approve` (M2d-F4: a connection principal never approves, and an ITSM chain is always held) | — |
| TM-TB2-T10 | E | [M3] PowerShell module or MCP server adds a second auth path | They are clients of the same OpenAPI operations with the same token model; no private endpoint `[OPEN → M3 specs]` | TM-F-ANON (route set unchanged) | — |
| TM-TB2-T11 | E/T | X1 or X4 poisons the `manager` attribute (a directory attribute used as an authorisation input) so a chosen person becomes the approver of an item (M2d-F1, e2-8 §9 a) | `manager` is never taken from the operation's own plan; a stability window (a `manager` write by the chain or a tied principal within 30 days uses the fallback; an unknown actor's write younger than 24 h also uses the fallback assignee and alerts, e2-8 FR-09) and a re-check at each decision; nobody decides an item about themselves; the `manager` write is itself a pipeline write with an audit link (e2-8 FR-09, ADR-0005 K4) | AC-10, `manager_from_own_plan_ignored` (S2/S1b, named in e2-8) | A manager attribute set by an attacker who holds directory write rights outside activeDIQ, older than 24 h (unknown actor) or 30 days (chain or tied writer), is believed |
| TM-TB2-T12 | E | A gate (a buggy or hostile `workflow` module) supplies an `ApproverBasis` that releases a kernel hold, or releases a plan it did not cover (M2d-F1, e2-8 §9 b) | The basis replaces `requireApproverScope` only for `HoldReason == gate`; a kernel hold reason still needs `operation.approve` over every item; `ApproveRequest` takes the decision set and itself requires the union of decided coverage keys to equal `loadCoverageKeys`, running `CheckDecider` on each decision (ADR-0005 K3, K4); Tier-0 refusal runs first | `basis_cannot_release_kernel_hold`, `basis_union_must_cover_all_items` (kernel tests, F1 S0b), O14, O15 | — |
| TM-TB2-T13 | E/S | X12 launders self-approval through an ITSM ticket: the requester, or the ticket's claimed identity, approves the Request their own ticket created (M2d-F1, e2-8 §9 c) | An ITSM-origin operation is never `Allow`ed (K8); `Chain.Claimed` excludes claimed identities and their sock-puppet ties at decision time, and `CheckDecider` refuses a decider whose bound `directory_ref` equals any decided item's subject or target on every hold reason (K3); `Claimed` is never an input to matching or assignee resolution; `modules/workflow` cannot read it | AC-27, `itsm_origin_always_held`, `claimed_decider_refused`, `itsm_self_target_refused_kernel_path`, `gate_cannot_read_claimed`, O14 | A believable ticket for a mapped action still reaches an approver who sees the exact plan (TM-X12) |
| TM-TB2-T14 | D/R | X4 or an insider floods the approvers with Requests (request flood, approval fatigue) so a harmful one is approved unread (M2d-F1, e2-8 §9 d) | Open Requests are capped per requester principal and per ITSM connection (tenant setting, default 50; over the cap 429 problem+json and an audit event, FR-32); more than 10 notices per assignee per hour become a digest; kernel holds stay `operation.approve`-gated whatever the volume | AC-54, `request_flood_capped` (S1, named in e2-8) | A patient attacker staying under the caps |
| TM-TB2-T15 | S/T | X4 spoofs a workflow notice (a forged or altered approve link or message) to lure an approver (M2d-F1, e2-8 §9 e) | Typed notice renderer (names escaped and capped, never linkified); links only from the configured canonical console URL, never from the request Host header, carrying the request id and no token; a notice is a pointer, the decision is made in an authenticated session after the party guard; no approve-by-email | AC-29, the FR-22 link test (named in e2-8) | A phished console session; out of scope here |
| TM-TB2-T16 | E/R | An admin or a compromised `workflow.admin` account turns approvals off through `setWorkflowEnabled` (decision 9, ruling 4 of the C8 ruling) so held changes run without a Request, or drains Requests to push a change | `workflow.admin` is control-plane (personal to an account) and the call needs a fresh step-up in **both directions**, checked in the handler (a nil source means not fresh); the call is **not an Action** and never calls `Route`, so no definition can hold or delay it; in one transaction it expires the open Requests (`feature_disabled`), writes the setting and a `workflow.settings.changed` event (before, after, actor chain, drained count); it gives the actor no directory right (every operation still passes the kernel permission check, the Tier-0 refusal and all kernel holds); a mandatory non-suppressible notice goes to every other tenant-owner and `workflow.admin` holder (a failed delivery is audited `workflow.settings.notice_failed`), each drained requester gets the K5 notice, and the event goes to the SIEM stream. No two-person rule (it could lock a tenant in when a definition misbehaves; a customer who wants one is a CEO scope item) | `set_workflow_enabled_needs_admin_stepup_audited` (also asserts the notice rows), `set_workflow_enabled_not_gated`, `switch_off_races_submission` (S0b/S1; named in the C8 ruling) | A compromised tenant-owner-class actor with step-up can switch approvals off; detected by the audit, the notice and the SIEM event, not prevented |

*TM-TB2-T11 to T16 were added 2026-12-09 by M2d-F1 S0a (e2-8 §9 a to e, and the approvals-switch row). Rows T1 to T10 are unchanged.*

### 5.2a TM-WF-PARTY — workflow decisions and party reads (M2d-F1)

Added 2026-12-09 by M2d-F1 S0a from the C8 ruling of `security-architect` (`workflow/plans/M2d-F1-c8-ruling.md`). Eight operations carry `x-permission: authenticated` and a policy row with `ref: TM-WF-PARTY`: the decisions `approveRequest`, `rejectRequest`, `passRequestReview`, `runRequest` and the party reads `listRequests`, `getRequest`, `listRequestItems`, `getRequestCounts`. `authenticated` passes any authenticated principal with no permission step, and a failed permission is 403, not 404, so the 404 that FR-25 requires for a non-party can only be produced by the handler. Every one of the eight is session only (`sessionCookie` and `csrfToken`, no bearer scheme). No other `workflow` operation is `authenticated` (FW-1). `reassignRequestStage` is **not** one of them: it is an ordinary `workflow.admin` operation.

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-WF-PARTY-T1 | I | A non-party (any local or directory-admitted account, a `workflow.request` or `workflow.admin` holder who is not a party) enumerates Requests, items or counts, or learns that an id exists | Party guard first: the handler resolves the caller as a `Viewer` (requester, current or former assignee, or `workflow.admin` holder for reading); a non-party gets a 404 byte-identical to a missing id; party reads filter in SQL by `Viewer` (a forgotten handler check cannot leak); `workflow.request` grants no visibility; `all` box requires `workflow.admin` (403 `forbidden`, a box is not a resource) | `party_matrix_404` (FW-3: every authenticated workflow operation read from the embedded contract, run against the nine principals of the ruling; an operation with no fixture fails the test), FW-2 | — |
| TM-WF-PARTY-T2 | E | An API token, an automation principal or an ITSM connection principal decides a Request | Session only: refused at the router (no bearer scheme); the kernel refuses a non-human, non-interactive approver and any principal in the chain again (`approve.go`) | `party_matrix_404` (assignee's API token, automation principal), `connection_cannot_approve` (TM-TB2-T9), FW-1 | — |
| TM-WF-PARTY-T3 | E | A decision is made on an unchecked path: the handler or a second code path calls the kernel without the tie check, or re-implements it | The handlers call `operation.CheckDecider` (K3) for an early refusal and reach `operation` only through `ApproveRequest`, `RejectRequest` and their review and run forms, which re-run `CheckDecider`, the basis and coverage (K4); no second copy of the tie check | FW-2 (Go AST test in `internal/modules/workflow`), O14, O15 | — |
| TM-WF-PARTY-T4 | E | `workflow.admin`, being a party for reading, decides a Request, or a ninth operation is made `authenticated` | `workflow.admin` is never a basis to decide: the basis is the current assignee only (K4); a party failing `CheckDecider` or the basis gets 403 with the kernel code; the three sets of FW-1 (workflow `authenticated` operations, policy rows with `ref: TM-WF-PARTY`, the eight named operationIds) must be equal, so adding a ninth or dropping a row fails; no decide permission exists in `catalog.go` | FW-1 (fitness-api, lands in S0c), `party_matrix_404` with a party `workflow.admin` who is not an assignee (case added to the matrix in S1) | — |
| TM-WF-PARTY-T5 | E | A `workflow.admin` reassigns a stage to their own sock-puppet account, so an account they control decides | `reassignRequestStage` needs `workflow.admin` (control-plane, personal), session, step-up; self-reassignment is refused; the person who reassigns may not decide any stage of that Request (pairwise distinct, FR-05); the new assignee must pass `CheckDecider` (kind Approval, no side effects) against the operation before the reassignment is written; the reassignment is audited and the requester and the displaced assignee are notified. K4 still requires `operation.approve` for the final release of a kernel hold, so reassigning cannot weaken one | the `reassignRequestStage` tests of S3 (`reassign_needs_admin_stepup`, `reassign_never_to_self`, `reassigner_barred_from_deciding`, `reassign_new_assignee_checkdecider`, `reassign_audited_and_notified`; plan M2d-F1) | **Residual risk, accepted: an admin reassigns to a sock-puppet that `CheckDecider` cannot tie (for example an account created or bound outside activeDIQ). It is detected by the audit and the notices, not prevented, because `modules/workflow` may not read `Provenance`.** |

### 5.3 TB3 — Connector ↔ domain controllers

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB3-T1 | S | X2 impersonates a DC (DNS spoofing, rogue host) → A7 passwords sent to it | LDAPS/StartTLS with chain verified to configured trust anchors and hostname = the DC's `InventoryHost` FQDN; no downgrade, ever (SP §5.6, PW-18); Kerberos mutual authentication | FF-SP4 (PW-10, PW-17, PW-18) | — |
| TM-TB3-T2 | S/E | X3 plants `\\attacker\share` in `homeDirectory`/`profilePath`/`gPCFileSysPath`; X2 coerces and relays our identity (CVE-2022-29457, CVE-2025-11670 class, ME-SEC §4.1) → A1 | Kerberos-only outbound (TM-D10); connection targets only from `InventoryHost` (SP §6.3); LDAP signing + channel binding | TM-F-NTLM, FF-SP4 (PROC-14, PROC-17) | — |
| TM-TB3-T3 | T | X2 alters LDAP traffic in flight | TLS; SASL signing; channel-binding token on every SASL bind over TLS (FEAS §2.4) | T-0148 acceptance (binds succeed with signing + CBT "Always"; no events 2887, 3039, 3074/3075) | — |
| TM-TB3-T4 | T/E | X4 widens a search or write with filter or DN injection → A1, A6 | Filter AST and DN builder (SP P1, P2); base = delegation root `GUIDRef`; escape controls only in named operations (SP §3.6) | FF-SP1–SP6 | — |
| TM-TB3-T5 | R | AD's own logs show the connector, not the technician (ADM-134) | Our audit records technician + factor + operation ID; [M3] DC events correlated to the operation (TM-D6) | TM-F-AUDIT; [M3] correlation test in T-0142 | Native AD logs alone do not name the technician (§6.7) |
| TM-TB3-T6 | I | Secret attributes (LAPS, BitLocker, `unicodePwd`, …) reach inventory, search or reports → A7 | `SecretAttrs` computed from schema + static list; stripped before leaving the connector; `ReadSecret` only, never cached (SP §3.7) | FF-SP4 (LF-22, LF-34, LF-35, LF-37, LF-38) | — |
| TM-TB3-T7 | I | A password crosses an unencrypted connection → A7 | `SecureConn` required by `unicodePwd.Replace/Change`; fail before send (SP §5.6) | FF-SP4 (PW-10) | — |
| TM-TB3-T8 | D | Our traffic locks accounts or overloads DCs | Paged reads; per-DC concurrency; change feed instead of full scans; our lockout counter (TM-TB1-T9) | TM-F-ABUSE; performance budgets (engineering-standards §7) | — |
| TM-TB3-T9 | D/I | A referral or partial page is shown as a complete result | Referrals are errors, never chased (SP LF-32) | FF-SP4 | — |
| TM-TB3-T10 | E | X5 or a compromised server asks the connector to write a `tier0` object → forest | Tier-0 guard twice: Action Plan against a live re-read, **and** inside the connector, which computes `tier0` for its own forest and refuses `Apply` (TM-D2) | TM-F-T0GUARD | — |
| TM-TB3-T11 | E | The customer delegates too much (Domain Admin, GenericAll on the domain) → activeDIQ becomes Tier 0 | Onboarding refuses to activate; explicit, audited override with a permanent banner; health check reports excessive and missing rights (TM-D1, §6.5) | TM-F-RIGHTS | Customer overrides; then O1 no longer holds and the product says so |
| TM-TB3-T12 | T | Home-folder creation (ADM-023) writes a bad ACL or dials an attacker host | File server must be an `InventoryHost`; ACLs via the typed security-descriptor primitive (T-0149); Kerberos-only SMB | T-0149 golden tests, FF-SP4 (PROC-14) | — |
| TM-TB3-T13 | D | **Directory input that amplifies** (T-1142, TM-D32): X3 with `member`-write on groups they own or can create, a `managedBy` owner with "can update membership", or an OU/group-create delegate writes values the connector reads faithfully, and the connector's output grows the closure, ancestry and policy-input tables multiplicatively. Found in T-0961 review: 50 one-value writes made 306,050 closure rows and 13-15 s per batch; about 16,000 writes made the budget *decision* cost 18.6 s and 9.3 GB | The connector stays faithful (it does not drop or rewrite what the directory says; that would be a silent wrong answer). The bound is applied where the amplification happens, on the derived tables: TM-D32 and TM-TB4-T11 | TM-F-AMPLIFY | TM-R27 |
| TM-TB3-T14 | T/I | X2 (rogue KDC found by DNS SRV when `KDCs` is empty, or on-path on port 88) answers the AS-REQ with an unauthenticated `KDC_ERR_PREAUTH_REQUIRED` listing only etype 23 (or rewrites the AS-REQ so the AS-REP is RC4); go-krb5 ignores `PermittedEnctypes` and takes the pre-auth etype from that KRB-ERROR and the reply key from the AS-REP's etype, so a keytab with RC4 entries (`ktpass /crypto ALL`, Samba `exportkeytab`) makes the client send `PA-ENC-TIMESTAMP` under the NT hash → offline cracking of a non-gMSA service account → A1 | `bindWithKeytab` drops every keytab entry that is not AES (etype 17/18), wipes the dropped keys, and fails closed with `CodeInvalidArgument` "keytab has no AES keys" if none remain; `Open` runs the same check before any dial; operators should still prefer gMSA (no RC4 key to steal) and set `KDCs` explicitly. go-krb5 does not register rc4-hmac by default at the pinned version (tripwire test) — the filter is the barrier that holds if that changes | `TestKDCOfferingOnlyRC4PreauthGetsNoTimestamp` (fake TCP KDC, no etype-23 timestamp sent) with negative control `TestNegativeControlUnfilteredKeytabLeaksRC4Timestamp`; `TestOpenRejectsKeytabWithoutAESKeysBeforeNetwork`; `TestPinnedKrb5RegistersNoWeakEtypes` (T-0856) | A KDC-path attacker can still observe or drop AS traffic (availability); a downgrade of a gMSA/AES account is not possible because no weaker key is held |

### 5.4 TB4 — Server ↔ PostgreSQL and blob store

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB4-T1 | S | X2 impersonates a remote PostgreSQL | A DSN to a non-loopback host requires TLS with full verification; configuration refuses weaker modes | TM-F-HOST | — |
| TM-TB4-T2 | T | SQL injection (the competitor's report-SQLi cluster, ME-SEC §4.3) → A6, A5 | sqlc only; `reportsql` is the only dynamic SQL, identifiers from a pre-quoted registry (BP §10, SP P5) | FF-SP1, FF-SP2 (`sqlconst`), FF-SP3, FF-SP7 | — |
| TM-TB4-T3 | T | Application code edits or deletes audit rows → A5 | Runtime role has INSERT only on audit tables (no UPDATE, DELETE, TRUNCATE) | TM-F-AUDIT, T3 | — |
| TM-TB4-T4 | R | A database administrator rewrites rows directly | Hash chain + signed checkpoints anchored outside the host (§11) | TM-F-AUDIT | Unanchored tail (§11) |
| TM-TB4-T5 | I | X11 reads another tenant's rows (RLS bypass) → A6 | "Where tenancy lives" rules: RLS + FORCE, composite FKs, tenant-led unique indexes, no `SECURITY DEFINER`, `security_invoker` views | T1–T5 | — |
| TM-TB4-T6 | I | X6 steals a dump or backup → A2, A12 | Only ciphertext of secrets in the database; KEK never in the database; AEAD with associated data (TM-D7) | TM-F-SEAL | PII in inventory is readable (TM-TB15-T4) |
| TM-TB4-T7 | T | X6 with DB write copies a sealed Entra key from tenant A's row into tenant B's → B's jobs sign as A | Associated data binds tenant, table, row, column and key version (TM-D7) | TM-F-SEAL | — |
| TM-TB4-T8 | I | Blob objects read across tenants | Keys prefixed by tenant through `platform/blob` only | T4 blob isolation probe (`tools/fitness/tenancy/blobprobe.go`, T-0134) | — |
| TM-TB4-T9 | D | Database unavailable mid-operation | Writes fail closed: no directory write without its audit row in the same transaction (§11); leases expire | O8 pipeline behaviour, T-0393 | Availability |
| TM-TB4-T10 | E | The runtime role owns objects or has `BYPASSRLS` | Separate owner role for migrations | T3, FF-SP7 | — |
| TM-TB4-T11 | D | **Directory-data amplification** (T-1142, TM-D32). X3 or X5 writes one cheap directory value (a `member` value, a `msDS-PSOAppliesTo` value, a group or OU created or moved under a delegation) and the sync expands it into O(groups x members) derived rows inside the sync transaction, or makes the *decision* about what to expand expensive → the connection's sync cycles take tens of seconds or never finish, disk grows without bound, other tenants' latency suffers (shared PostgreSQL) → A5, A6 availability | The bound rule of TM-D32: every derived table has a declared budget in rows **and** in decision work, set by us, never by fan-out the directory chooses; exceeding it produces a finding (an `over_budget` marker, an Unknown value, a health event), never a failed sync and never unbounded growth | TM-F-AMPLIFY (a row fan-out test and a decision-cost test per derived table, §5.4a) | TM-R27 (legitimate big groups can read Unknown; budget fill-up displaces non-privileged groups) |

### 5.4a Directory-data amplification into derived tables — DECISION TM-D32 (T-1142)

**Threat.** Active Directory lets a low-privilege principal write one value that means "a whole
group" (`member` = a group with 6,000 members, nested K deep). A cheap write by TM-X3 (a group
delegate, a `managedBy` owner, anyone who can create a group) or TM-X5 becomes, in activeDIQ,
O(groups x members) rows of derived data written **inside the sync transaction** (`Populate` under
the connection advisory lock, DM-16.I10), plus the work done to decide what to write. The attacker
spends one LDAP write per group; we spend rows, time, memory and the lock. Measured on T-0961
(`factory/demos/evidence/T-0961/secreview/` and `secreview3/` on the T-0961 worktree; the figures
are also recorded in [`modules/reports.md`](modules/reports.md) §12, "Closure row budget"):

| Attack | Attacker cost | Our cost before the bound |
| --- | --- | --- |
| Big group N = 6,000 added to 50 groups | 50 one-value writes | 306,050 closure rows; 13-15 s per batch |
| Hub fan: K = W = 4,000 groups nesting 4,000 groups (about 16,000 writes) | about 16,000 writes | the budget *decision* alone: 18.6 s and 9.3 GB per refresh (per-group reach sets) |
| Chain of 129 nested groups | 129 group creates | every sync cycle of the connection rolled back (first design failed the refresh) |

The same shape needs no attacker at all: BUILTIN\Users contains Domain Users in a default domain.
The control is therefore not "detect the attacker"; it is a bound.

**TM-D32 — the bound rule.** Binding on every table or query derived from directory links,
membership, parentage or policy-apply values (`links`, `parent_guid`, `ancestry`, `msDS-PSOAppliesTo`).

1. **Declared budget, two numbers.** Each derived table declares, in code and in its module spec, (a) a
   **row budget** (per group or object, per connection, per tenant where tenants share a table) and
   (b) a **decision-work budget**: the work to *decide* what to write must be O(input size: objects +
   edges), never O(sum of per-object reach sets), and may not allocate more than a stated multiple of
   the input. A budget is a constant or a tenant setting with a hard ceiling; it is never computed from
   the directory's own content.
2. **Never the attacker's fan-out.** Neither number may depend on a value the directory lets a delegate
   choose (member count, nesting width, number of OUs moved). Depth has its own fixed cap (128 for the
   closure).
3. **Exceeding a budget is a finding, not a failure.** The sync transaction commits; the oversize
   object gets a marker (`over_budget`, `cut`) and the dataset shows **Unknown**, never a wrong
   number and never a failed or rolled-back sync cycle. A health event names the connection and the
   object so the customer can see it. (A sync that rolls back on oversize lets the attacker freeze the
   whole connection; unbounded growth lets the attacker fill the database.)
4. **No displacement of privileged data.** Which objects are expanded is a function of the current
   directory state alone (not of what earlier refreshes stored), and well-known privileged groups
   are decided first. An attacker may push an ordinary big group out of the budget (TM-R27); they may
   not blank Domain Admins, Enterprise Admins or other `tier0` membership.
5. **Reads are covered too.** A query that expands links per row at read time (recursive CTE) is a
   derived computation: it needs a depth cap, a cycle guard (`UNION`, not `UNION ALL`, or an explicit
   visited set), and an `EXPLAIN`-based or timed budget test at 200,000 users, or it reads a budgeted
   table instead.
6. **Tenants stay isolated.** Budgets are per (tenant, connection); the advisory lock and a statement
   timeout (the store's 30 s) mean one tenant's oversize input cannot hold another tenant's work.
7. **A new derived table is a review trigger (§14).** The ticket adds its row to the table below in
   the same change; a reviewer rejects one with no budget or no fan-out test.

**Derived tables and their budgets.** (Every row of this table needs both tests of TM-F-AMPLIFY:
row fan-out and decision cost.)

| Derived table / computation | Built from | Row budget | Decision-work budget | Fan-out test | Decision-cost test | State |
| --- | --- | --- | --- | --- | --- | --- |
| `inventory_group_members` (closure, T-0961, migration 0068) | `links` `member`, primary group, group parentage | 250,000 per group, 500,000 per connection, plus one marker per group; depth 128 | O(live groups + nesting edges): Tarjan over strongly connected components, estimate once per group; 4,000 + 4,000 hub fan under 1 s and 64 MB | `Test_group_closure_fanout_is_bounded`, `Test_group_closure_hub_fan_is_bounded`, `Test_group_closure_no_displacement`, `Test_closure_budget_is_the_declared_one`, RP11 `rpOverBudget` | `Test_splitByBudget_work_is_linear_in_the_graph` (hub fan), `Test_estimates_are_an_upper_bound_of_the_reach_set` | Built and tested; T-1176: a row stores one hop (`parent_guid`), not its Via path, so the row budget is the byte budget (`Test_group_closure_deep_chain_costs_what_a_flat_fan_costs`); `Test_splitByBudget_work_at_16000_writes` (k = w = 8,000 member values, 6 MB, ~11 ms) and `Test_splitByBudget_work_on_deep_chain_and_cycle` added by T-1528 |
| `inventory_group_closure_dirty` | every changed edge or observed group | at most one row per live group of the connection (a set, not a log) | O(changed edges) per cycle | `Test_group_closure_dirty_set_is_one_row_per_group` (10,000 edge changes, half removed again: one dirty row; the refresh clears it; a second refresh does no work) | n/a (written by the edge statements) | Built and tested (T-1528) |
| Users policy resolution `resInner` CTE (T-1042, T-1073) | `links` recursive walk per user and per derived column | no table; the read is bounded by the closure budget once it reads `inventory_group_members` | O(users x group depth) today and unmeasured at 200,000 users; target: one indexed lookup per user into the closure, no recursion | T-1073 acceptance 1 (200,000 users, `password_state` uses `inventory_group_members`); **add**: 50,000-member group nested 128 deep, and a cyclic nesting, must finish inside the report timeout (`Test_policy_cte_terminates_on_deep_and_cyclic_nesting`: 128-deep ring, 200 users, 5.6 s; the walk is `UNION`, a visited set, so a cycle ends, and its depth is bounded by the group count) | `EXPLAIN` plan asserts no `WorkTable`/recursive node on the users policy path (T-1073); the budget test of T-1042 (200k users / 50k-member groups) | Open: T-1073 (T-1042 is a duplicate, cancel pending). Until it lands the CTE runs against attacker-shaped nesting unbounded by budget. T-1528 verified the cycle guard and termination; cost is about 28 ms per user at 128-deep nesting (O(users x depth), five CTE uses per row), so T-1073 stays the real fix |
| `inventory_pso_applies` (T-0958, migration 0061) | `msDS-PSOAppliesTo` values on PSOs | no declared budget; one row per applies-to value | O(PSO values) | `Test_pso_applies_over_budget_is_a_marker_and_unknown` (cap, marker, no failed cycle, Unknown with cause `pso_applies_over_budget`, marker cleared from the current count) | O(1) per value: a per-PSO counter (`applies_count`) replaces a scan; the unit is `PolicyWriter.applies` | Built and tested (T-1528). Budget: 10,000 active values per PSO, 100,000 per connection (`psoAppliesPerPSO`, `psoAppliesPerConn`, migration 0094). Over the cap the edge is not stored, `inventory_psos.applies_over_budget` is set and every account of the PSO's naming context reads Unknown (an unknown subset cannot be separated, so the domain policy is never assumed). The connector reports the directory's value count with `SetPSOAppliesRead`, which sets or clears the marker from the current count alone. An edge past the cap for a PSO with no stored values returns `ErrPSONotStored` (call `SetPSO` first) |
| `directory_objects.ancestry` rewrite on move (T-0948 `rewriteDescendants`, `repairCompleteness`) | `parent_guid` of every descendant | rewrites every descendant of a moved container, each row up to depth entries of `uuid[]` | O(descendants x depth), inside the sync transaction | `Test_ancestry_rewrite_over_budget_is_a_marker`, `Test_ancestry_rewrite_cycle_budget` | the probe reads at most budget + 1 rows through the GIN index | Built and tested (T-1528). Budget: 50,000 descendants per moved container and 100,000 per `Populate` call (`ancestryBudget`). Over it the chains are not rewritten, the descendants are only flagged `ancestry_complete = false` (flag write, no index maintenance; a repeat move writes nothing) and `Populated.AncestryOverBudget` counts the containers; the cycle commits. A later observation of the subtree under budget repairs it |

**Proof — TM-F-AMPLIFY (new, §15).** For each row above a test builds the attacker-shaped input with
the cheapest directory writes and asserts all of:

- *Row fan-out:* stored rows after the refresh are at most the declared budget plus markers, and
  a second refresh after a one-value change leaves the stored decision equal to a from-scratch one.
- *Decision cost:* wall time and allocated memory of the **decision step alone** (before any row is
  written) are linear in objects + edges on three shapes: (1) hub fan K = W = 4,000 (the review's
  18.6 s / 9.3 GB case; the ceiling is 1 s and 64 MB), (2) one big group in K containers, (3) a deep
  chain and a cycle. Shape (1) must also run at 16,000 writes, the size reviewed.
- *Finding, not failure:* the cycle commits, the oversize object carries the marker, the dataset
  reads Unknown, a health event exists; the sync cycle count of the connection does not drop.
- *No displacement:* Domain Admins (RID 512) and the other privileged RIDs stay expanded while an
  attacker fills the rest of the budget.
- *Tenant isolation:* an oversize input in tenant A leaves tenant B's cycle time unchanged (within the
  store's timeout) in the shared-PostgreSQL fixture.

A pull request that adds a derived table without the table row above and both tests is a security
review reject (§14).

**Residual (TM-R27).** See §16.1.

### 5.5 TB5 — Server ↔ key provider

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB5-T1 | S | Another local process asks the provider to unwrap the KEK → A3 | DPAPI-NG descriptor bound to the service identity (gMSA SID) `[UNVERIFIED — Windows lab]`; KMS/Vault policy grants unwrap only to the workload identity; TPM2 sealed to the service | TM-F-HOST | A host administrator can always run as the service (TM-R4) |
| TM-TB5-T2 | T | An attacker substitutes the KEK or a wrapped DEK | Wrapped DEKs are authenticated (AEAD); `kek_ref` pinned per DEK version (DM-02) | TM-F-SEAL | — |
| TM-TB5-T3 | R | KEK use leaves no trace | KMS profiles: the provider's audit log (e.g. CloudTrail) records every unwrap; all profiles: DEK unwrap count metric per tenant | §13; metric test in `keys` | Local providers (DPAPI-NG, TPM) give no independent log |
| TM-TB5-T4 | I | Passphrase or KEK material written beside the data | Passphrase keystore unlocks from operator input or the OS secret store, never from the config file or database | TM-F-HOST | — |
| TM-TB5-T5 | D | Provider unavailable or TPM cleared → nothing can be unsealed | Fail closed (no directory operations); documented KEK recovery path `[OPEN → E2.12 PRD]` | P2 boot test (missing provider = clear error, no plaintext fallback) | Availability; lost KEK means re-entering credentials |
| TM-TB5-T6 | E | Code outside the connector unseals a directory credential | Only `credential/sealed` under the connector root unseals directory credentials | P3 | — |
| TM-TB5-T7 | I | **Passphrase keystore** (`ACTIVEDIQ_KEK_PROVIDER=passphrase`; T-0655 replaced the interim plaintext `ACTIVEDIQ_KEK_FILE` profile, which is now refused) | KEK random and sealed under Argon2id of the passphrase (floor m 19 MiB, t 2, p 1; AEAD binds format, KDF, salt, key id); passphrase only from `ACTIVEDIQ_KEK_PASSPHRASE_FILE` (never env, flag or config; owner-only, outside `ACTIVEDIQ_KEK_DIR`); keystore dir owner-only and not group/other-writable; keystore 0600; wrong passphrase = corrupt file = `UnwrapFailed`; errors name a setting, never a value | TM-F-SEAL; `keyprovider_test.go`, `keystore_test.go`, `kekscope_test.go` | Root or the service user reading both files yields the KEK (passphrase custody is only as strong as the host); backups must not cover both |

### 5.6 TB6 — Remote connector ↔ server `fleet`

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB6-T1 | S | X9 enrols a rogue connector with a stolen or guessed token → A11 | Enrollment token single-use, short-lived, stored hashed, rate-limited, issued only by a permission holder after step-up (DM-12.I2, §7.4) | TM-F-FLEET | Token stolen inside its lifetime and used first |
| TM-TB6-T2 | S | X2 impersonates the server to a connector | The connector pins the installation CA from its enrollment bundle and verifies the server certificate | TM-F-FLEET | — |
| TM-TB6-T3 | T | A message body names another tenant | Tenant only from the certificate SAN, never the message (ADR-0002) | P4 | — |
| TM-TB6-T4 | T/E | A compromised server sends hostile operations to an on-site connector | Typed contract only, no query or script verb (ADR-0002 rule 3); connector-side tier-0 guard (TM-D2) | P3, TM-F-T0GUARD | A compromised server can still do what the delegated rights allow (TM-R1); it can omit C16 or a designation it never reported (TM-R14) or forge an override that opens TM-D1 only (TM-R15) |
| TM-TB6-T5 | R | A connector acts with no server-side record | Every `Apply` carries the operation ID and acting principal; connector logs them locally; server audit (§11) | TM-F-AUDIT | — |
| TM-TB6-T6 | I | Secrets pushed over fleet to a remote host | Nothing secret is ever pushed; remote credentials are created on the host (TM-D8); the fleet contract has no secret-bearing message type except `SetPassword`/`ReadSecret` payloads of an operation | TM-F-FLEET (contract lint) | — |
| TM-TB6-T7 | D | Flood in either direction | Per-call (16) and per-tunnel (64) message credit, consumption-driven grants, overrun closes the tunnel (fleet-contract.md, T-0288) | Conformance suite (P3); fleet mux_test flow-control tests | Worst case buffered per tunnel is tunnel window x MaxPayload (64 x 4 MiB); one slow call can hold tunnel credit and slow its siblings |
| TM-TB6-T8 | E | A connector certificate reaches non-fleet APIs | The fleet listener mounts only fleet services; console/API routes are not on it; every RPC except `Enroll` requires a client certificate | TM-F-FLEET, TM-F-PORTS | — |
| TM-TB6-T9 | E | A revoked connector keeps working | Revocation is checked on every stream (re)establishment and kills open streams (DM-12 lifecycle) | TM-F-FLEET | — |
| TM-TB6-T10 | E | **Method confusion.** X9 sends a `CallOpen.method` that is not a component→server method of its bound contract: a server→component method, another contract's method (an agent's, say), `grpc.health.v1`, `grpc.reflection.v1`, channelz, or a case, slash or suffix variant of an allowed name. If the gateway hands it to a general gRPC server, TM-TB6-T8 is bypassed through the tunnel. The mirror case: a compromised server (X6) opens a non-contract service on the component | TM-D24 rule A: the server picks the bound contract from the component kind in the SAN. Each tunnel has its own dispatch table built from that contract's descriptor, split by direction, and matched byte for byte. The registrar is per tunnel and is never the process's `grpc.Server`. Every refusal is one fixed `PERMISSION_DENIED`. `fleet/dial` does the same on the component | TM-F-FLEET (method corpus) | X9 can still call every component→server method of its own contract, for its own tenant and component. That is the contract's surface, and contract review bounds it (P3) |
| TM-TB6-T11 | T/D | **call_id hijack.** X9, or a buggy peer, opens a call with the other side's parity, reuses a live or finished id, sends a frame its role may not send, or sends on `call_id` 0. Goal: deliver a response to the wrong waiting call (operation X records Y's outcome, which corrupts the audit trail, §11) or kill the server's calls. Or a component with a cloned identity opens a second tunnel and receives responses to calls made on the first | TM-D24 rule B: call state is keyed by (tunnel instance, `call_id`) and dies with the tunnel. Each side opens only its own parity, with strictly increasing ids. A per-role, per-state frame table applies. `call_id` 0 carries `FlowCredit` only. A violation closes the tunnel and is audited. A pending call on a dead tunnel fails `UNAVAILABLE` with an unknown outcome, never success, and is never rebound | TM-F-FLEET (frame-sequence corpus) | A compromised component can still lie in its responses (as TM-TB12-T8). It can close its own tunnel, which denies service only to itself |
| TM-TB6-T12 | T/I | **Untrusted `CallClose` text.** X9 puts CR/LF, ANSI escapes, bidi overrides, invalid UTF-8, HTML or megabytes into `status_message`. Goals: forge log lines, inject into the console or a SIEM, mislead an administrator in an audit event, or exhaust memory. The reverse direction: the server leaks internal error text to a component host | TM-D24 rule C: the gateway bounds the text to 1 KiB on a rune boundary, repairs invalid UTF-8, and escapes control, C1 and bidi characters. It is never a format string, never HTML, and never part of an audit summary; it is kept only as a typed `component_reported` field. An out-of-range `status_code` becomes `UNKNOWN`. Server-sent text is a fixed string per code | TM-F-FLEET (hostile-text corpus), TM-F-SECRETOUT | The text can still be false. The console labels it as reported by the component |
| TM-TB6-T13 | S/I | **CA-bundle content.** (a) The stored installation-CA material has the CA private key concatenated into it, so `EnrollResponse.ca_bundle_pem` hands TM-A11 to every enrolling host. That host can then mint identities and impersonate the server. (b) A bundle with extra or malformed blocks is accepted silently: Go's `AppendCertsFromPEM` skips non-`CERTIFICATE` blocks and certificates it cannot parse ([doc](https://pkg.go.dev/crypto/x509#CertPool.AppendCertsFromPEM); source read at go1.27.0). An empty pool left as `nil` means the host root set ([`tls.Config.RootCAs`](https://pkg.go.dev/crypto/tls#Config)). (c) X2 sits in the path of the first `Enroll`, before anything is pinned, and returns its own CA, which the component then pins for good | TM-D24 rule D: the enrolment material carries a `sha256` pin of the installation CA's SubjectPublicKeyInfo. The component checks the `Enroll` server against the pin before it sends the token. The server re-encodes parsed CA certificates and never passes stored bytes through. The component parses the bundle strictly and requires the pinned CA in it. Any violation fails enrolment and persists nothing | TM-F-FLEET (bundle corpus, pin-mismatch MITM) | Enrolment material copied through a channel the attacker controls (pin and token replaced together). Same exposure as TM-TB6-T1 |
| TM-TB6-T14 | E | **Superseded certificate.** X9 steals a connector's key. The operator rotates because they suspect theft, but the old leaf is still signed by the tenant CA and in its validity period (up to the 90-day `DefaultLeafTTL`), so it keeps opening tunnels as that component until a full revoke | The gateway requires the presented serial to equal the component's current `cert_serial` at every RPC and stream establishment (`ComponentStatus.Current`). The open-stream re-check stays serial-agnostic (`Usable`), so a rotation does not drop the stream it was made on. `Rotate` already refuses a superseded certificate | TM-F-FLEET (`TestSupersededCertificateRefusedAtEstablishment`, `TestCurrentRefusesSupersededSerial`, `TestSupersededCertificateIsReportedOncePerWindow`, `TestSupersededReporterAlertsAndAuditsBothSerials`) | A stream opened with the stolen certificate before the rotation lives on until it ends or the component is revoked; rotate-on-suspicion is not a substitute for Revoke. **A thief can also rotate first**: `Rotate` is self-service by whoever holds the current leaf, so X9 with a stolen key can rotate before the operator and the real component's certificate becomes the superseded one. The refusal is `Unauthenticated`, and a genuine, unexpired superseded leaf presented for a usable component raises a fleet alert (`fleet.component.superseded_certificate`) and an audit event (`fleet.component.superseded_certificate`, with `presented_serial` and `current_serial`), once per component per window (T-0300). The alert cannot say whether the component is stale or the thief rotated; the response to either is **Revoke** and re-enrol, not a second rotation |
| TM-TB6-T15 | S/I/E | **Server CA compromise** ([ADR-0008](../decisions/0008-fleet-gateway-server-ca-installation-scope.md)). X9 or an insider obtains the installation server CA key (`fleet_server_ca`, sealed under the installation DEK) and sits on the network path. Goal: present a chain that satisfies every component's pin, capture enrolment tokens and redeem them (yielding a tenant identity), read tunnel plaintext, and send server→component commands to every tenant's agents | The server CA signs ServerAuth leaves only: its certificate carries `ExtKeyUsage = ServerAuth`, `MaxPathLen 0`, `KeyUsageCertSign`, and it is never in the gateway client pool, so it cannot mint a component identity (fitness `fitness-fleet-ca-scope` items 3 and 4). Key custody per ADR-0008 review obligation 2 (installation KEK not beside the database, distinct purpose and AAD, unsealed only inside the signing call and zeroised, every unseal audited). Commands stay separately signed (ADR-0007 for policy; each contract confirms it). Rollover per ADR-0008 item 8; on compromise `agentsetup repin` keeps the component identity and takes a new pin out of band | TM-F-FLEET (two tenants, one pin, one chain), `fitness-fleet-ca-scope` | **The blast radius is installation-wide.** Until components re-pin, an attacker with the key and a network position wins first contact for every tenant; the re-pin is a deliberate, audited cost |
| TM-TB6-T16 | E/R | **Key use without key theft.** A compromised edge node (or a bug) calls `SignServerLeaf` to mint server leaves for names it should not serve, or in a loop, using the server CA through the legitimate code path | `SignServerLeaf` takes no principal and is reachable from no RPC. Names come only from the configured endpoint set (installation config changed by step-up and audit), at most 8, no wildcard, no loopback, link-local or unspecified IP, lowercased and IDNA-normalised. The leaf key is generated inside the method (never a CSR or caller key). Lifetime at most 30 days and at most the CA's `not_after`. Every issuance is audited (`fleet.server_cert.issued`). Issuance is capped per node per hour. Minting prefers a management-role process; if every node mints, the DB grant on `fleet_server_ca` is SELECT-only and the node-count residual is documented | `fitness-fleet-ca-scope` items 1 and 2 | A node that holds the DB grant and the installation DEK can mint within the allow-list and the cap; the audit trail and the per-node cap bound and expose it, they do not prevent it |
| TM-TB6-T17 | T | **Tampering with the endpoint set or the pin material.** X9 edits the configured fleet endpoint list so a leaf is issued for an attacker-chosen name, or replaces the pin in enrolment material or in the console so that components pin a different CA | The endpoint set is installation config changed only by step-up with an audit event, and `SignServerLeaf` re-checks every name against it. Every tenant's enrolment material carries the same `ServerPin`; the pin is derived from the `fleet_server_ca` row, never from request input. A pin mismatch fails enrolment before the token is sent (TM-D24 rule D) | `fitness-fleet-ca-scope` item 4 (two tenants, same pin), TM-F-FLEET (D) | Enrolment material copied through a channel the attacker controls (pin and token replaced together); same exposure as TM-TB6-T1 |
| TM-TB6-T18 | S/E | **Chain and EKU confusion.** (a) The server CA lands in a client-verification pool (or `TenantCAs`), so a ClientAuth leaf signed by it is accepted as a component. (b) A tenant client CA is used as a TLS root when dialling out, so a leaf signed by a tenant CA (or one a thief holds) is accepted as the server. (c) The presented chain carries more than `[leaf, server CA]`, such as a tenant CA, which discloses which tenants exist | The server CA certificate has ServerAuth EKU only, so Go's EKU chaining refuses ClientAuth even if it reached a pool; the pool and `TenantCAs` never contain it. `dial` roots are exactly the certificates matching a pinned SPKI; tenant CAs are used only to check our own issued leaf for ClientAuth. The presented `Certificate[]` is exactly `[leaf, server CA]`, plus the cross-certificate only during a bounded rollover overlap | `fitness-fleet-ca-scope` items 3, 4 and 6 | None known beyond the rollover overlap, where the chain has a third element by design |

### 5.7 TB7 — Connector ↔ Graph and the Entra token endpoint

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB7-T1 | S | X6 steals the Entra certificate key and signs in as the app from anywhere → A2 | Key generated by activeDIQ; sealed under the DEK with associated data (TM-D7); on a remote host generated there, non-exportable where possible (TM-D8); expiry and rotation surfaced (DM-11) | TM-F-SEAL | Theft while unsealed in memory; customer may restrict the app's sign-in locations in Entra `[OPEN → ADM-159 spec]` |
| TM-TB7-T2 | T | X2 intercepts Graph traffic | System trust store; TLS verification bypasses banned | FF-SP2 | — |
| TM-TB7-T3 | E | The app is consented with more than it needs (`Directory.ReadWrite.All`, `RoleManagement.*`) → Entra Tier 0 | Allow list + deny list (§6.6); onboarding reads the service principal's granted app roles and refuses or flags extras | TM-F-RIGHTS (Entra half) | Customer consents extras and overrides (as TM-D1) |
| TM-TB7-T4 | E | X5 uses the app to touch privileged Entra users or role-assignable groups | The app holds **no Entra directory role**; Graph's own protections apply (§6.6); our guard treats privileged-role holders as `tier0` | TM-F-T0GUARD (Entra half) | — |
| TM-TB7-T5 | R | Entra audit shows only the app | Our audit names the technician; operation ID in our record | TM-F-AUDIT | As TM-TB3-T5 |
| TM-TB7-T6 | D | Graph throttling stalls jobs | Honour `Retry-After`, backoff, per-tenant concurrency | P3 conformance (fake Graph) | — |
| TM-TB7-T7 | S | [SaaS] a job of tenant A authenticates with tenant B's certificate | Unseal only inside the tenant's own `WithTenantTx` | P4 | — |
| TM-TB7-T8 | S/E | An Entra admin stamps an AD admin's `objectGUID` as `onPremisesImmutableId` on a cloud-only user, signs in by SSO and inherits that admin's AD-side grants (forged anchor) → A1 | Only `matched` correlations authorise; the gate needs `onPremisesSyncEnabled = true` (read-only in Graph) and the SID to equal `objectSid` (DM-20.I4 a–e; TM-D17) | TM-F-HYBRID | — |
| TM-F-BACKING | A guarded attribute (`guarded v1`, §6.9 rule 5) is written by an Action that does not declare its class's permission, or two classes in one Action; a hand-built, non-constant, differently cased or OID-named guarded `step.Attr`; a `denied` attribute written; a write path outside `internal/connector/write` and `internal/directory/graphwrite`; a `kindTable` row with no class; the table and the `guarded-v1` block differ (§6.9a, TM-D28 B1–B9) | CI, `tools/fitness/backing` + analyser; failing fixtures; lab G17 for the `[UNVERIFIED]` bits | T-0284 follow-on (directory-engineer, devops-engineer) | TB8-T8 (console-backing) |
| TM-TB7-T9 | S/E | Takeover through hard or soft match: a pre-created cloud user is taken over when its target enters sync scope, and keeps the attacker's sign-in methods → A1 | (f): both tenant blocking flags, attested by a Global Administrator and watched in the directory audit; eligibility only goes down (g); `tenant-owner` and RBAC administration never cross a correlation (h) (TM-D17) | TM-F-HYBRID | Takeovers before install or in the install-time population (TM-R11) |
| TM-TB7-T10 | T/E | After an SOA transfer (`isCloudManaged`) the on-premises attributes, the SID included, become admin-writable → a forged match | Gate (b) and (a); the object is once-cloud-managed, so it needs re-confirmation (g) | TM-F-HYBRID | — |
| TM-TB7-T11 | E | A technician resets the AD password of a synced user who holds an Entra role, and password hash sync hands over that role | C16: an AD object correlated to an Entra `tier0` principal is `tier0`, whatever the correlation state; ENH-08 reports synced role holders | TM-F-T0GUARD, TM-F-HYBRID | — |
| TM-TB7-T12 | E | Whoever controls the sync client, the tenant sync features or SOA transfer passes every check | Tier 0 by designation (§6.4, E4); activeDIQ holds no permission for any of them (§6.6 deny list) | TM-F-RIGHTS (deny list) | **Accepted** (TM-R11): outside what the gate can defend |
| TM-TB7-T13 | S/E | A correctly `matched` correlation is used by whoever can sign in as the synced technician in Entra (TAP, method reset, federation) | See TM-TB8-T8 (TM-D19) | TM-F-HYBRID | TM-R12 |
| TM-TB7-T14 | T/E | A technician or CSV row supplies a UPN, mail or display name such as `x' or 1 eq 1 or userPrincipalName eq 'y`; a hand-built `$filter` or key segment widens a single-object lookup, and a block, delete or reset lands on other accounts | Safe primitive P8 (`safe-primitives-odata.md`): typed `$filter`/key renderer, percent triplets and slashes in keys refused; C1, under which identity lookups must return exactly one object and the write then uses its `id` (domain-model X3) | `odata` corpus (OD/OK vectors) + FF-SP3 `odata-*` rules | Graph decoding behaviour `[UNVERIFIED — lab OD-L1 to OD-L6]`; fail-closed until verified |

### 5.8 TB8 — Server ↔ customer IdP

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB8-T1 | S | X1 forges a SAML assertion through signature wrapping or a stale XML-DSig library (CVE-2022-47966, ME-SEC §4.1, §4.3) | OIDC preferred; SAML in one package with a vetted, maintained library (licence register first), algorithm pinned, signed assertion required, wrapping fuzz corpus; Go `encoding/xml` has no external entities (the XXE lesson of CVE-2022-28219, ME-SEC §4.1) | TM-F-SSO | Library zero-day; SBOM + scanning shorten the window |
| TM-TB8-T2 | S | Replay of a captured assertion or ID token | `InResponseTo`/`state`, `nonce`, PKCE; one-time assertion-ID cache; audience, issuer, expiry and clock-skew checks | TM-F-SSO | — |
| TM-TB8-T3 | T | X5 or X6 swaps IdP metadata or signing certificate → A13 | Changes need step-up, are audited, alert all `tenant-owner` accounts | TM-F-SESSION (step-up list), TM-F-AUDIT | — |
| TM-TB8-T4 | R | SSO sign-ins not attributable | Audit records issuer, subject, session and factors claimed | TM-F-AUDIT | — |
| TM-TB8-T5 | I | Raw assertions or tokens in logs | Never logged; only issuer + subject | TM-F-SECRETOUT | — |
| TM-TB8-T6 | D | IdP outage locks every admin out | Break-glass local accounts with MFA and alert on use (ADM-142) | TM-F-SESSION | — |
| TM-TB8-T7 | E | IdP group claims grant roles; a compromised IdP (X12) signs anyone in | Claim-to-role mappings are explicit tenant configuration, exact-string on one named claim (Entra: group object ID), changed only with step-up, audited and alerted (console-sso.md §7.1 MAP-1, MAP-4). No claim maps to `tenant-owner` or a role with a `control_plane` permission (MAP-2), and a role that gains one loses its mappings and the sessions holding it by claim (MAP-2a, §7.2a). Claim-derived roles live on the session only (MAP-3); `tier0` objects are outside every write scope (DM-35.I5) | TM-F-AUTHZ; TM-F-SSO X-05, X-16 | A compromised IdP gets console access within RBAC — still not Tier 0 (TM-O1) |
| TM-TB8-T8 | S/E | An Entra role that controls the **authentication plane** signs in as a synced technician bound by `oid` or `onprem_sid` and inherits the AD-side group grants of a legitimately `matched` correlation (DM-20.I6): a Privileged Authentication Administrator or Authentication Administrator issues a TAP or resets methods; an Authentication Policy Administrator lets TAPs be used; a Hybrid Identity Administrator federates the domain. Also the history case: an object taken over while the takeover flags were off keeps the attacker's methods | The Entra sign-in alone never carries AD-side authority: correlation-derived AD grants need an activeDIQ-held authority factor enrolled with an AD-plane proof (TM-D19, §6.9); console-backing objects are escalation objects | TM-F-HYBRID (TM-D19 cases) | Someone who controls both planes at enrolment (TM-R12) |

### 5.9 TB9 — Server → outbound integrations (SMTP, SMS, SIEM, ITSM, HR/DB, [M3] webhooks)

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB9-T1 | I/E | X5 points an integration URL at loopback, link-local, a cloud metadata endpoint or an internal service (SSRF) | One egress client for every integration: resolve, then refuse loopback, link-local, metadata and private ranges unless the installation operator allow-lists them; connect to the resolved IP (no DNS rebinding); no redirect to a disallowed host (SB checklist F) | TM-F-EGRESS | Allow-listed internal ranges remain reachable by design |
| TM-TB9-T2 | I | Our identity authenticates to an attacker-chosen HTTP endpoint (NTLM via HTTP) | No HTTP client does integrated Windows authentication (TM-D10) | TM-F-NTLM | — |
| TM-TB9-T3 | S | X12 spoofs an HR feed or ITSM callback | **There is no inbound ITSM route** (M2d-F4 FR-40: no unauthenticated or token-authenticated endpoint that ServiceNow calls; the route allow-list of `fitness-api` A3/A4 is unchanged); the ticket is read by us, by polling, over verified TLS (T11 to T16), and creates only an operation held for approval, which becomes a Request when a definition matches; otherwise it waits for kernel single approval under `itsm_origin` (K8) (DM-85.I1); HR/DB pulled by us over verified TLS (HR files by authenticated upload only, T17) | TM-F-EGRESS, `make fitness-operation` O1/O2 (landed) | — |
| TM-TB9-T4 | T | X12 (HR) drives mass leaver actions | Lifecycle policies run through Plan, approvals and per-run change-volume limits `[CLOSED by T18, M2d-F2/F3: e2-9 FR-22]` | O8 pipeline behaviour (`max_objects` hold), T-0393 | A believable HR change still flows if within limits |
| TM-TB9-T5 | I | Integration credentials returned or logged | Sealed, write-only, never returned (DM-82.I1, DM-63, DM-85) | TM-F-SECRETOUT, TM-F-SEAL | — |
| TM-TB9-T6 | I | A new password travels in a notification | Default: no password in any notification; any "deliver initial password" feature needs its own security review `[OPEN → E2.5 helpdesk spec]` | TM-F-SECRETOUT | OTP codes are sent by design (they are the factor) |
| TM-TB9-T7 | R | Deliveries cannot be proven | Delivery outcome recorded and audited (BP §14 flow 4) | TM-F-AUDIT | — |
| TM-TB9-T8 | D | A slow peer ties up workers | Timeouts, bounded retries with backoff, per-destination concurrency | TM-F-EGRESS | — |
| TM-TB9-T9 | T | [M3] webhook receivers spoofed or payloads altered | Standard Webhooks signatures, rotatable secrets, payloads without secrets (SB checklist F) | TM-F-EGRESS | — |
| TM-TB9-T10 | S | SIM swap or mailbox takeover intercepts an OTP | TOTP preferred over SMS/email; factor recorded in the audit event (DM-38.I4) | TM-F-AUDIT | Residual for SMS/email factors |
| TM-TB9-T11 | S | X12 forges ticket identity: edits `opened_by` or `requested_for` on a ServiceNow ticket to name a victim or an approver, or to steer who approves (M2d-F4, e2-10 §9) | A claim only **excludes**: `Chain.Claimed` is read by `CheckDecider` and the trace alone, never by `Authorize`, the gate, definition matching or assignee resolution; an unmappable or ambiguous claim raises `requester_unverified` (alert, no exclusion), except that when the unmappable claimed user is the Action's target the ticket is refused `not_eligible` (e2-10 AC-12); the Requester is the mapping's publisher, the people named by the ticket are shown as "claimed by ServiceNow, not verified" | AC-11, AC-12, `claimed_decider_refused`, `claimed_bound_later_refused`, `itsm_self_target_refused_kernel_path`, `gate_cannot_read_claimed`, `itsm_claim_unmapped`, `itsm_claim_ambiguous` | A believable forged ticket for a mapped action still reaches an approver who sees the exact plan (TM-X12); a claim that cannot be mapped excludes nobody (alert only) |
| TM-TB9-T12 | T/E | X12 injects through ticket variables: a hostile value reaches a DN, LDAP filter, SQL fragment, `sysparm_query`, log line or audit event, or names a group or OU of the attacker's choice (M2d-F4) | Variables are typed and frozen at intake; groups and OUs are fixed or choice-mapped by an admin, never typed by a ticket; Tier-0 refused at publish; identity resolution is an exact-match, parameterised inventory read returning (GUID, class, tier-0 flag, in-scope); `sysparm_query` only through the closed-field encoded-query builder (sys_ids, integers, timestamps; `^` and metacharacters refused); DNs and filters only through `internal/directory/dn` and `ldapfilter` | AC-14, AC-15, `itsm_slot_fixed_wins`, `itsm_publish_tier0_refused`, `itsm_choice_map_unmapped`, `itsm_hostile_variables`, `itsm_encoded_query_fuzz`, FF-SP rule | — |
| TM-TB9-T13 | I/E | X5 points the ServiceNow instance URL at an attacker host, a redirect target, an internal range, or changes the URL to receive the sealed client secret (SSRF, redirect, secret exfiltration; M2d-F4, N5) | URL must be `https`, host only; the egress allow-list for a connection is exactly the host of its saved URL (`PinnedHost`: a request whose host differs after IDNA normalisation is refused `ErrDestinationDenied` before resolution); `NoRedirects` (every 3xx is `ErrRedirectDenied`, never followed); the secret is sealed bound to (tenant, row, host, OAuth client ID) so it opens only for the host and client it was entered for; a URL or client ID change clears the secret and revokes the connection's grants; `AllowHTTP` exists only in the lab-profile constructor | AC-01, AC-02, `itsm_url_refusals`, `itsm_redirect_refused`, `itsm_only_saved_host`, `itsm_secret_aad_host_bound`, `itsm_url_change_clears_secret`, `itsm_no_allowhttp_in_release`; TM-F-EGRESS cases `pinned_host_refuses_other`, `redirect_refused` | An installation operator who allow-lists an internal range |
| TM-TB9-T14 | T | The ticket (or the target) changes between approval and run, so the approver approved something else (M2d-F4) | Inputs are frozen at intake and bound into the plan hash; a change to a mapped field withdraws the Request (`source_changed`, K5, system principal); an unmapped field change is ignored; `source_changed` is refused once the operation is `queued` and for a foreign connection or a non-`itsm` operation | AC-26, AC-28, `itsm_drift_withdraws`, `itsm_unmapped_field_change_ignored`, `itsm_inputs_frozen`, `source_changed_reason`, `source_changed_foreign_op_refused` | — |
| TM-TB9-T15 | I | Write-back to ServiceNow leaks data: a work note carries ticket text, names, emails, variable values, a secret or a password (M2d-F4) | Notes come only from the typed renderer over a closed set with fixed text and placeholders; no ticket text reaches a note, log line or audit event; secrets never enter a note (canary test); write-back writes `work_notes` and `state` only | AC-25, `itsm_note_fixed_text`, `itsm_template_placeholders`, `itsm_secret_canary_everywhere`, TM-F-SECRETOUT | — |
| TM-TB9-T16 | D | X12 floods the poll or replays a cursor: many tickets, duplicate rows, a restart, or two servers polling one connection (M2d-F4) | Unique intake key (tenant, connection, ticket sys_id) with `intake_seq`; first sight inserts, every re-read, restart or second instance is a no-op; keyset cursor with lookback; per-run and per-connection caps, 50 open Requests per connection (FR-32), `Retry-After` and jittered backoff; a lease so two servers never poll one connection; `external_ref` idempotency is non-expiring and write-once | AC-18, AC-19, `itsm_poll_ties_larger_than_page`, `itsm_poll_idempotent_restart`, `external_ref_idempotent_after_24h`, `external_ref_reingest_new_seq`, `external_ref_write_once`, `request_flood_capped` | — |
| TM-TB9-T17 | S/T | X12 (HR) feeds a hostile or stale batch: a replayed, out-of-order, truncated or shrunken CSV, an unmapped status, or a feed that names its own targets (M2d-F2/F3, e2-9 FR-05, FR-06, FR-07, FR-23; extends T3) | Feed in by authenticated upload only (database sources, later, pulled over verified TLS with sealed credentials); an explicit status column mapped by the admin (an unmapped value is a row error, never a leaver); monotonic `as_of` and content hash (`out_of_order`, `duplicate_batch`, `incomplete`, `as_of_future`); a Batch whose row count falls by more than `shrink_percent` is held for confirmation and never produces leavers by itself; a feed supplies only key, status, dates and mapped values; OU, groups and creation profile come from the policy; no DN, filter or group name accepted from a feed; CSV values neutralised on every export | e2-9 §9 list: AC-14 to AC-17, AC-21, AC-51, AC-52, AC-54, AC-55, AC-57; tests per plan M2d-F23: `feed_shrink_hold`, `feed_replay_out_of_order`, `upload_hash_mismatch`, `leaver_signal_explicit`, `invalid_row_threshold`, `csv_formula_neutralised` (S1, AC-04 to AC-06, AC-45), `feed_cannot_name_targets` (S3a, AC-32) | A believable HR change inside the limits flows |
| TM-TB9-T18 | T | Closes T4: X12 (HR) drives mass leaver actions (M2d-F2/F3, e2-9 FR-22) | Mandatory per-run limit (`MaxObjects` counted in people, not steps; a larger run is the kernel hold `blast_radius`, no gate can `Allow` it, release needs `operation.approve` over every item from someone outside the chain); per-policy daily limit and a hard tenant daily ceiling (no approval makes the tenant's day exceed it, refused `daily_ceiling`); raising either needs step-up and `tenant-owner` and is audited; scope plus GUID binding (a feed reaches only accounts bound to the policy); one active run per policy; module-set origin; a Tier-0 person (direct or nested) and `adminCount=1` accounts have every step `blocked tier0` and the whole coupled group blocks | e2-9 §9 list: AC-14 to AC-17, AC-21, AC-51, AC-52, AC-54, AC-55, AC-57; tests per plan M2d-F23: `volume_limit_mandatory_ceiling` (S2 and S3b, AC-14), `mass_leaver_held`, `kernel_hold_not_skipped_by_gate` (S3a, AC-15), `reports_count_toward_limit` (S3c, AC-16), `daily_budget_defer` (S3b, AC-17), `uploader_and_owner_cannot_approve`, `trigger_and_acceptor_excluded` (S3a, AC-21, AC-57), `protected_not_acted_on`, `key_drift`, `employeeid_alone_never_binds` (S2, AC-51), `budget_race`, `tenant_daily_ceiling`, `budget_returned` (S3b, AC-52), `drift_clears_approval`, `replan_same_hash_keeps` (S3a, AC-54), `one_active_run`, `origin_module_set` (S3a, AC-55), `tier0_leaver_blocked` (S3a, AC-22) (the proofs the spec names; O8 pipeline behaviour (`max_objects` hold) stays the kernel proof) | Residual unchanged from T4: a believable HR change inside the limits flows |
| TM-TB9-T19 | E/R | The uploader, an editor, the policy author, the acceptor of a held Batch, the person who pressed Run now, or the person who bound a key approves the leavers they caused (M2d-F2/F3, lifecycle block L9) | The run's Requester is the policy owner; `Chain.Excluded` carries each of the others and `CheckDecider` refuses each, and anyone sock-puppet-tied to them; `Excluded` is persisted write-once and never read by `Authorize`, the gate or `modules/workflow` | AC-21, AC-55, AC-57, `excluded_decider_refused`, `excluded_tied_decider_refused`, `authorize_ignores_excluded`, `gate_cannot_read_excluded`, `excluded_persisted_write_once`, O18 | — |
| TM-TB9-T20 | E | A lifecycle policy keeps acting on the authority of a departed, disabled or demoted owner, or a revoked grant (M2d-F2/F3, e2-9, lifecycle block L10) | Run chain = owner (`Human`) with the policy in `Via`: effective authority is owner ∩ policy grant; `policyAuthority(owner, version)` at activation, at every firing, in the firing transaction and in a sweep at least every five minutes; on failure the policy is `orphaned`, its grant revoked, held runs expired `policy_inactive`, firings recorded as skipped, no grace period; take-over only by a `lifecycle.policy.define` holder with step-up | `lifecycle_run_chain_authorizes` and its negatives (S3a), `owner_disabled_orphans_policy` and `owner_lost_perm_orphans_policy` (S2), `orphan_expires_held_runs_policy_inactive` and `orphan_keeps_pending` (S3a), `policy_inactive` expiry cases (O21) | A leaver policy that stops leaves terminated people enabled, bounded and visible (daily critical alert, manual bridge); an owner disabled less than five minutes before an approval |

*TM-TB9-T11 to T16 were added 2026-12-09 by M2d-F4 S0a and T17 to T20 by the lifecycle slice M2d-F2/F3 S0 (e2-9 §9). Both plans proposed new TM-TB9 numbers after T10; they are numbered in order F4 then F23, so F4 holds T11 to T16 and the lifecycle rows T17 to T20. T3 keeps its number and is corrected in place (no inbound ITSM route); T4 keeps its number and is closed by T18.*

### 5.10 TB10 — Update channel (online courier, offline bundle)

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB10-T1 | S/T | X8 serves a malicious update from a compromised mirror or CDN → every customer | TUF-style signed metadata verified **before** unpacking; Authenticode and container signatures; one verifier for both couriers (§10) | TM-F-UPDATE, P5 | — |
| TM-TB10-T2 | T | Rollback to a vulnerable signed version | Monotonic version persisted per install | TM-F-UPDATE | — |
| TM-TB10-T3 | T | Freeze: stale metadata hides a security release | Timestamp role with short expiry | TM-F-UPDATE | — |
| TM-TB10-T4 | E | X8 steals a signing key | Offline root with threshold signatures; targets key in HSM/KMS (T-0140/T-0141); key rotation through root | TM-F-UPDATE (key-rotation case) | A build-system compromise signs legitimately (SolarWinds, [AA20-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a)); provenance and reproducible builds reduce it (TM-R6) |
| TM-TB10-T5 | E | A compromised server pushes its own code to agents | Agents accept only artefacts signed by the release root, never server-signed code (TM-D12) | TM-F-UPDATE | — |
| TM-TB10-T6 | D | A bad update breaks the fleet or DCs | Rings, windows, pinning; health check and automatic rollback; DC components never auto-update without explicit approval by default | P2 upgrade tests; ENH-07 spec | — |
| TM-TB10-T7 | R | Nobody knows who applied what | Platform audit events for stage, apply, rollback | TM-F-AUDIT | — |
| TM-TB10-T8 | I | Update checks leak installation data | No mandatory egress (P6); the courier sends only what the ENH-07 spec lists `[OPEN → ENH-07 spec]` | P6 | — |
| TM-TB10-T9 | E | The OCI apply path gets Docker-socket access | Forbidden (BP §14 flow 6) `[OPEN → ENH-07 spec]` | ENH-07 spec test | — |

### 5.11 TB11 — Internet ↔ edge, and server → edge tunnel [M4]

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB11-T1 | S | X1 enumerates accounts by response or timing | Same body, status and timing class whether or not the account exists (SB checklist A) | TM-F-ABUSE | — |
| TM-TB11-T2 | S | X1 brute-forces OTPs (the CVE-2022-36413 class, ME-SEC §4.1) | Per-account attempt limits enforced **server-side**; OTP single-use and short-lived | TM-F-ABUSE | — |
| TM-TB11-T3 | E | X10 pivots from edge to admin APIs | The tunnel lands on a separate router instance that mounts only the SSPR route group; admin and API routes are not mounted there (structural, not path filtering) (TM-D11) | TM-F-EDGE | — |
| TM-TB11-T4 | I | X10 reads SSPR plaintext (new passwords, OTPs) while edge is compromised | MFA; short OTP lifetime; immutable signed edge image | TM-F-EDGE | **Accepted** (TM-R5): an L7 edge sees SSPR plaintext |
| TM-TB11-T5 | T | X10 alters requests or lies about client IPs | Schema validation at edge and server; per-account limits authoritative on the server; edge-reported IP advisory only | TM-F-EDGE, TM-F-ABUSE | — |
| TM-TB11-T6 | D | Lockout campaign or flood through the portal | Server counter below the domain lockout threshold; CAPTCHA fallback; edge rate limits (advisory) | TM-F-ABUSE | Volumetric DDoS needs the customer's front door |
| TM-TB11-T7 | S | A fake edge or a fake server on the tunnel | mTLS both ways, both pinned to the installation CA; the server dials out | TM-F-EDGE | — |
| TM-TB11-T8 | R | SSPR actions unattributable | Audit with factors, user, advisory source IP | TM-F-AUDIT | — |
| TM-TB11-T9 | E | Pre-auth bug in edge request parsing | Edge holds nothing worth stealing (no directory credential, tenant key or database); memory-safe Go; fuzzed decoders | TM-F-EDGE, FF-SP5 | — |

### 5.12 TB12 — DC agent and file-server agent ↔ `fleet` [M3]; password filter ↔ agent [M4]

Rows T1–T9 cover the `addc` module on DCs and the password filter. Rows T10–T15 cover the
`fileserver` module on file servers (BP §5.5, §13). Row T16 covers the shared `Tunnel` (TM-D24). A compromised server can send commands to
both kinds of agent, so both command sets are closed (TM-D13).

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB12-T1 | S | X9 enrols a rogue agent or clones an agent identity | As TB6: single-use token, certificate per DC, tenant + component in SAN | TM-F-FLEET | — |
| TM-TB12-T2 | S | A rogue server commands an agent | The agent pins the installation CA and accepts commands only from its server (SB checklist D) | TM-F-FLEET | — |
| TM-TB12-T3 | E | A compromised server runs code on a DC through the agent → forest | Closed command set with no code execution, no file write outside the data directory, no service/registry configuration, no update outside the release-signed channel (TM-D13) | TM-F-AGENTCMD, TM-F-UPDATE | — |
| TM-TB12-T4 | T | A compromised server signs a malicious policy (the policy key lives in the management plane, BP §12) | Policy is **data within schema bounds** (TM-D14) | TM-F-AGENTCMD | **Accepted** (TM-R7): weaker or stricter password checks; event collection stopped |
| TM-TB12-T5 | S | Another process on the DC connects to the filter's pipe | Pipe ACL'd to the agent's service SID; each end checks the peer (BP §13) | T-0145 spike test | — |
| TM-TB12-T6 | D | The filter crashes or blocks LSASS → DC reboot | No network I/O in LSASS; bounded memory; no blocking calls; fail mode decided explicitly (CEO, §12) | T-0145 fault injection | Until the CEO decides the fail mode, M4 build cannot start |
| TM-TB12-T7 | I | Candidate passwords cross the pipe or persist | If the IPC carries them: zeroed at both ends, never logged, never leave the DC unless a later password-sync feature is reviewed `[OPEN → T-0145 + T-0142]` | T-0145 | — |
| TM-TB12-T8 | R | A compromised agent forges DC events | Per-DC agent identity; event records keep the agent identity; cross-check with DC replication metadata (BP §9) | T-0142 | A compromised DC can lie; it is already Tier 0 |
| TM-TB12-T9 | D | The agent starves the DC | CPU, memory and queue bounds; subscription throttles. The CPU cap is lifted only for connection set-up, hard-limited to 5 s per window by a timer (a stalled or tarpitted handshake cannot hold it off) with a 15 s set-up deadline of our own; a restore failure fails closed (retry, report as event 105, exit after 30 s so the SCM restart re-applies the cap). Tests: `TestCapMaxLiftRestoresWhileWindowStillOpen`, `TestCapPersistentRestoreFailureExits`, `TestSetupTimeoutEndsAStalledStreamOpen`, Windows `TestWindowsBurstMaxLiftRestoresRealJobWhileWindowOpen` (T-1249) | T-0142 | — |
| TM-TB12-T10 | E | A compromised server makes file-server agents write hostile ACLs, write files or run code | Closed `fileserver` command set (TM-D13): read an ACL, apply an ACL built only by the typed security-descriptor primitive (T-0149), create a folder (ADM-023), collect file-access events. No exec, no file content write, no delete, no service or registry change | TM-F-AGENTCMD | Within the configured roots, a compromised server can still set any ACL the primitive can express (TM-R1 analogue) |
| TM-TB12-T11 | E | The server widens the agent's reach to `C:\`, another share or a system path | The **root allow-list is local**: set on the file server at install by its administrator, in a config file ACL'd to administrators. The server can narrow it and never widen it. Policy cannot name roots | TM-F-AGENTCMD | Host administrator sets a broad root (TM-R4) |
| TM-TB12-T12 | T/E | Path escape from a root: `..`, junctions, symbolic links, 8.3 short names, `\\?\` device paths, alternate data streams | Paths are canonicalised before the root check; reparse points are not followed (opened as the link, not the target); device, UNC and stream syntax refused | TM-F-AGENTCMD (escape corpus) | — |
| TM-TB12-T13 | E | The file-server agent becomes Tier 0, or holds host-wide rights | The `fileserver` module refuses to start on a DC. `SYSVOL`, `NETLOGON` and any DC share can never be a root: writing them plants scripts or policy that every DC and client runs. The agent runs as a virtual service account or gMSA with Modify + WRITE_DAC on its roots only, never LocalSystem and never holding SeBackupPrivilege, SeRestorePrivilege or SeTakeOwnershipPrivilege (each bypasses every ACL on the host). Its tier is the file server's tier (Tier 1). Final identity in the M3 `fileserver` spec | TM-F-AGENTCMD, TM-F-HOST | — |
| TM-TB12-T14 | R | ACL changes cannot be attributed or undone | Each command carries the operation ID and acting principal; the agent records the before and after security descriptors, so the change is audited and undoable (ENH-04) | TM-F-AUDIT | — |
| TM-TB12-T15 | I | File-access events and ACL reads expose who can read what | Stored as inventory under RBAC trimming (TM-TB1-T8); per-agent identity in every record | TM-F-AUTHZ | — |
| TM-TB12-T16 | S/E/T | Agents ride the same `Tunnel`, so TM-TB6-T10 to T13 apply to them. In addition, a DC agent opens `activediq.connector.v1` methods or another module's methods, or a connector opens agent methods, by naming them in `CallOpen.method` | TM-D24 applies unchanged. The bound contract comes from the component kind in the SAN (`addc`, `fileserver`, connector), never from the method string, so one kind's certificate can reach no other kind's contract. The agent pins the CA under rule D, which is TM-TB12-T2's control at first contact | TM-F-FLEET (cross-kind method cases) | As TM-TB6-T10 to T13 |

### 5.13 TB13 — Credential provider (LogonUI) ↔ SSPR API [M4]

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB13-T1 | E | Kiosk breakout from an embedded browser on the logon screen to SYSTEM (CVE-2020-11552, CVE-2026-74849; ME-SEC §4.1, §4.3 "logon-screen client") | No web content at all; native fields only; no file dialogs, help links or printing (FEAS §2.6) | TM-F-CREDPROV | — |
| TM-TB13-T2 | S | X2 impersonates the SSPR server to the logon screen | Pinned TLS (BP §13) | TM-F-CREDPROV | — |
| TM-TB13-T3 | D | Our service is down and users cannot log on | The provider never blocks normal logon; works offline with a clear message; no network call on the UI thread (SB checklist D) | TM-F-CREDPROV | — |
| TM-TB13-T4 | T | A malformed response crashes LogonUI | Tier N (Rust) parser, fuzzed; bounded messages | FF-SP5 | — |
| TM-TB13-T5 | I | Account enumeration from the logon screen | The same SSPR rules as TB11 | TM-F-ABUSE | — |
| TM-TB13-T6 | R | Resets from endpoints unattributable | Audit with device identity and factors | TM-F-AUDIT | — |

### 5.14 TB14 — Sidecars ↔ launcher [M3 / FD-04]

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB14-T1 | T/E | PowerShell injection through data (the CVE-2022-28810 custom-script class, ME-SEC §4.1) | Typed `psx` operations: `AddCommand`/`AddParameter` only, constant argv, data as JSON on stdin; no custom-script feature (SP §6.1) | FF-SP8, FF-SP9 | — |
| TM-TB14-T2 | E | Code loaded into the sidecar through the environment | Never-inherit list (`DOTNET_STARTUP_HOOKS`, profiler variables, `PSModulePath`, `LD_PRELOAD`, …) (SP §6.3) | FF-SP4 (PROC-15) | — |
| TM-TB14-T3 | S | The sidecar binary is replaced on disk | Absolute path fixed at install, under an ACL'd install directory; Authenticode-signed | TM-F-HOST | Host administrator (TM-R4) |
| TM-TB14-T4 | I | Secrets in argv or environment | stdin only; `SecureString` as a type boundary (SP §5.6) | FF-SP4 (PROC-13), FF-SP9 (PSX-18) | — |
| TM-TB14-T5 | D | A hung sidecar | Timeout and output cap per operation | FF-SP8 | — |
| TM-TB14-T6 | E | A sidecar opens a listener | Sidecars never listen (BP §5.5) | TM-F-PORTS | — |

### 5.15 TB15 — Data leaving: exports, scheduled delivery, audit export, backups, SIEM

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB15-T1 | T | X3 plants a formula (`=`, `+`, `-`, `@`, tab, CR, LF, full-width variants) in an attribute; an admin opens the CSV/XLSX | Export encoders neutralise formula-leading cells (T-0150) | T-0150 encoder corpus | — |
| TM-TB15-T2 | I | A scheduled report delivers data beyond what its owner may see | Compiled with the **owner's** scope at run time; a disabled owner stops the schedule | TM-F-AUTHZ | Recipients outside activeDIQ see what the owner could see |
| TM-TB15-T3 | I | Exports contain secret attributes | `SecretAttrs` never stored, so never exportable (SP LF-38) | FF-SP4 | — |
| TM-TB15-T4 | I | X6 steals a database backup (ADM-158) | Secrets are ciphertext only; backup files ACL'd to the service; backup encryption `[OPEN → E2.12 PRD]` | TM-F-HOST | The PII in inventory is readable (TM-R8) |
| TM-TB15-T5 | T | An audit export is edited before an auditor sees it | Export carries the chain and signed checkpoints; offline verifier (§11) | TM-F-AUDIT | — |
| TM-TB15-T6 | R | Bulk data leaves with no record | Every export, download and delivery audited with actor and row count | TM-F-AUDIT | — |
| TM-TB15-T7 | I | The SIEM stream travels in clear | TLS syslog (verified, port 6514) by default; UDP is not offered; plaintext TCP only with an explicit, audited operator opt-in shown in the API/UI with a warning | TM-F-EGRESS | Customer opts in |
| TM-TB15-T8 | D | Huge exports exhaust the server | Streaming encoders, row caps, asynchronous jobs | T-0150 | — |
| TM-TB15-T9 | I/E | **A standing exfiltration channel.** X4 with a hijacked session creates or edits a report schedule that mails owner-scope directory data (privileged membership, stale passwords, service accounts) to an outside address; it keeps firing after the session is revoked | DECISION TM-D30 ([reports-schedules-security-review.md](reports-schedules-security-review.md) §2): a schedule write whose after-state has an external recipient needs a fresh MFA, enforced by the operation kernel for every origin (token writes are held for a step-up approval); `reports.deliver.external` at write time and at every fire; the confirmed addresses are in the Action audit event; an address that became external later is not delivered until re-confirmed (SX-6) | T-0980 kernel tests; T-0965 `Test_schedule_external_needs_step_up` | TM-R26 |
| TM-R27 | **Budget fill-up and diamond over-count, accepted (T-1142, TM-D32).** An attacker with group-create and `member`-write can fill the 500,000-row connection budget with many small groups and push an ordinary *legitimate* big group out of the closure, so its counts read Unknown; a diamond-shaped nesting is counted once per path, so a big group can read Unknown while its exact count would have fitted. Privileged groups cannot be displaced and a group out of budget shows Unknown, never a wrong number | Any bound that holds against hostile input has to refuse something; showing Unknown plus a health event is the safe refusal. A per-tenant raised ceiling is a later setting | security-architect | A customer reports a legitimate group Unknown (raise the per-tenant ceiling), or a new derived table is added |
| TM-TB15-T10 | E | Widening the allowed recipient domains (or re-pointing the SMTP relay) turns external addresses internal and bypasses `reports.deliver.external` and TM-D30; a lax address parser classifies `"a@ok.example"@evil.example` as internal | `notify.settings.update` carries step-up (§7.4); exact domain match after IDNA, no implicit subdomains; one strict addr-spec parser whose canonical string is both classified and used as `RCPT TO` (TM-D30 SX-7); an account recipient's mail address is classified too (SX-5) | T-0950 parser corpus and catalogue row | — |
| TM-TB15-T11 | E | **Confused deputy through a schedule.** A non-owner (e.g. a `reports.schedule.manage_all` holder with a narrow scope) edits another owner's schedule, adding recipients or changing the report, and receives what the owner's wider scope sees at the next fire | Schedule update and delete are owner-only; `manage_all` sees, pauses and reassigns only (spec §8.5); a reassigned schedule stays paused until the new owner resumes it with the external recipients confirmed and step-up (TM-D30, R1/R2/R5) | T-0979 contract test; T-0965 build tests | — |

### 5.16 TB16 — Host and installer

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB16-T1 | E | The server is installed on a DC → management plane on Tier 0 | Installer refuses a DC (ADR-0002 rule 9); **second control (T-0851):** the server process refuses at start (`platform/dchost`, product type = DC, fails closed), covering `msiexec /a`, copied binaries, repair/patch (`Installed OR`) and promotion after install | TM-F-HOST, `dchost` fitness test | Dc1 lab run pending |
| TM-TB16-T2 | E | The service runs as LocalSystem or root | gMSA on Windows; non-root container on Linux | TM-F-HOST | — |
| TM-TB16-T3 | I | Other local users read config, keytab or keystore → A2, A3 | File ACLs: service identity and administrators only; keytab mounted read-only, mode 0400 | TM-F-HOST | — |
| TM-TB16-T4 | T | DLL planting or binary replacement in the install directory | Install directory ACL; Authenticode; absolute paths, never `PATH` (SP §6.3) | TM-F-HOST | — |
| TM-TB16-T5 | E | A host administrator acts as the service | Stated: **host administrators are at the tier of the service** (TM-R4); docs require the host to be managed as a Tier-1 server | — (documentation) | Accepted |
| TM-TB16-T6 | I | Secrets in crash dumps, core files or the pagefile | No `pprof`; `GOTRACEBACK` never `crash`; `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`; no WER LocalDumps (SP §5.6, §9 below) | FF-SP2, TM-F-HOST | Pagefile and hibernation file (TM-R9) |
| TM-TB16-T7 | S | Someone races the operator to first-run setup | One-time setup secret written only where the installing administrator can read it; expires; consumed on first use | TM-F-HOST | — |
| TM-TB16-T8 | R | Install and uninstall leave no trace | Installer logs to the OS event log; first start writes a platform audit event | TM-F-AUDIT | — |
| TM-TB16-T9 | I | Uninstall leaves delegated rights in AD | Hardening module emits a "remove delegation" plan `[OPEN → ENH-08 spec]` | ENH-08 spec test | Customer does not apply it |
| TM-TB16-T10 | E | An unexpected listener is exposed (debug port, sidecar, metrics without auth) | The listening sockets of a booted install equal the declared list (§8) | TM-F-PORTS | — |

### 5.17 TB17 — SaaS cell (designed, not shipped)

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB17-T1 | I | X11 reads another tenant's data | RLS from migration 1 (T1–T5); tenant from principal only | T1–T5, P4 | — |
| TM-TB17-T2 | S | Tenant A's connector certificate used against B | Tenant from certificate SAN | P4 | — |
| TM-TB17-T3 | I | X7 (operations staff) reads tenant data or unseals certificates | No standing unseal; break-glass access is approved, time-bound and audited; KMS policy grants decrypt only to the cell workload identity (§13) | SaaS launch revision `[OPEN → E5.6]` | Insider with cell code execution (TM-R10) |
| TM-TB17-T4 | E | A compromised cell orders `tier0` writes through an on-site connector | Connector-side tier-0 guard (TM-D2) | TM-F-T0GUARD | — |
| TM-TB17-T5 | E | A compromised cell uses every tenant's Entra certificate | One certificate per tenant; KMS encryption context per tenant; KMS audit log; permission limits (§6.6); a regulated tenant binds Entra on-site (ADR-0002 amendment path) | §13 | **Accepted for design** (TM-R10) |
| TM-TB17-T6 | R | Unwraps are not independently recorded | KMS audit log (e.g. CloudTrail) is an independent record of every unwrap | §13 | — |
| TM-TB17-T7 | D | A noisy neighbour starves other tenants | Per-tenant quotas `[OPEN → E5.6]` | — | — |
| TM-TB17-T8 | I | Logs, metrics or caches mix tenants | Tenant ID on every log line and metric; caches keyed by tenant (ADR-0002) | P4 (extended to logs, metrics and caches: `tools/fitness/profiles/p4.go`, T-0135) | — |
| TM-TB17-T9 | I | X11 times its own fuzzy search to learn about another tenant in the same database (universal search, ADR-0011 rule 16) | **Closed by construction (rev 3, rule 5a):** the posting B-tree and `(tenant_id, key_id)` index lead with `tenant_id`, FORCE RLS, no `Seq Scan` on `inventory_search_keys`, `inventory_search_trigrams` or `directory_objects` (SE5); SE1 requires every index on keys and postings to lead with `tenant_id`. Rev 2's shared GIN (676 of 1,234 rechecked rows belonged to the other tenant in the T-1314 spike) is dropped in the same change. **Gate:** until T-1335 is merged, no SaaS cell or MSP deployment may serve fuzzy search (ADR-0002 profiles hold one tenant row; no start-up gate is built, rule 16). The rule 16 proof: rows examined (actual x loops + removed by filter + removed by index recheck + heap fetches) summed per relation exactly equal with B empty, B = A and B = 10x A, blocks read within 2 per index-scan loop, `VACUUM (ANALYZE)` after each load, PG16 and 18. Equal `Actual Rows` alone proves nothing (RLS removes B's rows below that count) | T-1335 AC5 (rule 16 proof), SE1, SE5. Proof owner: T-1335 | **Residuals that survive in a shared database, accepted for design** (T-1137 AC2, SaaS is not shipped in v1): (1) table-wide planner statistics on `inventory_search_trigrams`: B's data changes histogram and n_distinct for the table and can change A's plan cost, never A's rows; SE5 pins the plan shape, which bounds this to cost. (2) The shared buffer cache: B's activity evicts or warms pages and changes A's latency. (3) B-tree height: it depends on the whole table, so a tenant-led index is one level deeper when B is large (this is the `Δh × n` term of the block tolerance in ADR-0011 rule 16, erratum E1, T-1483: A's block count moves by tree height only, never by B's content). (4) The long-query posting work (T-1335 AC6, rule 13): the 32-rune worst case reads up to 48 of the tenant's own posting lists, shared I/O that slows neighbours until the 2 s timeout; this is a noisy-neighbour effect (TM-TB17-T7), and the signal is A's work seen by B, not B's data seen by A. None of the four carries a tenant's keys. Revisit with per-tenant quotas `[OPEN → E5.6]` and a per-tenant-cell decision at SaaS launch |

### 5.18 TB18 — ManageEngine source ↔ migration importer, discovery scanner, parallel-run comparator [M2]

`migration` (BP §5.4; E2.11; ENH-02) imports ADMP configuration. The first route is the export
files the customer hands over: report exports in CSV, XLSX or HTML, plus ADMP-format bulk CSV. The
second route is a read-only read of the ADMP database or API
([migration playbook](../../business/service/manageengine-migration-playbook.md) §4.1, §8 MIG-01–03,
MIG-10, MIG-14, MIG-16). The discovery scanner (MIG-01) reads AD through the connector. The
comparator (MIG-10) diffs activeDIQ dry-run results against ADMP's. **The source is untrusted.** A
ManageEngine server may itself be compromised (TM-X13; ME-SEC §4.1). Export files carry attribute
values that any user can write on their own object (TM-X3).

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB18-T1 | T/E | X13 or X4 supplies a hostile file: XML external entities, an XLSX or ZIP with `..`/absolute entry names or links, a decompression bomb, oversized rows or cells | Every importer is an RT-13 parser. It enforces limits on file size, decompressed size, rows, cell length and nesting. Archive entries are read in memory or in a per-job temporary directory; absolute, `..` and link entries are rejected. Go `encoding/xml` has no external entities, and no other XML library is allowed in importers. Each format has a fuzz target (FF-SP5). Imported strings stay data and are re-encoded on output (T-0150) | TM-F-MIGRATE, FF-SP5 | — |
| TM-TB18-T2 | E | Imported roles, delegations, approvers or automation grants escalate someone, the importer included (the CVE-2024-24409 class, ME-SEC §4.1) | TM-D21: imports land as **proposals**, never live. Each is applied as an Action (T-0131) by an actor who holds every privilege of every imported grant over its whole scope (DM-36.I1), with step-up (§7.4). `tenant-owner`, and permissions that administer RBAC, delegation scopes or connections, are never imported. A scope or target that resolves to a `tier0` object (§6.4) is dropped and reported as "not supported". Grants to shared technician logins wait for MIG-16 to map them to named people | TM-F-MIGRATE, TM-F-AUTHZ | — |
| TM-TB18-T3 | E | Script-bearing ADMP content imported as executable: custom scripts, custom naming functions, script-backed automations. This is the class of CVE-2022-28810 (custom script, KEV) and CVE-2025-10020 (ADMP Custom Script command injection) (ME-SEC §4.1) | Never imported as executable. Script bodies appear only as escaped text in the fidelity report (MIG-03), classified `manual`. activeDIQ has no custom-script feature (SP §6.1). Custom-report LDAP filters are parsed by the filter AST (SP P1), or classified `not supported`. Raw SQL is never executed (SP P5). Naming macros parse into a typed rule; an unknown macro is `not supported` | TM-F-MIGRATE, FF-SP1 | — |
| TM-TB18-T4 | I | ADMP's own stored AD credentials or technician passwords are read or imported. Horizon3 found "highly privileged" AD credentials in a competitor product's database (ME-SEC §4.4) | Adapters read an **allow-list** of tables and columns per ADMP build. A CI-checked deny list covers every credential, key and password table or column. A database dump or backup is read as a stream, only allow-listed tables are extracted, and the upload is deleted when the job ends; it never enters the blob store. Technicians are re-created by invitation or SSO, never with imported passwords. **Upload controls:** the first 64 KiB are checked before a quarantine object is opened (every CSV cell of every complete record, every HTML th/td cell; a window that cannot show a complete record or row is refused), and a refused file is audited and counted against the rejected-upload budget; each upload is encrypted under its own random job key, wrapped under the tenant DEK and kept in `migration_job_keys`, never in the operation kernel (test `job_key_never_in_kernel_audit_or_logs`); the key is destroyed (crypto-shred) at job end and at the TTL (24 h at most), `OpenQuarantine` refuses an expired key and bytes after the final frame; the importer stays off until the composition root has scheduled the TTL sweep | TM-F-MIGRATE | ADMP's service account keeps its rights until the customer removes it (playbook phase 6). **Quarantine residuals (M2c-F5 S1):** the secret-column header check reads English labels and the AD attribute names, so a localised export can evade it; an XLSX header is read only by the isolated parser (until it lands the only copy is the encrypted object); the wrapped per-job key survives in database backups taken before the job ended (it opens only with the tenant DEK, and the DEK is itself in custody), so crypto-shred protects the live system and backups only to the extent the tenant DEK is shredded; a parser host that opened the key keeps reading past the TTL until the 30-minute wall limit; the header check tests only records that may be the header (first non-empty, first widest, or holding a known header label, plus every HTML th), so after a preamble at least as wide as the header a header row with no known label goes untested (crypto-shred and the parser value scan still cover it) |
| TM-TB18-T5 | I | The credential for the ADMP database or API leaks; that database holds ADMP's AD credentials | Sealed per-integration credential (TM-D7), write-only, never returned (TM-TB9-T5). Read-only by contract: a read-only database login or a read-only technician token, read-only transactions, no write statement in adapter code (FF-SP7 scope). Windows authentication to SQL Server is Kerberos only (TM-D10). The credential is deleted when the migration project closes | TM-F-MIGRATE, TM-F-SECRETOUT | The customer grants a login that can write; the adapter still never writes |
| TM-TB18-T6 | S/I | A scanner or comparator target is used for SSRF or NTLM coercion | ManageEngine servers are registered explicitly. They are reached only through the egress client (TM-TB9-T1); AD only through the connector and `InventoryHost`. Kerberos only, no NTLM (TM-D10) | TM-F-EGRESS, TM-F-NTLM | — |
| TM-TB18-T7 | E | Parallel run executes imported automations for real (a leaver deleted twice; MIG-14) | Comparator runs are Plan-only operations with no Apply path. activeDIQ refuses to run a job whose owner is ManageEngine (MIG-14). Switching ownership is an audited Action with step-up | TM-F-MIGRATE, O7 contract behaviour (Plan writes nothing), T-0392 | — |
| TM-TB18-T8 | T | X13 feeds false results so the comparator reports parity | Comparator output is advisory and never triggers a write. The fidelity report shows the source of each row | — | A wrong parity sign-off; the customer's review is the control |
| TM-TB18-T9 | S/I | An imported scheduled report or notification delivers to an attacker-chosen recipient (MIG-06) | Imported schedules land disabled, with recipients shown for review. Recipients outside the tenant's allowed domains are flagged. Delivery runs with the owner's scope (TM-TB15-T2) | TM-F-MIGRATE | — |
| TM-TB18-T10 | I | Discovery output (privileged accounts, delegations) becomes a reconnaissance map (A6) | The scanner needs its own permission and uses only R1 read rights (§6.3). Its output is inventory under RBAC trimming; exports go through the TB15 encoders and are audited | TM-F-AUTHZ | — |
| TM-TB18-T11 | R | Import runs cannot be traced | Every run is audited: actor, source kind and SHA-256, ADMP build, item counts per classification. Every applied proposal is its own audited Action (§11) | TM-F-AUDIT | — |
| TM-TB18-T12 | D | A huge export or database stalls the server | Streaming parsers, job quotas, per-job time and memory caps | TM-F-MIGRATE | — |

**DECISION TM-D21 — migration imports are proposals, never code, never credentials.** The rows
above are binding on the E2.11 tickets. An import never writes live configuration, never imports
an executable artefact, never reads a credential, and never grants authority its applier does not
hold. A new source product (ADAP in M3, ADSSP in M4) is an RT-18 trigger (§14).

### 5.19 TB19 — RADIUS clients ↔ `radius` [M4]

ADR-0002 rule 2 lets `radius` share the `server` process, and so the process that holds directory
credentials. It also hands this document the job of bounding it. RADIUS clients are VPN
concentrators and network devices. Internet-facing VPN appliances are a common way in, so a
**compromised client that holds a valid shared secret** is in scope (TM-X12), not only a spoofed
one (TM-X2).

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB19-T1 | S | X2 sends requests as an unknown or spoofed NAS | Registered client addresses with a distinct secret per client. A request from a client without a secret "MUST be silently discarded" ([RFC 2865 §2](https://www.rfc-editor.org/rfc/rfc2865)), before any attribute is parsed. Secrets are generated by activeDIQ with 32 random bytes; RFC 2865 §3 prefers "at least 16 octets". Sealed (TM-D7), shown once | TM-F-RADIUS | Source addresses on UDP can be spoofed; the secret is the real check |
| TM-TB19-T2 | S/T | Blast-RADIUS: an on-path attacker forges an Access-Accept with an MD5 chosen-prefix collision (CVE-2024-3596, [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3596)) | `Message-Authenticator` required in every request and response and verified before anything else is acted on ([blastradius.fail](https://www.blastradius.fail/)). It is sent first in our responses. Clients that cannot send it are refused | TM-F-RADIUS | — |
| TM-TB19-T3 | S/D | A compromised client (X12) guesses passwords and OTPs, or locks users out | The same server-side counter as TM-TB1-T9: it stops below the domain lockout threshold; OTPs are single-use; one generic Access-Reject | TM-F-ABUSE, TM-F-RADIUS | Guessing below the threshold, spread over time |
| TM-TB19-T4 | I | PAP exposure: the password is hidden by an MD5 of "the shared secret followed by the Request Authenticator" XOR the password ([RFC 2865 §5.2](https://www.rfc-editor.org/rfc/rfc2865)), so a leaked or weak secret plus captured traffic reveals passwords | High-entropy per-client secrets (T1); RADIUS/TLS ([RFC 6614](https://www.rfc-editor.org/rfc/rfc6614)) preferred where clients support it; internal networks only; attribute values never logged | TM-F-RADIUS, TM-F-SECRETOUT | **Accepted** (TM-R13): PAP over UDP for clients without RADIUS/TLS |
| TM-TB19-T5 | I/E | MS-CHAPv2: a captured exchange lets an attacker "obtain user credentials" ([Advisory 2743314](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2012/2743314)), and verifying it needs the user's NT hash ([RFC 2759](https://www.rfc-editor.org/rfc/rfc2759)), which activeDIQ never holds (no Get-Changes-All, §6.3 R2) | MS-CHAPv2 is not offered in M4. A Netlogon pass-through design would add a new right on TB3 and needs its own review (RT-4) | TM-F-RADIUS (no MS-CHAP attributes accepted) | — |
| TM-TB19-T6 | D | A UDP flood, or reflection through our replies | Per-client and global rate limits. A bounded queue and a worker pool separate from the console and API pools, so a flood cannot starve them. Unregistered sources get no reply, so no amplification. Per-DC concurrency for the checks behind it | TM-F-RADIUS | Volumetric floods need the network's controls |
| TM-TB19-T7 | R | Network-access decisions cannot be traced | Every Access-Request outcome is audited: client, user, factor, result and reason, never a secret | TM-F-AUDIT | — |
| TM-TB19-T8 | E | A pre-auth parser bug inside the credential-holding process | TM-D20: Go only, no `unsafe` or cgo in the `radius` package (lint). The decoder is fuzzed (FF-SP5) and bounded by the RFC 2865 packet length (20 to 4096 octets), with an attribute allow-list. `radius` reaches the connector only through the `VerifyUser` and OTP-check interfaces, never credentials or `store` directly (import rule). No EAP method in M4 | TM-F-RADIUS, FF-SP5 | — |
| TM-TB19-T9 | E | RADIUS success becomes console or API access | `radius` exposes no console or API capability; an Access-Accept grants network access only | TM-F-ANON (route set unchanged) | — |

**DECISION TM-D20 — `radius` may share `cmd/server` only under TM-TB19-T8.** Sharing the process
is acceptable because the decoder is small, memory-safe and fuzzed, and because the flood
isolation of T6 keeps it from starving the console. Any of the following moves `radius` into its own
`cmd/radius` process, which BP §3.1 already defines; ADR-0002 rule 2 then needs the amendment the
M4 RADIUS spec proposes:
- an EAP method;
- a TLS stack other than Go's;
- a fuzz or flood budget the shared process cannot meet.

### 5.20 TB20 — Lingering-object verify helper ↔ server `fleet`, ↔ domain controllers [TM-D35, T-1892]

The helper is a Windows component on a dedicated member server (never the server host, never a DC), under its own gMSA, in its own signed binary. It calls `DsReplicaVerifyObjectsW` (advisory) against a target DC and reads that DC's Directory Service log. Rulings: [lingering-object-detection-tier0-ruling.md](../decisions/lingering-object-detection-tier0-ruling.md). Proof: TM-F-LINGER (L1 to L8) plus the TM-F-FLEET contract lint.

| ID | STRIDE | Threat | Control | Proof | Residual |
| --- | --- | --- | --- | --- | --- |
| TM-TB20-T1 | E | **Destructive option reaches the DRS call.** A code change, a computed argument, a second import or a compromised server makes the helper pass `ulOptions = 0` (expunge) or call another `DsReplica*` method → A1 | Single wrapper, compile-time constant `DS_EXIST_ADVISORY_MODE`; wire contract has no option field; AST check, built-artifact import allowlist, fake-`ntdsapi` test plus mutation build, real-DC invariant; runtime echo recorded, `option != 1` is a critical alert | TM-F-LINGER L1–L4, L6 | Does not bind an attacker using the gMSA elsewhere (TM-R29) |
| TM-TB20-T2 | E | **Helper host compromise.** X1/X9 gains code execution on the helper host and retrieves the gMSA password → topology and expunge on every delegated head | Dedicated host, nothing else exposed; never co-hosted with server/edge/portal; gMSA retrievable only by that computer account; deny interactive/RDP logon; Kerberos-only; alert when the gMSA authenticates from another address `[PROPOSED]`; the host is customer Tier 0/1 | install guide; TM-F-LINGER L5 (lab) | TM-R29 |
| TM-TB20-T3 | S/I | **Credential aimed at an attacker host.** A compromised server (X6) names an attacker FQDN as target or reference; `DsBind` sends a Kerberos ticket or an NTLM response → replay or relay of the gMSA | Helper accepts only `nTDSDSA`/`crossRef` objects it enumerated itself; Kerberos only, NTLM restricted outbound on the helper host, no NTLM fallback; RODC reference refused | TM-F-LINGER L6 (negative tests) | A compromised DC in the forest is outside the model |
| TM-TB20-T4 | E | **Credential becomes Domain Admin.** An operator, or the build, takes the shortcut: Domain Admin gMSA, or ephemeral Domain Admin typed per scan | Ephemeral Domain Admin rejected (TM-D35); membership in privileged groups is a reject; the onboarding check reads the gMSA's group closure and the head DACL and warns or refuses if it intersects `tier0` beyond the one group | TM-F-RIGHTS (new case R16-a), review | Customer override is TM-R2 |
| TM-TB20-T5 | E | **Connection account inherits the right.** The right is granted to the connector account, so a connector or TM-D34 compromise gains topology rights | Separate identity required; onboarding refuses when the head DACL grants R16 to the connection account (typed ACE read) | TM-F-RIGHTS (R16-b) | — |
| TM-TB20-T6 | T | **Log query injection / widening.** A hostile input shapes the XPath so the helper reads other channels or all events | Typed builder from integer ID allowlist and validated timestamps; fixed channel; caps on events and bytes | TM-F-LINGER L6; fuzz of the builder | — |
| TM-TB20-T7 | I | **Disclosure of DNs.** 1946 events name objects deleted elsewhere; DNs leak via audit, logs, alerts, exports or to an out-of-scope runner | Helper returns decoded, bounded fields only; no DN in audit, logs, metrics, alerts; rows follow report scope, unparseable DN hidden from scoped runners; TM-D32 amplification rules | TM-F-LINGER L7 | A domain-wide runner sees all findings by design |
| TM-TB20-T8 | T | **Hostile or oversize event content** (forged by a DC admin or a bug): control characters, megabytes, invalid UTF-8 in a DN | Typed length-bounded decoder; over-limit drops the event and marks the pair Incomplete; text escaped like TM-TB6-T12 | L7; decoder fuzz | — |
| TM-TB20-T9 | R | **A scan with no record, or a record that lies.** Scan runs without audit, or the audit shows a different option than was sent | Start record durable before the call, fail closed; echoed option stored beside the expected; started-without-finished is "outcome unknown"; ADR-0005 chain | TM-F-LINGER L8, TM-F-AUDIT | — |
| TM-TB20-T10 | T/R | **False "None found" (false pass).** Log rolled, cleared, event missing, count mismatch, platform without the call (Samba stub) | Spec §4 completeness rules; 1938/1942 bracket; rollover detection; unsupported-call is "Not reported"; closed status vocabulary | T-1121 §11 AC 3, 6; lab L5 | A DC admin can forge or clear the log (TM-R29 note) |
| TM-TB20-T11 | D | **Scan as denial of service.** Repeated or parallel scans load a DC or roll its log; the server-side work continues after the client stops | One call per target, default one concurrent target, per-pair timeout and rate limit, step-up, manual first scan, off-hours schedules; confirmation states the load and the log writes | L8; spec §6 | Cancel does not stop the server-side API |
| TM-TB20-T12 | E | **Unprivileged operator starts a scan or reads findings.** | Distinct permissions to run and to view; no default help-desk role holds either; step-up to run; scope applied to findings | TM-F-AUTHZ | — |
| TM-TB20-T13 | S/T | **Fleet identity abuse.** A stolen helper certificate lets X9 impersonate the helper to the server, or a rogue component enrols as a helper | TB6 rules (single-use token, serial check, revocation); helper is its own component kind and may call only its own contract methods (TM-TB6-T10); results from a revoked or superseded serial are rejected | TM-F-FLEET | — |
| TM-TB20-T14 | R/D | **A removal run by someone else goes unseen** (1945 events) | Alert on any 1945 decoded in the scan window and a bounded look-back; to owner channel, not the initiator; "seen on", not "none occurred" | TM-F-LINGER L8; T-1121 §11 AC 7 | Only DCs and windows we read |


---

## 6. Service-account model and least privilege

### 6.1 Identities

| Identity | Profile / where | What it is | Holds |
| --- | --- | --- | --- |
| Connector AD identity | `windows`: **gMSA** (no stored secret). `linux-oci`: dedicated account with an **AES-only keytab** (`msDS-SupportedEncryptionTypes` 0x18, FEAS §2.4); reading `msDS-ManagedPassword` over LDAPS from Linux works for a listed principal (Windows lab, T-0076), but the password holds lone UTF-16 surrogates, so using a gMSA as a Linux identity is `[UNVERIFIED]` and not planned | The only directory identity (ADR-0002 rule 3) | Exactly the rights of §6.3 for the enabled features |
| gMSA retrieval list | `msDS-GroupMSAMembership` (PrincipalsAllowedToRetrieveManagedPassword) | Who may read `msDS-ManagedPassword` | Exactly the connector host computer account(s); the password is returned only over a sealed connection ([msDS-ManagedPassword](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-managedpassword)) |
| Entra app | The customer's **own** app registration, one per Entra tenant; certificate credential | App-only Graph access (ADR-0002 rule 3) | §6.6 permissions; **no Entra directory role**; **no owners** |
| PostgreSQL roles | Owner role (migrations) ≠ runtime role (ADR-0002 rule 4) | Data access | Runtime: no ownership, no `BYPASSRLS`, no `TRUNCATE`, INSERT-only on audit (§11) |
| Server process | `windows`: the gMSA (embedded transport); `linux-oci`: non-root container, keytab mounted read-only | Runs `server` + embedded `connector` | Host-level only what the service needs (TM-F-HOST) |
| Sidecars [M3] | Inherit the launcher's identity | Typed operations | No credentials of their own |
| DC agent [M3] | A virtual service account in Event Log Readers preferred over LocalSystem ([WEF Appendix D](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection); FEAS §2.3) | Event collection, filter IPC | ADR-0006 |
| Edge [M4] | Own host | Public front | **No directory identity** |

### 6.2 Never Domain Admin — DECISIONS TM-D1 and TM-D2

**TM-D1 — onboarding refuses an over-privileged identity.** A connection does not become `active`
(DM-10 lifecycle) while its connector identity is, transitively, a member of any group in the
Tier-0 set (§6.4), or holds any write or control right on a `tier0` object (§6.5). The installation
operator may override with an explicit, audited, platform-scope acknowledgement (step-up, §7.4).
An override shows a permanent "activeDIQ is Tier 0 in this forest" banner and health status. The
health check reports **excessive and missing** rights on every run (SB §4).

**TM-D2 — v1 never writes a `tier0` object, whatever the rights** (DM-16.I8, DM-35.I5, FD-11). The
check runs twice:
1. in Action **Plan**, against a live re-read of the target and its group memberships;
2. **independently in the connector**, which computes `tier0` for its own forest and refuses
   `Apply` on a `tier0` target even when the server asks. This is defence in depth for a
   compromised server, and matters most for remote and SaaS connectors (TB6, TB17).

**Proof TM-F-T0GUARD.** Both transports: a hand-crafted `Apply` on a `tier0` user, group, DC, GPO
and the AdminSDHolder object is refused by the connector with the server-side guard disabled; an
object that became `tier0` after the last sync (added to Domain Admins) is refused at Plan and at
the connector; Entra: a write to a privileged-role holder or a role-assignable group is refused
before Graph is called.

**TM-D35 — lingering-object detection never uses Domain Admin (T-1892).** An optional, off-by-default helper with its own gMSA holds only the delegated `DS-Replication-Manage-Topology` right (R16). It binds with `DsBindW` in the gMSA context (no `DsBindWithCredW`, no stored or typed credential). Ephemeral Domain Admin is rejected. Ruling: [lingering-object-detection-tier0-ruling.md](../decisions/lingering-object-detection-tier0-ruling.md); rows §5.20; proof TM-F-LINGER (§15).

**TM-D23 — what check 2 gets from the server, and how it refuses (T-0108; confirms connector
contract v1.1 D10, D11 and D16 with the tightenings below).** The connector computes C1–C15 (AD) or
E1–E4 (Entra) from its own reads ([connector contract](connector-contract.md) §8.1 steps 4 and 7).
Two inputs cannot come from one directory. C16 and E5 are defined by DM-20 correlations, which only
the server holds. Customer designations are server state (§6.4). Both reach the connector **in the
request**: every `Plan` and `Apply` carries a `Tier0Context` (fitness-proto P8). It holds one
`CorrelationStatement` per object of the touched set and the designated GUIDs relevant to that set.
The connector derives the touched set from the typed change and never takes it from the server.

**Who this defends against.** With the embedded transport the connector runs inside the server's
process. There, check 2 catches a server that is *wrong*: a bug, a stale cache, or a correlation job
that lags. It cannot stop a server that is *compromised*. Against compromise, check 2 matters for
remote connectors (TB6) and the SaaS cell (TB17). The Entra connector is embedded in every v1
deployment, so its E5 check is no stronger than check 1 against a compromised server.

The connector uses the context under these rules. Rules 1 to 6 are contract §8.3 F1 to F6,
confirmed as written. Rules 7 to 11 are tightenings that this model requires. They go to the
contract through T-0122 (contract v1.2) and must be in place before T-0098 is merged.

| # | Rule | Refusal |
| --- | --- | --- |
| 1 | **Missing is refused.** No context; no statement for a touched object; `correlation` unset; `computed_at` unset. Absence never means "not correlated" (F1) | `TIER0_REFUSED` `CONTEXT_MISSING` |
| 2 | **Additive only.** A designation, or a peer with `peer_tier0`, marks the object `tier0` in every correlation state, `candidate` and `broken` included. No field can remove an object from the connector's own set (F2) | `REQUEST_CONTEXT` |
| 3 | **Stale is refused.** `computed_at` is older than the maximum statement age (**15 minutes, confirmed**), or more than 5 minutes in the connector's future (F3) | `CONTEXT_STALE` |
| 4 | **Unbound is refused.** Each peer's evidence must match the object as the connector re-reads it live: anchor = `objectGUID` or `ms-DS-ConsistencyGuid`, or SID = `objectSid`, and the Entra mirror of these (F4). A statement cannot be replayed onto another object | `CONTEXT_CONTRADICTED` |
| 5 | **Inconsistent is `tier0`.** A peer with an unspecified state or kind, a same-directory kind, unset evidence, or a `peer_tier0` flag and basis that disagree counts as `tier0` (F5). Two statements for one object, one `no_hybrid_link` and one with `peers`, are refused (F1) | `REQUEST_CONTEXT`, `CONTEXT_CONTRADICTED` |
| 6 | **Omission is the residual.** A server that leaves out a correlated `tier0` peer or a designation cannot be detected by a connector that sees one directory. This is TM-R14, narrowed by rules 7 and 8 | — |
| 7 | **`computed_at` is an as-of time, not a print time.** It is the as-of time of the *oldest* fact the statement rests on: the correlation's last evaluation and the inventory as-of (DM `data_as_of`) of each peer's `tier0` status. A server that stamps assembly time makes rule 3 test the cache, not the facts. FR-25 allows sync intervals of up to 60 minutes. When the server's inventory is older than the limit, it re-reads those facts live for the touched objects (DM-20.I5 already does this for the target at Plan), or the write is refused. **Never raise the connector's limit to suit a slow sync interval** | `CONTEXT_STALE` |
| 8 | **Ratchet: the connector's set only grows within one verification epoch.** Every object that an accepted context marks `tier0` stays in the connector's in-memory set until the next completed `VerifyConnection`. `VerifyConnection` gains a `correlated_tier0` input, which is the server's C16 set (AD) or E5 set (Entra) for the connection, handled like `designated_tier0`. A completed run whose `designated_tier0` or `correlated_tier0` entries are fewer than the previous run's writes a `tier0_set_shrink` record to the connector's local log, and to the Windows event log on Windows hosts. The record lists the dropped GUIDs and their bases. To unprotect an object it has already reported, a compromised server must therefore run a smaller verification. That run leaves a record on the connector host which the server cannot erase | `CONNECTOR_SET` |
| 9 | **An override admission is logged.** For every `Plan` and `Apply` that passes the write gate only because of a `WriteGateOverride`, the connector's local log records the `override_id` and the count of acknowledged fingerprints, next to the fields that TM-TB6-T5 requires | — |
| 10 | **C9 direct links are read live.** When a touched object is a `groupPolicyContainer`, step 7 also reads `gPLink` on the domain head, on the Domain Controllers OU (resolved through `wellKnownObjects`), and on every C6 OU and C15 site in the connector's set. A link to the GPO from any of these makes it `tier0` with basis C9. `gPLink` is parsed by a typed parser into GUIDs, never matched as a string. This takes the canonical attack, a new GPO linked to the DC OU, out of TM-R16. CC-WRITE-16 must then pin what remains: a GPO that reaches a C1–C4 account only through another OU, or only through loopback | `LIVE_REREAD` |
| 11 | **A `tier0` object found after a write raises an alert.** Verify re-runs the server's `tier0` guard on each touched object's live re-read. If an object is `tier0` after the write, the step is recorded `verify_failed` with reason `tier0_after_write` and raises a security alert above the `scope_changed` alert of ADR-0005 rule 7. This is the detective control for TM-R17 | — |

**The write gate and its override (contract §8.2, D11) — confirmed.** The connector's gate is
stricter than DM-10.I11: it adds `STALE` and `INSUFFICIENT`. That is the fail-closed direction. The
`WriteGateOverride` comes from the server. A forged override opens TM-D1 only. The Tier-0 refusal
never reads the override (CC-WRITE-08), so a forged override never opens TM-D2. This is TM-R15.
**Maximum verification age: 26 hours, confirmed.** That is the daily scheduled run plus a margin.
The server's own guard runs first at Plan and is recomputed on every sync. So the 26-hour bound only
matters when a third party has made an object `tier0` through a *set* basis **and** the server is
compromised (TM-R16). Twice-daily runs (13 hours) can be revisited once T-0096 measures the cost of
a V7 run on the lab.

**`ENTRA_PASSWORD_CREDENTIAL` is blocking while the secret is valid (answers contract §8.4
`[severity to confirm]`).** The connector authenticates only with a certificate, so every client
secret on the application or its service principal is a spare credential that no control of ours
covers. A secret is a bearer string. Anyone holding it gets every Graph permission of §6.6 from
anywhere, and our TM-D2 guard never sees those calls. An unexpired secret is therefore reported
under **EV3** with severity **block**. It closes the write gate like any other EV3 finding and can be
acknowledged with step-up (DM-25). An expired secret stays an EV5 warning. Two findings stay
warnings:
- An extra key credential, because certificate rotation briefly leaves two keys on the app.
- An owner, because the user who registers an app becomes its first owner by default ([Entra
  training: app management roles](https://learn.microsoft.com/en-us/training/modules/plan-design-integration-of-enterprise-apps-for-sso/5-design-implement-app-management-roles);
  the custom-role permission page contradicts this for `createAsOwner`, so the default is
  `[UNVERIFIED — lab G7]`). An owner must also sign in through Conditional Access and MFA before
  adding a key.

**Proof additions to TM-F-T0GUARD (T-0066, drawn from contract §9.8):**
- CC-WRITE-03 to -06 and -14 for rules 1 to 5.
- Rule 7: a statement whose correlation input is 16 minutes old but whose assembly is fresh is
  refused.
- Rule 8: an object marked by one request's context is refused on a later request whose context
  omits it, until the next verification. That verification run, with a smaller `correlated_tier0`
  input, writes the `tier0_set_shrink` record.
- Rule 9: the log line for an admitted override.
- Rule 10: a GPO newly linked to the DC OU is refused `LIVE_REREAD` C9 before the next
  verification.
- Rule 11: a member added to Domain Admins between step 7 and the write is recorded with
  `tier0_after_write` and raises the alert. A fault-injection proxy holds the write so that the
  member can be added in that window.

### 6.3 Minimum AD rights per feature family

Source for this table: ad-expert consult for old T-0007 (schema pages and MS-ADTS; GUIDs verified
against the AD schema; behaviour "doc-only" unless marked). Abbreviations: RP read property, WP
write property, CA control access (extended right or confidential read), CC/DC create/delete child,
SW validated write. GUIDs shortened with "…" are taken **from the forest's schema at run time**
(`schemaIDGUID`, `rightsGuid`) by the hardening module, never hard-coded.

| # | Feature family (parity) | Minimum rights | Scope | Pitfalls |
| --- | --- | --- | --- | --- |
| R1 | Inventory, reporting, exact last logon (ADM-084), nested membership | Authenticated read for most attributes; read of `tokenGroupsGlobalAndUniversal` through membership of **Windows Authorization Access Group** (S-1-5-32-560) | Domains | `lastLogon` is per-DC and not replicated: query every DC or label `lastLogonTimestamp` (lags by `msDS-LogonTimeSyncInterval`, default 14 days) |
| R2 | Change tracking (DirSync) | **None extra:** `LDAP_DIRSYNC_OBJECT_SECURITY` (0x1) returns only what the identity can already read | NC roots | Plain **DS-Replication-Get-Changes** (`1131f6aa-…`) via DirSync **bypasses object and attribute ACLs and reads confidential attributes** (not hashes) — Tier-0-adjacent; **not used in v1**. **Get-Changes-All** (`1131f6ad-…`) is DCSync — forbidden |
| R3 | User create, delete, modify (ADM-008…024) | CC/DC for class `user` on target OUs; **per-attribute WP**, inheritedObjectType `user` | Target OUs | **Never the User-Account-Restrictions property set** (`4c164200-20c0-11d0-a768-00aa006e0529`): from WS2012 it includes `msDS-AllowedToActOnBehalfOfOtherIdentity`, i.e. RBCD configuration → takeover ([property set](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-account-restrictions)) |
| R4 | Enable/disable, expiry, unlock, must-change | WP `userAccountControl`, `accountExpires`, `lockoutTime` (unlock = 0), `pwdLastSet` (0 / -1) | `user`, delegated OUs | Not covered by Reset-Password; write to the PDC emulator; displayed state from `msDS-User-Account-Control-Computed` |
| R5 | Password reset (ADM-136) | **Reset-Password** extended right (CA, `00299570-246d-11d0-a768-00aa006e0529`), inheritedObjectType `user` | `user`, delegated OUs | Send `LDAP_SERVER_POLICY_HINTS_OID` (`1.2.840.113556.1.4.2239`, flag 0x1) so history and minimum age apply; it needs no extra right (confirmed on Windows Server 2025 with a principal holding only Reset-Password: accepted, history and minimum age enforced, `unwillingToPerform` on reuse; [T-0076 lab log](../runbooks/windows-lab-runs/T-0076-ad-lab-confirmation-20261028.md)). `unicodePwd` over LDAPS only (SP §5.6) |
| R6 | Group management | CC/DC class `group`; WP `member` | Delegated groups/OUs | Protected groups reset their ACL hourly (SDProp), so delegation there does not stick — and they are `tier0` anyway |
| R7 | Computers: create, reset (ADM-057) | CC/DC class `computer` (**object-specific**, never "Create all child objects"); Reset-Password for machine reset; WP on benign attributes only | Delegated computer OUs | **Never delegate:** `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD), `msDS-KeyCredentialLink` (shadow credentials), `servicePrincipalName` and Validated-SPN, `dNSHostName` and Validated-DNS-Host-Name, the `userAccountControl` delegation bits (TRUSTED_FOR_DELEGATION also needs SeEnableDelegationPrivilege on DCs — never requested). On WS2025, "Create all child objects" or "Create msDS-DelegatedManagedServiceAccount" on an OU is the **BadSuccessor** dMSA escalation ([Akamai](https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory)) |
| R8 | Contacts and OUs; move; rename | CC/DC class `contact` / `organizationalUnit`; move = DC on source + CC on target + WP RDN/`name` | Parent containers | **Withhold Delete-Tree** (0x40, control `1.2.840.113556.1.4.805`): it deletes a subtree ignoring child protections, including accidental-deletion deny ACEs. Delete non-empty OUs by recursion so each child is access-checked |
| R9 | Recycle Bin restore (ADM-038) | **Reanimate-Tombstones** (`45ec5156-db7e-47bb-b53f-dbeb2d03c40f`) on the NC root + WP on mandatory attributes and RDN + CC of the class on the target container | Reanimate is **NC-root-wide** (cannot be scoped); effective restore bounded by CC on target OUs | **Tier-0-adjacent: JIT only**, never standing (FEAS §2.3 `adq-restore`). Works only for objects deleted after the delegation was set. Samba deleted-object behaviour can false-pass (before the [CVE-2018-14628](https://www.samba.org/samba/security/CVE-2018-14628.html) fix, tombstones were readable over LDAP): **Windows lab required**. **Finding the object:** by default "only the System account and members of the Administrators group can view" `CN=Deleted Objects`, and letting anyone else list it needs a Domain Admin to take ownership of the container and grant List + Read Property ([KB 892806](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/non-administrators-view-deleted-object-container)). v1 restore requests **no list right for the restoring principal** (the classification read of step 7 holds `LC` under R15 (b), TM-D33): it addresses the object by the `objectGUID` inventory recorded before deletion (`<GUID=…>` DN with the Show-Deleted control). **Confirmed on Windows Server 2025 (T-0076):** a principal with only Reanimate-Tombstones at the root, Create-Child on the target OU and Write-Property on the class restored a tombstone with one modify on `<GUID=…>` and no list right on the container; the container change is not needed. That principal cannot list `CN=Deleted Objects` or read the GUID beforehand (`noSuchObject`), and without Reanimate the DC also answers `noSuchObject`, so treat `noSuchObject` as "missing or not permitted", never as proof the tombstone expired; without Create-Child on the target it is `insufficientAccessRights` ([T-0076 lab log](../runbooks/windows-lab-runs/T-0076-ad-lab-confirmation-20261028.md)) |
| R10 | LAPS read (ADM-060) | Legacy: CA on `ms-Mcs-AdmPwd` + read expiration. Windows LAPS: RP + CA on `msLAPS-Password` / `msLAPS-EncryptedPassword` (confidential), via `Set-LapsADReadPasswordPermission` per OU ([LAPS technical reference](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference)) | Computer OUs, **excluding the Domain Controllers OU** | `msLAPS-EncryptedDSRMPassword` on DC objects is the DSRM password = Tier 0. The connector is **never** a member of the decryptor principal of a policy covering DCs, and never through Domain Admins (the default decryptor). A dedicated decryptor group for non-DC policies is the security-architect reading, `[UNVERIFIED — lab]`, `[OPEN → ADM-060 spec]` |
| R11 | BitLocker key read | CA on child `msFVE-RecoveryInformation` objects (keys are confidential, `searchFlags` 0x298, SP §3.7) | Computer OUs | Granted on the whole recovery object |
| R12 | Home and profile folders (ADM-023) | AD: WP `homeDirectory`, `homeDrive`, `profilePath`. File server: "Create Folders / Append Data" + Read on the share root; the **user** owns their folder with Modify | File server (an `InventoryHost`) + user attributes | No standing Full Control over all home folders; implementation with windows-engineer |
| R13 | Hardening wizard (ENH-08) | **None standing** (TM-D3) | — | — |
| R14 | Replication-status read (SYS-03, ADM-092) — **optional, off by default** (TM-D31) | Control access right **Monitor Active Directory Replication** (DS-Replication-Monitor-Topology; GUID read from the forest's `rightsGuid` at run time, never hard-coded) `[UNVERIFIED — LAB: Windows]` on the head of each partition the report covers, granted to a dedicated read-only group holding the connection account | Partition heads of the domains in scope; no write, no data-replication right | Reads topology and failure metadata, not directory data; it is **not** Get-Changes, is not in C11 and the scanner must never treat the two as interchangeable. Membership in Administrators or Domain Admins to obtain it is a reject. The report-visible effect of a missing right is TM-D31 rule 4 |
| R15 | Read of `CN=Deleted Objects`. **Two uses, two answers (TM-D33, T-1730).** (a) Recently Deleted tombstone columns and any listing: **never requested in v1** (TM-D31 rule 6). (b) Kind 6 `OBJECT_RESTORE` step-7 read of the deleted target: **optional, off by default, requested only when restore (R9) is enabled for that domain** | (b) only: **List Contents (`LC`, 0x4) and Read Control (`RC`) on `CN=Deleted Objects` itself**, one explicit non-inheritable ACE (no CI/OI flags) whose trustee is a dedicated group holding only the connector's connection identity (the identity that makes every step-7 read). Never Read Property, never Write, never ownership left with anyone but SYSTEM, never to `adq-restore`, a technician role or a broad principal | The `CN=Deleted Objects` container of each domain where restore is enabled (a child domain has its own container and its own grant). Cannot be scoped to an OU or a class | `LC` alone is the only grant that makes a deleted object readable to a non-administrator; no per-object grant works (measured on Windows Server 2025, [T-1633](../domain/deleted-object-read-access.md)). `RC` is for the check only: it lets VerifyConnection and Plan read the container's owner and DACL and prove the grant instead of inferring it from a read (`RC` sufficiency measured, T-1734: the holder reads the container's owner and DACL by WKGUID or DN with show-deleted and SD_FLAGS exactly 0x5, and `RC` alone is enough to read it; an SD_FLAGS value with the SACL bit returns the entry **without** the attribute and without an error). Applying it needs a customer Domain Admin to take ownership of the container and put the owner back to SYSTEM ([KB 892806](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/non-administrators-view-deleted-object-container)); activeDIQ emits the plan and never performs it (TM-D3). The restorer (R9) still requests no list right (T-0076) |
| R16 | Lingering-object detection (`DsReplicaVerifyObjects`, advisory only) — **optional, off by default, write-capable, TM-D35 (T-1892)** | Control access right **`DS-Replication-Manage-Topology`** (GUID read from the forest's `rightsGuid` at run time, never hard-coded) `[UNVERIFIED — LAB: Windows]`, plus read of the Directory Service log only (per-channel grant preferred; Event Log Readers is the fallback), granted to a **dedicated group holding only the helper's own gMSA**, never the connection account | Head of each partition the customer chooses to scan; the DC's log | The same right authorises the destructive `ulOptions = 0` and topology calls by any client. Applied by the customer; activeDIQ never writes it. Membership in Administrators, Domain Admins or Enterprise Admins to obtain it is a reject, as is ephemeral Domain Admin per scan. The group, gMSA and helper host are in the TM-D34 refusal set and the `tier0` set (C19). Not interchangeable with R14 (monitoring read). Without it: "Not reported: detection right not delegated", never "None found" |

**TM-D31 — Replication-monitoring read and Deleted Objects visibility (T-1125, security-architect).**
Rules for the second report slice ([reports-2-second-slice.md](../../product/specs/reports-2-second-slice.md) §4.1 rule 7/7b, §7.3, §13):

1. **Baseline unchanged.** The default connection account requests no replication-monitoring right and no right on `CN=Deleted Objects`. reports-2a §9 "no new directory right" stays true for every report except SYS-03 with its optional right.
2. **Replication-monitoring right (R14): permitted as optional, feature-gated, off by default (RT-4).** It is requested only when the tenant enables SYS-03's live read, is named on the connection screen with its reason, and is generated by the hardening wizard as a typed ACE (safe-primitives security-descriptor builder, never SDDL text) on partition heads only. It adds topology disclosure (which DC replicates from which, error text), which is reconnaissance value but no secret and no directory data; hence optional, not baseline. The onboarding check reads the head's DACL (existing R1 read) and reports "granted / not granted"; it never infers the right from a successful read.
3. **Lab gate.** Attribute location (partition head or RootDSE) and the exact right are `[UNVERIFIED]` until a Windows lab run. If the lab shows the `msDS-Repl*` read needs anything beyond Monitor-Topology (Get-Changes, Administrators, Replicating Directory Changes), **SYS-03 ships fallback-only (rule 4) and this decision returns to security-architect**; no wider right is requested by the build. Lab case filed as a separate ticket (see ticket note).
4. **Fallback without the right (confirmed for spec §7.3).** Every DC row is "Not reported" with the stated reason "connection account lacks the replication-monitoring right (optional, see Connection)", coverage reads "0 of N DCs reported". A denied read returns an attribute-less entry, not an error (§6.4, T-0404), and a single-DC or isolated DC legitimately has no inbound neighbours: an empty result is **"No inbound partners reported"** only when the onboarding check says the right is granted, otherwise "Not reported". Never "Healthy", never "no problems", never a guess from `repsFrom` (FR-S12). Lingering-object risk is "Not reported" in the same rows.
5. **Safe handling.** Kerberos-only outbound to DCs taken from `InventoryHost` (TM-D10); one concurrent read per DC, 100-DC cap; `msDS-Repl*` XML only through the T-1124 safe decoder (no DTD or entities, bounded size, fuzzed); **D14 is not built or enabled before T-1124's decoder lands.** DC error strings escaped like any attacker-influenced text (a compromised DC controls them: TM-X3). Results are not stored (D14), so no topology copy lives in Postgres; run, export and audit events as reports-2a §8.6, and the report needs its own RBAC permission distinct from `reports.run` for inventory reports `[PROPOSED — backend-engineer to name]`.
6. **Deleted Objects (R15 (a)): never requested in v1 for this report, not even as an optional choice.** *Amended by TM-D33 (T-1730): the restore classification read (R15 (b)) is a separate, optional `LC`+`RC` grant with its own reasoning; it does not enable rule 7b, and no code path may use it to list the container.* Giving a non-administrator List and Read on `CN=Deleted Objects` needs a Domain Admin to take ownership of the container and rewrite its DACL (KB 892806 above): that is a WRITE_OWNER/WRITE_DAC action on a Tier-0-adjacent container (C17 class), which activeDIQ must not perform or ask for, and the resulting read exposes every deleted object of every type (deleted privileged accounts, and with the Recycle Bin the attributes a deleted object keeps) to a standing network-reachable credential. Spec §4.1 rule 7b is therefore **not built in v1**; rule 7 (feed plus inventory plus resync diff) is the whole behaviour and is confirmed: Name, Logon name and OU path from the last observation, Deleted at "on or before" with Basis "observed", State "Removed (restore status unknown)", Restorable until "Unknown", no inference from elapsed time. `noSuchObject` is "missing or not permitted" and never proves expiry (T-0076).
7. **No new access via DirSync.** If the lab shows that the DirSync feed under `LDAP_DIRSYNC_OBJECT_SECURITY` delivers a delete with an originating time, the build may show that time (Basis "DC time, originating") because it needs no new right; if it does not, the resync diff is the signal and the header states the detection latency. Get-Changes is not requested to obtain deletions (R2).
8. **Revisit trigger.** Customer demand for tombstone state is handled by a new RT-4 review with a customer-run, documented, JIT grant and its own ADR; it is not a toggle in this slice.

Fitness functions (owners on the build tickets): **TM-F-RIGHTS** gains cases (a) the wizard output for SYS-03 contains exactly the Monitor-Topology ACE on partition heads and no Get-Changes/Get-Changes-All/Administrators membership; (b) no code path issues a search with the Show-Deleted control against `CN=Deleted Objects` as a listing or sets an owner/DACL on it (grep-level plus connector-contract test; *superseded by TM-D33's (b1)/(b2): two base-scope connector functions with allow-listed callers, owner T-1737*); (c) SYS-03 run with the right absent yields only "Not reported" rows and never a Healthy status (reporting-engineer unit + Windows lab case); (d) an empty result with the right unverified is "Not reported".

**TM-D33: Restore classification read of a deleted target (R15 (b)) (T-1730, security-architect, 2026-11-07).**
Question: connector-contract §8.10.9 R2 makes kind 6 `OBJECT_RESTORE` classify the *deleted* target in step 7 from the
directory, fail-closed, and forbids classifying on server-supplied data. T-1633 measured on Windows Server 2025 that
**no per-object grant makes a deleted object readable to a non-administrator**: an explicit Generic-All ACE on the object,
inheritable Generic Read on its OU, Reanimate-Tombstones on the NC root and Read Property on the container all return
`noSuchObject`. **List Contents on `CN=Deleted Objects` alone** returns the full R2 set
([T-1633 finding](../domain/deleted-object-read-access.md), [log](../runbooks/windows-lab-runs/T-1633-deleted-object-read-20261107.log.txt)).
A List Object route would also need List Object on the parent, which is the same container (MS-ADTS visibility rules,
[Controlling Object Visibility](https://learn.microsoft.com/en-us/windows/win32/ad/controlling-object-visibility)), so it
reopens no per-object option. **Decision: kind 6 ships, gated on an optional, customer-applied `LC`+`RC` grant on the
container to the connection identity only (option 1 of T-1633). Kind 6 is not withdrawn (option 2).** Options 3 (classify on
inventory) and 4 (restore into a quarantine OU, then classify) stay rejected: 3 is what R2 forbids, and 4 re-grants every
retained membership at the undelete, before any check.

*Why option 1 and not option 2.* A customer who does not grant the right gets exactly option 2: kind 6 is refused with a
named missing right and restore stays a manual Tier-1 procedure. Option 1 therefore only adds a choice, and the choice is
the customer's, made on a documented right (the R14 precedent, TM-D31 rule 2). Withdrawing ADM-038 restore would be a scope
cut that safety does not require. *Why TM-D31 rule 6's reasoning does not carry over.* (i) Value: rule 6 refused the grant
for report columns; here it is the price of the gate that stops a restore from re-granting a Tier-0 membership. (ii)
WRITE_OWNER/WRITE_DAC: activeDIQ still never performs or holds them; a customer Domain Admin applies a reviewed one-time plan,
as for every delegation (TM-D3). (iii) Exposure: the holder is the identity that already reads the whole live directory to
classify it; a deleted object's attributes are returned only as far as its retained descriptor allows (measured: an explicit
Deny RP/RC set before deletion returned the entry with zero attributes); and the deleted members of live groups are already
visible to any user through control 2065 with no grant (measured), so `LC` adds the remaining names and GUIDs, not a new
class of data.

1. **The grant.** One explicit ACE on `CN=Deleted Objects,<domain NC>`, access mask List Contents (0x4) | Read Control
   (0x20000), **no inheritance flags**, trustee a dedicated domain-local group (`adq-restore-read`, final name, T-1735) whose only member is the connector's connection identity, the identity that makes every
   step-7 read. Never Read Property (not needed, T-1633), never to `adq-restore` or any principal holding Reanimate-Tombstones,
   never to a technician or help-desk group, never to a broad principal, never through Administrators. Per domain: a child
   domain needs its own grant. **Standing, not JIT:** Plan must classify the deleted target and list the memberships the
   restore re-grants *before* approval, when no JIT elevation is active; a Plan that cannot read refuses (fail closed), so a
   JIT-only read would make every restore unplannable. **Off by default**: requested only when restore is enabled for that
   domain, named on the connection screen with its reason, and absent when restore is off (default posture: a feature that is
   off has its rights not granted).
2. **How it is applied.** The hardening wizard emits a reviewed plan built with the typed security-descriptor primitive
   (T-0149; never SDDL text, never a glued `dsacls` string): take ownership of the container, add the ACE, then write owner and
   DACL back (SD_FLAGS 0x5) with the owner reset to SYSTEM. A customer Domain Admin applies it. The removal plan has the same
   shape. Owner reset to SYSTEM is measured (T-1633), and **the `LC`|`RC` ACE survives it, in both write orders** (one 0x5 write; or a DACL-only
   0x4 write then an owner-only 0x1 write; [T-1734](../domain/deleted-object-read-access.md), Windows Server 2025). Two
   facts the plan must be built on (T-1734): the default container descriptor is unreadable to everyone but SYSTEM, Domain Admin included, so the plan's
   first step is the owner-only write (SD_FLAGS 0x1, accepted over LDAPS) and it cannot show the as-found DACL before it; and the removal plan needs the same
   takeover, because writing the baseline with the owner still SYSTEM is refused (`insufficientAccessRights`).
3. **What the connector may do with it.** Only a **base-scope** read of `<GUID=…>` with the show-deleted control
   (`1.2.840.113556.1.4.417`, critical), the show-deactivated-link control (`1.2.840.113556.1.4.2065`), SD_FLAGS 0x7 (owner,
   group, DACL; never the SACL), and the fixed R2 attribute list, from kind 6 `Plan`/`Apply` step 7 only; plus a base-scope read
   of the container's `nTSecurityDescriptor` alone (SD_FLAGS 0x5), from the rule 4 grant check and the rule 5
   VerifyConnection findings only, through one shared connector function (TM-F-RIGHTS (b2) below). Never a one-level or subtree search at or under the container, never a listing, never from
   another kind, report, API or job. Reports-2 rule 7b stays unbuilt (TM-D31 rule 6). A kind-6 `Plan` needs the restore
   permission and is audited like every Plan, so a server that probes deleted objects by GUID leaves a record.
4. **Prove the grant, never infer it.** At step 7, live on the pinned DC, the connector resolves the container through the
   domain head's `wellKnownObjects` (`GUID_DELETED_OBJECTS_CONTAINER_W`, `18E2EA80684F11D2B9AA00C04F79F805`,
   [WKGUID binding](https://learn.microsoft.com/en-us/windows/win32/ad/binding-to-well-known-objects-using-wkguid)), reads its
   owner and DACL (SD_FLAGS 0x5) and evaluates `LC` for its own token with the typed primitive. `LC` not proven, or the
   descriptor unreadable: `INSUFFICIENT_RIGHTS` naming "List Contents on Deleted Objects of <domain>", **never**
   `OBJECT_NOT_FOUND`. `LC` proven and the target read answers `noSuchObject`: `OBJECT_NOT_FOUND` (expired, recycled or never
   existed). The DC gives `noSuchObject` either way, so a try-and-see read is forbidden.
5. **VerifyConnection findings** (contract §8.4 verification-steps table, R15 (b) row): restore enabled and `LC` not proven, V9 `MISSING_RIGHT`
   warn; the grant present while restore is disabled, V9 `EXCESSIVE_RIGHT` warn; the connection identity holding anything on
   the container beyond `LC`|`RC` (Read Property, any write, create/delete child, generic rights, WRITE_DAC, WRITE_OWNER, or
   ownership), V9 `EXCESSIVE_RIGHT` warn; a broad principal (Everyone, Authenticated Users, Domain Users, Domain Computers,
   Pre-Windows 2000 Compatible Access) holding `LC` on the container, V9 warn `exposure.deleted_objects_broad_principal` (the
   customer's own ACL); the container owner not SYSTEM, V9 warn.
6. **Step-7 read rules** (contract §8.10.3 kind 6): control 2065 on the target read (without it `memberOf` of a deleted object
   is empty, T-1633, and C2 passes by absence); an absent R2 attribute is **unreadable (`tier0`)** unless the retained
   descriptor proves it readable; C2 is cross-checked from the `tier0` groups' `member` read with 2065. The rules are in the
   contract, not repeated here.
7. **Residual TM-R28** (§16.1). **Revisit triggers:** a lab result that a deleted object is more readable to the holder than it
   was live (for example an inherited deny dropped at deletion), or that a secret-bearing attribute (LAPS, BitLocker, gMSA) is
   readable on a deleted object without its live right, withdraws the grant (kind 6 refused) pending a new review; customer
   reports that the ownership procedure blocks adoption go to product-manager as a scope question.

8. **Live references to the target's SID (T-1751, 2026-11-12).** *Threat (STRIDE E):* an attacker with Reanimate-Tombstones (R9, JIT) and
   child-create restores a deleted account that is still a trustee, by SID, of a root of trust. ACEs and
   `msDS-AllowedToActOnBehalfOfOtherIdentity` entries stay on their objects after the trustee is deleted, a deleted
   account has no `tokenGroups`, and the rule 6 checks (retained `memberOf`, `member` of Tier-0 groups) see only group links, so
   the restored account regains, for example, Replicating Directory Changes All on the domain head while classified non-`tier0`
   (no memberOf, RID >= 1000, `adminCount` 0). Step 9 would report it after the fact. *Asset:* the domain head, AdminSDHolder,
   C13/C19 objects, DCs. *Mitigation:* contract §8.10.3 kind 6 step 4a: the target's `objectSid` and every `sIDHistory` value are compared by SID
   equality with the trustee, owner and RBCD SIDs of the C17, C19, C12 and C13 snapshot, including SIDs that resolve to no live
   object; a hit is `tier0` with that basis and the evidence; a snapshot that cannot say (unreadable descriptor, `Unknown` ACE,
   empty DC list) is `tier0`, basis `UNKNOWN`; the check runs again in Apply and takes no input from the server. Replication
   rights count singly. *Test:* CC-WK-41 to CC-WK-44 (owner: build ticket for directory-engineer). *Residual:* a trustee
   right that exists only on an object outside the C17/C19/C12/C13 lists (a GPO not linked to Tier-0, C9 "other reach") is
   not seen, as for every live basis (TM-R16); the restore re-arms only a right the customer already granted to that SID.

Fitness functions: **TM-F-RIGHTS** case (b) is amended to the following (it supersedes the original (b) of TM-D31; owner
**T-1737**, directory-engineer). No code path writes the container's owner or DACL. The show-deleted control
(`1.2.840.113556.1.4.417`) is sent by exactly **two connector functions**, both base scope, and by no other code
(package-visibility or analyser check: the control's constructor is visible only to these two, and each has an allow list of
callers):
- **(b1) Deleted-target read**: base a `<GUID=…>` DN built by the DN primitive, scope base, controls 417 (critical) + 2065 +
  SD_FLAGS 0x7 + extended DN, attribute list exactly the fixed R2 set. **Sole caller:** kind 6 step 7 (`Plan`/`Apply`).
- **(b2) Container-descriptor read**: base the `CN=Deleted Objects` container resolved through the domain head's
  `wellKnownObjects` WKGUID, scope base, attribute list exactly `nTSecurityDescriptor`, SD_FLAGS 0x5 (owner and DACL), no
  paged-results control. The container is itself `isDeleted`, so this read needs 417 too. **Callers:** kind 6 step 7's grant
  check (rule 4) and VerifyConnection's R15 (b) findings (rule 5), and nothing else; both call this one function, so the
  check stays "one function, allow-listed callers".

Everything else with 417 is forbidden. Failing fixtures: a one-level search on the container; a subtree search at the domain
head or the container; a base read of the container requesting any attribute other than `nTSecurityDescriptor` (including
`*`, an empty list or an R2 attribute); SD_FLAGS other than 0x5 on (b2) or 0x7 on (b1); the paged-results control with 417;
a (b1) read whose base is a string DN or a WKGUID DN; (b1) or (b2) called from outside its allow list (a report, an API
handler, a job, another kind); an owner or DACL write on the container. New cases: (e) the wizard's restore output for a
domain is exactly one ACE `LC`|`RC`, no inheritance flags, trustee the dedicated group, plus the owner reset to SYSTEM, and
never Read Property, generic rights or an inheritable ACE (owner T-1735, its AC2); (f) a kind-6 Plan with the grant absent
answers `INSUFFICIENT_RIGHTS` with the named right, never `OBJECT_NOT_FOUND`, and issues no (b1) read (W; owner T-1737);
(g) the rule 5 findings (unit, and W for the DACL read; owner T-1735, its AC1). Conformance CC-WK-32 to CC-WK-35
(contract §9.8; T-1736).

**Default posture.** Per-attribute WP, never property sets that over-grant. No GenericAll,
GenericWrite, WRITE_DAC, WRITE_OWNER or Delete-Tree anywhere. No Get-Changes or Get-Changes-All.
LAPS and BitLocker off by default and never on DCs. **A feature that is off has its rights not
granted**; the hardening wizard (ENH-08) generates exactly these delegations for the enabled
features. A new right is a §14 trigger (RT-4).

**TM-D3 — the wizard never holds WRITE_DAC.** Applying delegations needs WRITE_DAC on the target
OUs. The connector therefore never holds it. The wizard emits a reviewed **delegation plan** built
with the typed security-descriptor primitive (T-0149), which a customer administrator applies with
their own credential in a one-time elevated session. `[OPEN → ENH-08 spec]` under this constraint.

### 6.4 The Tier-0 object set (`tier0`, answers DM Q1) — DECISION TM-D4

`tier0` = the **computed set** ∪ **customer-designated additions**. The computed set is recomputed
on every sync and on every schema or ACL refresh. Computed entries cannot be un-designated.
Membership is computed **transitively**, never trusted from `adminCount`: SDProp sets it up to 60
minutes after the fact and never clears it when a principal leaves
([Appendix C](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)).

Computed, per forest and domain (ad-expert consult; Microsoft tier model; SpecterOps
[TierZeroTable](https://github.com/SpecterOps/TierZeroTable)):

| # | Members of `tier0` |
| --- | --- |
| C1 | Protected groups (Appendix C): Account Operators, Administrator, Administrators, Backup Operators, Domain Admins, Domain Controllers, Enterprise Admins, Enterprise Key Admins, Key Admins, Krbtgt, Print Operators, Read-only Domain Controllers, Replicator, Schema Admins, Server Operators |
| C2 | Transitive members of C1 groups (computed by walking `member`, including primary-group edges) |
| C3 | `CN=AdminSDHolder,CN=System,<domain>` |
| C4 | `krbtgt` and every RODC `krbtgt_NNNNN` (`msDS-SecondaryKrbTgtNumber` set) |
| C5 | DC computer objects: `userAccountControl` SERVER_TRUST_ACCOUNT 0x2000 or PARTIAL_SECRETS_ACCOUNT 0x4000000, corroborated by `nTDSDSA` / `msDS-isRODC` |
| C6 | The Domain Controllers OU, and every OU or container whose subtree holds a DC computer object (DCs moved out of the default OU) |
| C7 | Naming-context heads: domain, Configuration, Schema |
| C8 | Sensitive `CN=System` objects, **`CN=Directory Service,CN=Windows NT,CN=Services,<config>` (`dSHeuristics`, TM-D26 rule 9)**, including the **KDS root key container** — its keys let an attacker "generate the password for all the associated gMSAs offline", and they do not rotate ([Golden gMSA](https://www.semperis.com/blog/golden-gmsa-attack/)) |
| C9 | GPOs whose links reach a DC or a C1–C4 account, with reach as DM-23.I5 defines it: the SOM's whole subtree, enforced links passing block inheritance, loopback. This includes every GPO linked to the domain head, to a C6 OU, or to a C15 site. **DM-23.I5 confirmed:** a `gPLink`/`gPOptions` write on the domain head, a C6 OU or a C15 site is a Tier-0 write |
| C10 | PKI in the Configuration NC: enterprise CA objects (`pKIEnrollmentService`), root/AIA CA objects, the NTAuth store, certificate templates |
| C11 | Principals holding Get-Changes **and** Get-Changes-All on a domain root (DCSync), found from the domain-root DACL |
| C12 | Delegation-risk principals: unconstrained delegation, `msDS-AllowedToDelegateTo` to a DC service, or listed in a DC's `msDS-AllowedToActOnBehalfOfOtherIdentity` |
| C13 | Default-privileged groups treated as Tier 0: DnsAdmins, Cert Publishers, Exchange Trusted Subsystem / Exchange Windows Permissions (if present), **found by well-known RID or SID, or by GUID from the set, never by `sAMAccountName` (a renamed group stays Tier 0; TM-D26 rule 10)**. **Group Policy Creator Owners is sensitive, not Tier 0** (it edits only GPOs it created) |
| C14 | `AZUREADSSOACC$` (Seamless SSO) computer account |
| C15 | Site objects (`CN=Sites,CN=Configuration`) that hold a DC's server object |
| C16 | **Hybrid:** AD objects with **any** correlation (`candidate`, `matched` or `broken`, DM-20) to an Entra `tier0` principal (E1–E5 below, the TM-D25 reach closure and Entra designations included; TM-D25 rule 8). A password reset in AD reaches Entra through password hash sync or pass-through authentication. Microsoft: "Ensure that changes to these accounts can't affect the integrity of your cloud environment" ([protect M365](https://learn.microsoft.com/en-us/entra/architecture/protect-m365-from-on-premises-attacks)) |
| C17 | **Control of a root of trust (TM-D26).** Principals — resolved by token (`objectSid`, `tokenGroups`, **and `sIDHistory`**) — that hold, on the **domain head, the Configuration head, the Schema head or `CN=AdminSDHolder`**, any of: `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL`, `GENERIC_WRITE`, an all-properties or `gPLink` `WriteProperty`, all extended rights, or **ownership** of the object. WriteDACL on the domain object lets the holder "grant full control of the domain" ([BloodHound WriteDacl](https://bloodhound.specterops.io/resources/edges/write-dacl)), and so DCSync in one step. A `gPLink` write on the head reaches every DC (C9) |
| C18 | **Privileged `sIDHistory` (TM-D26).** Any security principal (user, computer, group, `inetOrgPerson`) whose `sIDHistory` holds a SID that is privileged, by RID alone and whatever the domain prefix, or that resolves to a `tier0` object. It carries that SID in its token, so the member walk (C2) misses it. `sIDHistory` holds "previous SIDs used for the object if the object was moved from another domain" ([sIDHistory](https://learn.microsoft.com/en-us/windows/win32/adschema/a-sidhistory)) |
| C19 | **Control of a Tier-0 object (TM-D27, depth 1).** Principals — by token, as C17 — that hold a takeover right (TM-D27 table) on, or own, a **C19 object**: a C1 or C13 group, a C1 account (`krbtgt`, `krbtgt_<n>` of each RODC, RID 500), a **DC computer object** (primary group 516 or 521, and the computer behind every `nTDSDSA`), the **Domain Controllers OU** (`wellKnownObjects`) and every OU or container that directly holds a DC object, and each GPO that C9 marks `tier0`. The rights are read from the object's own live DACL, never inferred from SDProp |
| C20 | **The connector's own identity and registered activeDIQ service identities (TM-D34, T-1643).** The bound principal (from Who am I on the bound session), the bound gMSA and its retrieval-list computer accounts, and the server's registry of service identities in this directory (sent as `ACTIVEDIQ_SERVICE` designations). Refused for every write kind: otherwise an operator with `reset_password` sets a known password on the connector's account and gets TM-A1 outside RBAC and audit. See [connector-own-identity-tm-d34.md](connector-own-identity-tm-d34.md) |

**Customer-designated** (not derivable from LDAP): Entra Connect servers — Microsoft: "must be
treated as a Tier 0 component"
([Entra Connect prerequisites](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-install-prerequisites));
their AD connector accounts fall out of C11 when password hash sync is on. Also Cloud Sync agent
hosts (security-architect decision: an agent can write every in-scope object, as a Connect server
can), AD CS and AD FS hosts, PAM servers, and hypervisor, backup and EDR hosts with DC-level
control. Onboarding proposes candidates and the customer confirms them. Designations are audited
and need step-up.

**Entra `tier0`** (refines DM-35.I5). The guard of TM-D2 refuses every write to:

| # | Members of Entra `tier0` | Why |
| --- | --- | --- |
| E1 | Holders of **any** Entra directory role, active or PIM-eligible, at any scope — not only the roles labelled PRIVILEGED | Graph already refuses app-only sensitive actions on admin-role holders (§6.6), so the wider set costs no function. Labels change over time. Reading eligibility through `RoleManagement.Read.Directory` is `[UNVERIFIED — lab G6]` |
| E2 | Role-assignable groups (`isAssignableToRole`), their members and their owners — **active, PIM-for-Groups eligible, or holding an assignment schedule** — and everything the TM-D25 reach closure adds | Membership is role assignment ([groups-concept](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept)). PIM for Groups lets an eligible member or owner activate it, and Microsoft warns that "less-privileged administrators … might be able to reset a user's credentials and then activate the assignment on their behalf" ([PIM for Groups](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)) |
| E3 | Owners of app registrations or service principals that hold a directory role or a §6.6 deny-list permission | An owner can add a credential (`addKey`) and act as the app (§6.6) |
| E4 | The hybrid control set: holders of Hybrid Identity Administrator and Hybrid Administrator (sync features, SOA transfer, [user SOA](https://learn.microsoft.com/en-us/entra/identity/hybrid/how-to-user-source-of-authority-configure)); Directory Synchronization Accounts; the sync clients' service principals | Whoever controls sync passes every correlation check (DM-20.I6; §6.8) |
| E5 | Entra objects with **any** correlation to an AD `tier0` object (C1–C16) | Writes on the cloud side (password writeback) can reach AD `[UNVERIFIED — lab]`; fail closed |

Customer-designated Entra additions: emergency-access (break-glass) accounts, and the groups that
Conditional Access policies exclude. A designated group designates its reach, not only itself (TM-D25
rule 6). **Protection is wider than authority:** for `tier0`, any correlation counts, even
`candidate`; for authority, only `matched` counts (§6.8).

**E2 and designated groups in full — DECISION TM-D25 (T-0111).** T-0095 counted only *active*
members and owners of role-assignable groups, and matched a designated group by its own id. Both
are too narrow. A user who is only *eligible* for membership of a role-assignable group that holds
Global Administrator is not a member. Reset their password and the attacker activates the
membership. Microsoft's role-holders cannot do this: "no other users can change the credentials of
the members and owners of the group, including eligible members and owners who haven't activated
yet" ([PIM for Groups](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)).
Our guard has to match that.

1. **Reach closure.** The seed set R is every role-assignable group plus every customer-designated
   group. For each group G in R, `tier0` gains: (a) G itself; (b) G's members, direct for
   role-assignable groups (they cannot nest: "A group can't be added as a member of a
   role-assignable group", [groups-concept](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept)) and **transitive** for
   designated groups; (c) G's owners; (d) every principal of a PIM-for-Groups **eligibility
   schedule or assignment schedule** on G, with `accessId` `member` or `owner`. A group found in (d)
   joins R. Microsoft: "One group can be an eligible member of another group, even if one of those
   groups is role-assignable. If a user is an active member of Group A, and Group A is an eligible
   member of Group B, the user can activate their membership in Group B" (PIM for Groups page). Its
   members, owners and schedules follow. Service principals found anywhere in the closure seed
   E3's owner closure, as role holders do today. The walk runs to a fixpoint over a visited set. The
   basis is E2 for reach from a role-assignable seed and `Designated` for reach from a designated
   seed; both apply when both do.
2. **Which schedules count.** Every schedule Graph returns counts, whatever its `status`, unless
   `scheduleInfo.expiration.endDateTime` is before the snapshot's `computed_at`. Future-dated and
   pending-approval schedules count. Approval gates the activation, not our write, and the reset
   would hand the attacker the approved activation. An `accessId` or principal type the classifier
   does not know fails the snapshot (T-0095's rule for unknown types).
3. **Reads (RT-4, §6.6 row).** Per group in R:
   `GET /identityGovernance/privilegedAccess/group/eligibilitySchedules?$filter=groupId eq '{id}'`
   and the same for `assignmentSchedules`. The API "requires the `$filter` (`eq`) query parameter to
   scope the request to a **principalId** or a **groupId**"
   ([eligibilitySchedules](https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-eligibilityschedules?view=graph-rest-1.0),
   [assignmentSchedules](https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-assignmentschedules?view=graph-rest-1.0)).
   The filter goes through the OData builder ([`safe-primitives-odata.md`](safe-primitives-odata.md)),
   never through string formatting. The assignment read is needed because a future-dated active
   assignment is not a member yet, so `members` cannot show it. **Per write**, the classifier also
   reads both endpoints with `principalId eq '{target}'`. A direct schedule created since the
   snapshot is then still refused, as TM-D23 rule 10 does for direct C9 links. Reach through a group
   created since the snapshot is a set basis (TM-R16).
4. **Fail mode: refuse every Entra write.** Both reads are **required**, not optional, whenever any
   Entra write feature is enabled. Onboarding refuses to activate Entra writes without them, as for
   the pre-flight row. At run time, a failed read on any group in R fails the whole snapshot. The
   classifier then answers `{tier0, unknown}` for every target, so every Entra write is refused and
   connection health names the failing read. The narrower mode the ticket floated (refuse writes
   only to members of role-assignable groups) is **rejected**. An eligible-only principal is by
   definition not a member, so that mode protects nobody the threat is about. This is TM-D2's
   default fail-closed posture. It accepts no customer risk and needs no CEO decision. It does cost
   availability: Entra writes stop until the read recovers.
5. **Tenants without the PIM licence.** PIM for Groups needs Microsoft Entra ID P2 or ID Governance.
   When that licence lapses, "Eligible role assignments are removed" and "Active time-bound
   assignments become active permanent", and Microsoft says this applies to PIM for Groups
   ([licensing](https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals)). An
   unlicensed tenant therefore has nothing to activate, and every scheduled access is already a
   plain member. An "unlicensed" answer counts as an empty schedule set only when **both** of these
   hold: (a) the response matches the exact status and error code that lab G11 recorded for an
   unlicensed tenant; (b) `GET /subscribedSkus` (already granted, §6.6) shows no enabled service plan
   that carries PIM. The plan ids are `[UNVERIFIED — lab G11]`. If (a) and (b) disagree, or G11 has
   not run, the answer is a read failure under rule 4. Connection health then states "PIM for
   Groups: not licensed, eligibility treated as empty", so the customer sees the assumption.
6. **Designated groups: transitive members are `tier0` (decided).** Conditional Access applies an
   exclusion to nested members. Under "Exclude users" Microsoft says "Policy is applied to nested
   users and groups"
   ([CA users and groups](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-users-groups)).
   Resetting the password of a transitive member of a CA-excluded group gives a sign-in that skips
   the policy, the break-glass bypass. Owners count too, because an owner can add a member. A
   designation cannot be narrowed to "the group only", since protection is wider than authority.
   The same rule holds for a customer-designated **AD** group: its transitive members, walked as in
   C2 (including primary-group edges), are `tier0`.
7. **Dynamic groups anywhere in a designated closure (amended by T-0230).** In a dynamic group,
   membership follows `membershipRule`, so a property write on any user can add that user.
   Microsoft gives the same reason for barring dynamic role-assignable groups: "Automated
   population of dynamic membership groups could lead to an unwanted account being added to the
   group" (groups-concept). Microsoft's own dynamic-rules page now carries the same warning: "the
   security of that group's membership depends on who can modify the attributes referenced in the
   rule", in Entra and "in any connected source directories"
   ([dynamic membership rules](https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership)).
   PIM for Groups also excludes dynamic groups (PIM for Groups page), so rule 1(d) is empty for
   them.

   **7a. Scope: the closure, not the seed.** The original wording covered "dynamic designated
   groups" only. That left a hole, because rule 6 makes the *transitive* members of a designated
   group `tier0`. A dynamic group nested inside a designated group (at any depth, by any edge the
   rule 1 and rule 6 walk follows) puts its computed members in the same Conditional Access
   exclusion. A property write that adds a user to it is the same bypass as a write that adds the
   user to the seed. **Rule 7 therefore applies to every dynamic group (`groupTypes` contains
   `DynamicMembership`, user or device kind) visited by the rule 1 / rule 6 walk from any
   designated seed, whatever its depth and whether or not it is itself designated.** The rule sets
   of all of them are merged into one `RuleScope`. A dynamic group reached only through a path the
   walk cannot read (a failed read) is a snapshot failure under rule 4, so every Entra write is
   refused. Role-assignable seeds cannot nest groups (rule 1(b)) and so add no dynamic groups.
   `membershipRuleProcessingState = Paused` does not exempt a group: resuming applies the rule
   to the property values written meanwhile.

   **7b. Lexing.** The connector reads `membershipRule` of each such group
   ([group resource](https://learn.microsoft.com/en-us/graph/api/resources/group?view=graph-rest-1.0))
   and extracts the referenced property names with a lexer for the rule grammar, never a regex and
   never by evaluating the rule. Per write it **re-reads** `membershipRule` and
   `membershipRuleProcessingState` of every closure dynamic group, so a rule edited since the
   snapshot is seen (a dynamic group newly nested since the snapshot is a set basis, TM-R16). Three
   cases refuse every user (or device) property write, create, invite and licence write in the
   tenant until the rule changes or the nesting or designation is removed: a rule the lexer
   cannot fully tokenise; a rule that names a property absent from the mapping table in 7g (an
   unknown property cannot be proved harmless); and a rule that refers to group membership (a
   `memberOf` operator, `user.memberOf -any (group.objectId -in [...])`, which Microsoft lists as
   preview). For the third case the write set also includes **group membership writes** on any
   group, since adding a user to any group can satisfy the rule `[UNVERIFIED — lab G13]`.

   **7c. `Direct Reports for` rules.** The whole-rule form `Direct Reports for "{objectId}"`
   has no `user.` property, so a lexer that only collects `user.x` tokens would read it as empty.
   Microsoft: "For the rule to work, make sure that the `Manager` property is set correctly for
   users in your organization", and "the manager is also added to a direct reports dynamic group"
   (dynamic membership rules). The lexer must recognise the form and record the dependency
   `user.manager` (the manager's objectId is also recorded, for the report only). Any write that
   sets or clears a user's `manager` is then refused, on **every** user: Graph
   `PUT /users/{id}/manager/$ref` and `DELETE /users/{id}/manager/$ref`, and for synced users the
   AD attribute `manager` (7f). A write to the *manager's own* properties changes nothing here. A
   rule that tokenises to no property and is no recognised whole-rule form is "cannot tokenise"
   under 7b.

   **7d. Create and invite are writes of every property.** A new object gets values for properties
   the caller never named, and a rule can match on the *absence* of a value. So create is not
   "set these keys". Microsoft's own examples include `user.objectId -ne null` (every user),
   `user.department -eq null` (null is a supported value), `user.assignedPlans -all
   (assignedPlan.servicePlanId -eq null)` ("selects all users who have no assigned service
   plan") and `(user.objectId -ne null) -and (user.userType -eq "Member")`; "this rule adds
   business-to-business guest users and member users". On creation or B2B invitation the object
   receives `objectId`, `userType`, `accountEnabled`, `userPrincipalName`, `displayName`,
   `mailNickName`, `mail` and `otherMails` (invite), and the empty `assignedPlans`, and every
   other rule property starts null. **Decision: while any dynamic group is in a designated
   closure, `POST /users`, `POST /invitations` and the AD equivalent (create of a user or
   inetOrgPerson in a synced scope, 7f) are refused (`designated_dynamic_rule`, operation
   `create`).** The guard does not try to prove that a particular rule cannot match a new object:
   that needs a sound negation, null and `-not` precedence analysis, and a lexer error there is a
   bypass. A later ADR may narrow this with lab proof. Cost: tenants that nest a dynamic group in
   a Conditional Access exclusion cannot provision or invite users through activeDIQ, and
   connection health says why. No customer risk is accepted, so no CEO decision is needed. Device
   create is not an activeDIQ operation in v1; if one is added it follows the same rule.

   **7e. Licence assignment writes `user.assignedPlans`.** A rule over `assignedPlans` reads
   `service`, `servicePlanId` and `capabilityStatus`. Microsoft: "Service plans aren't the same as
   licenses or products". Assigning a licence changes the plans, and which plans are enabled
   depends on the SKU and its `disabledPlans`. The guard treats these as writes of
   `assignedPlans`: `POST /users/{id}/assignLicense` (add, remove, or change `disabledPlans`),
   **and** `POST /groups/{id}/assignLicense` (group-based licensing changes the plans of every
   member of the group, so the *target group* need not be in the closure). Both are refused when
   any closure rule references `assignedPlans`, and under the RefuseAll cases of 7b. A rule that
   keys on the product the user holds is therefore guarded the same way, on the same path.
   `assignedPlans` is "Read-only" in Graph (user resource), so licence actions are the only
   direct write path; plan state also moves without our write when a licence expires, which is
   outside the guard.

   **Amended by T-0240 (from the T-0238 review): group-based licensing moves plans through
   membership, and licence processing can recalculate `mail` and `proxyAddresses`.** Microsoft:
   licence changes on a group are processed for its members, and the licence update can
   recalculate the user's `mail` and `proxyAddresses`
   ([group licences](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/manage-group-licenses?view=o365-worldwide)).
   So adding a user to a group that carries group-based licensing is a write of `assignedPlans`,
   `mail` and `proxyAddresses`, and the target group need not be in the closure; the connector
   cannot tell which groups are licensed (a tenant fact), so it assumes any group may be. Rules:
   (1) `GROUP_MEMBERSHIP` on any group, either plane, is refused when the merged scope holds
   `memberOf`, **or RefuseAll for any cause** (an unknown property, an unlexable rule), **or**
   `user.assignedPlans`, `user.mail` or `user.proxyAddresses`. (2) `ASSIGN_LICENSE` (user or
   group) is refused when the scope holds `assignedPlans`, `mail` or `proxyAddresses`, or under
   RefuseAll. (3) A rule on other properties (a `city` rule) leaves group membership writes
   allowed: that is the negative twin. Cost: tenants whose Conditional Access exclusion nests a
   dynamic group over those properties cannot change group membership through activeDIQ; connection
   health says why. Residual: licence state also moves with no write of ours (expiry, an admin in
   the portal), outside the guard (TM-R19). Which groups carry licences, and the exact recalculation
   of `mail` and `proxyAddresses`, are `[UNVERIFIED — lab G14]` (T-0075); the refusal does not wait
   for the lab (safe direction).

   **7f. Hybrid: an AD write to a synced user is an Entra property write.** For hybrid tenants an
   on-prem write by activeDIQ to a synced user flows through Microsoft Entra Connect to the cloud
   object and can add that user to a closure dynamic group. That user is not in the closure, so
   rule 8 (correlation to a closure *member*) does not cover it. Microsoft warns the same way for
   "attributes synced from on-premises Active Directory". **The same `CheckPropertyWrite` check
   applies on the AD write path.** The AD write's LDAP attribute names are mapped to the Entra
   rule properties they flow to, using the Entra Connect attribute flows (the synchronised
   attribute list is the sourced basis:
   [attributes synchronized](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-sync-attributes-synchronized)).
   The AD-side vocabulary is fixed in the 7g table. Three AD writes need a note: (1) `userAccountControl`
   with `UF_ACCOUNTDISABLE` flows to `accountEnabled` (listed on the page); (2) a **move or
   rename** (`ModifyDN`, the pseudo-attribute `distinguishedName`) changes
   `onPremisesDistinguishedName`, which is a supported rule property, so a rule on an OU path is
   moved into or out of by an OU move; (3) group-membership writes on a synced group matter
   only under the `memberOf` case of 7b and under rule 8. The guard applies to every synced user
   and device whether or not it is correlated, in any correlation state. Whether a given
   attribute is in the customer's Connect scope and whether the flow is default are tenant facts
   the connector does not know, so the guard assumes the default flow: an attribute filtered out
   of sync is refused too (safe direction). `[UNVERIFIED — lab: each flow, including the
   `co`/`c` to `country` flow and the rename and move cases, against a lab Entra Connect]`.

   **7g. Mapping table: rule property to write paths (closed, versioned, in code).** Rule
   property names are not Graph write names. The guard keeps one table, `ruleprops v1`, with a
   row for every property Microsoft lists as usable in a rule, the Graph write path that sets it,
   and the AD LDAP attribute whose sync reaches it. A property in a rule that has no row is
   "unknown" and is RefuseAll (7b). A write key that is in no row can influence no rule and is
   not refused by rule 7. A drift test compares the table with Microsoft's list.

   | Rule property (user) | Graph write path | AD attribute whose sync reaches it |
   | --- | --- | --- |
   | `department`, `companyName`, `givenName`, `surname`, `jobTitle`, `city`, `state`, `streetAddress`, `postalCode`, `country`, `displayName`, `employeeId`, `preferredLanguage`, `usageLocation`, `userPrincipalName`, `userType`, `accountEnabled`, `mail`, `mailNickName` | the same-named key of `PATCH /users/{id}` (`mailNickName` is Graph `mailNickname`) | `department`, `company`, `givenName`, `sn`, `title`, `l`, `st`, `streetAddress`, `postalCode`, `co`, `c` and `countryCode` for `country` and `usageLocation` `[UNVERIFIED]`, `displayName`, `employeeID`, **`preferredLanguage` for `preferredLanguage`** (synced: SharePoint Online, Teams and Dynamics tables of the [attributes synchronized](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-sync-attributes-synchronized) page), none for `userType`, `userPrincipalName`, `userAccountControl` bit 2, `mail`, `mailNickname` |
   | `mobile` | `mobilePhone` | `mobile` |
   | `telephoneNumber` | `businessPhones` | `telephoneNumber` |
   | `facsimileTelephoneNumber` | `faxNumber` | `facsimileTelephoneNumber` |
   | `physicalDeliveryOfficeName` | `officeLocation` | `physicalDeliveryOfficeName` |
   | `otherMails` | `otherMails` | none |
   | `proxyAddresses` | not directly writable: Graph `mail` changes it ("Changes to the mail property update this collection") | `proxyAddresses`, `mail` |
   | `sipProxyAddress` | `imAddresses` is read-only `[UNVERIFIED]` | `msRTCSIP-PrimaryUserAddress` `[UNVERIFIED]` |
   | `passwordPolicies` | `passwordPolicies` | none |
   | `employeeHireDate` | `employeeHireDate` | none |
   | `extensionAttribute1` to `15` | key `onPremisesExtensionAttributes` (a container; any subkey counts) | `extensionAttribute1` to `15` |
   | `extension_<appId>_<name>` | the same-named key | the directory-extension attribute the customer maps (Connect option) |
   | `objectId` | server-assigned on create (7d) | none (create) |
   | `assignedPlans` | `assignLicense` on user or group (7e) | none |
   | `onPremisesDistinguishedName`, `onPremisesSecurityIdentifier`, `dirSyncEnabled` | read-only in Graph | `distinguishedName` (move or rename), none, none |
   | `manager` (`Direct Reports for`, 7c) | `PUT` or `DELETE /users/{id}/manager/$ref` | `manager` |
   | `memberOf` | group membership writes (7b) | `member` (synced groups) |
   | **device:** `extensionAttribute1` to `15` | key `extensionAttributes` (container) on `PATCH /devices/{id}` ([device update](https://learn.microsoft.com/en-us/graph/api/device-update?view=graph-rest-1.0)) | none for cloud; hybrid-joined devices are written by their agent, not by activeDIQ |
   | **device:** `displayName`, `accountEnabled`, `deviceCategory`, others | same-named key | `displayName` and `userAccountControl` for the computer object |
   | **device:** `deviceOSType`, `deviceOSVersion` | same-named key | `operatingSystem` for `deviceOSType`, `operatingSystemVersion` for `deviceOSVersion` (Windows 10 section of the attributes-synchronized page) |

   **Canonical write keys (T-0240).** A write key must be canonical or the guard refuses the write
   (a key the table cannot recognise would otherwise match no row and pass). AD plane: an ASCII
   letter, then ASCII letters, digits or `-`. This refuses LDAP attribute-description options
   (`displayName;binary`), numeric OIDs (`1.2.840.113556.1.2.13`; both forms are valid LDAP
   attribute descriptions, [RFC 4512 §2.5](https://www.rfc-editor.org/rfc/rfc4512#section-2.5)),
   leading or inner whitespace, the empty key and non-ASCII. Entra plane: an ASCII letter, then
   letters, digits or `_`, with at most one `.`-separated sub-key of the same form
   (`onPremisesExtensionAttributes.extensionAttribute9`). Implementation: character loops, no
   regex; the check runs before any short-circuit, so it applies when no closure exists and on a
   nil set. Matching against the table is case-insensitive. Key-forwarding write kinds (bulk
   modify, CSV import) are the reason: they pass operator-chosen names.

   Rows marked `[UNVERIFIED]` stay refused-by-default (the property is treated as reaching the
   rule) until the lab confirms them. The container rule is the one that bit T-0225's first
   attempt: the rule says `user.extensionAttribute5`, Graph writes `onPremisesExtensionAttributes`.
   A write whose key is the container is refused if the rule uses **any** `extensionAttributeN`,
   because the typed patch could set any of them (and for on-prem-synced users the container is
   "Read-only" in Graph; the authority is the AD attribute).

   **7h. Proof.** Table tests in "Proof TM-F-T0GUARD (T-0230 additions)", each with a negative twin.
   **Residual (new TM-R19, accepted):** (1) the guard sees only activeDIQ's writes. A customer
   admin, a user's own SELF write to a synced attribute, or an HR feed can still add a user to a
   dynamic group, and the post-write check cannot catch ours because rule evaluation is
   asynchronous. Microsoft's advice (audit write permission of every rule attribute) goes in the
   onboarding report. (2) A dynamic group created and nested since the snapshot (TM-R16). (3)
   Availability: create, invite and licence writes stop when a closure dynamic group exists.

8. **Hybrid.** C16 and E5 cover the whole closure. An AD object correlated to any principal in it
   is C16. An AD group correlated to a designated or role-assignable-reach Entra group is C16,
   because its AD membership drives the cloud membership. (PIM for Groups excludes "groups
   synchronized from on-premises", so rule 1(d) never applies to those.)
9. **Conditional Access candidates.** If the customer grants the optional
   `Policy.Read.ConditionalAccess` (§6.6), onboarding and every health check list the users and
   groups that enabled or report-only Conditional Access policies exclude. They then propose the
   ones not yet designated. These are proposals, not computed members: designation stays a
   customer act with step-up (above). A computed entry could not be un-designated, and a large
   "exclude all contractors" group would then block routine work with no way out.

**How C16, E5 and designations are enforced (TM-D23).** These bases exist only on the server, so
they reach the connector through the request rather than through its own reads. They are the only
`tier0` facts where the connector depends on the server for the fact itself.
- **Server (TM-D2 check 1).** It computes C16 and E5 from DM-20 on every sync, in every correlation
  state, and refuses at Plan. It also re-checks the target's correlation live (DM-20.I5).
- **Connector (TM-D2 check 2).** It receives a `CorrelationStatement` for each touched object and
  the relevant designations in every `Plan` and `Apply`. It uses them under TM-D23 rules 1 to 8:
  missing, stale, unbound, contradictory or inconsistent context is refused or counts as `tier0`.
  The context can only widen the connector's own set. Within a verification epoch it ratchets, and
  `VerifyConnection` receives the same sets as `designated_tier0` and `correlated_tier0`.
- **What remains.** A compromised server that omits a fact the connector was never told is not
  detected (TM-R14). For E5, the Entra connector shares the server's process in every v1
  deployment, so check 2 adds nothing against compromise there.

Marker heuristics, such as refusing any object that carries `ms-DS-ConsistencyGuid`, are rejected
(contract §8.3 option d). The attribute outlives sync scope, C16 is empty by definition on AD-only
deployments, and the heuristic would refuse ordinary hybrid writes without closing the omission.

**Roots of trust, `sIDHistory`, and three C-list repairs — DECISION TM-D26 (T-0227, from the T-0093 review).**
C11 finds a principal that *already* holds DCSync. It misses the principal that can *give itself*
DCSync, and the account that holds a Tier-0 SID without being a member of anything. Both reach the
same end, so both are `tier0`. Ten rules bind the classifier (`internal/connector/tier0`, build ticket
raised from T-0227), the server guard and connector contract §8.1.

1. **C17 object set.** The domain head of every domain in the forest, the Configuration head, the
   Schema head (C7) and `CN=AdminSDHolder,CN=System` (C3). WriteDACL on AdminSDHolder is control of
   every protected account: SDProp copies its DACL onto them
   ([Appendix C](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)).
2. **C17 rights.** A principal is `tier0` if its token holds, on any C17 object, an allow ACE whose
   mask includes `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL` or `GENERIC_WRITE` (generic bits and the
   mapped specific bits both count); a `WriteProperty` ACE with no `ObjectType` (all properties) or
   with the `gPLink` GUID (the GUID is `f30e3bbe-9ff0-11d1-b603-0000f80367c1` on Windows Server 2025, confirmed in T-0076; the classifier still takes it from the
   schema, never a constant); or all extended rights. Any **one** is enough: unlike C11, these do not
   combine. The rights come from the typed security-descriptor primitive (T-0149), through the
   effective-rights helper of SD-R11. The hand-rolled ACE reader in `ad_sd.go` is not extended; T-0149
   deletes it.
3. **C17 ownership.** The owner SID of a C17 object, expanded by token, is `tier0` unless it is a C1
   principal already. The owner holds implicit `READ_CONTROL` and `WRITE_DAC`, "unless" the DACL
   names OWNER RIGHTS (SD-R11, [MS-DTYP 2.5.3.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/4f1bbcbb-814a-4c70-a11e-2a5b8779a6f9)),
   and `dSHeuristics` character 29 (BlockOwnerImplicitRights, [MS-ADTS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5))
   can change that. The classifier **ignores both**: the owner is `tier0` in every case. Over-approximation
   is the safe side, and an OWNER RIGHTS ACE is not a reason to trust a non-C1 owner.
4. **Callback ACEs (types 0x09 and 0x0B).** An allow callback ACE (0x09 `ACCESS_ALLOWED_CALLBACK`, 0x0B
   `ACCESS_ALLOWED_CALLBACK_OBJECT`; the SD primitive decodes them as `Callback` and never evaluates
   them, SD-H06) counts as an **unconditional** allow for C11 and C17: a condition can only narrow a
   grant. A deny callback ACE (0x0A, 0x0C) is ignored: it is never assumed to apply. A callback ACE
   the decoder cannot parse is a snapshot error, so the object fails closed. This replaces the
   skip in `ad_sd.go` that T-0093 found.
5. **Token, not account.** C11 and C17 both match an ACE trustee against the candidate's `objectSid`,
   its `tokenGroups` **and every `sIDHistory` SID**, and against the transitive members of the trustee
   group, with the C11 split-grant intersection kept for Get-Changes and Get-Changes-All. An ACE that
   names a SID which is in someone's `sIDHistory` therefore makes that account `tier0`. The
   unresolved-SID rule of T-0093 finding 2 applies unchanged to C17: only the explicit ignore list
   (SYSTEM, Enterprise DCs, SELF, Creator Owner, orphans under the bound domain prefix) may be skipped;
   Everyone or Authenticated Users holding a C17 right makes every security principal `tier0` or fails
   the snapshot with an error that names the SID.
6. **C18 privileged SIDs.** A `sIDHistory` value is privileged when: (a) its RID is that of a C1 or C13
   well-known group or account — 500, 502, 512, 516, 517, 518, 519, 521, 525, 526, 527 and the built-in
   S-1-5-32 groups of C1 — **whatever the domain prefix**, because a foreign or decommissioned domain's
   -512 is honoured wherever SID filtering is off (inside a forest it is off; [SID filtering](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc772633(v=ws.10))
   `[UNVERIFIED — doc not re-read; lab]`); or (b) it resolves, in any domain of the forest through the
   Global Catalog, to an object that is `tier0` by any other basis (a C11 or C17 holder, a customer
   designation). An unresolvable value with RID ≥ 1000 is **not** `tier0` (migrated users carry such SIDs
   by the thousand), and is reported as `SIDHISTORY_UNRESOLVED` on the health page.
   **Implementation (T-0345):** a value whose domain prefix is another domain of the forest is looked up
   through the GC (`ad.OpenGC`, a read-only resolver: LF-33 still bars every Session from the GC). The GC
   cannot show another domain's ACLs or nested membership (`adminCount` is not in the default partial
   attribute set), so a value that *resolves* there is `tier0` (basis C18) unless a positive
   classification says otherwise; a prefix outside the forest is unresolved; a failed lookup, or no GC
   configured, fails the snapshot (rule 8). Customer designations are applied inside C18.
7. **C18 applies to groups.** A group whose `sIDHistory` holds -512 gives its members that SID. Every
   member of such a group is `tier0` (C2 walks from it). The classifier lists `sIDHistory` with a
   presence query through the filter builder (`(sIDHistory=*)`), never a hand-built string. The
   attribute is indexed and in the Global Catalog ([sIDHistory](https://learn.microsoft.com/en-us/windows/win32/adschema/a-sidhistory)).
8. **Fail mode.** Unreadable `sIDHistory`, an unreadable owner or DACL on a C17 object, a failed GC
   lookup, or an ACE that the primitive flags `Unknown` for a C17 right: the snapshot fails closed. A
   target is `tier0` (basis `UNKNOWN`) and every write is refused, as TM-D2 already requires. C17 and
   C18 are **live** bases in the connector's Step 7 table (§8.1) — the same class as C11, so
   TM-R16's window does not widen to them. This adds a row to CC-WRITE-15: a target that was granted
   WriteDACL on the domain head, or had a privileged `sIDHistory` added, after the last verification
   is refused `LIVE_REREAD`.
9. **C8 and `dSHeuristics`.** The `CN=Directory Service` object is `tier0`: it holds `fLDAPBlockAnonOps`
   (7), `fAllowAnonNSPI` (8), `fDontStandardizeSDs` (12), `dwAdminSDExMask` (16) and
   `BlockOwnerImplicitRights` (29)
   ([MS-ADTS dSHeuristics](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5)).
   The health page also reports non-default values of those five, without changing the C-list: a
   nonzero `dwAdminSDExMask` stops SDProp protecting some operator groups, and C1 never relied on
   `adminCount`.
10. **C13 identity.** C13 members are matched by well-known RID or SID (Cert Publishers is RID 517), and
    by `objectGUID` from a set pinned at the first discovery for groups with no well-known RID
    (DnsAdmins, the Exchange groups). Renaming a group does not remove it. An object that *later*
    takes a C13 name is `tier0` as well; the classifier never drops a pinned GUID. An onboarding
    finding appears when no `DnsAdmins` can be found in a domain that hosts AD-integrated DNS zones.

**Proof TM-F-T0GUARD (T-0230 additions).** Each row has a negative twin (the same write with no closure dynamic group, or with an unrelated property) that is allowed. Graph is the connector's fake; AD is the Samba lab; the Connect flows need a lab `[UNVERIFIED — lab]`.

| Test | Setup | Expect |
| --- | --- | --- |
| T0-DYN-NEST | designated seed S contains group N, which contains dynamic group D with rule `user.department -eq "X"` (depth 1, then 3) | `department` write on any user refused `designated_dynamic_rule`; the same with D outside the closure is allowed |
| T0-DYN-NEST-FAIL | the read of N's members fails | snapshot error; every Entra write refused |
| T0-DYN-DEVICE | D is a device group with `device.extensionAttribute3` | `PATCH /devices` key `extensionAttributes` refused; `displayName` allowed |
| T0-DYN-DR | D's rule is `Direct Reports for "<id>"` | `PUT` and `DELETE /users/{any}/manager/$ref` refused; `jobTitle` allowed; the lexer does not return an empty scope |
| T0-DYN-DR-AD | same, synced user | AD write of `manager` refused; `title` allowed |
| T0-DYN-CREATE | D's rule is `user.department -eq "X"`; request `POST /users` with no department | refused `create`; no closure dynamic group: allowed |
| T0-DYN-INVITE | D's rule is `user.userType -eq "Guest"` | `POST /invitations` refused |
| T0-DYN-NULL | D's rule is `user.department -eq null` | create refused (the new object matches by absence) |
| T0-DYN-LIC | D's rule uses `assignedPlans`; user and group `assignLicense` | both refused; a rule on `city` only: allowed |
| T0-DYN-LIC-GROUPMEMBER | rule uses `user.assignedPlans` (second run: `user.mail`, third: `user.proxyAddresses`); `GROUP_MEMBERSHIP` on any group, **on both planes** (Entra fake and AD) | refused on each; also refused under RefuseAll (unknown property); `ASSIGN_LICENSE` refused under a `mail` or `proxyAddresses` rule; twin: a rule on `city` only allows `GROUP_MEMBERSHIP` |
| T0-DYN-KEY | rule `user.displayName`; AD keys `displayName;binary`, ` displayName`, `1.2.840.113556.1.2.13`, empty, inner space, leading digit, non-ASCII; Entra keys `a.b.c`, `a..b` | all refused on both planes, even with no closure; twins: `onPremisesExtensionAttributes.extensionAttribute9` (Entra) and a hyphenated attribute (AD) are accepted as canonical |
| T0-DYN-EXT | rule `user.extensionAttribute5`; write key `onPremisesExtensionAttributes.extensionAttribute9` | refused (container rule); device rule with `extensionAttributes` refused |
| T0-DYN-MAP | every row of `ruleprops v1` | each Graph write key and each AD attribute in the row is refused when its rule property is in a closure rule; drift test against the Microsoft list fails on a new property |
| T0-DYN-UNKNOWN | rule names a property absent from the table | RefuseAll for writes, create, invite, licence |
| T0-DYN-UNLEX | unterminated string; a rule that tokenises to no property | RefuseAll |
| T0-DYN-MEMBEROF | rule uses `user.memberOf -any (...)` | every property write and every group membership write refused `[UNVERIFIED — lab G13]` |
| T0-DYN-AD-HYBRID | synced, uncorrelated, non-closure user; rule `user.jobTitle`; AD write of `title` | refused; `description` allowed; `ModifyDN` refused when the rule uses `onPremisesDistinguishedName` |
| T0-DYN-AD-UAC | rule `user.accountEnabled -eq true`; AD write toggling `ACCOUNTDISABLE` | refused |
| T0-DYN-LIVE | rule edited after the snapshot to reference `city`; then a `city` write | refused on the per-write re-read |
| T0-DYN-PAUSED | `membershipRuleProcessingState = Paused` | rule still counts |

**Proof TM-F-T0GUARD (T-0227 additions).** Table tests, each with a negative twin, then a lab run:

| Test | Setup | Expect |
| --- | --- | --- |
| T0-C17-DACL | user `u` holds WriteDACL on the domain head only | `u` is `tier0` basis C17; control `v` with ReadProperty only is not |
| T0-C17-OWN | each of WriteOwner, GenericAll, GenericWrite, all-property WriteProperty, `gPLink` WriteProperty | each is `tier0`; a `WriteProperty` on `description` is not |
| T0-C17-OWNER | owner of the domain head is a non-C1 user; an OWNER RIGHTS ACE exists for it | the owner is `tier0` either way |
| T0-C17-GROUP | the right is granted to a group; the user is a nested member, or only primary-group member | the user is `tier0` |
| T0-C17-ADMINSDH | WriteDACL on AdminSDHolder; same on the Configuration head | `tier0` |
| T0-C17-BROAD | Authenticated Users holds WriteDACL on the domain head | every principal `tier0` or snapshot error naming the SID |
| T0-C17-NOTSPLIT | a C17 right and a C11 half-grant to two different users | the first only is `tier0` for C17 and neither is `tier0` for C11 |
| T0-CB-CALLBACK | type 0x09 and 0x0B ACEs grant Get-Changes+All or WriteDACL; an 0x0A deny callback on the same | grantee `tier0`; the deny does not remove it; a malformed callback ACE fails closed |
| T0-C18-DA | `u.sIDHistory` holds `<old-domain>-512`; again with `-519` and with `S-1-5-32-544` | `tier0` basis C18; `u` is a member of nothing |
| T0-C18-PREFIX | a SID with an unknown domain prefix and RID 512; and one with RID 1105 | the first is `tier0`; the second is not, and `SIDHISTORY_UNRESOLVED` is reported |
| T0-C18-GROUP | group `g` has `-512` in `sIDHistory`; `u` is its member | both `tier0` |
| T0-C18-ACE | a C17 ACE names `S-…-1105`, and `u.sIDHistory` holds it | `u` is `tier0` |
| T0-C18-FAIL | `sIDHistory` read denied; GC lookup fails | snapshot error, `tier0` |
| T0-C8-DSH | `CN=Directory Service` | `tier0` |
| T0-C13-RENAME | DnsAdmins and Cert Publishers renamed; a decoy named `DnsAdmins` created | the renamed groups and the decoy are `tier0`; Cert Publishers found by RID |
| T0-C17-LIVE | WriteDACL granted after Verify, then a write on that user | refused `LIVE_REREAD` basis C17 (CC-WRITE-15) |

Samba proves the LDAP and `sIDHistory` semantics, **not** the Windows ACL behaviour: DACL, owner and
callback cases need the Windows lab (T-0226 carries them) `[UNVERIFIED — Windows lab]`.

**Control of the other Tier-0 objects — DECISION TM-D27 (T-0235, answers TM-Q29; ad-expert consult).**
C17 stops at the roots of trust. The same attacker goal is reached by a shorter path: add oneself to Domain
Admins, set a known `krbtgt` password, write a DC's `msDS-KeyCredentialLink`, or link a GPO to the Domain
Controllers OU. Eleven rules bind the classifier, extending TM-D26.

1. **C19 object set** is the one in the C19 row. DC computer objects come from the primary-group edge and from
   `nTDSDSA`, never from the OU alone, so a DC moved out of its OU stays in. C19 is evaluated per domain and
   per RODC.
2. **Rights that make a trustee `tier0`, per object class.** Any **one** is enough. Every class: `WRITE_DAC`,
   `WRITE_OWNER`, `GENERIC_ALL`, `GENERIC_WRITE` (generic and mapped bits), an all-properties `WriteProperty`,
   and **ownership** (TM-D26 rule 3 applies: OWNER RIGHTS is ignored).

   | Class | Additional rights |
   | --- | --- |
   | Group (C1, C13) | `WriteProperty` on `member`; the Self-Membership validated write (`bf9679c0-0de6-11d0-a285-00aa003049e2`) for a trustee that is not already `tier0` (such a trustee can add only itself, which is the same outcome) |
   | `krbtgt`, RID 500 and other C1 accounts | Reset Password (`00299570-246d-11d0-a768-00aa006e0529`); `WriteProperty` on `unicodePwd`, `msDS-KeyCredentialLink`, `servicePrincipalName` or `userAccountControl`; all extended rights |
   | DC computer object | Reset Password; `WriteProperty` on `msDS-KeyCredentialLink` (shadow credentials) or `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD); `unicodePwd`, `userAccountControl`, `servicePrincipalName`; all extended rights |
   | DC OU and DC-holding containers | `WriteProperty` on `gPLink` or `gPOptions`; `CreateChild` of any class or of `computer`, `organizationalUnit`, `groupPolicyContainer` (the new child inherits the OU's ACEs); `DeleteChild`; all extended rights |
   | C9 `tier0` GPO | the common list on the `groupPolicyContainer` object. The GPO's SYSVOL folder ACL is **not** read (rule 9) |

   The GUIDs come from the schema and `extended-rights` at snapshot time, never constants (as for `gPLink` in
   TM-D26 rule 2). A right named by a GUID the schema cannot resolve counts as all-properties.
3. **SDProp is not trusted.** SDProp stamps the AdminSDHolder DACL on `krbtgt`, protected-group members and the
   protected groups every 60 minutes, so C17 on AdminSDHolder normally covers them
   ([Appendix C](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)).
   That leaves a 60-minute window after any change, objects excluded by `dwAdminSDExMask` (Account, Server,
   Print and Backup Operators), DC objects that lack `adminCount` `[UNVERIFIED — Windows lab]`, and orphans
   with a stale `adminCount` and inheritance on. The classifier therefore reads **each C19 object's own
   DACL and owner** and applies rule 2. A lab-only fact does not weaken this. The health page also reports a
   C19 object whose DACL differs from AdminSDHolder's (SDProp drift), without changing the set.
4. **Trustee handling is TM-D26 rule 5** (token, `sIDHistory`, unresolved SIDs, Authenticated Users or Everyone
   with a C19 right makes every principal `tier0` or fails the snapshot naming the SID), plus callback ACEs as
   unconditional allows (rule 4). The ignore list adds only: SELF for validated writes on its own object,
   SYSTEM, ENTERPRISE DOMAIN CONTROLLERS (`S-1-5-9`), Enterprise Read-only DCs (`S-1-5-498`), the Domain
   Controllers group, Creator Owner on inherit-only ACEs, and C1 principals themselves. **No other default is
   assumed.** The classifier does not subtract the schema's `defaultSecurityDescriptor`; it applies the right
   list to what the DACL says. Key Admins and Enterprise Key Admins are C1, so their `msDS-KeyCredentialLink`
   ACE needs no exemption.
5. **Ownership of DC objects.** The owner of a DC object is `tier0` unless it is C1. A DC joined by a non-admin
   can be owned by the joiner (`ms-DS-CreatorSID`) `[UNVERIFIED — Windows lab]`; the health page lists it.
6. **Depth 1, then token expansion.** A trustee group's members are expanded (the C2 walk, primary group
   included). C19 does **not** iterate: a principal that is `tier0` only because it controls a C19 object does
   not make *its own* controllers `tier0`. This is the accepted residual TM-R21.
7. **Live basis.** C19 is a live basis in the Step 7 table (like C11, C17): the connector re-reads DACL and
   owner of every C19 object (a few dozen groups and accounts, one DC OU, and one object per DC) through the
   SD-flags control before a write, cached at most 60 s per snapshot. Page the reads when there are more than
   100 DCs. An unreadable object, a failed read or an `Unknown` ACE for a listed right: fail closed, basis
   `UNKNOWN`. The cost is `[UNVERIFIED]` until T-0096's V7 run measures it.
8. **Our own identity.** The connector account holding any rule-2 right on any C19 object refuses activation
   (TM-D1). TM-F-RIGHTS adds the cases below. A feature that writes `member` of a non-C1 group, or resets a
   password, still needs its R-row; it never needs a C19 right.
9. **Accepted: GPO file-system control (TM-R22).** Write access to a `tier0` GPO's SYSVOL folder gives code
   on every DC through the GPO. It is an SMB ACL, outside LDAP. Reading it would give the connector an SMB
   channel to every DC for the classifier's sake. The classifier does not read it. The GPO object ACL (rule 2)
   and the link (C9) are covered, and a SYSVOL ACL check is a health-page scan, scoped by TM-Q30.
10. **Not flagged.** Pre-Windows 2000 Compatible Access and Authenticated Users read access; Cert Publishers'
    `userCertificate` write on computers (an ADCS matter, C10); a `servicePrincipalName` or delegation-flag
    write on any object outside the C19 set. On C19 objects those writes are in the rule-2 table.
    Delegation flags that need `SeEnableDelegationPrivilege` are C12's concern, not a C19 right on their own.
11. **Samba cannot prove SDProp.** Samba does not run SDProp, so a Samba test of rule 3 would pass falsely.
    Rule-2 table tests run on the SD fixture (T-0149); SDProp, `adminCount` and owner-reset cases run only in
    the Windows lab (T-0226) `[UNVERIFIED — Windows lab]`.

**Proof TM-F-T0GUARD (T-0235 additions).** Table tests with a negative twin each (the same trustee with a
non-takeover right is not `tier0`):

| Test | Setup | Expect |
| --- | --- | --- |
| T0-C19-GROUP-MEMBER | `u` holds `WriteProperty member` on Domain Admins; twin: on a non-C1 group | `u` `tier0` basis C19; twin not |
| T0-C19-GROUP-ACL | `u` holds WriteDACL, WriteOwner, GenericAll or GenericWrite on Enterprise Admins; again on Account Operators (excluded by `dwAdminSDExMask`) and on a renamed DnsAdmins | each `tier0` |
| T0-C19-SELFMEM | non-`tier0` `u` holds the Self-Membership validated write on Schema Admins; twin: `u` is a C1 member | `u` `tier0`; the twin is unchanged |
| T0-C19-KRBTGT | `u` holds Reset Password on `krbtgt`, then on `krbtgt_1234` of an RODC; twin: ReadProperty only | `tier0` for each; twin not |
| T0-C19-DC-SHADOW | `u` holds WP `msDS-KeyCredentialLink` on a DC; again WP `msDS-AllowedToActOnBehalfOfOtherIdentity`; twin: WP `description` | first two `tier0`; twin not |
| T0-C19-DC-MOVED | a DC computer is moved out of the DC OU, primary group 516 unchanged; `u` holds GenericWrite on it | `u` `tier0` |
| T0-C19-DCOU-GPLINK | `u` holds WP `gPLink` on the DC OU; again CreateChild `groupPolicyContainer`; again only on a sibling OU | first two `tier0`; the sibling is not |
| T0-C19-DCOU-HOLDER | a DC lives in `OU=Servers`; `u` holds WriteDACL there | `u` `tier0` |
| T0-C19-GPO | `u` holds GenericWrite on a GPO linked to the DC OU; twin: GPO linked to an unrelated OU | `u` `tier0`; twin not |
| T0-C19-OWNER | DC object is owned by non-C1 `u`; OWNER RIGHTS ACE exists | `u` `tier0` either way |
| T0-C19-GROUPTRUSTEE | the right is granted to a group; `u` is a nested or primary-group member; twin: `u` outside | `u` `tier0` |
| T0-C19-BROAD | Authenticated Users holds `WriteProperty member` on a C1 group | every principal `tier0` or snapshot error naming the SID |
| T0-C19-IGNORE | each ignore-list trustee holds its default ACE on a DC or DC OU | none is a finding; a non-listed well-known SID with the same ACE is |
| T0-C19-CALLBACK | an 0x09 or 0x0B ACE grants a rule-2 right; a malformed callback ACE | grantee `tier0`; malformed fails closed |
| T0-C19-LIVE | `u` is granted WP `member` on Domain Admins after Verify; then a write on `u` | refused `LIVE_REREAD` basis C19 |
| T0-C19-FAIL | DACL read of a DC object is denied | snapshot error; writes refused basis `UNKNOWN` |
| T0-C19-NOTTRANS | `v` holds WriteDACL on `u` only, and `u` holds C19 rights | `u` `tier0`; `v` is not (TM-R21 pinned) |
| T0-C19-SDPROP-WIN | Windows lab: an ACE is added to Domain Admins' DACL, SDProp not yet run | `tier0` at once; after SDProp it is gone and the set shrinks only through the ratchet rule (TM-D23 rule 8) |
| T0-RIGHTS-C19 | TM-F-RIGHTS: connector identity holding Reset Password on `krbtgt`, WP `msDS-KeyCredentialLink` on a DC, WP `member` on a C1 group, owner of a DC object, WP `gPLink` on the DC OU | each refuses activation; a correctly delegated identity passes |

SDProp, `adminCount` on DC objects and the owner reset need the Windows lab (T-0226) `[UNVERIFIED — Windows lab]`.

**Deny-read on a member or protected group — observed on Windows (T-0404, 2026-10-28, Windows Server 2025 lab, `dc1`, functional level 10).** With a deny ACE (LCRPLO) for the connector on a group nested in Domain Admins, and on `CN=Backup Operators,CN=Builtin`, a Read returns **the entry with no attributes** (`attributes=[]`), not no-such-object. Classification therefore fails closed in `builder.mark` with `tier0: entry without objectGUID`, the same path the Samba lab exercises. The no-such-object branch remains covered by the unit fake only; Windows did not produce it. Gap: that error names neither the group nor `S-1-5-32-551` (bug T-0626). Pinned by `TestWindowsLabTier0DenyReadNestedGroupFailsClosed` and `…BackupOperatorsFailsClosed` (`internal/connector/tier0/windows_lab_test.go`, tags `lab windowslab`). Key Admins / Enterprise Key Admins exist at level 10; the pre-2016-domain-with-2016+-DCs residual is T-0623.

**Signed note — Key Admins (526) and Enterprise Key Admins (527) hidden on a domain below functional level 2016 that has 2016+ DCs: ACCEPTED RESIDUAL TM-R25 (T-0623, security-architect, 2026-10-28).**
*AD semantics.* These groups are not created by raising the functional level. They are created when a Windows Server 2016 DC is promoted and takes the PDC Emulator role, or when `adprep` for 2016 runs ([Microsoft: domain-wide updates](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/domain-wide-updates); [KB 4033233](https://mskb.pkisolutions.com/kb/4033233)) `[UNVERIFIED — Windows lab: confirmed from search summaries of those pages, not a full read or a lab run]`. A domain at level < 7 with a 2016+ PDC emulator therefore has both groups, yet `protectedList` (`internal/connector/tier0/ad.go`, `minLevel: levelWin2016`) tolerates their absence. Level ≥ 7 implies a 2016+ PDC, so the rule is exact there and wrong only in the mixed state. The Windows lab is a fresh WS2025 forest at level 10 and cannot reproduce the mixed state.
*Attack.* The attacker needs WRITE_DAC or WRITE_OWNER on `CN=Key Admins` (an ordinary `CN=Users` object; I have not verified that SDProp covers it `[UNVERIFIED — Windows lab]`) or on its container, and the domain must be in that transitional state. They add a deny-read for the connector. Members of Key Admins drop out of `tier0` and activeDIQ lets a delegated role act on them. Key Admins can write `msDS-KeyCredentialLink` on accounts (shadow credentials), so the end state is takeover of any account.
*Why accepted for M1, not fail-closed now.* (1) The precondition is control of a group in the Tier-0 neighbourhood, held by someone already close to Tier 0. (2) The mixed state is a transient migration state, not a steady one. (3) A correct fail-closed rule needs the PDC emulator's OS version: read `fSMORoleOwner` of the domain head, then that DC's `operatingSystemVersion`. "Any 2016+ DC exists" would be wrong, because a non-PDC 2016 DC does not create the groups and the snapshot would then fail forever. That is new connector code with its own lab matrix, not worth blocking M1 for a P2 residual.
*Compensating controls today.* (a) The ratchet (§6.2 TM-D23 rule 8): if Key Admins was read earlier in the verification epoch, its members stay in the connector's set after it is hidden, and a shrinking run leaves a `tier0_set_shrink` record on the connector host. (b) An unreadable functional level and every other hidden protected group still fail closed. (c) Customer designations (C16) can add Key Admins by hand.
*Follow-up.* Narrowing to fail-closed when the PDC emulator is 2016+ is ticket T-0631 (P3). Revisit this note if the Windows lab gains a mixed-level forest, or a customer reports a pre-2016-level domain with a 2016+ PDC.
*Narrowed by T-0631 (security-architect review, 2026-10-28).* Below level 7, `c1c2` now follows the domain head's `fSMORoleOwner` → NTDS Settings parent → `serverReference` → `operatingSystemVersion` (`pdcHasKeyAdmins`, `internal/connector/tier0/ad.go`). Major version ≥ 10 with 526/527 not found fails closed naming the SID; every unreadable or multi-valued link, or an unparsable version, fails closed; a pre-2016 PDC still accepts absence. 527 is only checked at the forest root, so the root's PDC is the one read. Pinned by `TestKeyAdmins*` in `ad_test.go` (fake directory only). **Remaining residual:** the groups persist after the PDC role moves from a 2016+ DC back to an older DC (role transfer or demotion), and that state still accepts their absence; spoofing the PDC's `operatingSystemVersion` downwards needs write on a DC computer object (C5, already Tier 0) and only restores the pre-T-0631 behaviour. Not yet run against a mixed-level Windows lab `[UNVERIFIED — Windows lab]`.


### 6.5 Verification at onboarding and on every health check

Run as the connector identity, no Domain Admin needed:
1. **Group membership.** Read the identity's `tokenGroups` (base scope) and intersect with the
   SIDs of C1, C13 and customer-designated groups.
2. **Constructed effective-rights attributes, read as the connector on each `tier0` object:**
   `allowedAttributesEffective` (attributes with WP), `allowedChildClassesEffective` (classes with
   CC) and `sDRightsEffective` (OWNER/DACL/SACL write bits)
   ([allowedAttributesEffective](https://learn.microsoft.com/en-us/windows/win32/adschema/a-allowedattributeseffective),
   [sDRightsEffective](https://learn.microsoft.com/en-us/windows/win32/adschema/a-sdrightseffective)).
   Any non-empty result refuses activation (TM-D1).
3. **DACL evaluation for what step 2 cannot see:** extended rights, confidential read and
   validated writes. Read `nTSecurityDescriptor` with the SD-flags control (`…801`) set to
   DACL (+owner/group) only — never request the SACL, which fails for a non-admin — and match the
   identity's SIDs against CA/SW ACEs. READ_CONTROL is available to authenticated users on almost
   all objects by default.
4. **Excessive rights in managed OUs.** Compare the identity's ACEs per OU with the §6.3 mask of
   the enabled features; flag GenericAll, GenericWrite, WRITE_DAC, WRITE_OWNER and any WP on the
   R3/R7 never-delegate list. `allowedAttributesEffective` on a sample user per OU is a cheap
   positive check.
5. **Delegation configuration of the identity itself:** no `msDS-AllowedToDelegateTo`, neither
   TRUSTED_FOR_DELEGATION nor TRUSTED_TO_AUTH_FOR_DELEGATION, and absent from every DC's RBCD
   attribute (§6.7).
6. **The identity must not control itself (V7e, TM-D34).** Read the identity's own object and its gMSA host computer accounts; Fail if it lies inside a `managed_roots`, Warn if its token holds Reset Password, `WriteProperty` on `unicodePwd`/`userAccountControl`, `WRITE_DAC`, `WRITE_OWNER` or generic write/all on them.

**Samba.** The three constructed attributes are implemented in Samba's ACL module with the same
semantics (confirmed in Samba source by the ad-expert consult), so the CI check is meaningful.
Runtime confirmation on the Samba lab is still `[LAB]`; Recycle Bin and deleted-object checks are
**Windows-lab only**. The Windows lab is the oracle.

**Proof TM-F-RIGHTS.** Lab: an identity in Domain Admins, one in Account Operators, one with
GenericAll on the Domain Controllers OU, one with WP on a C1 group's `member`, one with
Reset-Password inherited onto AdminSDHolder-protected users, one with constrained delegation to
`ldap/<DC>` — each refused activation; a correctly delegated identity passes; the health check
lists both excessive and missing rights. Entra half: §6.6.

### 6.6 Entra ID / Graph permissions for v1 — DECISION TM-D5

Source: Graph least-privilege research for old T-0007 (Microsoft Learn pages, 2026-10-02). Scope: ADM-159,
160, 161, 162, 164, 169, ADM-009 (bulk), I360-003 (delta). The app is the customer's own
registration with a certificate; it holds **no Entra directory role**.

**Allow list** (grant only the rows whose feature is enabled):

| Feature | Graph call | Application permission |
| --- | --- | --- |
| ADM-159 tenant and domains | `GET /organization` | `Organization.Read.All` ([ref](https://learn.microsoft.com/en-us/graph/api/organization-get?view=graph-rest-1.0)) |
| ADM-161 read SKUs | `GET /subscribedSkus` | `LicenseAssignment.Read.All` ([ref](https://learn.microsoft.com/en-us/graph/api/subscribedsku-list?view=graph-rest-1.0)); `Organization.Read.All` also covers it |
| ADM-161 user and group licences | `POST /users/{id}/assignLicense`, `POST /groups/{id}/assignLicense` | `LicenseAssignment.ReadWrite.All` ([user](https://learn.microsoft.com/en-us/graph/api/user-assignlicense?view=graph-rest-1.0), [group](https://learn.microsoft.com/en-us/graph/api/group-assignlicense?view=graph-rest-1.0)) |
| ADM-160, ADM-009 create users | `POST /users` | `User.Create` ([ref](https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0)) |
| ADM-162 update properties, UPN | `PATCH /users/{id}` | `User.ReadUpdate.All` ([ref](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0)); UPN coverage `[UNVERIFIED — lab]` |
| ADM-162 reset password | `PATCH /users/{id}` `passwordProfile` | `User-PasswordProfile.ReadWrite.All` (same page); whether app-only also needs User Administrator is **contradictory on Microsoft's page** `[UNVERIFIED — lab]` (see below) |
| ADM-162 block / unblock | `PATCH` `accountEnabled` | `User.EnableDisableAccount.All` + `User.Read.All` (same page) |
| ADM-162 hard delete, restore | `/directory/deletedItems/{id}` | `User.DeleteRestore.All` ([delete](https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-delete?view=graph-rest-1.0), [restore](https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-restore?view=graph-rest-1.0)) |
| ADM-162 soft delete; set/remove manager | `DELETE /users/{id}`; `/manager/$ref` | `User.ReadWrite.All` is the only documented permission ([delete](https://learn.microsoft.com/en-us/graph/api/user-delete?view=graph-rest-1.0), [manager](https://learn.microsoft.com/en-us/graph/api/user-post-manager?view=graph-rest-1.0)) — **conditional**: granted only when these features are enabled; whether `User.DeleteRestore.All` suffices for soft delete is `[UNVERIFIED — lab]` |
| ADM-162 revoke sessions | `POST /users/{id}/revokeSignInSessions` | `User.RevokeSessions.All` ([ref](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0)) |
| ADM-160 invite guests | `POST /invitations` | `User.Invite.All` ([ref](https://learn.microsoft.com/en-us/graph/api/invitation-post?view=graph-rest-1.0)) |
| ADM-164 create groups | `POST /groups` | `Group.Create` ([ref](https://learn.microsoft.com/en-us/graph/api/group-post-groups?view=graph-rest-1.0)) |
| ADM-164 update, delete, owners | `PATCH`/`DELETE /groups/{id}`, `owners/$ref` | `Group.ReadWrite.All` in practice ([update](https://learn.microsoft.com/en-us/graph/api/group-update?view=graph-rest-1.0)); it also reads M365 group conversations — accepted, feature-gated |
| ADM-164 membership | `members/$ref` | `GroupMember.ReadWrite.All` ([ref](https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0)) |
| ADM-169 hybrid view; I360-003 user delta | `GET /users`, `/users/delta` | `User.Read.All` ([delta](https://learn.microsoft.com/en-us/graph/api/user-delta?view=graph-rest-1.0)) |
| I360-003 group delta | `GET /groups/delta` | `GroupMember.Read.All` (the page's `Group-NestingSupport.ReadWrite.All` looks like a documentation artefact) ([ref](https://learn.microsoft.com/en-us/graph/api/group-delta?view=graph-rest-1.0)) |
| Last sign-in reports | `signInActivity` | `AuditLog.Read.All` + `User.Read.All`; Entra ID P1/P2 ([ref](https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0)) |
| Admin pre-flight (tier-0 guard) | memberOf, role assignments | `Directory.Read.All`, `RoleManagement.Read.Directory` — reading roles is not managing them |
| Tier-0 guard, PIM for Groups (TM-D25, **RT-4, T-0111**) — **required whenever an Entra write feature is enabled** | `GET /identityGovernance/privilegedAccess/group/eligibilitySchedules`, `…/assignmentSchedules`, filtered by `groupId` or `principalId` | `PrivilegedEligibilitySchedule.Read.AzureADGroup` + `PrivilegedAssignmentSchedule.Read.AzureADGroup`, the least-privileged application permissions on both pages ([eligibility](https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-eligibilityschedules?view=graph-rest-1.0), [assignment](https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-assignmentschedules?view=graph-rest-1.0)). **Reason:** without them the guard cannot see eligible-only members and owners of role-assignable groups, and would reset the password of someone who can activate Global Administrator. Both are read-only: "read time-based eligibility schedules for access to Azure AD groups" ([permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)). The broader `PrivilegedAccess.Read.AzureADGroup` is not listed as accepted by either API and is not requested. App-only behaviour is `[UNVERIFIED — lab G11]` |
| Conditional Access candidates (TM-D25 rule 9) — **optional, recommended** | `GET /identity/conditionalAccess/policies` | `Policy.Read.ConditionalAccess` ("read your organization's conditional access policies", [permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)). **Reason:** proposes CA-excluded users and groups as designations. Without it, designations are entered by hand only. It reads policy, it does not change it (`Policy.ReadWrite.*` stays on the deny list) |
| Hybrid-trust monitor (§6.8, §6.9) | `GET /auditLogs/directoryAudits` | `AuditLog.Read.All` — **optional, recommended** whenever a HybridLink exists. Without it the attestation's age is the only demotion trigger and connection health says change monitoring is off (DM-10.I7(d)). The last-sign-in row grants the same permission |
| Hybrid-trust attestation (§6.8) — **delegated, not app-only** | `GET /directory/onPremisesSynchronization` | Delegated `OnPremDirectorySynchronization.Read.All`, used inside a Global Administrator's interactive sign-in. Application permission is "Not supported" and "Global Administrator is the only role supported" ([ref](https://learn.microsoft.com/en-us/graph/api/onpremisesdirectorysynchronization-get?view=graph-rest-1.0)) |

Distribution and mail-enabled security groups are read-only in Graph (Exchange only)
([groups overview](https://learn.microsoft.com/en-us/graph/api/resources/groups-overview?view=graph-rest-1.0)).

**Deny list** (onboarding refuses activation if any is granted; override as TM-D1):
`Directory.ReadWrite.All`; `RoleManagement.ReadWrite.Directory`;
`RoleAssignmentSchedule.ReadWrite.Directory`, `RoleEligibilitySchedule.ReadWrite.Directory`;
`PrivilegedAccess.ReadWrite.*` and the PIM schedule write permissions (`PrivilegedEligibilitySchedule.ReadWrite.*`,
`PrivilegedAssignmentSchedule.ReadWrite.*`); `RoleManagementPolicy.ReadWrite.*` (`.Directory`, `.AzureADGroup`,
`.EntraAppRole`): these "read, update, and delete" the PIM policies ([permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)), so
they can remove the MFA, approval and justification rules on activation and turn every eligible
holder into an account one password away from its role (T-0111); `Application.ReadWrite.All`;
`Application.ReadWrite.OwnedBy`; `AppRoleAssignment.ReadWrite.All` (it can grant itself
`RoleManagement.ReadWrite.Directory` — Microsoft's caution: "grant additional privileges to
itself"); `DelegatedPermissionGrant.ReadWrite.All`; `EntitlementManagement.ReadWrite.All`;
`UserAuthenticationMethod.ReadWrite.All`; `Policy.ReadWrite.*`; `Domain.ReadWrite.All`;
`AdministrativeUnit.ReadWrite.All`; `User-OnPremisesSyncBehavior.ReadWrite.All` and its group and
contact counterparts (SOA transfer), `OnPremDirectorySynchronization.ReadWrite.All` (tenant sync
features, §6.8), `Synchronization.ReadWrite.All`; `User-Phone.ReadWrite.All`, `User-Mail.ReadWrite.All`,
`User.ManageIdentities.All` (SSPR contact data and sign-in identities)
([permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference),
[overview](https://learn.microsoft.com/en-us/graph/permissions-overview)).

**Non-Graph and tenant-wide-site application permissions — DECISION TM-D5a (T-0116).** The list
above names Graph permissions, but the check reads *every* app-role assignment of the service
principal, whatever the resource. Three more values join the deny list. The match is on the
permission **value**, on any resource, as for the rows above. A same-named role on another resource
is refused too, which is the safe direction.

| Value | Resource (appId) | Why it is denied |
| --- | --- | --- |
| `full_access_as_app` | Office 365 Exchange Online `00000002-0000-0ff1-ce00-000000000000`, role id `dc890d15-9560-4a4c-9b7f-a736ec74ec40` | Microsoft's EWS OAuth page has app-only EWS callers add this role, then impersonate any mailbox by SMTP address ([EWS OAuth](https://learn.microsoft.com/en-us/exchange/client-developer/exchange-web-services/how-to-authenticate-an-ews-application-by-using-oauth)). The Exchange RBAC for Applications page lists the matching `EWS.AccessAsApp` role as "full access to all mailboxes" ([Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)). The permission is Entra-consented and unscoped. Practical365 reports that it bypasses Exchange RBAC and that Microsoft's guidance is to review and remove it ([Practical365](https://practical365.com/application-impersonation-midnight-blizzard/)) `[UNVERIFIED — secondary source]`. Mailbox content is outside every v1 feature |
| `Exchange.ManageAsApp` | Office 365 Exchange Online `00000002-0000-0ff1-ce00-000000000000`, role id `dc50a0fb-09a3-484d-be87-e023b12c6440`; Microsoft Exchange Online Protection `00000007-0000-0ff1-ce00-000000000000`, role id `455e5cd2-84e8-4751-8344-5672145dfa17` | The permission alone confers no mailbox right. Its power comes from a second grant that Graph does not show us: an Entra role, or an Exchange custom role group that a service principal is added to. Microsoft's page lists the supported Entra roles (Global Administrator, Exchange Administrator, Security Administrator and others) and the role-group option ([app-only auth](https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2)). The Entra roles are already refused by EV3. The Exchange-side role-group membership is invisible to `appRoleAssignments`, so the only part of the pair we can see is the part we refuse. The Exchange role-group half stays a residual (TM-R20) |
| `Sites.FullControl.All` | Microsoft Graph, and the SharePoint API `[UNVERIFIED — lab G15 for the SharePoint appId and role id]` | "Full control to SharePoint sites in all site collections without a signed-in user" ([permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference), via search snippet `[UNVERIFIED — page not read in full]`). It is also the permission that lets an app grant *other* apps `fullcontrol` on a site: "Because you can grant full control permissions to a site collection by using Sites.Selected, this requirement is necessarily high" ([Selected permissions](https://learn.microsoft.com/en-us/graph/permissions-selected-overview)). It is the same self-escalation shape as `AppRoleAssignment.ReadWrite.All` |

`Sites.Selected` and the other `*.Selected` scopes stay allowed and are not requested by v1. They do
nothing until a site owner grants the app a role ([Selected permissions](https://learn.microsoft.com/en-us/graph/permissions-selected-overview)).

**Everything else on a resource other than Graph stays EV5 warn.** The allow rows count only
Graph grants, so any other-resource role is reported as `EXCESSIVE_RIGHT` (contract §8.4, CC-VER-13).
Making *all* non-Graph roles blocking was weighed and rejected for v1: a customer may keep a
shared registration with a harmless line-of-business role, and a block that the customer overrides
by habit teaches them to override. The deny list is the narrow set whose abuse is tenant-wide
without a second control we can read. Tenant-wide *data* write permissions on Graph itself are the same class and **are on the list** (T-0303, accepted;
code in T-0369): `Mail.ReadWrite`, `Mail.Send`, `Mail-Advanced.ReadWrite.All`, `MailboxItem.ReadWrite.All`,
`MailboxItem.ImportExport.All`, `Files.ReadWrite.All` and `Sites.ReadWrite.All`, matched on any resource,
case-insensitively (EV3 block). `Sites.Manage.All` joins once lab G16 confirms its name and role id in a real tenant. Their read-only
counterparts (`Mail.Read`, `Files.Read.All`, `Sites.Read.All`) and the scoped `Sites.Selected` and
`Files.SelectedOperations.Selected` stay EV5 warn or allowed. Onboarding tells the customer to use a dedicated app
registration, and to scope any Exchange access through RBAC for Applications rather than tenant-wide consent;
the code change for TM-D5a is T-0302.

**Lab cases (answers to the `[UNVERIFIED]` items; extend the verification block above).**
- **G6 — a service principal in a role-assignable group.** (a) Add a test service principal as a member
  of a role-assignable group that holds a directory role, with `RoleManagement.ReadWrite.Directory`
  in a throwaway tenant. Record whether Graph accepts it, and whether the service principal's token
  `wids` claim carries the role. `groups-concept` says nothing about service-principal members
  ([groups-concept](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept)).
  (b) Run the connector's EV3 against that tenant and assert `ENTRA_DIRECTORY_ROLE` blocks with the
  group as the path, whatever (a) shows. (c) Repeat with the service principal as a PIM-for-Groups
  eligible member (this is G11's read). (d) Remove it as a member while an eligible schedule remains.
  Until G6(a) runs, the conservative reading in contract §8.4 stands: membership alone refuses.
  A negative result lets a later change narrow the check; it never removes the membership read.
- **G7 — `keyCredential.key` through alternate-key addressing.** Microsoft: `key` "requires `$select` to
  retrieve; only available for single object requests (`GET /applications/{id}?$select=keyCredentials`
  or `GET /servicePrincipals/{id}?$select=keyCredentials`); otherwise, it's always `null`"
  ([keyCredential](https://learn.microsoft.com/en-us/graph/api/resources/keycredential?view=graph-rest-1.0)).
  Test `GET /servicePrincipals(appId='…')?$select=keyCredentials` and
  `GET /applications(appId='…')?$select=keyCredentials` (alternate key), the list call with `$select`,
  and an expanded read. Record which return `key`. The rule stays: our certificate is recognised only
  by the SHA-1 of `key`; a credential read without `key` is *extra*, never "ours".
- **G15 — non-Graph grants (T-0116).** In a throwaway tenant, consent `full_access_as_app` and
  `Exchange.ManageAsApp` (both Exchange resources) and the SharePoint `Sites.FullControl.All`. Assert
  EV3 `ENTRA_DENY_LIST_PERMISSION` for each, with the right `resource_app_id` and `app_role_id`, and
  that an unrelated non-Graph role stays EV5. Record the SharePoint appId and role id for this file,
  and whether Exchange role-group membership shows anywhere in Graph (expected: no).
- **G16 — Graph data permissions on a real tenant (T-0395, D-0007).** The deny list matches the
  permission **value**, so a value that differs from Microsoft's live `appRoles` entry would never
  match. The expected values below come from Microsoft's permissions reference (Application column,
  read 2026-10-26, [permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)). G16
  checks them against the tenant.
  (a) **Name and role id.** Read Graph's own service principal
  (`GET /servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?$select=appRoles`) and record,
  for each value in the table, the `appRoles` entry's `value`, `id` and `isEnabled`. Pass: `Sites.Manage.All`
  exists with `value` exactly `Sites.Manage.All` and id `0c0bf378-bf22-4481-8f81-9e89a9b4960a`. The
  reference describes it as "Allows the app to create or delete document libraries and lists in all site
  collections without a signed in user". That is the same tenant-wide site-write class as
  `Sites.ReadWrite.All`. If the live name or id differs, record the live one here and in
  graph-data-permissions-policy §1 before any code change.
  (b) **EV3 for the seven D-0007 values.** Consent each value as an application permission on Graph to a
  throwaway registration in the lab tenant, one at a time or together. Run the connector's onboarding check
  and health check against that tenant. For each value, assert EV3 `ENTRA_DENY_LIST_PERMISSION` blocks
  activation with `resource_app_id` `00000003-0000-0000-c000-000000000000` and the `app_role_id` from
  the table, and that the health check reports the same finding. The tenant's ids must equal the table's.
  Assert that `Mail.Read`, `Files.Read.All`, `Sites.Read.All` and `Sites.Selected`, consented to the same
  registration, stay EV5 `EXCESSIVE_RIGHT` (or allowed) and do not block.
  (c) **Sites.Manage.All.** Consent it too. Until it is on the deny list, the expected result is EV5 warn,
  which proves the gap is real. When (a) passes, `Sites.Manage.All` joins `denyPatterns`
  (`internal/connector/rights/policy_entra.go`) with a unit test and this paragraph. That happens in the
  same change as the lab record, and (b) is re-run to show EV3 for it.

  | Value | Expected Application role id (Graph) |
  | --- | --- |
  | `Mail.ReadWrite` | `e2a3a72e-5f79-4c64-b1b1-878b674786c9` |
  | `Mail.Send` | `b633e1c5-b582-4048-a93e-9f11b44c7e96` |
  | `Mail-Advanced.ReadWrite.All` | `e118f1da-5c1c-46cf-bff6-8858d786f46f` |
  | `MailboxItem.ReadWrite.All` | `1583d471-fede-4e7c-b062-57e9d60cfb49` |
  | `MailboxItem.ImportExport.All` | `76577085-e73d-4f1d-b26a-85fb33892327` |
  | `Files.ReadWrite.All` | `75359482-378d-4052-8f01-80520e7db3cd` |
  | `Sites.ReadWrite.All` | `9492366f-7969-46a4-8d15-ed1a20078fff` |
  | `Sites.Manage.All` (pending, (a) and (c)) | `0c0bf378-bf22-4481-8f81-9e89a9b4960a` |

  Evidence: the `appRoles` read, the onboarding and health-check findings (JSON) for each value, and this
  file's diff. A registration with any of these consented must not hold other rights in the lab tenant.
  Delete it after the run.

**Graph's own protections, because the app holds no role.** With application permissions alone the
app cannot change sensitive properties of, delete, or restore users who hold an admin role, or who
own or are members of role-assignable groups
([user-update](https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0),
[users](https://learn.microsoft.com/en-us/graph/api/resources/users?view=graph-rest-1.0#who-can-perform-sensitive-actions)).
Role-assignable group membership needs `RoleManagement.ReadWrite.Directory`; "`Group.ReadWrite.All`
won't work" ([groups-concept](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept)).
Objects in a restricted management administrative unit (RMAU) are protected from **every**
property write, not only sensitive ones: "Applications can't modify objects in restricted
management administrative units by default", and "If you assign Microsoft Graph application
permissions to the application, those permissions won't apply because it's restricted". Only an
Entra role scoped to the RMAU lifts it. Microsoft lists as blocked: modifying any Entra property,
deleting, updating a password, and changing an RMAU group's owners or members
([RMAU](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-restricted-management)).
Our guard (TM-D2) still refuses all writes to role holders and role-assignable groups.

**If password reset needs a role** (lab test G1 below proves it does): v1 does **not** give the app
User Administrator (a PRIVILEGED-labelled role,
[roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)).
Entra password reset is then withheld until a security-architect review of the AU-scoped fallback
(a role scoped to an administrative unit cannot reset users who hold other roles,
[AU roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-assign-roles))
`[OPEN → ADM-162 spec + lab]`.

**Gaps the protections do not cover** (and our guard must): non-admin **owners of app
registrations** can add credentials to their apps
([addKey](https://learn.microsoft.com/en-us/graph/api/application-addkey?view=graph-rest-1.0)), so
resetting such an owner takes over the app; security groups that grant access (not
role-assignable) are writable with `GroupMember.ReadWrite.All` (Microsoft's control is the RMAU);
PIM-eligible-only admins may not count as admins `[UNVERIFIED — lab]`. For PIM-for-Groups eligible
members and owners of a role-assignable group, Microsoft says role holders cannot change their
credentials ([PIM for Groups](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)).
Whether that binds an app that holds only `User-PasswordProfile.ReadWrite.All` is `[UNVERIFIED — lab G12]`.
The Entra `tier0` set (§6.4 E1–E5, TM-D25) covers all of these: PIM-eligible holders of roles and of
role-assignable group access, the owners of privileged apps, and role-granting groups (§7.7).

**A stolen certificate can add a new credential.** `addKey` takes a proof signed by an existing
certificate, and "an application doesn't need any specific permission to roll its own keys"
([addKey](https://learn.microsoft.com/en-us/graph/api/application-addkey?view=graph-rest-1.0));
`removeKey` uses the same proof, so a thief can also lock us out. Withholding `Application.ReadWrite.*`
does **not** prevent this. Mitigations, documented for the customer at onboarding: the app has
**no owners**; Conditional Access for workload identities restricts token issuance to the
activeDIQ host's egress addresses (needs Workload ID Premium,
[CA for workload identities](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity));
app-management policies (`asymmetricKeyLifetime`, beta `trustedCertificateAuthority`) — whether they
bind `addKey` is `[UNVERIFIED — lab]`, and their licence requirement is `[UNVERIFIED]`; alert on
"Update application – Certificates and secrets management" in the Entra audit log. activeDIQ itself
compares the app's key credentials with the thumbprint it holds on every health check and flags
any extra key.

**Verification (Entra half of TM-F-RIGHTS).** Onboarding and health check read the service
principal's own `appRoleAssignments` and directory-role memberships, refuse on any deny-list
permission or any role, flag permissions beyond the enabled features' rows, and flag extra key
credentials and owners. Lab tests to clear the `[UNVERIFIED]` items: G1 password reset with
`User-PasswordProfile.ReadWrite.All` and no role; G2 soft delete with `User.DeleteRestore.All`;
G3 UPN change with `User.ReadUpdate.All`; G4 `revokeSignInSessions` against an admin with no role;
G5 `Group.ReadWrite.All` adding an owner to a role-assignable group; G6 PIM-eligible-only admins,
and reading eligibility with `RoleManagement.Read.Directory`, and a service principal as a member of
a role-assignable group (cases above); G7 app-management policies and
`addKey`, and whether `keyCredential.key` is returned through alternate-key addressing (cases above); G8 the directory-audit activities that record a change to the tenant sync features and
an SOA transfer, which the §6.8 monitor keys on; G9 whether an Entra-side reset with password
writeback reaches an AD account in a protected group (E5); G10 the directory-audit activities that
record a TAP being created, authentication methods being reset or registered by another actor, and a
domain's authentication changing to federated (TM-D19 rule 4); G11 app-only reads of PIM-for-Groups
eligibility and assignment schedules with the two `.Read.AzureADGroup` permissions, on a
role-assignable and a non-role-assignable group, member and owner, a group-type eligible principal,
and the exact response and service-plan ids of a tenant without the PIM licence (TM-D25 rules 3 and 5);
G12 an app-only password reset of an eligible-only member of a role-assignable group (expected refused
by Graph); G13 that a CA exclusion reaches a nested member, a `memberOf` dynamic rule, and reading
policies with `Policy.Read.ConditionalAccess` (TM-D25 rules 6, 7 and 9); **G14 (T-0240)** that
adding a user to a group with group-based licensing changes `assignedPlans` and recalculates `mail`
and `proxyAddresses` (7e), and the Entra Connect derived flows `[UNVERIFIED]`: `cn` as the
`displayName` fallback and `sAMAccountName` as the `mailNickname` fallback when the source
attribute is empty (if confirmed, `cn` joins the `displayName` row and `sAMAccountName` the
`mailNickName` row of 7g, in the same change as the code; until then the guard may miss a rule
on an empty `displayName` or `mailNickName` reached through a `cn` or `sAMAccountName` write,
a stated gap until G14 runs, not a silent one); **G15 (T-0116)** that the three non-Graph
grants (`full_access_as_app`, `Exchange.ManageAsApp`, SharePoint `Sites.FullControl.All`) are refused by
EV3, and the SharePoint appId and role id (cases above); **G16 (T-0395)** that `Sites.Manage.All`'s name
and role id match the live Graph `appRoles`, and that the seven D-0007 Graph data permissions are refused by
EV3 in a real tenant (cases above).

**The customer's independent record.** Service-principal sign-in logs ("can't be changed or
deleted"), Entra audit logs filtered by our appId, and Graph activity logs (P1/P2, if routed to a
workspace) show what our app did, independently of our audit
([SP sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-service-principal-sign-ins),
[Graph activity logs](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview)).

### 6.7 ADM-134 per-technician attribution — DECISION TM-D6

**(a) Prohibited: Kerberos constrained delegation with protocol transition** (S4U2Self +
S4U2Proxy) from the connector to `ldap/<DC>`. S4U2Self lets the connector obtain a ticket for any
user not marked sensitive or in Protected Users — **including Domain Admins** — and the service
name in the resulting ticket is not integrity-protected, so a ticket for `ldap/DC` can be
retargeted to other services on the DC (ad-expert consult §E).
Configuring it also needs SeEnableDelegationPrivilege. activeDIQ would be Tier 0 by construction
(FEAS §2.1's test). **RBCD on DC objects is prohibited too:** writing a DC object is itself Tier 0,
and under RBCD "S4U2Proxy … works when provided with a non-forwardable TGS by design", so protocol
transition is effectively always available
([Wagging the Dog](https://shenaniganslabs.io/2019/01/28/Wagging-the-Dog.html)). §6.5 step 5
checks that neither is configured.

**(b) Not in v1: per-session technician credentials** (the technician's AD password turned into a
TGT held in connector memory). Reasons: a compromised server would harvest every technician's
password at sign-in — the credential-harvesting pattern of the attacks on the competitor (KdcSponge,
Wdigest; ME-SEC §4.2); Tier-0 technicians would expose Tier-0 credentials on a management host,
breaking the clean-source principle; it breaks stateless nodes (ADR-0002 rule 6); in SaaS the
password would transit the cell. If ever offered: opt-in, never for `tier0` technicians, TGT
retained and never the password, connector memory only, bound to the session, with its own
security review.

**(c) v1 mechanism.** Our tamper-evident audit records technician, factor and operation ID for
every write (§11). AD shows the connector identity. **[M3]** the `addc` event pipeline correlates
DC events (5136, 4738, 4728, …) to the operation by objectGUID + attribute + originating DC + time +
subject = connector, so every native AD event of ours is attributed to a technician in reports
and in the SIEM export. Optional coarse attribution inside AD: one connector identity per role
family (for example help desk vs provisioning) is allowed by this model; feasibility per platform
is `[UNVERIFIED]` and the ADM-134 spec decides.

**Note for the product-manager.** ADM-134's "attribution visible in AD's own logs" leapfrog is
delivered through (c) and the M3 correlation, not through AD-native subject fields.

### 6.8 Cross-directory authority (hybrid correlation) — DECISION TM-D17

**The path.** A correlation (DM-20) between an AD object and an Entra object carries authority in
three places: SSO binding (DM-30.I5), AD scope reaching Entra objects (`include_correlated`,
DM-35.I6) and directory-group grants (DM-36.I2). Each is a bridge between two administrative
domains. A **forged anchor** would let an Entra administrator cross that bridge.
Certain privileged roles can write `onPremisesImmutableId` on cloud-only users
([user](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0)), and an AD
admin's `objectGUID` is readable by any domain user. If a correlation matched on that value, a
cloud-only identity would sign in through SSO and inherit an AD admin's activeDIQ grants (DM §12
S1). **Takeover through hard or soft match** gives the same result without forging anything. An
attacker pre-creates a cloud user carrying a target's anchor or UPN. When the target enters sync
scope, the sync client takes that object over, every attribute check passes, and the sign-in
methods the attacker registered stay. Microsoft's own hardening guidance says to disable both soft
matching and hard-match takeover
([Entra Connect prerequisites](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-install-prerequisites)).

**TM-D17 — DM-20.I4 (a)–(e) are confirmed, (f) is kept, and the gate is tightened:**
1. **(f) stays strict.** Both `blockCloudObjectTakeoverThroughHardMatchEnabled` **and**
   `blockSoftMatchEnabled` must be true. The architect's soft-match extension is kept, not relaxed:
   soft match produces the same takeover, and Microsoft recommends blocking it. Failing (f) does not
   stop the product. Roles are then granted to console accounts directly, or through IdP claims
   (TM-TB8-T7), instead of through correlation.
2. **(f) is attested, because it cannot be read app-only (confirms DM-10.I7).**
   `GET /directory/onPremisesSynchronization` supports only delegated permissions, and only for
   Global Administrator (§6.6).
   - **Start.** An account holding `connections.takeover.attest` over the Entra connection's
     `entra_tenant` scope starts an attestation, with step-up (§7.4).
   - **Read.** A Global Administrator of that tenant signs in through authorization code + PKCE.
     The flow requests only delegated `OnPremDirectorySynchronization.Read.All`, with no
     `offline_access`. The server makes the one read itself and rejects a token whose `tid` is not
     the connection's tenant. It records both values, the attester's object ID and the time in the
     audit, then **discards the token**.
   - **State.** `takeover_protection` is `attested` only while three things hold: both values were
     `true`; `attested_at` is younger than `attestation_max_age`; and no demotion signal (rule 3)
     has arrived since. `attestation_max_age` is **90 days by default and at most**; a tenant may
     shorten it. Otherwise the state is `unattested`, `open` or `stale`, and every correlation in
     the tenant is `candidate` with reason `tenant_takeover_open`. This is DM-10.I7's vocabulary.
   - **Link confirmation is a separate act.** Confirming or declaring a HybridLink needs
     `connections.hybrid_link.confirm` over both sides (DM-21.I2).

   **Why 90 days, not 30.** The first draft said 30; this revision settles on 90, which matches
   DM-10.I7(c) and notice D-0009. The age only bounds a flag flip that the monitor missed. Only E4
   roles can flip the flags, and they are Tier 0 by designation. Rule 4 (g) independently refuses
   any correlation whose Entra object our sync ever saw cloud-only or cloud-managed. That catches a
   takeover of any object activeDIQ observed before the takeover, whatever the attestation's age.
   Connection health warns 14 days before expiry (DM-10.I7(c)).
3. **Change monitor (optional, recommended).** With `AuditLog.Read.All` (§6.6), the app-only
   identity polls the Entra directory audit for sync-feature changes and SOA transfers. A
   sync-feature change makes the state `stale` at once (DM-10.I7(d)). Activity names are
   `[UNVERIFIED — lab G8]`. Without the permission, or until the lab confirms the names, age is the
   only trigger, and connection health says change monitoring is off. Microsoft's SOA rollback
   procedure turns hard-match blocking **off** and back on
   ([user SOA](https://learn.microsoft.com/en-us/entra/identity/hybrid/how-to-user-source-of-authority-configure)),
   so a legitimate flip does happen; with the monitor it is caught.
4. **(g) Eligibility only goes down.** A correlation whose Entra object our sync has *ever*
   observed as cloud-only (`onPremisesSyncEnabled` not `true`) or cloud-managed (`isCloudManaged`)
   cannot become `matched` again by itself. Neither can a correlation that first became eligible
   **after** the tenant's first `attested` state, while the state was `open` or `stale`. Either
   becomes `matched` only when a `tenant-owner` re-confirms it with step-up (§7.4), and that
   confirmation is audited. This catches a takeover our sync observed, even if both flags are on
   again by the time anyone looks. It also catches one that slipped in while an attestation had
   lapsed.
   - **The install-time population.** Some correlations are already eligible when the tenant
     first reaches `attested`. They formed while the tenant was `unattested`, or `open` because
     the first read found a flag off; both flags default to `false`, so that path is common. These
     correlations become `matched` on that first attestation, unless the first sentence of this
     rule applies to them. Until then they are `candidate` like every other correlation (rule 2),
     so none of them carries authority before it. A new hybrid tenant can hold thousands of them,
     and a review one by one would become a rubber stamp. Takeovers among them that our sync never
     observed are TM-R11. TM-D19 rule 2 still denies them AD-side authority without an AD-plane
     proof.
5. **(h) Some authority never crosses a correlation.** It never carries `tenant-owner` or any
   permission that administers RBAC, delegation scopes or connections. Those are assigned only to
   the console account itself (DM-30). It never reaches a `tier0` object on either side (TM-D2,
   C16, E5).

Rules 4 (g) and 5 (h) are this document's tightening of DM-20.I4. T-0078 carries them, and
TM-D19, into the domain model.

**Residuals, confirmed as Tier 0 (closes the sync-plane part of DM-20.I6).** Control of the sync client — the Entra
Connect server, a Cloud Sync agent host, or the Directory Synchronization Accounts role — makes
(a)–(e) pass. So does changing the tenant's sync features or transferring SOA (Hybrid
Administrator). The gate cannot defend against these. They are in `tier0` (customer-designated
hosts, E4), activeDIQ never holds a permission that does any of them (deny list, §6.6), and
TM-R11 records the rest. Takeovers that happened **before** activeDIQ was installed are invisible to
rule 4 (TM-R11). So are takeovers in the install-time population that our sync never saw
cloud-only (rule 4, second bullet). TM-D19 rule 2 still denies both AD-side authority without an
AD-plane proof. The
authentication-plane part of DM-20.I6 is §6.9.

**Synced administrators.** An AD account that holds an Entra role is in AD `tier0` through C16. A
help-desk password reset therefore cannot become a Global Administrator takeover through password
hash sync. Microsoft's guidance is that no on-premises account should hold such a role ("Use
cloud-only accounts for Microsoft Entra ID and Microsoft 365 privileged roles",
[protect M365](https://learn.microsoft.com/en-us/entra/architecture/protect-m365-from-on-premises-attacks)).
The hardening report (ENH-08) lists every synced role holder as a finding.

**Proof TM-F-HYBRID.** CI with a fake Graph, plus Samba. None of these grants authority:
- `onPremisesImmutableId` forged on a cloud-only user → `candidate`;
- `isCloudManaged` set, or the SID differs → `candidate`;
- the attestation is missing, expired or voided by a monitored feature change → all `candidate`;
- an object once seen cloud-only that is now synced → `candidate` until re-confirmed with step-up;
- a correlation present before the tenant's first attestation, through `unattested` and then
  `open` → `matched` when the first `attested` state lands, with no re-confirmation; if its Entra
  object was once seen cloud-only → still `candidate`;
- a correlation that first appears while the state is `stale` or `open` after an earlier
  attestation → still `candidate` after the re-attestation, until a `tenant-owner` re-confirms it
  with step-up;
- an attestation flow that stores a token, or asks for any scope beyond the one listed → the test fails;
- a role granted to an AD group never carries `tenant-owner` across a correlation;
- the TM-D19 cases listed in §6.9.

Every refusal is audited with its reason. Protection side: an AD user with a `candidate`
correlation to an Entra Global Administrator is refused a password reset (C16). An Entra object
correlated to a Domain Admin is refused a write (E5).

### 6.9 The authentication-plane residual — DECISION TM-D19

**The path (closes the authentication-plane and history parts of DM-20.I6).** A `matched`
correlation is legitimate. Even so, whoever can sign in to Entra as the synced technician inherits
the AD-side group grants that reach an `sso` account through it (DM-30.I5, DM-36.I2):
- **TAP and method resets.** Privileged Authentication Administrators "can create, delete, and view
  a TAP for admins and members". Authentication Administrators can do the same "for members" —
  and activeDIQ technicians are usually members, not Entra admins. Authentication Policy
  Administrators decide who may sign in with one
  ([TAP](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-temporary-access-pass)).
  The same page says users "can sign in with a TAP to onboard other passwordless authentication
  methods". So a TAP holder can register a passkey, and then satisfies even a phishing-resistant
  authentication strength.
- **Federation.** The Hybrid Identity Administrator role manages "federation settings"
  ([roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)),
  and the identity provider of a federated domain signs in that domain's users.
- **History.** An object taken over while the takeover flags were off keeps the sign-in methods the
  attacker registered on it (DM-20.I6).

None of these roles is Tier 0 for AD. Without a control, an Entra help-desk role becomes AD-side
authority through activeDIQ.

**TM-D19 — the Entra authentication plane alone never carries AD-side authority.**
1. **Authority factor.** An `sso` account uses AD-side grants that reach it through a correlation
   only in a session that has also verified an **activeDIQ-held WebAuthn credential** of that
   account (DM-37, `webauthn`). This covers DM-36.I2 group grants through an `oid` or `onprem_sid`
   binding. The factor is checked at first use in the session and again at every §7.4 step-up.
   Without it the session keeps Entra-side grants and grants made to the account itself. This is
   the same degraded mode as an unattested tenant, so nothing breaks. `directory` accounts already
   use an activeDIQ-held factor, so the two kinds of account become symmetric.
2. **Enrolment is anchored outside Entra.** The authority factor can be enrolled in one of two
   ways:
   - in a ceremony that also proves the correlated AD account (connector `VerifyUser` or SPNEGO,
     BP §11);
   - after a `tenant-owner`'s approval with step-up.

   Every enrolment is audited and notifies the account and every `tenant-owner`. No Entra role can
   enrol, reset or remove the factor. A reset is a `tenant-owner` action with step-up, and it is
   audited.
3. **AD-plane alternative.** SPNEGO sign-in is offered in v1 (console-sso.md §9, SSO-D7). A
   session that authenticated the correlated AD account by Kerberos (AN-9, NEG-2) satisfies rule 1
   without the factor (NEG-4). This is zero-touch on a domain-joined admin workstation. The
   Kerberos authority counts from session creation, so the AN-10 that follows does not make it
   stale; at a §7.4 step-up it is renewed only by a fresh AN-9 exchange that maps to the same
   principal, or by the WebAuthn authority factor. A TOTP step-up makes it stale, as for any
   authority factor (`Session.AuthorityCurrent`; NEG-4a, §7.2a).
4. **Signals, alert only.** With `AuditLog.Read.All`, the TM-D17 monitor also watches the bound
   Entra objects of technicians that hold correlation-derived grants. It raises an alert to every
   `tenant-owner` when one of these is detected: a TAP created, methods reset or registered by
   another actor, or the user's domain switching to federated. Activity names are
   `[UNVERIFIED — lab G10]`. Rule 1 is the control; these signals only shorten detection.
5. **Console-backing objects are escalation objects** (the account analogue of TM-D18). The
   following objects back a console account:
   - the AD object of a `directory` account;
   - the object an `sso` account is bound to;
   - any object correlated to either.

   Through activeDIQ, a **sign-in-granting change** to such an object needs an actor who holds
   every privilege the backed account holds (DM-36.I1). Otherwise the change is refused. A change
   is sign-in-granting when it gives the actor, or anyone they choose, a way to authenticate as
   the account, or keeps a known credential usable, or exposes the account's key to offline
   cracking. TM-D28 below fixes the list as a closed table (`guarded v1`); it replaces the
   five-item list this rule had (reset, unlock, enable, UPN or sign-in name, move). The Entra app
   never writes authentication methods (§6.6 deny list).

   **Guarded v1.** One class per permission. Every class needs its permission declared in the
   Action's Descriptor (`internal/platform/rbac/backing.go`, `BackingObjectPermissions`).
   Attribute names compare case-insensitively and also by OID; the `;binary` and other options
   are stripped first. "Source" is where the attack or the semantics are documented; `doc` is
   Microsoft documentation, `ext` a security-research source, `[UNVERIFIED]` not yet run in the lab.

   | Class → permission | AD writes (attribute / bit / operation) | Why it grants sign-in | Source |
   | --- | --- | --- | --- |
   | `reset_password` → `objects.user.reset_password` | `unicodePwd`; `userPassword` (a password write on LDS-style and Samba back ends); `pwdLastSet` set to `-1` | A known password. `-1` removes a pending must-change, so a password the actor knows stays usable | §6.3 R4 (internal); `pwdLastSet` `-1` clears must-change and stamps the current time (confirmed on Windows, T-0076); the Entra SSPR half stays `[UNVERIFIED — lab G17]` |
   | `unlock` → `objects.user.unlock` | `lockoutTime` set to `0`; UAC `LOCKOUT` 0x0010 cleared | Lifts the brute-force throttle on a guessed password | [KB 305144](https://support.microsoft.com/kb/305144) (doc) |
   | `enable` → `objects.user.enable` | UAC `ACCOUNTDISABLE` 0x0002 cleared | Re-opens a disabled account (disabling is not guarded) | [KB 305144](https://support.microsoft.com/kb/305144) (doc) |
   | `rename_logon` → `objects.user.rename_logon` | `userPrincipalName`, `sAMAccountName`; on computers `dNSHostName` | Implicit certificate mapping and SSO matching use these names: pointing a name at an account with a matching certificate or IdP claim signs in as it | [KB5014754](https://support.microsoft.com/kb/5014754) (doc: weak name-based mappings); `dNSHostName` `[UNVERIFIED]` |
   | `move` → `objects.user.move` | `modifyDN` (rename or move), any `newSuperior` | Moves the object under an OU whose ACL, GPO or delegation the actor controls (TM-D18 analogue) | §6.3 and TM-D18 (internal) |
   | `map_credential` → `objects.user.map_credential` | `msDS-KeyCredentialLink` (shadow credentials); `altSecurityIdentities` (certificate mapping); Entra `authorizationInfo.certificateUserIds`; Entra `onPremisesImmutableId` | A key pair, or a certificate the actor holds, authenticates as the account without its password. In Entra, a value that binds a certificate or a sync anchor to the user | [Shadow credentials](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/) (ext); [KB5014754](https://support.microsoft.com/kb/5014754) (doc: the attribute and its weak and strong formats); [certificateUserIds](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-certificate-based-authentication-certificateuserids) (doc: the value lives in `authorizationInfo`; AD admins can change it for any synced account); `onPremisesImmutableId`: TM-D17 (§6.8) hard and soft match |
   | `set_spn` → `objects.user.set_spn` | `servicePrincipalName` | An SPN on a user account makes its service ticket requestable, which is encrypted with the account key and can be cracked offline (targeted Kerberoasting). On a computer or service it can also hijack the service identity | [Targeted Kerberoasting](https://thehacker.recipes/ad/movement/dacl/targeted-kerberoasting) (ext); §6.3 R7 "never delegate" (internal) |
   | `signin_flags` → `objects.user.signin_flags` | UAC bits **set**: `PASSWD_NOTREQD` 0x0020, `ENCRYPTED_TEXT_PWD_ALLOWED` 0x0080, `DONT_EXPIRE_PASSWORD` 0x10000, `USE_DES_KEY_ONLY` 0x200000, `DONT_REQ_PREAUTH` 0x400000; UAC bits **cleared**: `SMARTCARD_REQUIRED` 0x40000, `NOT_DELEGATED` 0x100000; `msDS-SupportedEncryptionTypes` any change | Empty or reversible password, a password that never ages, weak keys, or an AS-REP the actor can crack offline; dropping smart-card or delegation protection returns the account to a guessable password path | [KB 305144](https://support.microsoft.com/kb/305144) (doc for names and meaning; hex values from the same KB `[UNVERIFIED]`, check against MS-ADTS in the lab); [AS-REP roasting](https://thehacker.recipes/ad/movement/kerberos/asreproast) `[UNVERIFIED]` not re-read |
   | `signin_limits` → `objects.user.signin_limits` | `accountExpires` set to anything but "now or earlier"; `logonHours` replaced by anything not provably a subset of the current value; `userWorkstations` widened or cleared | Re-opens an expired account, or opens hours or hosts that were closed | [accountExpires](https://learn.microsoft.com/windows/win32/adschema/a-accountexpires) (doc: `0` and `0x7FFFFFFFFFFFFFFF` mean never); `logonHours`, `userWorkstations`: [User security attributes](https://learn.microsoft.com/en-gb/windows/win32/ad/security-properties) (doc) |
   | Entra `reset_password`, `enable`, `rename_logon` | Graph `PATCH /users/{id}`: `passwordProfile`, `mobilePhone`, `otherMails` → `reset_password` (SSPR contact points let the actor reset the password `[UNVERIFIED]`); `accountEnabled` set true → `enable` (false is tightening); `userPrincipalName` → `rename_logon` | Same as the AD rows | [Graph user resource](https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0) (not re-read, `[UNVERIFIED]`); the property-to-permission mapping joins the TM-D25 7g table |
   | Entra `map_credential` (deny) | `authenticationMethods`, Temporary Access Pass, `phoneMethods`, federation settings | Directly a sign-in method | Already a §6.6 deny-list item; B8 below proves no Action reaches them |

   **Tightening is not guarded.** Setting `ACCOUNTDISABLE`, setting `accountExpires` to a time at or
   before now, and a `revokeSignInSessions` call remove sign-in. They need only the Action's own
   permission. The classifier calls a change tightening only when it can prove it from the typed
   value; anything it cannot prove is relaxing and is guarded (fail closed).

   **Never offered in v1 (denied, not guarded).** No Action may write these. Adding one needs a
   security review that edits this table: `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD),
   `msDS-AllowedToDelegateTo`, UAC `TRUSTED_FOR_DELEGATION` 0x80000 and
   `TRUSTED_TO_AUTH_FOR_DELEGATION` 0x1000000, `sIDHistory`, `primaryGroupID`. The first four are
   already "never delegate" in §6.3 R7; `sIDHistory` is C18; `primaryGroupID` changes grants and
   belongs to TM-D18. B3 fails any Action that writes one.

   **Also denied (T-1646): `msDS-AdditionalDnsHostName` and `msDS-AdditionalSamAccountName`.**
   Decision: denied, not `rename_logon`. Reasons: (1) the schema marks `msDS-AdditionalDnsHostName`
   System-Only True with "This value is set by the system", at computer rename or `netdom
   computername` ([schema](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-additionaldnshostname));
   the supported client path is the NetLogon RPC `NetrAddAlternateComputerName`
   ([MS-NRPC](https://msdn.microsoft.com/en-us/library/0d84af25-9310-4b2e-bcba-b9b085554102)),
   which is a rename operation, not an attribute edit, so a generic setter has no business with it.
   (2) It is not a harmless label. MS-ADTS lets a `servicePrincipalName` hostname match
   `dNSHostName`, the `sAMAccountName`, **any `msDS-AdditionalDnsHostName` value** or any
   `msDS-AdditionalSamAccountName` value
   ([MS-ADTS SPN rules](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/28ca4eca-0e0b-4666-9175-a37ccb8edada)),
   so an extra value widens which SPNs a Validated-SPN writer may add. An actor who can write it can
   mint SPNs for a hostname of their choice on a computer, which is `set_spn`/`map_credential`
   power (Kerberos service impersonation) reached without those permissions. (3) `dNSHostName` is
   already `rename_logon` because spoofing it is a known escalation
   ([Certifried](https://legacy.thehacker.recipes/~/revisions/X3zcRQTzmPqPbYiycUUx/a-d/movement/ad-cs/certifried));
   the additional-name attributes are the same identity surface and gain no weaker class.
   (4) A tenant has a validated write right for it
   ([validated writes](https://learn.microsoft.com/en-us/windows/win32/adschema/validated-writes)),
   so the DC's own check is a second line, never the only one. `msDS-AdditionalSamAccountName` is
   denied with it as its sibling in the same SPN rule; its System-Only flag is `[UNVERIFIED]`
   (lab G17 reads both flags on Samba and Windows), and the denial does not depend on it.
   **Reviewed and kept as they are:** `sAMAccountName`, `userPrincipalName`, `dNSHostName`
   (`rename_logon`); `servicePrincipalName` (`set_spn`); `displayName`, `givenName`, `sn`,
   `description`, `department` (labels with no sign-in meaning, unguarded). Reversing the decision
   needs a review that edits this paragraph, the block and connector-contract 8.10.4 together.

   **Considered, not guarded (and why).** `scriptPath`, `profilePath`, `homeDirectory`: they run
   code or mount a share at the account's own sign-in; they do not let the actor sign in as it
   (code execution as the user is a different threat, TM-D18 neighbour; left to the OU/GPO
   guards). `mail`,
   `otherMails`, `mobilePhone` in Entra can feed self-service password reset contact data
   `[UNVERIFIED — lab G17, Entra tenant with SSPR]`; until G17 reports, they are written only
   through the same Entra constructor path and are guarded as `reset_password` (conservative).
   `userCertificate`: no AD sign-in effect on users; computers and ADCS are C10.
6. **These roles are not added to E4.** With rules 1 and 2 they reach no AD-side authority through
   activeDIQ. They stay in E1, where every role holder is write-protected.
   - **Recommended customer hardening** (setup guide and a health hint): put hybrid technicians'
     Entra accounts in a restricted management administrative unit. That blocks tenant-scope
     administrators, Global Administrator included, from updating their passwords or properties.
     It needs Entra ID P1 for each AU administrator
     ([RMAU](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-restricted-management)).
   - **Consequence, intended.** The same page, under Programmability: "If you assign Microsoft
     Graph application permissions to the application, those permissions won't apply". So
     activeDIQ cannot write those technicians' Entra accounts at all: no property, no password, no
     deletion. That is intended. It fits rule 5, under which a console-backing object is already an
     escalation object, and the only lever that would lift it is an Entra role scoped to the RMAU,
     which TM-D5 never grants the app. The RMAU's scoped administrators manage those accounts in
     Entra; activeDIQ shows them as protected (a health hint, not a failure).

**Alternatives rejected.**
- **An authentication strength, or an `acr` / authentication-context claim.** A TAP lets its holder
  register a passkey, which then satisfies the requirement.
- **Refusing TAP sign-ins by `amr`.** Whether a TAP sign-in is distinguishable in the ID token is
  `[UNVERIFIED]`, and the passkey registered with the TAP is not distinguishable.
- **Adding the roles to Tier 0.** A designation does not stop anyone from acting in Entra.

**Residual (TM-R12).** Someone who controls both planes at enrolment can enrol an authority factor.
That means holding the AD password (or a `tenant-owner` approval) and the Entra sign-in. An
attacker with both is, in effect, that technician. The history residual reduces to this case: an
object taken over before install still needs an AD-plane proof at enrolment.

**Customer-visible.** Hybrid SSO technicians enrol one activeDIQ passkey once, proving their AD
password. They touch it once per session before AD-side group authority applies. This is a notice
for the CEO (factory-director files it), like D-0009.

**TM-F-HYBRID cases for TM-D19.** CI, with a fake IdP and Samba:
- an `oid`-bound account with a `matched` correlation and an AD group grant, signed in through
  Entra only, holds no AD-side grant until its authority factor verifies;
- an enrolment with neither an AD-plane proof nor an owner approval is refused;
- a simulated Entra-side method reset leaves the activeDIQ factor untouched;
- a technician resetting, through activeDIQ, the AD password of a console account that holds more
  privileges than they do is refused (rule 5).


### 6.9a Every write of a guarded attribute declares its permission — DECISION TM-D28 (T-0388)

**The gap.** The T-0284 guard (`internal/platform/rbac/backing.go`) keys on the Action's declared
`Descriptor.Permission`. Nothing stopped an Action from writing `msDS-KeyCredentialLink` while
declaring `objects.user.update`, or from flipping `DONT_REQ_PREAUTH` inside a generic
`userAccountControl` write. The guard would never run, so rule 5 would hold only for the five
changes someone remembered to label. TM-D28 makes the guarded table the single source and proves
it at four layers, so a missing declaration fails in CI and, if CI is bypassed, at runtime.

**TM-D28 — rules.**
1. **One closed table.** `guarded v1` (rule 5 above) is a Go table in `internal/directory/guarded`:
   `(attribute names and OIDs, bit mask or operation) → class → permission`, plus the `denied` set.
   It is the only place a class is decided. The permission list `BackingObjectPermissions` is
   generated from it, not typed beside it. New permissions
   (`objects.user.map_credential`, `.set_spn`, `.signin_flags`, `.signin_limits`) enter the RBAC
   catalogue (DM-36) as ordinary object permissions with no default grant, step-up required
   (§7.4), and `tier0` objects stay refused whatever the grant (TM-D2).
2. **Typed constructors only.** A `step.Attr` or Graph property for a guarded attribute is built only by
   a constructor in `internal/directory/guarded` (`guarded.SetUACBits(mask)`,
   `guarded.ClearUACBits(mask)`, `guarded.KeyCredentialLink(...)`, `guarded.AltSecurityIdentities(...)`,
   `guarded.SPN(...)`, `guarded.AccountExpires(t)`, `guarded.LogonHours(h)`, …). Each returns the
   attribute and its class. A bitfield such as `userAccountControl` is never a raw `Values`
   string: the constructor takes named bits, so the class follows the bits, not the attribute.
   Attribute names must be compile-time constants everywhere else.
3. **One class per Action.** An Action's Descriptor carries one `Permission`. An Action may touch
   one guarded class and declare that class's permission; an Action that needs two (for example
   reset and enable) is two Actions, or a Workflow of two (ADR-0005), each gated on its own.
   A tightening-only Action (disable, expire now) touches no class.
   **Creating a new object is outside the classes.** A create-user Action (`DigestKind`
   `user.create`) sets `unicodePwd`, clears `ACCOUNTDISABLE` and sets a name on an object that
   did not exist, so no one is backed by it yet. It declares its own create permission, not a
   class permission, and may use only the dedicated `guarded.NewUser(...)` constructor, which
   emits exactly `unicodePwd`, `ACCOUNTDISABLE` cleared, `userPrincipalName` and `sAMAccountName`
   on an `add` operation. It cannot emit any other guarded attribute (B3 still applies) and the
   constructor refuses a modify of an existing object; the runtime check treats `add` through
   `NewUser` as class `none`, and any modify of the new object afterwards is a normal classed
   write. B4 treats `NewUser` as touching no class; B5 includes `NewUser` as a fixture.
4. **Runtime backstop in the write layer.** `client.Write` derives the classes from the `WriteOp`'s
   `Attrs` and `DigestKind` through the table (never from a caller field), reads the permission the
   Step was planned under, and refuses with `ErrGuardedUndeclared` if the permission is not the
   class's. A `denied` attribute is `ErrGuardedDenied`. Every `kindTable` row carries an explicit
   class or `none`; an unclassified kind is refused at init. The check runs in both Plan and
   Apply, like T-0284. The connector's own write gate (§8.2) remains the second line for `tier0`
   (TM-D1); it does not know RBAC, so this check lives on the server, in the same trust domain as
   the guard.

**Fitness function `fitness-backing` (TM-F-BACKING).** Code: `tools/fitness/backing`, with a
type-aware analyser in `tools/analyzers/guardedattr`. It runs in `make fitness` and `make ci`, like
`fitness-operation`. It is a separate job from O1–O9; until it runs green on `main` the T-0284 guard is not
accepted as covering rule 5. Each rule has a failing case in `tools/ci/proof.sh`.

| Rule | Fails CI when … | How it is found |
| --- | --- | --- |
| B1 table ↔ document | the `guarded v1` Go table and the machine-readable block in this section differ in any attribute, bit, OID, class or permission, or a permission in `BackingObjectPermissions` is not generated from the table | the check parses the fenced `guarded-v1` block below, like O9 parses the ADR DAG |
| B2 constant names | a `step.Attr{Name: …}`, Graph property key or `WriteOp.DigestKind` outside `internal/directory/guarded` is not a compile-time constant | type-aware; a string built with `+`, `fmt`, a variable, or read from input fails |
| B3 no hand-built guarded attribute | a composite literal of `step.Attr` (or a Graph property) names a guarded or denied attribute, in any case, OID form or with options; or a `denied` constructor is called by any Action | constants are resolved and normalised exactly as the runtime table does; one normaliser serves both |
| B4 declared permission | for any type implementing `operation.Action`, the guarded constructors reachable from its `Plan` and `Apply` (SSA call graph) name a class whose permission differs from `Descriptor.Permission`, or name two classes. An interface call or reflection that could reach a `WriteOp` with no resolved target counts as touching every class | SSA over `internal/...`; unresolved dispatch fails closed |
| B5 runtime matrix | for every row of the table (generated, so new rows are covered), `client.Write` does not give these results for the four cases: (1) no permission → `ErrGuardedUndeclared`; (2) another class's permission → `ErrGuardedUndeclared`; (3) a `tier0`-style permission (for example `objects.tier0.update`) → `ErrGuardedUndeclared`; (4) the class's own permission → success (tier0 targets are still refused by the connector gate, TM-D1). It also fails if a `NewUser` add with the create permission is refused, or a `NewUser` carrying any other guarded attribute succeeds; and the same for the name variants (upper case, OID, `;binary`) | table-driven unit test against a fake `Transport` |
| B6 registry replay | an Action registered with the operation registry, planned against corpus inputs with a recording fake connector, emits a `WriteOp` whose classes differ from its Descriptor | one test iterating the registry (`internal/platform/operation`), so an Action that is not in the registry cannot ship (an unregistered Action cannot be run by the pipeline, ADR-0005 rule 1) |
| B7 no other writer | `ldap.NewModifyRequest`, `ModifyDNRequest`, `PasswordModifyRequest` or a Graph `PATCH`/`POST` call is reachable from outside `internal/connector/write` and `internal/directory/graphwrite`; or a kind added to `kindTable` has no class or `none` | import and call-graph check; init-time check on `kindTable` |
| B8 Entra | an Action reaches an `authenticationMethods`, TAP, phone-method or federation endpoint; the Graph property → class map (`ruleprops` extension) lacks `passwordProfile`, `accountEnabled`, `userPrincipalName`, `authorizationInfo`, `onPremisesImmutableId`, `mobilePhone`, `otherMails` | static; the deny-list half reuses TM-F-RIGHTS' list |
| B9 twins (no theatre) | the negative controls fail: writing `description`, or `ACCOUNTDISABLE` set, or `accountExpires` ≤ now, is refused for lack of a permission; or writing `DONT_REQ_PREAUTH` with the `objects.user.update` permission succeeds | in B5 and B6 as fixtures |

Deliberately failing fixtures ship with the checker (a bad Action per rule), as with `safeprim`
(`go test ./tools/fitness/backing/...`), so the checker itself cannot rot into a no-op.

```guarded-v1
reset_password: unicodePwd[user], userPassword, pwdLastSet=-1, entra:passwordProfile, entra:mobilePhone, entra:otherMails
reset_computer: unicodePwd[computer]
unlock: lockoutTime=0, uac.clear(LOCKOUT 0x0010)
enable: uac.clear(ACCOUNTDISABLE 0x0002), entra:accountEnabled=true
rename_logon: userPrincipalName, sAMAccountName, dNSHostName, entra:userPrincipalName
move: modifyDN
map_credential: msDS-KeyCredentialLink, altSecurityIdentities, entra:authorizationInfo.certificateUserIds, entra:onPremisesImmutableId
set_spn: servicePrincipalName
signin_flags: uac.set(PASSWD_NOTREQD 0x0020, ENCRYPTED_TEXT_PWD_ALLOWED 0x0080, DONT_EXPIRE_PASSWORD 0x10000, USE_DES_KEY_ONLY 0x200000, DONT_REQ_PREAUTH 0x400000), uac.clear(SMARTCARD_REQUIRED 0x40000, NOT_DELEGATED 0x100000), msDS-SupportedEncryptionTypes
signin_limits: accountExpires>now, logonHours (not provably a subset), userWorkstations (widened or cleared)
denied: msDS-AllowedToActOnBehalfOfOtherIdentity, msDS-AllowedToDelegateTo, uac.set(TRUSTED_FOR_DELEGATION 0x80000, TRUSTED_TO_AUTH_FOR_DELEGATION 0x1000000), sIDHistory, primaryGroupID, msDS-AdditionalDnsHostName, msDS-AdditionalSamAccountName, entra:authenticationMethods, entra:temporaryAccessPass
```

**`[object class]` suffix (T-1899).** A bare attribute means every target class. `unicodePwd[user]` and `unicodePwd[computer]` are two keys of one attribute, so the class follows the target the constructor names: `guarded.ComputerReset()` is the only constructor of the second and `kindTable` row 13 carries `reset_computer`. B1 compares the key with its suffix; B3 normalises both. The new permission `objects.computer.reset_account` has no default grant and needs step-up (§7.4).

Hex values are `[UNVERIFIED]` against MS-ADTS until lab G17 reads each bit on Samba and
Windows; B1 pins them so a lab correction changes table and block together.

**Alternatives rejected.**
- **A review checklist or a naming convention** ("generic update Actions must not write
  credentials"). This is how PatchIQ hid 18 RLS bypasses (postmortem §8): a label nobody tests.
- **Guard at the connector only.** The connector does not know RBAC or the backed accounts, and a
  compromised server does not care; the server-side guard needs the declaration.
- **Classify by `DigestKind` only** (`user.setAttribute` stays one kind). A generic setter would
  carry every class; the class must come from the typed attribute, not the kind label.
- **Guard every write of every attribute.** Makes ordinary `description` and `department` edits
  need all the backed account's privileges; the guarded population is small and the table is
  where it grows, with B1 forcing the doc to change with it.

**Residual (TM-R23).** The table is only as complete as our knowledge of sign-in-granting
attributes. Schema extensions, a future Windows attribute, and ADCS template changes (C10) can
add one. Mitigation: B1 makes every addition a reviewed diff; `Describe` (connector contract §4)
reports the DC's schema version, and the lab job G17 greps the live schema for attributes with
credential-like syntax (`msDS-*Key*`, `*Identities`, `*Password*`) not present in the table, and
fails the nightly job on an unexplained one. The Entra and SSPR rows rest on lab G17.

**Routed.** Build: T-0284 follow-on (extend `BackingObjectPermissions` and the RBAC catalogue,
generate from the table), `internal/directory/guarded` and the `client.Write` check
(directory-engineer), `fitness-backing` (devops-engineer). Lab G17 → T-0075.

#### Ruling R-GM-1: removing a member from a group that denies (T-1918, DECISION TM-D36)

**Threat.** Kind 12 (`GROUP_MEMBER_REMOVE`, connector-contract §8.10.3) removes a member from a group.
Where the group is a *deny* (a deny ACE, a deny GPO security filter, "Deny log on locally / through RDP",
Protected Users, Denied RODC Password Replication), removal **widens** the member's access. Attacker: a
technician or a hijacked technician session holding `objects.group.remove_member` on the group. Asset: the
restriction the customer placed on an account. Neither the connector nor we can see where a group is
referenced (an ACE on any object, SYSVOL `GptTmpl.inf`, a file server, another domain), so a general
"is this a deny group" test does not exist and is not promised.

**Ruling.**
1. **Kind 12 stays class `none` and gets no new permission.** Guarding every removal as an escalation
   would stop help-desk group hygiene and still miss every deny group we cannot see. The control is aimed
   at the groups we *can* name.
2. **A closed `restrictive` set gets conditional step-up.** A group is *restrictive* when it is (a) one of the
   built-in set `restrictive-v1`, matched by domain-relative RID of the live `objectSid`, never by name:
   Protected Users (525) and Denied RODC Password Replication Group (572)
   ([well-known SIDs](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers),
   RIDs `[UNVERIFIED]` against the lab until G17 reads them); or (b) designated restrictive by the tenant.
   A removal from a restrictive group requires a fresh MFA, enforced by the operation kernel for every
   origin (UI, API token, workflow), as TM-D30 does for external recipients. The predicate is computed on
   the **server** from its own designation list and the Plan's group SID, never from a caller field. If the
   designation list cannot be read, the group is treated as restrictive (fail closed).
3. **Designation is a tenant-owner act.** `groups.restrictive.designate` / `.undesignate`: no default grant
   beyond `tenant-owner`, step-up (§7.4), audited, like §6.4. The console suggests candidates only from
   what we already read (names matching `deny`/`block`, Protected Users, groups appearing in a deny ACE
   we collected for reports); suggestion never designates.
4. **Honest preview.** Every kind 12 preview says: "Removing this member can widen access if this group
   is used in a deny rule; activeDIQ cannot see where a group is used." For a restrictive group the
   preview names the reason and shows the step-up prompt. No "safe" wording for the undesignated case.
5. **Audit and alert.** The Action audit event carries `restrictive: true|false` and the basis (built-in
   RID or designation). A removal from a *designated* restrictive group also notifies `tenant-owner`.
6. **Bulk.** One step-up covers one operation; an operation removing from restrictive groups is capped at
   25 members (above: `BULK_LIMIT`, no partial run), because a fresh MFA must not authorise an
   unbounded unlock. `[OPEN → product-manager]` whether 25 is the right default; it is a number, not a design.
7. **Add is not gated by this ruling.** Adding to a deny group tightens, so it is not an escalation; it
   can lock someone out (availability) and is accepted, authorised by TM-D18 as before.

**Proof.** Kernel tests `Test_group_remove_restrictive_requires_stepup` (built-in RID 525 and 572 match
whatever the group is named and whichever DC it is read from; a renamed Protected Users still matches; a
group named "Protected Users" without that RID does not), `Test_group_remove_designated_requires_stepup`,
`Test_group_remove_designation_unreadable_fails_closed`, `Test_group_remove_caller_cannot_claim_unrestricted`
(a request carrying a "restrictive=false" field is ignored), `Test_group_remove_restrictive_bulk_cap` and
`Test_group_remove_audit_carries_restrictive`. A drift check pins `restrictive-v1` to the Go table the same
way B1 pins `guarded-v1`. Lab G17 reads RIDs 525 and 572 on Samba and Windows.

**Residual (TM-R30).** An undesignated group used in a deny rule is removed from by anyone holding the
scoped `remove_member` permission without step-up. Accepted: scoping `remove_member` to the group (the
least-privilege default) is the mitigation, the preview says so, and the audit trail attributes the change.
Reconsider if a "where is this group used" read becomes reliable.

**Review of the other T-1899 edits (T-1918).** *TM-D28 `reset_computer`: accepted with three requirements.*
(R1) **Class follows the most specific live class, not "contains user".** In AD a computer's `objectClass`
contains `user`, and a gMSA's contains `computer` and `user`. B5 gains the cases: kind 7 aimed at a computer,
kind 13 aimed at a user, a gMSA or an MSA, each `ClassNotAllowed` before any directory call, and
`unicodePwd[user]` matches only an object whose most specific structural class is `user` or `inetOrgPerson`.
Test `Test_reset_class_is_most_specific_not_contains` (CC-WK-57..61 must include it). (R2) **Bulk cap.** The
step-up authorises an operation, not an item: a hijacked, freshly step-upped session could reset every
workstation, which is a domain-wide outage. `COMPUTER_ACCOUNT_RESET` operations are capped at 25 computers
(`BULK_LIMIT`, no partial run) and every reset notifies `tenant-owner` above 10 in an hour per actor
`[OPEN → product-manager]` on the numbers. (R3) **No value leaves the connector.** The generated password is
absent from `PlanResponse`, `ApplyResponse`, audit, logs, errors and crash dumps; the test greps all five
with a canary generator (`Test_computer_reset_value_never_leaves`). Residual: a reset of a non-Tier-0 but
business-critical server (CA, AD FS, a sync server) is an outage, not a takeover; the value is unknown to
anyone, so no credential is disclosed. Accepted; the Plan's 14-day last-logon warning is the mitigation.

---

## 7. Console authentication, sessions and RBAC

Builds on BP §11 and SB §6–§7. Owner: backend-engineer (`platform/authn`, `platform/authz`);
security-architect reviews every change here.

### 7.1 Principals

| Principal | Authenticates with | Tenant from | Notes |
| --- | --- | --- | --- |
| Console user (technician, administrator, requester) — DM-30 | SSO (OIDC or SAML) + MFA; break-glass local account + MFA; optionally AD identity through the connector | The session (DM-31) | MFA for every console user |
| API token — DM-32 | Bearer token in the `Authorization` header | The token's owner | Owner ∩ token subset |
| Remote connector, agent [M3] — DM-12 | mTLS client certificate | Certificate SAN | Never a console or API principal |
| Anonymous end-user flow — DM-04 | Inside the flow (AD sign-in for TOTP enrolment; factors for SSPR [M4]) | Hostname binding | Only anonymous-flow capabilities, never console or API (DM-04.I2) |

### 7.2 Sign-in

- **SSO first.** OIDC is preferred. SAML is supported through one package with a vetted, maintained
  library (licence-register row first), the algorithm pinned, signed assertions required, and a
  signature-wrapping fuzz corpus. The lesson is the competitor's pre-auth RCE through an outdated
  XML-DSig library in SAML handling, CVE-2022-47966 (ME-SEC §4.1, §4.3 "third-party components").
- **MFA for every console user.** WebAuthn/passkeys are preferred; TOTP is allowed. **Once an account owns a passkey, or holds an owner/control-plane role, TOTP no longer completes AN-10 (factor policy, `factor-policy-phishing-resistant-mfa.md`, T-0574).** MFA claims from
  the IdP are accepted only when the tenant marks that IdP MFA-asserting **and** each response
  carries the configured evidence (console-sso.md §6.1, SSO-D4, MFA-1 to MFA-6; amended in §7.2a).
  An account that holds `tenant-owner` or any `control_plane` permission always completes AN-10
  with an activeDIQ-held factor, whatever the IdP asserts (MFA-5), and IdP-asserted MFA never
  satisfies the TM-D19 authority factor (MFA-6). Local accounts exist only for break-glass, always require MFA (DM-30.I1, ADM-142), and
  every use raises an alert to all `tenant-owner` accounts. AD-side grants that reach an `sso`
  account through a correlation also need the activeDIQ-held authority factor (TM-D19).
- **First run.** TLS from first boot with a per-install generated certificate; its fingerprint is
  shown by the installer. The first account is created with a one-time setup secret. There is never
  a default credential (DM-30.I3, ADM-145).
- **AD-identity sign-in** is offered in v1 as AN-9, Kerberos by SPNEGO only (console-sso.md §9,
  SSO-D7; NTLM is not offered, §7.6 rule 5). It goes only through the connector's `VerifyUser` or
  SPNEGO acceptor, never an LDAP bind from platform code (BP §11). The empty-password guard applies
  (an empty password is an anonymous bind that "succeeds"; SP PW-08). Our per-account failure
  counter stops below the domain's lockout threshold, so sign-in cannot be used to lock users out.

### 7.2a Review of the ADM-143 sign-in decisions (T-0212)

security-architect reviewed SSO-D4, SSO-D5 and SSO-D7 of `console-sso.md` against this model and
against the code built so far (`internal/platform/authn/sso/{oidc,saml,signin}`, `authn/store.go`).
All three are **accepted**. Four amendments are made in console-sso.md, and this model wins where
the two differ (console-sso.md header rule).

| Decision | Verdict | Verified how | Amendment |
| --- | --- | --- | --- |
| SSO-D4 MFA-asserting IdP, per-response proof | Accepted | `signin.go` grants a session only when the IdP mode is `claim`, the response carried the evidence and `Privileges.HoldsControlPlane` is false; an error from that check counts as holding (`Test_sso_mfa_asserted_privileged_is_pending`, subtests "holds" and "check fails"). A role change bumps the session epoch and revokes sessions (`authn.Store.OnRoleChanged`, T-0429), so a technician given `tenant-owner` after an IdP-MFA sign-in loses that session | **MFA-1a, MFA-2a** below |
| MFA-5 control-plane holders always pass AN-10 | Accepted as written | As above. It is consistent with the factor policy (`factor-policy-phishing-resistant-mfa.md`): such an account completes AN-10 with WebAuthn, not TOTP. MAP-2 keeps claim-derived roles free of `control_plane`, so checking direct assignments (DM-36.I4) is sufficient once MAP-2a holds | — |
| SSO-D5 claim-to-role mapping (MAP-1 to MAP-5) | Accepted | Specification only; the mapping build is T-0570. `tier0` objects are outside every write scope (DM-35.I5), so the TM-TB8-T7 residual "console access within RBAC, still not Tier 0" holds for claim-derived roles | **MAP-2a** below |
| SSO-D7 SPNEGO offered, Kerberos only (NEG-1 to NEG-9) | Accepted | Core built in T-0206 (`authn/negotiate`: SPNEGO NegTokenInit must offer Kerberos first, NTLM never reaches an acceptor; PAC SID maps to exactly one account; every refusal is one `ErrSignInFailed`). NEG-10 added by T-0495. AN-9 is not reachable until T-0492 mounts it behind the NEG-9 gate | **NEG-4a** below; NEG-7 residual recorded |

**Amendments.**

- **MFA-1a. OIDC evidence is an allow-list.** MFA-1 names what an administrator may add (`hwk`,
  `otp`, `fpt`, `face`, `sc`) next to the default `mfa`. The built check (`sso/oidc/config.go`,
  `mfaForbidden`) is a deny-list of five values, so `wia` (Windows integrated authentication),
  `rba` (risk-based), `geo`, `swk`, `pin`, `mca`, a misspelling or any IdP-specific string can be
  saved as MFA evidence ([RFC 8176 §2](https://www.rfc-editor.org/rfc/rfc8176)). `wia` alone is a
  single-factor sign-in, so one such setting turns every non-control-plane single-factor IdP
  sign-in into a session without an activeDIQ second factor. Rule: the configured set is a subset of
  `{mfa, hwk, otp, fpt, face, sc}`, matched case-sensitively; anything else is refused at save and
  at verify. Bug T-0912.
- **MFA-2a. SAML evidence cannot be a standard single-factor class.** The built SAML check refuses
  only an empty evidence list, so
  `urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport` can be saved as MFA evidence.
  Rule: no value in the `urn:oasis:names:tc:SAML:2.0:ac:classes:` namespace is evidence. Most
  standard classes name a single mechanism (`Password`, `PasswordProtectedTransport`, `Kerberos`,
  `X509`, `unspecified`)
  ([SAML Authentication Context](https://docs.oasis-open.org/security/saml/v2.0/saml-authn-context-2.0-os.pdf)).
  The few that describe two factors (the `MobileTwoFactor*` classes `[UNVERIFIED — that IdPs in
  our target set emit them]`) are refused too, so the rule stays one prefix check. The evidence is the Entra and AD FS preset (MFA-2) or an IdP-specific value chosen from the last
  verified response on the setup screen. Same bug, T-0912.
- **MFA-2b. No single-factor URI and no variant of the OASIS prefix is SAML evidence** (T-0938,
  from the T-0912 review). MFA-2a covers only the OASIS 2.0 classes. Without MFA-2b, these could
  still be saved as evidence: AD FS Integrated Windows Authentication (`urn:federation:authentication:windows`),
  the Microsoft `.../identity/authenticationmethod/` values (`password`, `windows`), the SAML 1.x
  methods and the REFEDS single-factor profile. Rule: the namespaces `urn:federation:authentication:`,
  `http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/`,
  `urn:oasis:names:tc:SAML:1.0:am:` and `urn:ietf:rfc:` are refused. The last is there because
  SAML 1.1 core §7.1 puts the Kerberos, SRP, TLS-client and XML-DSig methods outside the `am:`
  namespace
  ([SAML 1.1 core](https://groups.oasis-open.org/higherlogic/ws/public/download/3406/oasis-sstc-saml-core-1.1.pdf)).
  The MFA-2a prefix is refused too, and so are two exact values:
  `https://refeds.org/profile/sfa` ([REFEDS SFA](https://refeds.org/profile/sfa)) and
  `http://schemas.microsoft.com/claims/wiaormultiauthn`. Matching is ASCII case-insensitive. A
  value with surrounding whitespace is refused, not trimmed. `multipleauthn` and
  `https://refeds.org/profile/mfa` stay acceptable. Built in `sso/saml/config.go`
  (`mfaEvidenceAllowed`) and tested by `TestSAMLConfig_RefusesSingleFactorMicrosoftURIsAsMFAEvidence` at save,
  Start and Complete (corpus X-18). Residual: this is a deny-list of values, so an unknown
  single-factor value from another IdP is still the administrator's to rule out from the
  last-response values (MFA-2). A Unicode-variant value also passes, but it never matches what an
  IdP sends and therefore fails closed.
- **MFA-2c. The SAML evidence attribute is an allow-list** (T-0974, from the T-0938 review).
  MFA-2a and MFA-2b deny *values*. `MFAAttribute` is free-form, so an administrator, or an attacker
  holding step-up, can name an attribute that every response carries with a constant value and
  then make every sign-in "MFA". Example: Entra's
  `http://schemas.microsoft.com/identity/claims/tenantid` with the tenant GUID as evidence
  ([Entra SAML token reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-saml-tokens)).
  A probe against `ValidateConfig` at d47c30bc8 accepted that configuration, and the
  `identityprovider` claim works the same way. Rule: `MFAAttribute` is either empty
  (AuthnContextClassRef) or exactly `http://schemas.microsoft.com/claims/authnmethodsreferences`.
  Anything else, including a case or whitespace variant, is refused with `saml.config` at save, Start and
  Complete. Built in `sso/saml/config.go` (`mfaAttributeAllowed`) and tested by
  `TestSAMLConfig_RefusesNonMethodMFAAttribute` (corpus X-19). MFA-2b also refuses the namespace
  `http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod/` `[UNVERIFIED that any IdP
  emits it]`. MFA-5 still bounds any future bypass: it reaches console access within RBAC, never the
  control plane, and MFA-4 alerts every `tenant-owner` to the change.
- **MAP-2a. A role that gains `control_plane` ends the claim sessions that hold it.** MAP-2 drops
  the role's claim mappings, but MAP-3 holds claim-derived roles on live sessions. Without more, a
  session that entered through a compromised MFA-asserting IdP (TM-X12), without an
  activeDIQ-held factor, would hold the new `control_plane` permission until it expires. That is
  exactly what MFA-5 forbids. Rule: (a) the role change and the revocation of every session that
  holds the role by claim (reason `role_changed`) commit in one transaction; (b) the authorisation
  evaluator never grants a `control_plane` permission through a claim-derived role, whatever the
  role's definition (defence in depth). Test X-16. Builder: T-0570.
- **NEG-4a. The Kerberos authority counts from session creation.** `authorityCurrent` treats the
  authority as stale once `mfa_at` passes `authority_factor_at` (`authn/store.go`). The AN-10 that
  always follows AN-9 (NEG-3) sets `mfa_at` after the Kerberos exchange. So `authority_factor_at`
  is written when the session is created, equal to its `mfa_at`, not when the AP-REQ is verified.
  A §7.4 step-up renews it only through a fresh AN-9 that maps to the same principal (NEG-2), or
  through the WebAuthn authority factor. A TOTP step-up leaves it stale (TM-D19 rule 3). Test
  X-17. Builder: T-0493.

**Residual recorded for NEG-7 (channel binding not required in v1).** A captured AP-REQ for our
`HTTP/` service principal can be replayed only within the acceptor's replay window, which NEG-6
closes. It can be forwarded only by someone who terminates the browser's TLS session to the
console under our certificate. That needs a TLS compromise first; with that, the session cookie
is exposed anyway. NEG-7 asks for binding where the browser offers it. The residual stays at
"TLS interception defeats SPNEGO as it defeats the cookie". It moves to the register only if the
lab (NEG-9) shows that a browser offers no binding at all.

### 7.3 Sessions

| Property | Rule |
| --- | --- |
| Storage | Server-side in PostgreSQL (DM-31), so any node serves it (ADR-0002 rule 6); the ID is stored hashed |
| Cookie | `__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Strict`, no `Domain` attribute |
| CSRF | Token on every mutation; JSON-only request bodies |
| Timeouts | Idle and absolute, tenant-configurable within platform bounds; concurrent-session limit (ADM-145) |
| Revocation | On account disable (DM-31.I2), on role change of the account, on password/MFA reset, and on demand. Implemented in `authn` (T-0363): `OnAccountDisabled`/`OnRoleChanged`/`OnPasswordReset`/`OnMFAReset` revoke in the caller's transaction; callers are wired in T-0403 |
| Transport | HSTS on the console; no plaintext listener |
| Runtime-role compromise (T-0390) | A session row **is** the authentication result: arbitrary SQL as `activediq_app` can INSERT a well-formed session for any account with a chosen token hash, bypassing password and TOTP. Mitigation chosen: an INSERT trigger (`0025_authn_sessions_insert_guard`) so a minted row starts active, is not already expired or backdated, and lives at most 24 h (the platform ceiling); UPDATE is guarded and DELETE revoked (`0013`). **Accepted residual:** the database cannot prove a factor was verified, so an in-bounds forged session is possible. Containment is the audit trail, on-demand revocation and the 24 h cap; the T-0361 enrolment guards are defence in depth, not a barrier against this role |

### 7.4 Step-up re-authentication — DECISION TM-D16 (part 1)

These operations require a fresh MFA within a short window, whatever the session age:

| Operation | Why |
| --- | --- |
| LAPS / BitLocker reveal (named secret ops, SP §3.7) | Direct credential disclosure (A7) |
| RBAC changes: roles, assignments, delegation scopes | Escalation path (TM-TB1-T11) |
| API token creation | Creates a standing credential |
| Connector enrollment token creation | Creates a fleet identity (A11) |
| Directory credential or connection changes (DM-10, DM-11) | Re-points or replaces A2 |
| IdP configuration and claim mappings | Re-points sign-in (TM-TB8-T3) |
| Audit export, retention or SIEM-sink changes | Evidence integrity (A5) |
| Break-glass account use | Always alerts |
| The Tier-0 override acknowledgement (TM-D1) | Changes the product's tier |
| HybridLink confirmation (`connections.hybrid_link.confirm`); starting an attestation (`connections.takeover.attest`); re-confirming a correlation (TM-D17) | Opens a cross-directory authority path |
| Approving, enrolling or resetting an authority factor (TM-D19) | Gates AD-side authority reached through Entra sign-in |
| Designating or un-designating `tier0` objects (§6.4) | Widens or narrows the guard |
| Report schedule writes (`reports.schedule.create`, `update`, `resume`, and their undo) whose after-state has an **external** recipient; conditional, kernel-enforced (DECISION TM-D30, T-0893) | Opens a standing outbound data channel that outlives the session (TM-TB15-T9) |
| Notification settings: allowed recipient domains and SMTP relay (`notify.settings.update`, TM-D30 SX-7) | Turns external addresses internal, or re-points every outbound mail (TM-TB15-T10) |
| Computer account reset: every Action that uses the connector's `COMPUTER_ACCOUNT_RESET` kind (`objects.computer.reset_account`, TM-D28 class `reset_computer`; T-1899, connector-contract §8.10.3 kind 13) | Takes the machine off the domain until it repairs its secure channel or rejoins, and cannot be undone (ADR-0005 rule 1); on a server it is an outage. The new password is generated inside the connector and known to no one, so this is not a credential disclosure, but a technician's session alone does not authorise it. One step-up covers one operation of at most 25 computers (§6.9a, T-1918) |
| Group member removal from a *restrictive* group: every Action that uses `GROUP_MEMBER_REMOVE` where the group is in `restrictive-v1` (Protected Users, Denied RODC Password Replication) or tenant-designated; conditional, kernel-enforced (DECISION TM-D36, R-GM-1, T-1918) | Removal widens access where a group denies; the connector cannot see where a group is used, so the closed named set is the guard (§6.9a). Removal from any other group stays under TM-D18 only (TM-R30) |
| Designating or un-designating a restrictive group (`groups.restrictive.designate`, TM-D36) | Widens or narrows the guard above |
| Directory password reset: every Action that uses the connector's `USER_PASSWORD_RESET` kind, helpdesk resets included (`objects.user.reset_password`, TM-D28 class `reset_password`, §6.9a; ADM-136, ADM-162; T-1581 §8.10.5, T-1621) | Hands the actor a credential they know for a sign-in account, and it cannot be undone (ADR-0005 rule 1). On a hybrid-synced account the new password reaches Entra through hash sync or pass-through (C16, TM-R14). Same class as a LAPS reveal: a credential that outlives the session. A technician's session alone, however fresh the login, does not authorise it |

**Secret-reveal harvesting.** A technician (X4) may reveal secrets one by one within scope. Each
reveal is audited; reveals per technician are rate-limited, and a burst above a tenant threshold
alerts `tenant-owner` accounts `[OPEN → E2.5 helpdesk spec]` for the default numbers.

### 7.5 API tokens

CSPRNG with at least 128 bits of entropy; prefixed `adq_` so secret scanners can find leaked
tokens; stored hashed; scoped (permission subset and scope narrowing); expiry mandatory; shown once;
owner and last use recorded (DM-32, ADM-141). Sent only in the `Authorization` header.

### 7.6 Deny by default and the anonymous allow-list — DECISION TM-D16 (part 2)

Every OpenAPI operation declares exactly one `x-permission` (DM-33.I1). A route without one fails
startup (the CVE-2021-40539 class; ME-SEC §4.1). The routes reachable without a console session or
API token are exactly these. "Listener" is a §8.1 row. "Shape" says whether the route is an
operation of the document (`x-permission: anonymous`, ADR-0004 rule 5) or a non-API route
(`policy.yaml` `nonApiRoutes`). Every row is pinned by TM-F-ANON.

| # | Route group | Listener | Shape | Gate |
| --- | --- | --- | --- | --- |
| AN-1 | Health (liveness and readiness; status only, no version, configuration or dependency detail) | L1 console/API | Non-API: `GET /healthz`, `GET /readyz` for load balancers and orchestrators. Operations `getLiveness` (`GET /api/v1/health/live`) and `getReadiness` (`GET /api/v1/health/ready`) for clients that reach only `/api/v1`: `x-activediq-scope: platform`, rate class `anonymous`, no request body (rules 8, 9) | None |
| AN-2 | Static assets of the embedded web UI | L1 console/API | Non-API: `GET /`, `GET /assets/{path...}` and the client-side fallback | None |
| AN-3 | SSO callbacks (OIDC redirect, SAML ACS) and SSO start | L1 console/API | Non-API: `/auth/sso/{idpId}/start`, `/auth/sso/{idpId}/callback` | Signed IdP response (§7.2) |
| AN-4 | First-run setup | L1 console/API | Operation | One-time setup secret; gone after first use |
| AN-5 | v1 end-user TOTP enrolment page (FD-05, DM-04) | L1 console/API, by hostname binding | Operation | End user's own AD authentication inside the flow (TM-TB1-T13) |
| AN-6 | Fleet `Enroll` RPC | L2 fleet gRPC | Not on the HTTP router | Single-use, short-lived, rate-limited token |
| AN-7 [M4] | SSPR flows | Edge tunnel router, or L1 console/API by hostname binding | Operation (L1) or edge contract | Factors inside the flow |
| AN-8 | Local break-glass sign-in, password step (ADM-142, DM-30.I1) | L1 console/API; never on an AN-5/AN-7 hostname | Operation, rate class `auth` | The local account's password. Success yields **only** a pending sign-in (AN-10), never a session |
| AN-9 | AD-identity sign-in by SPNEGO (Kerberos), offered in v1 (console-sso.md §9, SSO-D7) and enabled per profile only when its lab gate passes (NEG-9) (BP §11; ADR-0002 rule 3) | L1 console/API; never on an AN-5/AN-7 hostname | Non-API: `GET /auth/negotiate` (HTTP Negotiate, [RFC 4559](https://www.rfc-editor.org/rfc/rfc4559), is a header exchange, not JSON), rate class `auth` | A Kerberos AP-REQ for our HTTP service principal, verified by the connector's SPNEGO acceptor. Success yields **only** a pending sign-in (AN-10), never a session |
| AN-10 | Sign-in second factor (WebAuthn challenge and assertion, TOTP) for a pending sign-in from AN-3 (when the IdP is not MFA-asserting), AN-8 or AN-9 | L1 console/API | Operations, rate class `auth` | The pending-sign-in handle plus the account's enrolled factor |
| AN-11 | Return from the IdP sign-in of a TM-D17 takeover-protection attestation (§6.8) | L1 console/API | Operation `completeTakeoverAttestation` (`GET /api/v1/connections/takeover-attestation/callback`): `x-activediq-scope: platform`, rate class `auth`, plus the in-handler per-source and per-tenant limit below | The single-use `state` issued by an authorised, step-up-fresh start (random, only its SHA-256 stored, ten minutes, consumed first), with the PKCE verifier. The tenant is read from the state and used only to look it up. Every failure answers one 303 and is audited under `system:attestation-callback` |

**Rules for AN-8 to AN-10** (RT-7 review by T-0032). Rules 8 and 9 cover AN-1 (T-0044).

1. **No session before MFA.** AN-8 and AN-9 end in a *pending sign-in*: a server-side record with a
   CSPRNG handle of at least 128 bits, stored hashed, bound to one account and to the first factor
   that created it. It lives at most 5 minutes, allows at most 5 second-factor attempts, and is
   consumed on success. It sits in an `HttpOnly`, `Secure`, `SameSite=Strict`, `__Host-` cookie
   with path `/`, never in a URL or body. It authorises nothing except AN-10. A session is created
   only by a successful AN-10, with a new session ID, so §7.1 "MFA for every console user" holds
   for all three first factors.
2. **Enumeration resistance (SB checklist A).** AN-8 answers the same body, status and timing class
   for an unknown account, a wrong password, a non-local account, a disabled account and a
   throttled account. An unknown account still costs one password-hash verification against a
   fixed dummy hash. AN-9 answers the same for an unmapped principal and a disabled account.
   **Per-account limit on AN-8 (DECISION TM-D22 amendment, T-0359).** The per-account `auth` bucket
   of §7.8 is a *throttle*, never a status code. A `429` that appears only for a name that has
   been tried is an oracle for "this name was tried", and a `429` that appears only for existing
   accounts is an oracle for existence, so AN-8 never answers a per-account `429`. The rules:
   a. **Key.** The bucket and the rule-3 failure counter share one key: tenant plus the
      *normalised submitted username* plus the canonical §7.8 *source prefix* (E2.13 FR-36, so one
      source never delays the same name from another), using the same normalisation function the account lookup
      uses (trim, Unicode NFC, case-fold), so a spelling variant cannot reach a fresh bucket. The
      key is created for **every** submitted name, whether or not the account exists, is local,
      or is disabled. The store holds `HMAC-SHA256(server key, tenant ‖ normalised name ‖ source prefix)`, never the
      name, and rows expire after the 15-minute window. A key that exists only for real accounts
      would be the oracle, so there is no code path "account not found, skip the throttle".
   b. **Effect.** When the bucket is empty, or the rule-3 delay window has not passed, the request
      is **not evaluated**: the password is not checked, even if it is right. It does the same
      work as an unknown account (one hash verification against the fixed dummy hash) and answers
      the one `401 /problems/sign-in-failed`. The delay is a not-before time, so the server holds
      no connection open for it; every answer leaves after the same fixed latency floor
      (the dummy-hash cost), whichever branch ran.
   c. **Identical on the wire.** Throttled-known, throttled-unknown, wrong-password and
      unknown-account answers have the same status, body bytes and header names and values:
      no `Retry-After` (the T-0193 contract allows one only if common to all failures, and AN-8
      gives none), no `Set-Cookie`, no rate-limit headers, the same `Content-Length`.
   d. **`429` that remains.** Only the *source-IP* `429` (§7.8 floor and per-IP `auth` rows, chain
      step 3, before the body is read) and the global limits below. They are decided before the
      submitted name is known or by values that do not depend on it. A failure of the shared
      store refuses the request with the same `401` (fail closed, no evaluation).
      **In-flight gate with per-source fair share (T-0783, T-0809).** At most 4 password
      verifications run at once (64 MiB of hash memory each), and one source holds at most 1 of
      them. A source is the canonical §7.8 prefix of the client address (`limiter.SourcePrefix`,
      the same function the per-IP rate limiter uses): IPv4 /32, IPv6 /64, an IPv4-mapped or NAT64
      (`64:ff9b::/96`) address counts as its IPv4, and the operator's prefix lengths apply to both
      controls. An address that did not parse is one shared source. Above either limit the answer
      is the name-independent `429`; it never queues. What this gives: **one source cannot hold
      more than 1 of 4 slots**, so a single saturating client no longer locks the break-glass
      admin out, and a host cannot widen its share by rotating addresses inside its prefix. What
      it does not give: an attacker with at least 4 sources (4 IPv4 addresses, or one IPv6 /62)
      holds every slot, and sustained saturation needs more because each source is also bound by
      the §7.8 per-IP `auth` rate. Sources that share an address (one NAT or CGNAT, or a reverse
      proxy without `ACTIVEDIQ_TRUSTED_PROXIES`, where every client is one source) share one slot,
      so an attacker behind that address can lock out the others behind it. Residual R-AN8-2.
   e. **Bounded state.** The key table has a cap. When it is full, a *new* key falls into one
      shared overflow bucket for all new keys; the answer is still the uniform `401`, so the cap
      is not observable per name. The delay window uses no waiting goroutine, so a flood of
      names does not exhaust connections.
      Only rows inside the window count toward the cap, but a row of a one-off name is replaced
      only if that name returns, so dead rows would pile up without bound. The tenant job
      `authn.throttle.purge` (T-0868, every 10 minutes, first run at boot) deletes rows whose
      window ended more than `ThrottleWindow` + 5 minutes ago and whose `not_before` has passed,
      in the tenant's own transaction.
   f. **Counting (E2.13 FR-36, replaces the T-0359 rule).** An attempt refused inside its delay is
      neither counted on the ladder nor allowed to extend the delay. Counting it let one request a
      minute keep the break-glass owner refused for ever. It is still audited and still counts toward
      the tenant's 10-per-hour owner alert. Residual R-AN8-1: an attacker behind the owner's own
      source prefix can delay that prefix: a shared NAT, or a reverse proxy that is not listed in
      `ACTIVEDIQ_TRUSTED_PROXIES`, which makes every client one source. Another network recovers
      (behind an unlisted proxy there is none; list the proxy). List only proxies you run: an address
      range that is too wide lets a client forge its source and get a new ladder each time. An attacker
      with many sources gets a separate ladder for each (IPv6 by /64, so a routed /48 is 65,536 of them):
      one name's evaluated failures across all sources above 100 in a fixed 24-hour window alert every
      `tenant-owner`, and never delay or disable. The window is fixed, so up to about 200 failures around
      its boundary, or 100 a day for ever, raise no name alert. The audited key hash is per name and
      source, so failures on a name that matches no account cannot be linked across sources by it.
   g. **Never logged by name.** The audit event for an AN-8 failure records the key hash, tenant
      and client IP. The raw submitted name is recorded only when it matches an existing account,
      because a mistyped password in the username field must not reach the log.
   **AN-10** may keep `429` for its pending-handle bucket: the handle is a 256-bit random value,
   not an account name, and an unknown, expired and live handle all consume the same bucket keyed
   on the hash of the submitted handle, so the status leaks nothing about accounts.
3. **Break-glass is throttled, never locked.** Once an SSO provider is enabled, its session lives 60
   minutes at most, without extension (E2.13 FR-31; a password first factor is then break-glass). Until
   then the password is the ordinary way in and the tenant's absolute lifetime applies. Enabling a
   provider also ends the password sessions already 60 minutes old (`CapPasswordSessionsTx`) and holds
   the younger ones to the cap. A hard lockout of a break-glass account would let
   anyone on L1 disable the emergency path, which is a denial of service on recovery. Instead, after
   5 failures in 15 minutes from one source the account is delayed for that source exponentially (1 s doubling to a 15-minute cap,
   enforced server-side and shared by all nodes through PostgreSQL). After 10 failures in an hour,
   every `tenant-owner` gets an alert.
   **Deliberate deviation from NIST (E2.13 D10).** [SP 800-63B-4 §3.2.2](https://pages.nist.gov/800-63-4/sp800-63b.html)
   caps consecutive failures on one authenticator at 100 by disabling it. We do not: there is **no
   ceiling on guesses against one name across sources**, because disabling the break-glass password is
   what an attacker would want. Each source prefix has its own ladder; the only bound shared by all of
   them is the in-flight gate (rule 2d: 4 verifications of about 260 ms, so about 15 guesses a second, about
   1.3 million a day against one name; computed from the constants, not measured). What compensates:
   a password alone opens no session (AN-10 second factor), the 12-character minimum, the owner alert on
   every correct password, the alerts at 10 failures an hour (tenant) and above 100 in 24 hours (name),
   the §7.8 per-IP `auth` rate and the console source-CIDR allow-list (rule 4). Alerts stop nothing.
   Every successful use
   alerts every `tenant-owner` (§7.2), and the session is marked `break-glass` in audit.
   **Alert channel (RULING AN8-A1, T-1475):** the alert is an `authn_authority_notices` outbox row in
   the sign-in's own transaction, drained to `platform/notify`; a down channel never blocks break-glass,
   the alert is retried and a give-up is audited and shown to owners
   ([ruling](../decisions/an8-owner-alert-channel-ruling.md)).
4. **Break-glass reach.** AN-8 is refused on any hostname bound to AN-5 or AN-7 (end-user
   hostnames). It honours the console source-CIDR allow-list (§8.1, ADM-145). A tenant may switch
   AN-8 off entirely while SSO is healthy; switching it back on is a step-up action (§7.4
   "break-glass account use").
5. **SPNEGO is Kerberos only.** The acceptor refuses NTLM (TM-D10's `"!ntlm"` package list on
   Windows; the krb5 adapter has none). A Negotiate token that offers only NTLM gets the generic
   failure, so an attacker cannot downgrade to relayable NTLM (TM-X2). The client principal maps to
   a console account by the `objectSid` of a `directory`-linked identity, never by name, and only if
   AD still lets that principal sign in (rule 10). Our server
   never runs code from the ticket beyond the acceptor. The acceptor's replay detection and TLS
   channel binding are `[UNVERIFIED — lab]` for the krb5 adapter; the windows profile uses SSPI's.
   Registering the `HTTP/` service principal is an installer or administrator step: activeDIQ never
   writes `servicePrincipalName` on its own account (no new §6.3 right).
6. **Untrusted parsing (RT-13).** The Negotiate header (ASN.1 SPNEGO and Kerberos) is parsed before
   authentication, so the acceptor gets a fuzz target (FF-SP5), and the header is capped at 64 KiB.
   A Kerberos ticket carrying a large PAC needs tens of KiB; a request above the cap gets 431.
   WebAuthn assertions in AN-10 go through the vetted library chosen for §7.2 (RT-15).
7. **SPNEGO grants exactly what AN-9 says.** A Kerberos sign-in satisfies TM-D19 rule 3 for the
   correlated account. It does not skip AN-10.
8. **AN-1 says "up" or "not up", nothing else.** The health operations and the non-API probes
   answer `200 {"status":"ok"}`, `503 /problems/not-ready` or `500 /problems/internal`. None of
   them carries a `detail`, and no response names a dependency, host, port, version, configuration
   value or error text. An anonymous caller on L1 would otherwise learn which database, DC or
   connector is down, and what version runs, which is reconnaissance for TM-TB2-T2. The cause of a
   not-ready state goes to the server log only. The operations are `platform` scope, because a
   health answer is about the process, not a tenant; anonymous `tenant` scope is refused by the
   generator (T-0034).
9. **A body-less operation takes no body.** For an operation whose generated route has
   `Body: BodyNone`, a request with `Content-Length` above 0 or any `Transfer-Encoding` is refused
   at chain step 6 with `413 /problems/payload-too-large`, before authentication and before the
   handler. Today the generator gives body-less operations the default cap of 1 MiB, so an
   anonymous GET can carry up to 1 MiB, or a chunked body of any length, that is never read.
   Content in a GET "has no generally defined semantics" and may be rejected for "its potential as
   a request smuggling attack" ([RFC 9110 §9.3.1](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.1)).
   The rule applies to every `BodyNone` operation, not only AN-1. `Content-Length: 0` is allowed.
10. **AN-9 refuses a principal AD no longer lets sign in (T-0495, NEG-2, TM-F-SSO).** A Kerberos
    service ticket stays cryptographically valid until its `endtime` (default 10 hours) after the
    account is disabled or expires, and the acceptor proves only the ticket. So, after the SID maps to
    exactly one console account and **before** the pending sign-in begins:
    a. **Inventory pre-check.** Refuse when `directory_objects.enabled` is false or not known (NULL),
       or `account_expires` is set, non-zero and not after now. Reasons `principal_disabled`,
       `principal_expired`, `principal_state_unknown`. This is cheap and removes the common case, but
       it is only as fresh as the last sync (up to 60 minutes, forest-connection FR-25), so it is
       **not** the control.
    b. **Live check (the control).** One connector read of the mapped object, **by objectGUID,
       base scope, no filter string**, for `userAccountControl`, `accountExpires`, `objectSid` and
       `msDS-User-Account-Control-Computed`. Refuse when `ACCOUNTDISABLE` (0x2) is set, `accountExpires`
       is set (neither 0 nor 0x7FFFFFFFFFFFFFFF) and has passed, `LOCKOUT` (0x10) is set, the object is
       gone, or the returned `objectSid` differs from the ticket's PAC SID (`principal_disabled`,
       `principal_expired`, `principal_locked_out`, `principal_gone`, `principal_sid_mismatch`).
       `PASSWORD_EXPIRED` does not refuse: it stops the KDC issuing *new* tickets, the ticket in hand is
       still a valid proof, and AN-10 still follows.
    c. **Fail closed.** A connector error, timeout (2 s) or missing attribute is the generic failure
       with reason `directory_unavailable` or `principal_state_unknown`. There is no fallback to the
       inventory answer: a leaver must not get in because the DC is slow. The break-glass path (AN-8)
       and OIDC/SAML cover a directory outage. This is a fail-mode choice inside the existing
       "AN-9 is a convenience first factor" scope, not a customer risk acceptance.
    d. **No ticket-age bound.** `authtime` is the time of the original TGT logon and survives
       TGS requests and renewals, so a morning logon makes every legitimate afternoon ticket "old";
       `starttime` is optional and normally absent. Any bound short enough to matter locks out
       ordinary users, and one long enough to be harmless adds nothing over `endtime`. The acceptor
       is not asked for either. (Principle: [RFC 4120 §5.3](https://www.rfc-editor.org/rfc/rfc4120#section-5.3)
       defines `authtime` as the initial authentication time, carried unchanged into derived tickets.)
    e. **Response and audit.** Every refusal is the one `ErrSignInFailed` (rule 2); body and status do
       not differ by reason. Audit records the reason code, the connection and object GUID, tenant and
       client IP, never the ticket. Timing differs between unmapped and mapped-but-disabled (one
       connector read); only a holder of a valid ticket for that principal reaches the read, and learns
       nothing but their own account's state, so this is accepted (residual R-AN9-2).
    f. **Abuse bound.** The live read happens only after the acceptor succeeds (a valid, unreplayed
       ticket) and under the `auth` rate class, so unauthenticated traffic cannot drive connector load.
    **Residual (R-AN9-1).** The live read asks the DC the connector is bound to. Between a disable on
    another DC and its replication there, the old state is read: intra-site replication is seconds,
    inter-site is the site link's `replInterval`: a multiple of 15 minutes, 15 to 10 080 ([Repl-Interval](https://learn.microsoft.com/en-us/windows/win32/adschema/a-replinterval)); the default is not set on a link made by `New-ADReplicationSiteLink` in the lab and 180 is `[UNVERIFIED]`. After that the window is zero, not
    "up to the ticket lifetime". AN-10 still needs the account's own enrolled factor, and
    `directory`-backed accounts of an AD-disabled user are for offboarding (§7.3) to disable. **Test**
    `an9_refuses_ad_disabled` (T-0492): see console-sso.md §9 NEG-10.
   Enforcement and both tests are T-0050.

Other AD-password sign-in (a username and password checked by connector `VerifyUser` on the console)
is **not** on this list. The ADM-143 spec does not offer it (console-sso.md §1 and §11: OIDC, SAML
and Kerberos only). Adding it later is a new row through RT-7, and TM-TB1-T9's counter rule
applies.

**Proof TM-F-ANON.** The set of routes the built router serves without authentication equals a
reviewed allow-list file kept in the API contract tree (`api/openapi/policy.yaml`, sections
`anonymous` and `nonApiRoutes`), with `security-architect` as its CODEOWNER. Any difference fails
CI. This is fitness-api A4 (T-0018), and A13 already fails stale or unreferenced entries. For
AN-1 it adds two tests (T-0050): `TestHealthProblemsCarryNoDetail` (`internal/platform/health`)
drives readiness with a failing dependency whose error names a host and a version, and a handler
internal error, and asserts the 503 and 500 problems have no `detail` member and neither string
appears in the body, and that the 200 body is exactly `{"status":"ok"}` (rule 8).
`TestBodyNoneRefusesBody` (`internal/platform/apihost`) sends a GET with a 1-byte body, with a
1 MiB `Content-Length` and with a chunked body to a `BodyNone` operation, and asserts 413 with the
handler never called, and that `Content-Length: 0` reaches the handler (rule 9). Adding a
row to the table above is a §14 trigger (RT-7). TM-F-SESSION adds cases for rules 1 to 4, and
TM-F-ABUSE for rules 2 and 3. **TM-F-ABUSE AN-8 tests (T-0359; package `internal/platform/authn`, each run against the real handler with the store faked only at its port):** `TestAN8ThrottledKnownEqualsUnknown` (a known local account and an unknown name, each driven past burst 5 and past the rule-3 window, give byte-identical status, body and header sets, and no `Retry-After`), `TestAN8NeverAnswersPerAccount429` (100 requests for one name spread over 10 source IPs, each under the per-IP `auth` burst of 30, and none is `429`), `TestAN8ThrottledCorrectPasswordRefused` (the right password sent while the bucket is empty answers the `401` and creates no pending sign-in), `TestAN8ThrottleKeyIgnoresExistence` (the store sees one key per submitted name for existing, unknown, non-local and disabled accounts, and a case or Unicode-normalisation variant maps to the same key) and `TestAN8TableFullIsNameIndependent` (with the key table full, a new existing and a new unknown name both get the uniform `401`). **In-flight gate tests (T-0783, T-0809):** `TestInFlightGateRefusesAboveTheCap`, `TestInFlightGateGivesEachSourceAFairShare`, `TestSourceKeyGroupsIPv6By64AndUnmapsIPv4` (incl. `64:ff9b::c000:201` = `192.0.2.1`, and two NAT64 clients are two sources), `TestSourceKeyHonoursConfiguredPrefixLengths` (two /64s in one /48 share a slot at IPv6 /48), `TestUnparsedSourceIsOneSharedSource` and `limiter.TestSourcePrefixCanonicalForms` in `internal/platform/authn` and `limiter`, and the Postgres integration test `TestSignInFairShareLetsASecondSourceIn` in `internal/compose/server` (8 hog goroutines on one IP; a second IP gets its pending cookie). `fitness-api` A12 additionally refuses an AN-8 operation that declares a `429` response outside the source-IP form. Rows AN-8 to AN-10 were added under RT-7 by T-0032 (2026-10-21).

**Which rows are in `policy.yaml` today.** An entry that names an operation absent from the
contract is stale and fails A13, and an entry with a `host` fails until T-0018 lands the
hostname-binding table. So the seed carries the non-API routes of AN-1 to AN-3, and the two AN-1
operations entered with their contract (T-0034). AN-8 and AN-10
(`signInBreakGlassPassword`, `createWebAuthnSignInChallenge`, `verifyWebAuthnSignIn`, `verifyTotpSignIn`)
and the `authenticated` rows `signOut` and `getCsrfToken` (and later `getSession`) entered with theirs (T-0193); their handlers
answer 501 until the build tickets land (`getCsrfToken` is real since T-0854; `getSession` (T-1562, `authenticated`, display only) lists the catalogue permission names the cookie session holds at tenant scope; `signOut` stays 501 until T-0802; `createWebAuthnSignInChallenge` and `verifyWebAuthnSignIn` are real once a `WebAuthnCookieVerifier` is supplied, T-0207: the challenge is consumed by the first assertion naming the pending sign-in, `webauthn_replay`; user verification is required; the signature counter must advance when the authenticator counts). The AN-8 failure is one `401 /problems/sign-in-failed` for
every cause (rule 2). AN-4, AN-5 and AN-7 enter with their operations. AN-5 and AN-7 also need their hostname binding
from T-0018. AN-9 (`GET /auth/negotiate`) enters with its route mounting in T-0492 (console-sso.md §9). The file's header lists each pending row.

### 7.7 Authorisation

- **Effective permission = role ∩ delegation scope ∩ token scope**, checked on the **target object**,
  server-side, for every item of a bulk job; Plan re-reads the live parent chain from the DC, so a
  moved object cannot escape between check and write (BP §11, DM-35.I2).
- **No escalation.** No role can grant more than its grantor holds (DM-36.I1).
- **Tiered model.** No role touches a `tier0` object in v1 (DM-16.I8, DM-35.I5). This is enforced
  by the authorisation layer **and** by the guards of TM-D2; no permission or scope can lift it.
- **Privileged groups that are not `tier0`.** Writes to the groups SB checklist C names are refused
  in v1 when the group is in `tier0` (§6.4 puts most of them there). Any that a forest does not
  classify as `tier0` (and any group a customer designates "sensitive") need a dedicated permission
  and are flagged in audit; the permission name belongs to the delegation spec.
- **Our service account's power is not the user's power.** Authorise the human first, then act
  (SB §7).
- **DECISION TM-D18 — groups that grant activeDIQ roles are escalation objects** (answers the
  DM-36.I2 referral). An AD group grants nothing, and the health check flags it, while its DACL
  lets a broad principal change its membership. Broad principals are Everyone, Anonymous Logon,
  Authenticated Users, Domain Users, Domain Computers and Users. The ACEs that count are the
  Self-Membership validated write (`bf9679c0-0de6-11d0-a285-00aa003049e2`,
  [Self-Membership](https://learn.microsoft.com/en-us/windows/win32/adschema/r-self-membership)),
  WP `member`, GenericWrite, GenericAll, WRITE_DAC and WRITE_OWNER. This is the AD analogue of
  DM-36.I2's "a Public Entra group grants nothing". The role page lists a granting group's owners
  and managers (Entra owners; AD `managedBy` holding WP `member`) as people who can grant that
  role. Microsoft likewise says to "consider owners of groups used for access as privileged
  identities"
  ([protect M365](https://learn.microsoft.com/en-us/entra/architecture/protect-m365-from-on-premises-attacks)).
  The no-escalation rule covers membership: changing the membership of a role-granting group
  through activeDIQ requires the actor to hold every privilege that group grants (DM-36.I1).

  **TM-D18 extension (T-0544): the fact crosses planes by correlation, and dynamic groups grant
  nothing in v1.** The first wording judged a group by its own plane's facts. Two Entra group kinds
  have their membership set somewhere else, so their own Entra attributes prove nothing.

  *Verdicts.* Every group gets one of three: `eligible`, `ineligible` (grants nothing, flagged on
  the role page) or `unknown`. `unknown` is omitted from the answer and makes `Complete` false, so
  no grant is derived from it (as T-0469 already does). Only `eligible` grants.

  **D18-1. Synced Entra groups follow their AD source.** A group is *synced* when Graph reports
  `onPremisesSyncEnabled = true`. Graph: true if synced from on-premises, null if never synced,
  false if previously synced and now cloud-managed
  ([group](https://learn.microsoft.com/en-us/graph/api/resources/group?view=graph-rest-1.0)).
  Membership of a synced group is written by the sync client from the AD group, so whoever can
  change the AD `member` attribute (the Self-Membership ACE of the rule above included) can change
  who holds the Entra copy's roles. Rules:
  1. `onPremisesSyncEnabled` absent from inventory is `unknown`. `null` or `false` means the group
     is cloud-managed and is judged by the ordinary Entra rules (security-enabled, not Public,
     `groupTypes` present and not Unified, DM-36.I2). `true` goes through rules 2 to 6.
  2. The Entra copy is `eligible` only when **all** hold: (a) it has a **matched** correlation
     (DM-20, TM-D17 gate: anchor `onPremisesSecurityIdentifier` equal to the AD group's `objectSid`
     in the connection's forest, `takeover_protection = attested`, not `candidate`) to exactly one
     AD group; (b) that AD group's `diq_broadMembershipWrite` is known and `false`; (c) the AD
     group is not `tier0` (§6.4, C16) and the Entra group is not `tier0` (E5); (d) the AD group
     itself passes the AD-plane eligibility (security-enabled, active). A missing correlation, a
     `candidate`, an AD group not in inventory, or an AD fact that is absent is `unknown`. An AD
     fact that is `true` is `ineligible`, **and so is the Entra copy.**
  3. **Freshness.** The pair's as-of is the older of the correlation's evaluation time and the AD
     fact's `computed_at`. If it is older than the verification age of TM-D23 (26 hours), the
     verdict is `unknown`. Never the cached last good value.
  4. **One read, two rows.** The verdict is computed inside the same inventory read transaction
     that walks membership, from the Entra row and the AD row it is correlated to. It is never
     stored as an Entra attribute, so there is no second copy to go stale or be forged by an
     Entra-side writer. The producer (T-0541) writes `diq_broadMembershipWrite` on AD groups only.
  5. **Nesting.** The walk judges every hop. A synced Entra group nested in an eligible group
     is judged again by this rule, and an `unknown` or `ineligible` hop is not walked through.
  6. **Written-back groups.** For a group that Entra writes back to AD (cloud-origin), the AD copy
     is derived from Entra. It is judged by rule 2(b) only if it is also reachable as a synced group;
     otherwise the AD copy is `unknown` until the lab (G18) shows which side wins on a conflicting
     write `[UNVERIFIED — lab G18]`.
     Implemented (T-0572): the producer (T-0541) writes the boolean `diq_writtenBack` on every AD
     group it reads; the judge returns `unknown` when it is `true` **or absent** (marker unread). The
     exact AD-side writeback marker it is derived from is confirmed in lab G18 / T-0075.

  **D18-2. Dynamic-membership groups never grant in v1.** A group whose `groupTypes` contains
  `DynamicMembership` is `ineligible`, whatever its rule, its `membershipRuleProcessingState`
  (a paused group resumes and applies the rule to values written meanwhile, §6.4 rule 7a) or its
  place in a nest. Reason: the rule reads user or device properties
  ([dynamic membership rules](https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership)),
  and the closed table `ruleprops v1` (§6.4 rule 7g) shows who writes them: the user themself
  for some properties, a help-desk or HR delegate for others, a guest's inviter for `userType` and
  `displayName`, and any delegated AD OU administrator for every property that sync copies from
  AD. None of these writers is `tier0`, so a rule is only as strong as its weakest writable
  property, and proving a rule safe needs a policy for who may write each property. We do not
  have that policy. The lexer of §6.4 rule 7b is reused only to *flag* the rule's properties on
  the role page. An unreadable `groupTypes` is `unknown`. Lifting this (an allow-list of properties
  held only by `tier0`) needs its own decision; it is not an option the implementer may add.
  Customers lose "role by department" through dynamic groups in v1 and are told so on the role
  page; the workaround is a static or synced group.

  **Residual R-D18-1.** Between an AD DACL change and the next fact computation (up to the
  26-hour bound, less if a change feed triggers it) a newly broad group is still `eligible`. The
  health check flags it on the next run. Nothing smaller is claimed `[UNVERIFIED — whether
  `ntSecurityDescriptor` changes arrive in the uSNChanged feed; lab G18]`.

**Proof TM-F-AUTHZ.** Lab tests: a technician acts on a user just outside the delegated OU
(refused); an object moved out of scope between Plan and Apply (refused); a bulk job with one
out-of-scope item (that item refused, others reported per row); a grant of a role the grantor does
not fully hold (refused); a token whose owner was disabled (dead); a scheduled report whose owner
lost scope (delivers only the new scope or stops); a role-granting AD group whose DACL gives Domain
Users Self-Membership (grants nothing, flagged); a technician adding themselves to a role-granting
group whose privileges they do not hold (refused). **Cross-plane and dynamic cases (T-0544, TM-D18
extension):** (1) *synced-weak:* an Entra group with `onPremisesSyncEnabled=true` whose matched AD
source gives Domain Users Self-Membership is not returned, whatever its own Entra attributes say;
(2) *synced-unknown:* the same Entra group with no AD fact, with the AD group absent from
inventory, with a `candidate` correlation, with `takeover_protection` not `attested`, or with the
pair older than 26 hours is omitted and `Complete` is false; (3) *synced-good:* the matched AD
source with fact `false` yields the group, and flipping the AD fact to `true` in the same
transaction removes it; (4) *synced-tier0:* an AD source in `tier0` makes the Entra copy
ineligible; (5) *sync-flag:* `onPremisesSyncEnabled` absent is omitted with `Complete` false,
`null` or `false` is judged as a cloud group; (6) *synced-nest:* an eligible group containing a
weak synced group is not walked through the weak one; (7) *forged-peer:* an Entra group whose
`onPremisesSecurityIdentifier` names an AD group of another forest, or two Entra groups sharing
one SID, does not inherit the AD group's `false`; (8) *dynamic-attr:* a security group with
`DynamicMembership` and rule `user.department -eq "IT"` is not returned and is flagged, also when
paused, when nested in an eligible group, and when a user adds themselves by writing `department`;
(9) *dynamic-unknown:* `groupTypes` absent is omitted with `Complete` false. Each case runs on the
inventory tables with PG16 and PG18; (1), (3), (7) also run against the Samba lab for the AD fact.

**Proof TM-F-SESSION.** Cookie attributes; CSRF rejection; idle and absolute expiry; revocation on
disable; every operation in the §7.4 list refuses without fresh MFA; API token entropy, prefix,
hashing and mandatory expiry; break-glass use raises the alert.

**Proof TM-F-SSO.** SAML: the signature-wrapping corpus, unsigned assertions, wrong audience,
expired, replayed assertion ID, algorithm substitution, XML external entities — all refused. OIDC:
`alg: none`, wrong `iss`/`aud`, missing `nonce`/`state`, missing PKCE — all refused.

### 7.8 Rate-class defaults — DECISION TM-D22 (answers TM-Q2 for the numbers)

ADR-0004 rule 10 gives every operation a rate class. These are the default numbers `apihost` ships
with. Each limit is a token bucket: **rate** is the refill per minute and **burst** is the bucket
size. A limited request gets `429 /problems/rate-limited` with `Retry-After`, **except** the AN-8
per-account row, which answers the uniform `401` (§7.6 rule 2, T-0359). There is no daily
quota and no metering, which keeps the ADM-190 lead. The competitor's ADManager Plus allows 50 API
calls per technician per day, then charges per extra call (parity matrix row 18,
`knowledge/business/competitive-analysis/feature-parity-matrix.md`).

| Class | Applies to | Key | Rate / min | Burst | Reasoning |
| --- | --- | --- | --- | --- | --- |
| *(all)* | Every request, chain step 3, before authentication | Source IP | 1200 | 300 | A floor against unauthenticated floods that still fits about 50 technicians behind one NAT or proxy at about 20 requests a minute each. The non-API health probes (`/healthz`, `/readyz`) and static assets (AN-1, AN-2) are limited only by this |
| `anonymous` | AN-1 operations (`getLiveness`, `getReadiness`), AN-4, AN-5, AN-7 operations | Source IP | 60 | 20 | End users enrol from shared office IPs. The flow's own per-account gate (TM-TB1-T9 counter, TB11 rules) is the real control; this bounds cost. For AN-1 the class is the whole control. A monitor polling both operations every 10 seconds uses 12 a minute. Orchestrators probe `/healthz` and `/readyz`, which only the floor limits |
| `auth` | AN-3, AN-8, AN-9, AN-10, AN-11 | Source IP | 60 | 30 | A morning sign-in rush through one NAT takes 2 to 4 requests per person. Password guessing is stopped per account (§7.6 rule 3, TM-TB1-T9), not by this |
| `auth` | AN-8 | Normalised submitted username (per tenant, any name, existing or not), **uniform 401, never 429** | 10 | 5 | Per-account guessing. Enforced as the §7.6 rule 2 throttle (no evaluation, dummy-hash work, uniform `401 /problems/sign-in-failed`) plus the rule 3 delay, because a `429` here is an enumeration oracle (T-0359) |
| `auth` | AN-10 | Pending handle (hash of the submitted value) | 10 | 5 | Per-handle guessing. A limited request gets `429` (the handle is not an account name, §7.6 rule 2). Further capped by 5 attempts per pending sign-in |
| `read` | GET and HEAD by default | Principal (session or token) | 600 | 120 | A console page fans out to 10 to 20 calls. A script paging through 100,000 users at 1,000 per page needs 100 calls. Generous because reads are scope-trimmed and cheap |
| `write` | Other methods by default | Principal | 120 | 30 | Two single-object writes a second sustained. Mass change goes through `bulk`, so it gets Plan, approvals and per-DC concurrency |
| `bulk` | Bulk-job submission | Principal | 10 | 3 | Each call starts a job of many items. The job queue and per-DC concurrency meter the directory load, not HTTP |
| `reveal` | `secretResponses` operations (LAPS, BitLocker, token creation) | Principal | 10 | 5 | Each reveal also needs step-up (§7.4). This slows harvesting (TM-Q4); the burst alert threshold stays with the E2.5 spec |
| `secret` | Operations whose request carries `SecretInput` (password set and reset, credential entry) | Principal | 30 | 10 | A secret operation cannot be `bulk` (ADR-0004 A12), so a script resetting passwords one by one manages 1,800 an hour. A stolen token doing mass resets is slowed to minutes per hundred, and the audit trail shows it |

- **Body-buffer budget.** `apihost` allocates a request's body buffer before its first byte arrives
  (ADR-0004 rule 6 step 1), so the per-IP limiter alone does not bound memory against stalled
  senders. A byte semaphore (`WithBodyBudget`, default 64 MiB) is reserved before allocation and
  released after the buffer is cleared; when it is spent the request gets `429 /problems/rate-limited`
  with `Retry-After: 1`, never queued. The budget is partitioned: anonymous routes draw only from
  their own slice of the total (`WithAnonymousBodyBudget`, default a quarter; authenticated routes get
  the remainder, so the total is the memory ceiling), so an unauthenticated
  flood cannot make an authenticated write return 429. Residual: anonymous flows (SSPR, enrolment)
  can still be starved by an anonymous flood; that is the accepted cost, bounded by the per-IP limiter
  (IPv6 keying: T-0051). A Content-Length over the route cap is `413` before it touches
  the budget. The listener (`compose/server.newAPIServer`) sets ReadHeaderTimeout 10s, ReadTimeout
  60s, IdleTimeout 120s and MaxHeaderBytes 32 KiB; WriteTimeout is unset for streaming responses.

- **Tenants can tighten, not loosen.** A tenant may lower any number. Raising one above the default
  is a deployment setting of the host (`apihost` configuration), audited at startup. In the SaaS
  cell, defaults are ceilings.
- **The principal key is the human.** An API token counts against its owner, so many tokens do not
  multiply one person's budget. Per-principal buckets live in the shared store, so all nodes see the
  same count (ADR-0002 rule 6). Per-IP buckets may be per node, because they bound cost, not abuse
  of an account.
- **Behind a reverse proxy**, the source IP is taken from `X-Forwarded-For` only when the request
  came from a configured trusted-proxy CIDR. Otherwise it is the TCP peer.
- **The per-IP key is a network prefix, not the full address (T-0051).** One IPv6 host controls a
  whole /64. The interface identifier is the low 64 bits
  ([RFC 4291 §2.5.1](https://www.rfc-editor.org/rfc/rfc4291#section-2.5.1)), and hosts rotate
  random temporary addresses inside it ([RFC 8981](https://www.rfc-editor.org/rfc/rfc8981)). Keyed
  by full address, the `anonymous` limit of 60 a minute becomes 2^64 times 60 for anyone with one
  IPv6 subnet. The limiter adapter derives the key in this order. The rules apply to every row whose
  key is "Source IP": the floor, `anonymous` and `auth`. They do not apply to per-account or
  per-principal rows.
  1. **Parse** the source address, which is the TCP peer or the trusted-proxy result above, with
     [`net/netip`](https://pkg.go.dev/net/netip). Strip any zone (`%eth0`). Unmap an IPv4-mapped
     IPv6 address (`::ffff:a.b.c.d`) to IPv4, so a dual-stack listener does not give one IPv4
     client two buckets.
  2. **NAT64 well-known prefix.** An address in `64:ff9b::/96`
     ([RFC 6052 §2.1](https://www.rfc-editor.org/rfc/rfc6052#section-2.1)) is keyed by its embedded
     IPv4 address under rule 3. Otherwise every IPv4 client behind one NAT64 gateway would share a
     single /64 bucket.
  3. **Mask.** IPv4 is keyed at **/32** by default. The operator can set it from /24 to /32. IPv6 is
     keyed at **/64** by default. The operator can set it from /48 to /64. A length finer than /64
     for IPv6, or outside either range, fails startup. These are host deployment settings in
     `apihost` configuration, audited at startup. Tenants cannot change them, because per-IP limits
     run before authentication and before any tenant is known. The key is the canonical masked
     prefix (`netip.Prefix.Masked().String()`, for example `2001:db8:1:2::/64` or
     `192.0.2.7/32`) with the class prepended.
  4. **Unparseable source.** If the source cannot be parsed, every such request shares one constant
     bucket per class. The raw string is never a key, so a malformed value cannot mint fresh
     buckets.
  5. **Bounded table.** Per-node bucket memory is capped. A bucket that has refilled to its burst
     carries no state and is evicted. At the cap, requests with a new key share one overflow bucket
     per class. That throttles them; it never admits them unlimited.
- **Residual (per-IP keying).** IPv6 end sites are commonly assigned a /48 or a /56. RIPE-690
  suggests "/48 for business customers and /56 for residential customers"
  ([RIPE-690](https://www.ripe.net/publications/docs/ripe-690/)). An attacker with a /48 therefore
  still holds 65,536 /64 buckets, and one with a /56 holds 256. The same holds for an IPv4 botnet
  with many addresses. Per-IP limits bound cost; they were never the abuse control. Guessing and
  enumeration on AN-4, AN-5, AN-7 and the `auth` routes are stopped by the per-account gates
  (TM-TB1-T9, §7.6 rule 3, the per-account `auth` row above). Internet exposure goes only through
  `edge` (TM-O8). An operator who sees abuse spread across a prefix can tighten IPv6 to /56 or /48,
  at the cost of legitimate users in that site sharing a bucket. Clients behind 6to4, Teredo or a
  non-well-known NAT64 prefix are keyed as plain IPv6 at /64 and may share a bucket. That over-limits
  them; it never under-limits.
- **Proof.** TM-F-SESSION adds a case per class: the bucket refuses at burst + 1 within a second,
  with `Retry-After`. It adds per-IP keying cases. Burst + 1 requests spread across two addresses in
  one /64 are refused. Two different /64s get separate buckets. `192.0.2.1` and `::ffff:192.0.2.1`
  share a bucket, `fe80::1%eth0` and `fe80::1` share a bucket, and `64:ff9b::c000:201` shares a
  bucket with `192.0.2.1`. An IPv6 setting of 65 or 47, or an IPv4 setting of 23, fails startup.
  Unparseable sources all land in one bucket. At the table cap, a new key is throttled, not
  admitted. A12 (fitness-api) refuses an unknown class, an anonymous operation outside
  `anonymous`/`auth`, a `secretResponses` operation outside `reveal`, and a `SecretInput` request
  outside `secret`.
  The burst + 1 and /64-sharing cases for every row of the table above run in
  `internal/platform/limiter/proof_test.go` (`TestLimiter/limiter_burst_plus_one_<class>`,
  `TestLimiter/limiter_v6_prefix`, T-0208); it pins the §7.8 numbers as literals, so a changed default
  fails there until this table changes with it.

---

## 8. Bounding the management-plane process's public surface

ADR-0002 rule 2 serves the public API, the IdP endpoints and `radius` from the management-plane
process and hands this document the job of bounding them.

**Reference deployment.** The server is never published to the internet. CISA advised keeping the
competitor's self-service product off the internet after CVE-2021-40539 (ME-SEC §4.2,
[AA21-259A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-259a)). The console
listener supports a source-CIDR allow-list (ADM-145). Internet-facing self-service goes through
`edge` only (TM-O8).

### 8.1 Listeners

| # | Listener | Who connects | Authentication | Exposure |
| --- | --- | --- | --- | --- |
| L1 | HTTPS console + public API | Browsers, scripts, ITSM | Session or API token; anonymous only for §7.6 AN-1 to AN-5 and AN-7 to AN-10 | Internal network; source-CIDR allow-list |
| L2 | Fleet gRPC | Remote connectors, [M3] agents | Client certificate required for every RPC except `Enroll` (token-gated, single-use, short-lived, rate-limited) | Internal network, or reachable by on-site connectors (SaaS) |
| L3 [M4] | RADIUS (UDP) | Customer NAS / VPN devices | Per-client shared secret; `Message-Authenticator` required in every request and response; bounded by §5.19 (TB19) and TM-D20 | Internal networks only |
| L4 (optional) | Operator metrics (HTTPS, `GET /metrics` only) | The operator's Prometheus scraper | One operator bearer token (`ACTIVEDIQ_OPS_TOKEN_FILE`, ≥ 32 bytes, 0600 file), constant-time compare; no tenant session or API key is accepted (T-0533) | Off unless `ACTIVEDIQ_OPS_ADDR` is set; loopback unless a TLS directory is configured; never on L1 |
| — | Edge tunnel [M4] | — | Not a listener: the server dials **out** to edge | — |
| — | Bundled PostgreSQL | The server | Loopback only by default; TLS + SCRAM and a host allow-list when nodes are added | Not exposed |

L3 is UDP only. RADIUS over TLS (RadSec, TM-Q18) runs "over TCP", by default on "TCP/2083"
([RFC 6614](https://www.rfc-editor.org/rfc/rfc6614)), so it would be a **second listener**. If the
M4 RADIUS spec adopts it, it gets its own L-row through an RT-6 review (§14) before it ships, and
TM-F-PORTS checks it like any other row.

The L4 socket is covered by the same proof (it appears only when `ACTIVEDIQ_OPS_ADDR` is set). The
proof is `tools/fitness/ports` (T-0137; runbook `tm-f-ports.md`): it boots `cmd/server` and enumerates L1 and L4.
L2 and L3 join its case table when they are built.

Through M4, no other listener exists: no debug or profiling port (FF-SP2 bans `pprof`), no
sidecar port, no unauthenticated metrics. **Proof TM-F-PORTS:** on a booted install of each
profile, the listening sockets equal this table; an extra socket fails the boot smoke test (P2).

Two later modules in BP §3.1 are **out of scope for v0** and are an RT-6 trigger (§14) when specced:
- `fpolicy` [M5]: an ONTAP FPolicy external server, which accepts connections from the storage
  system, so it adds a listener `[UNVERIFIED]`;
- `t0-connector` [post-v1]: a new connector boundary.

**RADIUS [M4].** RFC 2865 RADIUS is "susceptible to forgery attacks by a local attacker who can
modify any valid Response … using a chosen-prefix collision attack against MD5 Response
Authenticator signature" (CVE-2024-3596, Blast-RADIUS;
[NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3596)). The researchers'
mitigation is to "mandate that clients and servers always send and require `Message-Authenticator`
attributes for all requests and responses" ([blastradius.fail](https://www.blastradius.fail/)). Our
listener requires it, uses a distinct secret per client, accepts only registered client addresses,
and is never exposed beyond internal networks. The full STRIDE table is §5.19 (TB19). Sharing the
`server` process is bounded by **TM-D20**: an EAP method, a non-Go TLS stack or a missed fuzz or
flood budget moves `radius` into `cmd/radius` (TM-Q26). RADIUS over TLS is preferred where
clients support it (TM-Q18).

**IdP endpoints [M4].** If activeDIQ acts as an IdP for end users on the internet, those endpoints
are served only through `edge`.

### 8.2 The edge tunnel — DECISION TM-D11

```
 internet --TLS--> edge (DMZ / our cloud)  <==== mTLS tunnel, dialled OUT by the server ====  server
                   - public TLS key                                                       |
                   - tunnel client identity                                    separate router instance:
                   - no directory credential,                                  mounts ONLY the SSPR
                     no tenant key, no database                                route group (AN-7)
```

- The server dials **out** to edge over mTLS; both sides are pinned to the installation CA
  (BP §3.1). No inbound firewall hole into the AD network.
- The tunnel lands on a **separate router instance** that mounts only the SSPR route group. Admin
  and API routes are not mounted there at all. Isolation is structural, never path filtering.
- Edge holds only its public TLS key and its tunnel identity. It holds no directory credential,
  tenant key or database (ADR-0002 rule 2: "assumed compromised").
- **Abuse controls are server-side.** Per-account limits on the server are authoritative. Per-IP
  limits and the client IP reported by edge are advisory, because a compromised edge can lie.
- **Residual, stated honestly (TM-R5).** An L7 edge terminates TLS, so while compromised it sees
  SSPR plaintext: new passwords and OTPs. MFA, short OTP lifetimes and an immutable signed edge
  image bound it. The alternative, L4 passthrough, removes that exposure but makes the server parse
  internet TLS and HTTP directly. `[OPEN → M4 SSPR spec]`; the security preference is L7 with
  schema validation at both ends.

**Proof TM-F-EDGE [M4].** Through the tunnel, every admin and API path returns not-found from the
router (it is not mounted); a tunnel peer without the installation CA's certificate is refused in
both directions; the edge image contains no directory-credential, `store` or `keys` code (P1 binary
hygiene); request decoders are fuzzed (FF-SP5).

---

## 9. Secrets handling

### 9.1 Inventory

| Secret | Where | Protected by | Who may use it | Rotation | On compromise |
| --- | --- | --- | --- | --- | --- |
| KEK | Key provider: DPAPI-NG/TPM (`windows`); TPM2, KMS, Vault or passphrase keystore (`linux-oci`); KMS (`saas`) | OS / KMS policy bound to the service identity | `platform/keys` only | Operator-initiated; re-wraps DEKs only | Rotate KEK **and** all DEKs (TM-D15); rotate every sealed credential |
| DEK versions (DM-02) | PostgreSQL, wrapped | KEK; plaintext in memory only (DM-02.I3) | `keys`, inside the tenant's `WithTenantTx` | Yearly, on suspicion, on demand (TM-D15) | Rotate DEK; rotate the credentials it sealed |
| gMSA password | Not stored by us; computed by DCs from KDS keys | AD: only authorised hosts retrieve it | The connector's process identity | Automatic, by AD | §6.1 |
| Keytab | File on the connector host (Linux) | File ACL 0400, read-only mount | Connector only | Host CLI re-key (new key version) | Reset the account's keys; revoke |
| AD password fallback | Sealed in PostgreSQL (embedded) or by the host key provider (remote, TM-D8) | DEK + associated data (TM-D7) | Connector only | Customer-driven; age surfaced, alert on age | Reset the AD password |
| Entra certificate private key | Sealed in PostgreSQL (embedded); generated on the host, non-exportable where possible (remote, TM-D8) | DEK + associated data; or host key store | Connector only | Before `not_after`: new key, upload public cert, remove old | Remove the credential from the app registration |
| API TLS private key | `ACTIVEDIQ_API_TLS_DIR/api-key.sealed.json` (wrapped by the key provider in the platform domain, purpose `api-tls`, key version 1; domain-separated from tenant DEKs, so it never unwraps as one); legacy `api-key.pem` 0600 only where no provider is configured, and sealed and removed on the first start with one | KEK: file is ciphertext only, so a copied directory or backup cannot be loaded on another host (the file KEK profile must live outside that directory, TM-TB5-T7); a sealed key with no or a different provider fails startup (never regenerates or downgrades) | The API listener only (`apitls`) | Cert renewal within 30 days of expiry generates a new key; KEK rotation: with a KMS-style provider that still unwraps the old key id, the next start re-wraps under the current KEK; the single-KEK local provider cannot follow a KEK change, so then the start fails (files untouched) and the operator restores the old KEK or takes the recovery step. A leftover plaintext `api-key.pem` is removed at every start and failure to remove fails startup | Delete the directory files and restart (new identity, WARN with both fingerprints); admins re-pin; rotate the KEK if the KEK was exposed |
| Fleet client CA key (`fleet_ca`, one per tenant) | Server, sealed | Tenant DEK | `fleet` only | CA rollover with overlap; a component's pin is unaffected ([ADR-0008](../decisions/0008-fleet-gateway-server-ca-installation-scope.md)) | Revoke and re-enrol that tenant's components |
| Fleet server CA key (`fleet_server_ca`, installation scope) | Server, sealed | Installation DEK (T-0715); distinct key purpose and AAD, so it never opens tenant values | `fleet` only, inside `SignServerLeaf` | CA rollover with bounded overlap; the leaf renews every 30 days | Remove the CA at once; client identities stay valid; every component re-pins (`agentsetup repin`) (TM-TB6-T15) |
| Enrollment tokens | Hashed (DM-12) | Single use, short life | Issuer (step-up) | n/a | Revoke the token or the component |
| API tokens | Hashed (DM-32) | — | Owner | Mandatory expiry | Revoke |
| Session IDs | Hashed (DM-31) | — | — | Idle/absolute expiry | Revoke sessions |
| MFA seeds; WebAuthn credentials | Seeds sealed (DM-37); WebAuthn stores public keys only | DEK + associated data | `authn` | Re-enrolment | Revoke and re-enrol |
| SMTP / SMS / ITSM / SIEM / HR credentials | Sealed (DM-82, DM-85, DM-63) | DEK + associated data | `notify`, `itsm`, `lifecycle` | In the UI; never returned | Rotate at the peer |
| Audit checkpoint signing key | Sealed | DEK; public key exported with checkpoints | `audit` | Rotation recorded in the chain `[mechanics → T-0132]` | Re-anchor; earlier anchored checkpoints stay valid |
| Edge tunnel key [M4] | Edge host | Host ACL | Edge | Certificate rollover | Revoke the tunnel certificate at the server |
| Agent-policy signing key [M3] | Sealed (BP §12) | DEK | Policy signer in the management plane | Per ADR-0007: keyset chain, 180-day schedule, emergency = re-enrolment | Bounded by TM-D14: policy is data |
| Release-signing keys | **skenzeriq only**: offline root, HSM/KMS (T-0140/T-0141) | HSM/KMS | CI release job | TUF root rotation | §10 |
| First-run setup secret | Installer output | OS ACL | Installing administrator | One use | Reinstall |

Customer installs hold **public keys only** for release signing: the pinned TUF root.

### 9.2 Key hierarchy and sealing — DECISION TM-D7

```
KEK (profile adapter: DPAPI-NG/TPM | TPM2/KMS/Vault/passphrase | KMS)
  └── per-tenant DEK, versions v1..vn  (wrapped; KMS profiles: tenant ID as encryption context)
        └── sealed values: Entra key, AD password fallback, MFA seeds, integration credentials,
            audit checkpoint key, agent-policy key, fleet CA key
```

**Seal = AEAD with associated data** that binds `(tenant_id, owning table, row id, column, key
version)`. A sealed blob copied into another tenant's row, another row of the same tenant, or
another column fails to open. An attacker with database write access therefore cannot swap Entra
certificates between tenants or credentials between connections. In KMS profiles the DEK wrap uses
the tenant ID as encryption context, so a wrapped DEK moved between tenants fails to unwrap.

**Proof TM-F-SEAL.** Copy a sealed value to another tenant's row, another row and another column:
each open fails with a typed error and no plaintext; a DEK wrapped for tenant A fails to unwrap as
B (KMS profile, fake KMS); tampering with one byte fails.

### 9.2.1 Rollback of a sealed value — DECISION TM-D29 (T-0178)

**Gap in TM-D7.** The associated data binds *where* a blob lives and *which key version*, not *when*.
An attacker with database write (TM-X-class SQL injection, a stolen application role) who holds an
older blob that was sealed for the same cell and the same DEK version can write it back, and `Open`
accepts it. They need no key: the blob is a copy of what was legitimately stored earlier (a backup
read, a replica, an earlier read of the table). The gain is **resurrecting a secret the owner
replaced**, for example a TOTP seed the user retired because the phone was lost.

**What does not work: a seal counter in the AAD.** The counter would live in the same row, so the
attacker who rolls the blob back rolls the counter back with it, and `Open` still succeeds. A counter
gives freshness only if it is held where the attacker cannot write (a KMS-side counter, or the
signed audit chain). Neither is worth building for the values below, so **no per-row seal counter**.

**Rule.** A sealed cell never changes meaning in place. The three controls, in order of preference:

1. **New row on change** (the DM-11 I5 pattern). The old row's blob goes into a different cell
   (the row id is in the AAD), so it cannot be replayed into the live row.
2. **Terminal rows hold no secret.** A row that is `rotated`, `revoked` or `expired` has
   `sealed_* IS NULL`, enforced by a `CHECK` constraint, and its state cannot leave a terminal value,
   enforced by a trigger. Replaying the old blob into the old row then fails at the database, and
   making the old row live again needs a state change the trigger refuses. Both survive an
   application-role attacker. A database owner or superuser can drop them; that attacker is TM-R4's
   host administrator, not this threat.
3. **Accepted residual** only where an older value gives the attacker nothing the owner has not
   already revoked at the source, and the replay shows up as a failed use.

DEK rotation (TM-D15) bounds the rest: a retired DEK version is shredded once nothing references it,
so a blob sealed under it can no longer be opened, whatever is written back.

| Sealed column (§9.2 list) | What an older blob would restore | Control | Residual |
| --- | --- | --- | --- |
| DM-11 `sealed_secret` (AD password fallback, Entra private key) | A replaced service-account password or Entra key | **1 + 2.** Already new-row (DM-11.I5). Add: `CHECK (state NOT IN ('rotated','revoked') OR sealed_secret IS NULL)` and a state trigger (terminal states are final) | None for the application role. Re-wrap under a new version keeps the same plaintext, so an older wrap of the same secret is harmless |
| DM-37 `sealed_secret` (TOTP seed; MFA seeds) | A seed the user retired after losing a device or being compromised, giving the holder a valid second factor again | **1 + 2.** Re-enrolment creates a new enrollment row; the old row moves to `revoked` with its seed erased; same `CHECK` and trigger. **No in-place seed edit exists** | None for the application role |
| DM-39 IdP `credential` (OIDC client secret or key) | An IdP client secret the admin replaced | **1 + 2** for a secret change (new credential row, old one terminal). Any change is already a step-up Action (DM-39.I1) | None for the application role |
| DM-63 DataSource, DM-82 NotificationChannel, DM-85 ItsmConnection `sealed_credentials` (and M4 RADIUS client secrets) | An older integration token or shared secret | **3** for DM-63/82/85: edited in place by design, because the connections are referenced by rules, runs and schedules. A rotated token is revoked at the source, so the replay fails on the next use and `last_test` and the failed-use audit event show it. M4 RADIUS client secrets: the M4 spec must make a secret change a new secret row (control 1), because an old shared secret still accepted by the NAS is exactly the PAP exposure of TM-TB19-T4 | **TM-R24** (accepted) |
| Audit checkpoint key | A checkpoint key from before a rotation | **Detective.** Rotation is recorded in the chain (§9.1); a checkpoint signed by a key the chain shows as superseded fails verification (TM-F-AUDIT) | The key stays valid for checkpoints already anchored |
| Agent-policy signing key | A superseded policy key | **Bounded by ADR-0007.** Agents hold the keyset chain and refuse a `key_id` not in the keyset and any `policy_seq` at or below the highest seen; a key dropped from the keyset signs nothing agents accept. Rotation makes a new key row (control 1) | A key still in the `retiring` overlap (≤30 days) is accepted by design (TM-R7) |
| Fleet client CA key | A CA key replaced after compromise | **1 + 2.** The fleet-contract owner makes CA rollover a new CA row with the old key erased, and clients pin the CA by certificate, not by position in a table. Specified in `fleet-contract.md` (CA key rollover, T-0563); implementation tracked by follow-ups | None for the application role once built |
| Fleet server CA key | A server CA key replaced after compromise ([ADR-0008](../decisions/0008-fleet-gateway-server-ca-installation-scope.md)) | **1 + 2**, as the fleet client CA key at installation scope: new row, old key erased on retire, `sealed_key` CHECK and trigger as `fleet_ca`, TM-D29 (a) and (b) rollback tests at installation scope, cross-certificate carried in the bundle during the bounded overlap | None for the application role once built |
| Step secret input (password being set) | A password from an earlier step | Deleted at the step's terminal state (domain model, ADR-0005 rule 9); steps are one-shot and cannot return to `running` (control 2 applies to the step row) | None |
| DM-02 `wrapped_dek` | An older wrap of the same DEK version | Versions are immutable: the same plaintext, so a replay changes nothing. A DEK wrapped under a previous KEK is covered by KEK rotation (§9.3 step 5) | None |

**Restoring a whole database backup** is a rollback of everything at once. It is a host and backup
access problem (TM-TB15-T4, TM-R4), not a cell-level one; ADR-0007 rule 6 already makes it a
policy-key rotation trigger.

**Proof TM-F-SEAL (rollback cases).** (a) Seal v1, replace the credential or enrolment, write the
saved v1 blob back into the old row as the application role: the `CHECK` refuses it. (b) Set the old
row's state back to `active` as the application role: the trigger refuses it. (c) For DM-37, a
retired seed never verifies a code after re-enrolment. (d) After DEK rotation and shredding of
version *n*, a saved version-*n* blob returns `KeyVersionMismatch`. (e) A DM-63/82/85 rollback test
is **not** claimed: it documents TM-R24 by asserting the failed-use audit event and `last_test`
change.

### 9.3 DEK rotation — DECISION TM-D15 (answers DM Q2)

1. Create DEK version *n+1* as `active`; version *n* becomes `retired` (decrypt-only) in the same
   transaction (DM-02.I1).
2. A background re-seal job runs per tenant in `WithTenantTx` batches: open with the recorded
   version (DM-02.I2), seal with *n+1*, write. Idempotent; resumable after a crash.
3. When no sealed value references version *n*, it is shredded (DM-02.I4).
4. Triggers: yearly; on suspected compromise; on demand by the installation operator or
   `tenant-owner`. Every step is audited.
5. **KEK rotation** re-wraps the DEK versions only; sealed values are untouched.

A suspected compromise of a DEK also means the **credentials it sealed** must be rotated at their
source; re-sealing alone does not help if the plaintext was read.

### 9.4 Remote connector credentials — DECISION TM-D8 (closes BP §7.3 OPEN)

**Credentials exist only where they are used.**
- A remote connector's Entra key is generated **on its own host**: non-exportable in CNG or the TPM
  where available, otherwise a 0600 file. The administrator uploads only the public certificate.
- An AD password fallback on a remote host is sealed by that host's key provider.
- **No standing credential is ever pushed over fleet.** Rotation is a host-side CLI action at
  installation operator scope. A per-operation secret input (a new password being set) travels only
  inside that step's Apply RPC over the mTLS tunnel, and the connector never persists it
  (ADR-0005 rule 9).
- The server keeps public metadata only (DM-11 `connector_local`).

### 9.5 Secret memory policy (SP §5.6 hand-off)

We zero only buffers we own. The copies we cannot zero, stated per tier:

| Tier | Copies we cannot zero | Mitigations |
| --- | --- | --- |
| Go (server, connector, edge, agent) | `net/http`/`bufio` request buffers and `crypto/tls` record buffers; go-asn1-ber packets of the modify request; stack growth copies; `append` growth; GC frees without zeroing (SP §5.6) | One short path (decode → encode → send → `Destroy`), pre-sized buffers; `Secret` type; no `pprof` (FF-SP2); `GOTRACEBACK` never `crash`; `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0` on Linux; no WER LocalDumps on Windows |
| .NET sidecars (tier X) | Anything that becomes a `System.String`; GC relocation of unpinned buffers | Secrets arrive on stdin into a pinned `char[]` → `SecureString` → zero the array. `SecureString` is **a type boundary, not a protection** (Microsoft recommends against it for new code; SP §5.6) |
| Rust (tier N: passfilt, credprov) | Copies LSASS or LogonUI make themselves | `zeroize` + `SecureZeroMemory` on everything we own (licence-register row first) |
| Browser (tier W) | Immutable JavaScript strings | Password inputs only; never in storage; page cleared after submit |
| OS | Swap/pagefile, hibernation file | Host disk encryption recommended in the install guide |

**`runtime/secret` — DECISION TM-D9.** We do not depend on it. It exists only with
`GOEXPERIMENT=runtimesecret`, is outside the Go 1 compatibility promise, and protects only on
linux/amd64 and linux/arm64; elsewhere `Do` simply runs the function
([runtime/secret](https://pkg.go.dev/runtime/secret), checked at go1.27.1; SP §5.6). It may be enabled on
`linux-oci` as defence in depth after a spike, through ADR-0001's toolchain manifest. It is never
claimed as a control.

### 9.6 Outbound authentication — DECISION TM-D10 (SP §6.3 hand-off)

- **Service processes use Kerberos only and refuse NTLM.** On Windows, SSPI is called through
  Negotiate with the package list `"!ntlm"`
  ([SEC_WINNT_AUTH_IDENTITY_EXW](https://learn.microsoft.com/en-us/windows/win32/api/sspi/ns-sspi-sec_winnt_auth_identity_exw));
  without it, Negotiate falls back to NTLM
  ([Microsoft Kerberos](https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-kerberos)).
  The krb5 adapter on Linux has no NTLM. SMB (go-smb2) is a Kerberos-only initiator. No HTTP
  client performs integrated Windows authentication.
- **Connection targets come only from `InventoryHost`** — never from `homeDirectory`, `profilePath`,
  `dNSHostName`, `gPCFileSysPath` or API input (SP §6.3).
- The install guide recommends "Network security: Restrict NTLM: Outgoing NTLM traffic to remote
  servers" = **Deny all** on the activeDIQ host
  ([policy setting](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers)).

**Proof TM-F-NTLM.** In the Windows lab with NTLM blocked domain-wide, the full provider
conformance suite passes. A user whose `homeDirectory` is a UNC path to a lab listener produces **no**
outbound authentication attempt from the activeDIQ host during sync, report runs and home-folder
operations (the listener sees nothing).

### 9.7 Redaction

The `Secret` type renders `[REDACTED]`, refuses JSON and protobuf marshalling, and has no string
conversion (SP §5.6). Secret fields are **write-only** in the API schema, and a response linter
fails any response schema that can carry one — the lesson of CVE-2022-24978, a password field in a
JSON response (ME-SEC §4.1; FEAS §2.2).

**Proof TM-F-SECRETOUT.** A canary secret used through every secret-bearing flow (password set,
LAPS reveal, credential upload, integration credential) never appears in logs, error bodies, audit
details, API responses, metrics or exports (grep of every sink after the test run); the OpenAPI
linter rejects a response schema with a secret-typed field; credentials in query strings are
refused.

### 9.8 Fleet tunnel and enrolment trust — DECISION TM-D24 (T-0179)

`activediq.fleet.v1` (T-0152, [`fleet-contract.md`](fleet-contract.md)) multiplexes calls of a bound
contract over one `Tunnel` stream, using `CallOpen.method` and `call_id`. Without the rules below,
the multiplexer is a second, unauthenticated router inside an authenticated stream. The rules bind
the server gateway (`fleet`) and the component side (`fleet/dial`) alike. Here, "peer" means the
side that sent the frame.

**A. Dispatch (TM-TB6-T10, TM-TB12-T16).**
1. The server picks the bound contract from the component kind in the certificate SAN: connector →
   `activediq.connector.v1`, and each agent module → that module's contract. Nothing the component
   sends selects a contract.
2. Each tunnel gets two allow-sets of full method names, built when the contract binds from the
   generated service descriptor: one for server→component and one for component→server. A
   `CallOpen` is dispatched only if `method` equals, byte for byte, an entry in the opener's
   set. There is no normalisation, prefix match, case folding or fallback to an unknown-service
   handler.
3. Component-opened calls go to a per-tunnel `ServiceRegistrar` that holds only that contract's
   component→server handlers. It is never the process's `grpc.Server`. Health, reflection,
   channelz, admin and every other service are never registered on it.
4. A refused method gets `CallClose{PERMISSION_DENIED}` with one fixed message, the same for an
   unknown method, a wrong direction and a wrong contract, so methods cannot be enumerated. A
   `method` longer than 256 bytes, or not valid UTF-8, is a protocol error (rule B5).
5. `fleet/dial` applies rules 2 to 4 on the component. It serves only the server→component
   methods of the contract it implements.

**B. Call identity (TM-TB6-T11).**
1. Call state is keyed by (tunnel instance, `call_id`). It is never keyed by component alone, and
   it is discarded when the tunnel ends.
2. The server opens odd ids and the component opens even ids. Each side's ids strictly increase,
   and an id is never reused, even after its call ends.
3. Only the opener sends `open`, `half_close` and `cancel` on a call, and only the callee sends
   `close`. Either side may send `data` (the opener only before its `half_close`) and `credit`.
   `call_id` 0 carries only `FlowCredit`.
4. A frame for an id that this side has ended (cancelled or closed) and that is at or below the
   peer's highest opened id is in flight. It is dropped, not counted as an error.
5. Any other violation is a **protocol error**: a wrong-parity or non-increasing `open`, a frame
   on an id that was never opened, a frame the sender's role or the call's state forbids, or any
   other body on `call_id` 0. A protocol error closes the whole tunnel. It is audited against the
   component identity and counted on the component's health.
6. When a tunnel ends, every call pending on it fails `UNAVAILABLE`. The operation step's outcome
   is **unknown**, never success, and is reconciled as ADR-0005 directs. A pending call is never
   rebound to another tunnel, even one for the same component.
7. Concurrent open calls per tunnel are bounded, with the numbers set alongside TM-TB6-T7.

**C. Status text (TM-TB6-T12).**
1. `CallClose.status_message` from a component is untrusted text. The gateway truncates it to
   1 KiB on a rune boundary, replaces invalid UTF-8, and escapes C0 and C1 controls and the bidi
   controls U+202A–U+202E and U+2066–U+2069.
2. It is never a format string. It is logged only as a structured field, through the encoder, and
   never as HTML. It never appears in an audit event's summary; it may be kept in a typed
   `component_reported` field. Nothing decides on it: no retry, outcome or authorisation depends
   on it.
3. A `status_code` outside the `google.rpc.Code` range 0–16 becomes `UNKNOWN`.
4. Text the server sends is a fixed string per code, never an internal error string (api-design).

**D. Enrolment trust and the CA bundle (TM-TB6-T13, TM-TB12-T2).**
1. **Pin before token.** The enrolment material shown once to the administrator carries, next to
   the token, `sha256:<hex>` of the installation **server CA's** SubjectPublicKeyInfo (ADR-0008; one pin for every tenant). The pin is not
   secret. This is the pattern of kubeadm's `--discovery-token-ca-cert-hash`, "calculated over
   the bytes of the Subject Public Key Info (SPKI) object (as in RFC7469)"
   ([kubeadm join](https://kubernetes.io/docs/reference/setup-tools/kubeadm/kubeadm-join/);
   [RFC 7469](https://www.rfc-editor.org/rfc/rfc7469)). The component sends the token only
   after the `Enroll` server's certificate chains to a CA whose SPKI matches the pin. Shipped code
   has no option to skip this check.
2. **Server.** The gateway builds `ca_bundle_pem` from parsed `x509.Certificate`s, re-encoded
   as `CERTIFICATE` blocks with no headers. It never passes stored bytes through. Every
   certificate must be a CA (`BasicConstraintsValid`, `IsCA`, `KeyUsageCertSign`), and the
   pinned CA must be among them. Otherwise the gateway refuses `Enroll` with the generic error and
   raises an installation alert. Stored CA material that contains a private-key block is handled
   as a suspected TM-A11 exposure.
3. **Component.** The component parses the bundle strictly. Every PEM block must be
   `CERTIFICATE`, have no headers and parse. Nothing but whitespace may surround the blocks. The
   bundle holds 1 to 8 certificates in at most 64 KiB, each one a CA, and one of them matches the
   pin. Any violation fails enrolment, and nothing is persisted, not even the leaf. Raw bundles
   never go through `AppendCertsFromPEM`, and `RootCAs` is never `nil`.

**Proof:** TM-F-FLEET (§15). The owners are T-0155 (D2), T-0158 (D1, D3, A5) and T-0209 (A1–A4, B,
C).

---
## 10. Update integrity — DECISION TM-D12

Automatic updates (ENH-07, ADM-209; BP §14 flow 6) are a **code-execution channel from skenzeriq
into every customer**, and from M3 onto DCs. The SolarWinds compromise shipped a malicious DLL that
was "signed by the legitimate SolarWinds code signing certificate"
([AA20-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a)). We therefore
follow The Update Framework's role separation
([TUF specification](https://theupdateframework.github.io/specification/latest/)):

| Role | Key custody | Purpose |
| --- | --- | --- |
| Root | Offline, threshold signatures (k of n) | Delegates and rotates every other key; pinned in every install |
| Targets | HSM or cloud KMS (money → CEO through T-0140/T-0141) | Signs the release manifest: hashes and lengths of every artefact |
| Snapshot | Online, short expiry | Consistent view of all metadata |
| Timestamp | Online, very short expiry | Freshness; defeats freeze attacks |

Rules:
1. **Verify before unpack.** Metadata and artefact hashes are checked before anything is
   extracted or executed (SB §9).
2. **Rollback protection.** The highest version seen is persisted; older metadata or artefacts are
   refused.
3. **Freeze protection.** Expired timestamp or snapshot metadata is refused.
4. **One verifier** for the online courier and the offline bundle (ADR-0002 rule 7, P5).
5. **CI-only builds**, SBOM (CycloneDX) and build provenance per release; Authenticode for Windows
   binaries and MSIs; signatures for OCI images (SB §8).
6. **Customer control.** Ring, window and pinning are platform settings. DC-resident components
   never auto-update without explicit customer approval by default, and each keeps a tested
   rollback (SB checklist G).
7. **The server never signs code.** It can push to agents and connectors only artefacts signed by
   the release root. An agent refuses anything else.

**Proof TM-F-UPDATE** (extends P5). Rejected: a tampered artefact; a tampered manifest; metadata
signed by a revoked key; an older version (rollback); expired timestamp metadata (freeze); an
artefact signed only by the server's own key. Accepted: a root key rotation signed by the old root
threshold. Same results through the online courier and the offline bundle.

---

## 11. Audit tamper-evidence (co-decided with ADR-0005; chain build T-0132)

This section states the **required guarantees**. ADR-0005 (build T-0132) decides the mechanics (chain format,
checkpoint cadence, signer).

| # | Guarantee |
| --- | --- |
| AG-1 | Written **in the same transaction** as the action it records. No action commits without its event. For writes to our own database this holds literally. For directory writes, which cannot join a PostgreSQL transaction, it holds as **write-ahead plus same-transaction outcome**: the claim and the started event commit before the write; the outcome event commits with the outcome state; reconciliation closes a crash in between (ADR-0005 rule 6) |
| AG-2 | Success, failure **and denial** are recorded (SB §7). A change and its outcome event commit together. A failure or denial that changed nothing is recorded in a fresh transaction. If that transaction still fails after bounded retries, the caller gets `503`, and a structured `audit.record_failed` log line (with the pseudonymous principal ID and target reference) plus an alert is the only record ([ADR-0005](../decisions/0005-operation-pipeline-and-audit-trail.md) rule 6) |
| AG-3 | Each event carries actor, on-behalf-of chain (token, automation policy, approvals), verification factor, source (client IP, component), target GUID + DN at the time, before/after with secrets redacted, outcome, correlation and operation IDs (DM-80) |
| AG-4 | The runtime role has **INSERT only** on audit tables: no UPDATE, DELETE or TRUNCATE. The one exception is `audit_head`: `UPDATE`, plus a genesis-only `INSERT` (ADR-0005 rule 11). Retention purges run as a separate maintenance path under the owner role and delete only below a checkpoint (DM-80.I2) |
| AG-5 | **One hash chain per tenant**, gapless `seq` (DM-80.I1) |
| AG-6 | **Periodic signed checkpoints** (DM-81) whose hashes are **also streamed to the SIEM sink and included in every export** — external anchoring |
| AG-7 | An **offline verifier** checks an export without access to the installation |
| AG-8 | Audit reads, exports, retention changes and SIEM-sink changes are themselves audited. Exports, retention changes and SIEM-sink changes also need step-up (§7.4); reads do not (ADR-0005 rule 11) |
| AG-9 | Events never carry a `Secret` (DM-80.I4) |

**Honest limit.** An attacker with root on the host (X6) can stop recording, forge **new** records,
and rewrite the **unanchored tail** since the last checkpoint that left the host. They cannot
rewrite history before the last externally anchored checkpoint without detection. [M3] DC events
(5136, 4738, 4728, …) collected by the `addc` agent give an independent "who" for every native
change, including ours (BP §9).

**Proof TM-F-AUDIT.** Catalog check: the runtime role holds no UPDATE/DELETE/TRUNCATE on audit
tables (with T3). Chain test: edit, delete or reorder one event → the verifier fails at that `seq`.
Anchor test: a checkpoint hash appears in the SIEM stream and in the export; rewriting events
before it is detected by the offline verifier. Coverage: every Action kind emits success, failure
and denial events (ADR-0005 O7 contract behaviour, T-0392).

---

**Residual (checkpoint-key leak after rotation).** With only a retired key pinned and no external anchor newer than the rotation, a leaked old seed lets an attacker fork the log from that key's last legitimate point; nothing inside the bundle distinguishes the fork from the genuine history. Defence is operational: pin the current key after every rotation, **remove the pins of retired keys** (a retired key left pinned lets its leaked seed sign a truncated export whose exporter-written manifest calls it current), and anchor checkpoints in the SIEM (AC3). An old pin may be kept for full-range verification, with its window `-pin KEY@created-retired`; it never makes a retired key sufficient. The verifier fails `pin_window` when the export's window for a pinned key differs, when several pins are given and any lacks a window (full-range exports too: pin order cannot be taken from the export, since a forger orders bare `key.created` events), and when pin windows overlap or two are open; an open window (`@N-`) asserts the key is unretired and fails `pin_window` if the export retires it; and with several pins the newest pinned key the export reaches (by window, else manifest) must have signed a verified checkpoint, whatever the export says about its retirement, else `pinned_key_absent` (T-0243). A retirement needs no signature, so the export's retirement claims never excuse the newest key from signing. The verifier fails `pinned_key_absent` when a pinned key is not in the export, and checks the manifest's retirement points against the chain. Overwriting retired sealed seeds on `Rotate` is tracked in T-0229.

## 12. Control plane and DC-resident code [M3/M4]

Hand-off to T-0142 (agent host and `addc`), the M3 `fileserver` spec (T-0143), T-0145 (password filter)
and T-0147 (credential provider). These constraints are binding on those tickets.

- **DECISION TM-D13 — agent command sets are closed (`addc`, `fileserver`).** Neither contains
  code execution, a file write outside the agent's data directory, a service or registry
  configuration change, or an update outside the release-signed channel (§10). Agents are
  outbound-only mTLS with no listener; the tenant is in the certificate SAN; they accept commands
  only from their server (SB checklist D).
  - `addc`: event collection and password-policy enforcement only (TM-TB12-T1…T9).
  - `fileserver` [M3]: read an ACL, apply an ACL built by the typed security-descriptor primitive
    (T-0149), create a folder, collect file-access events — only under a **root allow-list that is
    local to the file server** and that the server can narrow but never widen. Paths are
    canonicalised and reparse points are not followed. The module refuses to run on a DC, never
    accepts `SYSVOL`/`NETLOGON` as a root, and never runs holding SeBackupPrivilege,
    SeRestorePrivilege or SeTakeOwnershipPrivilege (TM-TB12-T10…T13).
- **DECISION TM-D14 — agent policy is data within schema bounds.** The agent-policy signing key lives in the
  management plane (BP §12), so a compromised server can sign policies. Policy is therefore typed
  data with bounds enforced by the agent (for example password-rule lengths and lists), never code,
  paths or commands. **Residual (TM-R7):** the worst a malicious policy can do is weaken or tighten
  password checks, or stop event collection.
- **Password filter (`native/passfilt`, LSASS).** No network I/O in LSASS; bounded memory; no
  blocking calls; it cannot crash LSASS (a crash reboots the DC). **Fail-open vs fail-closed is a
  customer-affecting risk acceptance → CEO decision (`ceo-decisions`) before the M4 build starts,
  not now** (§16.2).
- **Credential provider (`native/credprov`, LogonUI).** No web content of any kind; pinned TLS;
  works offline; can never block normal logon. This designs out the competitor's recurring
  "logon-screen client" class (ME-SEC §4.3: CVE-2020-11552, CVE-2026-74849).
- **DC agent identity.** A virtual service account in Event Log Readers is preferred over
  LocalSystem (FEAS §2.3; SB checklist D); decided in [ADR-0006](../decisions/0006-dc-agent-runs-as-a-virtual-service-account.md) (virtual account, restricted token, channel ACE; never LocalSystem), contract in [agent-host-addc-contract](./agent-host-addc-contract.md).

**Proof TM-F-AGENTCMD.** The `activediq.addc.v1` and `activediq.fileserver.v1` contract lints
fail on any verb in a denied category (exec, arbitrary file write, delete, service/registry change,
update); fuzzed policies outside the schema bounds are rejected by the agent; an in-bounds hostile
policy changes only password-rule outcomes. For `fileserver`, the agent refuses: a denied verb sent
by a test server; a path outside its local roots; a junction, symbolic-link, `..`, 8.3, device-path
or stream escape (escape corpus); a `SYSVOL` or `NETLOGON` root; starting on a DC; starting while
its token holds SeBackupPrivilege. Owner: T-0142 (`addc`) and the M3 `fileserver` spec.

*Status (T-0144).* Contract half live: `fitness-proto` rules AG1-AG8 (`tools/fitness/proto/agent.go`) lint `skenzeriq.agent.v1`, `activediq.addc.v1` and `activediq.fileserver.v1` the moment they exist (closed golden RPC list, denied-verb words, unary only, no `Any`/map/free-form path, URL, command or SDDL field, policy messages data-only, no password/hash field, no fail-mode field) and are proved failing by `make ci-proof`. Still owed, because the code does not exist: out-of-bounds policy rejection and the hostile-policy fuzz (agent runtime, T-0555), and the `fileserver` refusals (denied verb sent, path outside roots, escape corpus, SYSVOL/NETLOGON root, start on a DC, start holding SeBackupPrivilege), which need the module and a Windows lab (follow-up ticket from T-0144).

**Proof TM-F-CREDPROV.** The credential-provider binary imports no web-rendering or shell-dialog
component (import scan); logon works with the server unreachable; a server with an unpinned
certificate is refused. Owner: T-0147.

---

## 13. SaaS cell (designed, not shipped; launch needs a revision of this model, E5.6)

- Per-tenant Entra certificates sealed under KMS-wrapped DEKs, with the tenant ID as KMS
  encryption context (TM-D7).
- The KMS key policy grants decrypt only to the cell workload identity. The KMS audit log (for
  example CloudTrail) is an independent record of every unwrap.
- Unseal happens only inside that tenant's `WithTenantTx`. P4 runs the cross-tenant probes.
- Operations access is break-glass only: approved, time-bound, audited, with no standing unseal.
- **AD credentials never enter the cell** (ADR-0002 rule 3; P1).
- The connector-side tier-0 guard (TM-D2) bounds what a compromised cell can make an on-site
  connector do.
- A regulated tenant can bind Entra to its on-site connector (ADR-0002 amendment path).

**Residual (TM-R10).** A compromise of the cell's workload identity can unwrap every tenant's DEK
while it lasts; §6.6's permission limits bound what each Entra certificate can do.

---
## 14. Security review triggers for tickets

A ticket that matches any row is tagged `security-sensitive`, so security-architect reviews it
after code-reviewer (SB §1). **A ticket that adds a boundary, listener, process, privilege,
credential, anonymous route or outbound destination type without updating this file in the same
change is a review reject.**

| # | Trigger | Reviewer checks | Update in this file |
| --- | --- | --- | --- |
| RT-1 | Authentication, sessions, MFA, SSO, API tokens, enrolment (SB §1) | §7 rules; TM-F-SESSION / TM-F-SSO cases added | §7, TB1/TB2/TB8 rows |
| RT-2 | Authorisation: RBAC, scopes, approvals (SB §1) | Target-object check, per-item, no escalation | §7.7, TM-F-AUTHZ cases |
| RT-3 | AD or Entra writes (SB §1) | Rights stay within §6.3/§6.6; tier-0 guard covers it; audit events | §6.3 or §6.6 row |
| RT-4 | **New AD right or Graph permission** | Minimal; feature-gated; onboarding check knows it | §6.3 / §6.6 (row + reason) |
| RT-5 | **Change to the `tier0` definition or to the correlation gate** (AD, Entra or hybrid) | Computed set only grows; designation rules hold; authority still needs `matched` (TM-D17) | §6.4, §6.8 |
| RT-6 | **New trust boundary, listener, port or process** (including `fpolicy` [M5] and `t0-connector` [post-v1] when specced, §8.1) | STRIDE rows; TM-F-PORTS list | §4, §5, §8.1 |
| RT-7 | **New anonymous route** | Gate inside the flow; abuse controls | §7.6 table + allow-list file |
| RT-8 | **New named secret op or escape control** (SP §3.6, §3.7) | Own capability, audit kind, step-up | §7.4, TB3 rows |
| RT-9 | **New credential type or key** | Custody, sealing with associated data, rotation, on-compromise | §9.1 |
| RT-10 | Anything in the update or release path | §10 rules; TM-F-UPDATE cases | §10 |
| RT-11 | Anything that writes, exports, retains or could suppress audit | AG-1…AG-9 | §11 |
| RT-12 | DC-resident or host code (agent, filter, credential provider, installers, services) | §12; SB checklist D; line-by-line review | §12, TB12/TB13/TB16 |
| RT-13 | **New parser of untrusted input** (CSV, LDIF, XML/SAML, event logs, admin filters, uploads) | Limits, fuzz target (FF-SP5), no external entities | TB rows of the boundary it sits on |
| RT-14 | **New outbound destination type** (SSRF) | One egress client; TM-F-EGRESS cases | TB9 |
| RT-15 | **New dependency in an auth, crypto or parsing path** | Licence register, maintenance, SBOM | §5 row of that boundary if it changes a control |
| RT-16 | Any use of crypto primitives, signing, TLS configuration, random tokens | Vetted library, CSPRNG, no verification bypass (FF-SP2) | §9 |
| RT-17 | Safe-primitive packages (filter, DN, codecs, SQL layer, `psx`/`proc`, SD model) | SP rules; corpus records added | — (SP owns) |
| RT-18 | **Importing another product's configuration or data** (migration adapters; a new source product such as ADAP or ADSSP) | TM-D21: proposals only, no executable content, credential deny list, applier holds every imported privilege; TM-F-MIGRATE cases added | §5.18 (TB18) |

---

## 15. Proofs summary

Existing proofs this document relies on: FF-SP1–SP9 (`tools/fitness/safeprim`), `fitness-tenancy` T1–T5
(`tools/fitness/tenancy`), `fitness-profiles` P1–P7 (`tools/fitness/profiles`), `fitness-api` (T-0011, T-0017, T-0018), operation fitness
(`make fitness-operation` O1/O2/O4/O9 live; O3 T-0391, O5–O7 T-0392, O8 incl. TM-F-T0GUARD rule 11 T-0393), audit fitness (T-0133), CBT acceptance (T-0148), SD golden tests (T-0149), encoder corpus (T-0150). New proofs:

| Proof | What it proves (fails when …) | Kind | Owner ticket | Threats |
| --- | --- | --- | --- | --- |
| TM-F-RIGHTS | An over-privileged AD identity (Tier-0 group member, or any write/control right on a `tier0` object) or an Entra app with a denied permission (including tenant-wide Graph mail, files and sites write, T-0369) is **refused activation**; a correctly delegated one passes; extras and missing rights are both reported (§6.5, §6.6) | Windows lab (oracle) + Samba where supported; fake Graph | T-0066 (directory-engineer) | TB3-T11, TB7-T3 |
| TM-F-T0GUARD | The connector refuses `Apply` on a `tier0` target even when the server asks; Plan refuses too; Entra `tier0` (E1–E5) is refused, as are AD objects correlated to it (C16) (§6.2). **TM-D25:** a PIM-for-Groups eligible-only or future-scheduled member or owner of a role-assignable group, a member of a group that is itself eligible there, a transitive member or owner of a designated group, and a user whose write sets a property in the rule of **any dynamic group in a designated closure** (nested at any depth; Direct Reports, create, invite, licence and AD-side synced writes included, **T-0230**) is refused; a failed or unlicensed-but-uncorroborated schedule read refuses every Entra write; a classifier given a designated group refuses its nested member  **TM-D27 (T-0235):** C19 table after TM-D27. **TM-D26 (T-0227):** see the test table after TM-D26 (C17, C18, callback ACEs, C8 `dSHeuristics`, C13 rename) | Lab, both transports | T-0066 (directory-engineer) | TB3-T10, TB6-T4, TB7-T4, TB7-T11, TB17-T4 |
| TM-F-HYBRID | A forged, SOA-transferred, SID-mismatched, unattested or once-cloud-only correlation authorises anything; a correlation first eligible during a post-attestation `open`/`stale` lapse becomes `matched` without re-confirmation; an install-time correlation (present before the first attestation, not once cloud-only) fails to become `matched` on that attestation; `tenant-owner` crosses a correlation; the attestation flow keeps a token (§6.8). TM-D19 (§6.9): an Entra-only session holds a correlation-derived AD grant; an authority factor enrols without AD-plane proof or owner approval; an Entra-side method reset touches the activeDIQ factor; a less-privileged technician resets a console-backing object | CI, fake Graph + fake IdP + Samba | T-0067 (directory-engineer, with `authz`) | TB7-T8 to T13, TB8-T8 |
| TM-F-ANON | Anonymous routes of the built router ≠ the reviewed allow-list (§7.6) | CI | `fitness-api` A4 (T-0018) | TB2-T2, TB2-T10 |
| TM-F-FLEET | Any RPC but `Enroll` succeeds without a client certificate; an enrollment token works twice or after expiry; a connector accepts an unpinned server; a revoked component keeps a stream; the fleet contract gains a secret-bearing message type outside operation payloads. **Tunnel (TM-D24, §9.8).** (A) Some `CallOpen.method` reaches a handler although it is outside the opener's direction set of the bound contract. The corpus: another contract's method (including the cross-kind cases connector↔`addc`↔`fileserver`), a server→component method opened by the component, `grpc.health.v1`, `grpc.reflection.v1`, channelz, case, slash and suffix variants of an allowed name, and a name over 256 bytes or not valid UTF-8. Or the refusals differ in code or text, or `fleet/dial` serves a method outside its contract. (B) Some violation leaves the tunnel open, or no audit event names the component. The corpus: a wrong-parity `open`, a reused or non-increasing id, a frame on an id never opened, a frame the sender's role or the call's state forbids, and a non-`FlowCredit` body on `call_id` 0. Also fails: an in-flight frame after this side's cancel or close closes the tunnel; a response reaches a call on another tunnel; a pending call is rebound after its tunnel drops; or it completes with any outcome but unknown. (C) A component `status_message` with CR/LF, ANSI escapes, bidi controls, invalid UTF-8, HTML or 1 MiB of text reaches a log line, audit summary, API response or console view unbounded or unescaped, or outside a `component_reported` field. Or a `status_code` outside 0–16 maps to anything but `UNKNOWN`. (D) Two tenants' enrolment material carries different pins, or the gateway presents a chain other than `[leaf, server CA]`. Or the gateway serves an `Enroll` whose `ca_bundle_pem` holds anything but header-free `CERTIFICATE` blocks of CA certificates that include the pinned CA. The corpus: a `PRIVATE KEY` or `RSA PRIVATE KEY` block, PEM headers, trailing bytes, a non-CA certificate, zero certificates, more than 8 certificates or more than 64 KiB. Or a component accepts such a bundle, or a bundle without the pinned CA. Or a component sends its token to an `Enroll` server whose CA SPKI does not match the pin (MITM fixture). Or a pinned dial ever uses the host root set | CI (P3 harness) | T-0069 (backend-engineer); subjects T-0155, T-0158, T-0209 | TB6, TB12-T1/T2, TB12-T16 |
| TM-F-NTLM | Any outbound NTLM attempt from the activeDIQ host, with NTLM blocked domain-wide or a planted UNC `homeDirectory` (§9.6) | Windows lab | T-0068 (directory-engineer) | TB3-T2, TB9-T2 |
| TM-F-SEAL | A sealed value opens after being moved to another tenant, row or column; a DEK unwraps under another tenant's context (§9.2); a retired DM-11/DM-37 secret is written back into a terminal row or the row leaves its terminal state, or a blob of a shredded DEK version opens (§9.2.1) | CI | T-0070 (backend-engineer) | TB4-T6/T7, TB5-T2, TB7-T1 |
| TM-F-AUDIT | Runtime role can UPDATE/DELETE/TRUNCATE audit; an edited, deleted or reordered event verifies; a checkpoint is not anchored in SIEM and export (§11) | CI + catalog | T-0133 (fitness-audit; needs T-0132 chain) | TB1-T5, TB4-T3/T4, TB15-T5 |
| TM-F-UPDATE | A tampered, rolled-back, frozen, revoked-key or server-signed update is accepted, on either courier (§10) | CI, extends P5 | T-0138 (ENH-07 spec) + T-0139 (proof) | TB10 |
| TM-F-AUTHZ | Scope escape, move-between-check-and-write, bulk item out of scope, self-escalation, dead-owner token, a report beyond its owner's scope, a synced Entra group with a weak or unknown AD source, or a dynamic-membership group grants (§7.7, TM-D18 extension) | CI + Samba lab | T-0072 (backend-engineer) | TB1-T8/T11/T12, TB2-T8, TB15-T2 |
| TM-F-SESSION | Cookie, CSRF, timeout, revocation, step-up or token rules of §7.3–§7.5 do not hold; a session exists without a completed AN-10 second factor, or a pending sign-in outlives 5 minutes or 5 attempts (§7.6 rules 1, 4); a rate class admits burst + 1 (§7.8) | CI | T-0073 (backend-engineer) | TB1, TB2-T1, TB2-T7, TB8-T3/T6 |
| TM-F-SSO | A forged, wrapped, replayed, mis-addressed or malformed SAML/OIDC response is accepted, or refused with another reason code; a fuzzed response yields a `Verified` the test IdP never signed, or the same response ID twice; a sign-in outcome case X-01 to X-17 does not hold (§7.2, §7.2a; console-sso.md §10: corpus records under `internal/platform/authn/sso/testdata/corpus/`, `FuzzSAMLComplete`, `FuzzOIDCComplete`); a §4/§5 check number is cited by no record (FIT-SSO-2); an XML-DSig or JOSE import escapes its package or goxmldsig is pinned below v1.6.0 (FIT-SSO-1) | CI corpus + fuzz (60 s per `make ci`, 10 min nightly) | T-0073 (backend-engineer); corpus with T-0201 and T-0202; FIT-SSO-1/2 T-0211 | TB8 |
| TM-F-SECRETOUT | A canary secret appears in any log, error, audit detail, response, metric or export; a response schema carries a secret field (§9.7) | CI | `tools/fitness/safeprim` (FF-SP extension, `secretjson` delivered) + `fitness-api` A8 (T-0017) | TB1-T7, TB2-T6, TB8-T5, TB9-T5/T6 |
| TM-F-EGRESS | An integration reaches loopback, link-local, metadata or private ranges without an allow-list entry; a redirect escapes; DNS rebinding works; TLS is unverified; webhooks are unsigned; **`pinned_host_refuses_other`** (a `PinnedHost` client refuses any request whose host differs, case-insensitively after IDNA normalisation, from the configured host, before resolution: `ErrDestinationDenied`) and **`redirect_refused`** (a `NoRedirects` client returns every 3xx as `ErrRedirectDenied` and never follows it), M2d-F4 N5, TB9-T13 | CI | T-0071 (backend-engineer) | TB9, TB15-T7 |
| TM-F-ABUSE | Responses differ for existing vs non-existing accounts (body, status, timing class), including AN-8 and AN-9 (§7.6 rule 2); AN-8 answers a per-account `429` or any status, body or header difference between a throttled known name and a throttled unknown name (rule 2 a to g, T-0359); a break-glass account locks rather than throttles (§7.6 rule 3); our counter lets the domain lockout threshold be reached; an OTP works twice or late; enrolment proceeds without the user's own authentication | CI + Samba lab | T-0073 (backend-engineer); ENH-09 spec; M4 SSPR spec | TB1-T9/T13, TB3-T8, TB11, TB13-T5 |
| TM-F-HOST | Installer runs on a DC; service runs as LocalSystem/root; config, keytab or keystore readable by others; a default credential or plaintext listener exists at first run; setup secret reusable; dumps enabled; a remote DB DSN without full TLS verification is accepted | Windows lab + OCI CI, extends P2 | T-0136 (devops-engineer), T-0104 | TB1-T2, TB4-T1, TB5, TB14-T3, TB16 |
| TM-F-PORTS | A booted install listens on anything not in §8.1 | CI, extends P2 | T-0137 | TB6-T8, TB14-T6, TB16-T10 |
| TM-F-LINGER [optional feature, TM-D35] | The lingering-object helper passes any `ulOptions` but 1 to `DsReplicaVerifyObjects`, has a second call site or any other `DsReplica*`/`DsRemoveDsServer` import, or imports an `ntdsapi` symbol outside the exact allowlist (`DsBindW`, `DsUnBindW`, `DsReplicaVerifyObjectsW`; no `DsBindWithCredW`); its log read widens beyond the fixed channel and ID allowlist; a DN reaches audit, log, metric or alert, or reaches an out-of-scope runner; a scan starts without a durable audit start record; the server accepts an `option != 1` echo (L1 to L8: [ruling](../decisions/lingering-object-detection-tier0-ruling.md), Fitness functions) | CI (L1 to L3, L6 to L8) + Windows lab (L4, L5) | Build order in the ruling: solution-architect helper contract (L6 contract lint); windows-engineer helper with L1 to L3 (L1, L2, L3); directory-engineer decoder and pre-flight (L5, L6 negative tests); backend-engineer audit and alert wiring (L7, L8); test-engineer / devops-engineer lab cases and CI jobs (L4, L5). Build tickets not yet filed: each cites TM-F-LINGER and the check it lands [UNVERIFIED ticket IDs] | TB20-T1 to T14 |
| TM-F-EDGE [M4] | An admin/API route is reachable through the tunnel; an unpinned tunnel peer is accepted; edge links credential or store code (§8.2) | CI | M4 SSPR spec | TB11 |
| TM-F-AGENTCMD [M3] | The `addc` or `fileserver` contract carries a denied verb; an out-of-bounds policy is accepted; the `fileserver` agent acts outside its local roots, follows a junction or link escape, accepts a `SYSVOL`/`NETLOGON` root, starts on a DC or starts holding SeBackupPrivilege (§12) | CI + Windows lab | T-0144 (proof), T-0142 (`addc` spec), T-0143 (`fileserver` spec) | TB12-T3/T4, TB12-T10 to T13 |
| TM-F-MIGRATE [M2] | A hostile-file corpus (XXE, archive `..`/absolute/link entries, decompression bomb, oversized cells) gets through; an import goes live without being a proposal; a proposal is applied by an actor lacking a privilege of an imported grant; `tenant-owner` or a `tier0` scope is imported; script content is importable as executable; an adapter selects a deny-listed credential table or column; an uploaded dump persists after the job; a comparator run reaches Apply; a job owned by ManageEngine runs (§5.18) | CI fuzz corpus + Samba lab | E2.11 migration spec (backend-engineer), spec T-0151 | TB18 |
| TM-F-RADIUS [M4] | An unregistered client gets a reply; a request without `Message-Authenticator` is accepted; MS-CHAP attributes are accepted; a flood starves console latency; an `unsafe` or cgo import appears in `radius`; the decoder has no fuzz target (§5.19) | CI + load test | M4 RADIUS spec | TB19 |
| TM-F-CREDPROV [M4] | The credential provider imports web or shell-dialog components; blocks logon offline; accepts an unpinned server (§12) | Windows lab | T-0147 | TB13 |

The proofs that no earlier ticket owned are filed as T-0066 to T-0073 (T-0055 re-filed them after the
board re-cut). The Entra lab claims are T-0075
(G1–G10; G11–G13 added by T-0111; G14 by T-0240; G15 by T-0116; G16 by T-0395). TM-D25 is built in T-0225. TM-F-MIGRATE and TM-F-RADIUS belong to the specs of their milestones (M2, M4) and are
carried by those tickets. Until a proof runs in CI or the lab, its control is direction, not a
control.

---

## 16. Residual risks and decisions owed to the CEO

### 16.1 Residual risk register

| ID | Residual risk | Why it remains | Owner | Revisit when |
| --- | --- | --- | --- | --- |
| TM-R1 | A compromised server or administrator can do everything the delegated rights allow: reset any in-scope password, change any in-scope membership | That is the product's job; §6.3 keeps the rights minimal and §6.4 keeps Tier 0 out | security-architect | Any new right (RT-4) |
| TM-R2 | A customer overrides the Tier-0 refusal (TM-D1); activeDIQ is then Tier 0 in that forest | Customer choice; the product says so permanently | product-manager (onboarding UX) | If overrides become common: pull `t0-connector` (FD-11) forward |
| TM-R3 | AD's native logs show the connector, not the technician, until the M3 correlation | Delegation alternatives are worse (§6.7) | product-manager (ADM-134 spec) | M3 `addc` pipeline |
| TM-R4 | Host administrators of the server or connector host are at the tier of the service | A process cannot defend against its own host's administrators | security-architect (install guide) | New host roles |
| TM-R5 | An L7 edge sees SSPR plaintext while compromised | L4 passthrough moves internet parsing into the server | security-architect | M4 SSPR spec |
| TM-R6 | A build-system compromise produces legitimately signed releases | Signatures prove origin, not intent (AA20-352A) | devops-engineer | T-0140/T-0141; provenance and reproducible builds |
| TM-R7 | A compromised server can sign in-bounds agent policy | Policy key lives in the management plane (BP §12) | windows-engineer | T-0142 |
| TM-R8 | A stolen database or backup exposes inventory PII | Inventory is not encrypted per field | backend-engineer | E2.12 PRD (backup encryption) |
| TM-R9 | Secret copies we cannot zero (runtime buffers, pagefile, hibernation) | Language runtimes and OS (§9.5) | security-architect | `runtime/secret` graduates; Go adds Windows support |
| TM-R10 | A SaaS cell workload-identity compromise unwraps every tenant's DEK while it lasts | Shared cell by design (ADR-0002) | security-architect | SaaS launch revision (E5.6) |
| TM-R11 | Hybrid: whoever controls the sync client, the tenant sync features or SOA transfer can make a correlation `matched`. Takeovers that happened before install go unseen, and so do takeovers in the install-time population (correlations eligible before the tenant's first `attested` state, including an `open` window before it) that our sync never saw cloud-only (TM-D17 rule 4); TM-D19 rule 2 still withholds AD-side authority from them. Between monitor polls a flag flip is undetected; without the optional monitor, it is undetected until the attestation ages out (≤ 90 days) | The correlation gate trusts the sync client by construction (DM-20.I6) | security-architect | Lab G8; if Graph adds app-only read of sync features |
| TM-R12 | Someone who controls both planes at enrolment (the AD password or a `tenant-owner` approval, plus the Entra sign-in) can enrol a TM-D19 authority factor | Such an attacker is, in effect, the technician; the history residual reduces to this case (§6.9) | security-architect | NEG-4 build (T-0493), which makes a Kerberos enrolment ceremony available; lab G10 |
| TM-R13 | RADIUS PAP over UDP for clients without RADIUS/TLS: a leaked or weak shared secret plus captured traffic reveals passwords | Many NAS devices support only UDP; activeDIQ-generated 32-byte secrets and internal-only exposure narrow it (TM-TB19-T4) | security-architect | M4 RADIUS spec (TM-Q18) |
| TM-R14 | **R-T0CTX-1 (contract §8.3 F6), accepted with tightenings.** A compromised server sends a remote AD connector a password reset for an on-premises account synced to an Entra role holder, and leaves the C16 peer out of the context. The reset succeeds, password hash sync carries it to the cloud, and the attacker takes the cloud account. The same omission works for a designation | Only the server holds DM-20 correlations. Giving a connector the other directory's credentials (option b) doubles its blast radius. Signing (option c) adds nothing while the Entra connector is embedded. The cases closed: wrong, stale, unbound or inconsistent context is refused (TM-D23 rules 1 to 5 and 7). The case narrowed: an object the connector was already told about cannot be unprotected silently (rule 8, `tier0_set_shrink`). The case left: an object that became C16 or designated after the server was compromised and before the connector heard of it. Customer-side mitigation: Microsoft's guidance to keep privileged cloud accounts cloud-only ([protect M365](https://learn.microsoft.com/en-us/entra/architecture/protect-m365-from-on-premises-attacks)) | security-architect | Entra connectors run remote (option c becomes worth it); SaaS launch (E5.6) |
| TM-R15 | **D11, accepted.** A forged `WriteGateOverride` lets an over-privileged connector identity write non-`tier0` objects with rights beyond §6.3 | The override is server state (DM-25). The connector checks only that every blocking fingerprint is acknowledged; V8, EV4 and `COULD_NOT_VERIFY` cannot be overridden; the Tier-0 refusal never reads the override (CC-WRITE-08). Each admission is logged on the connector host (TM-D23 rule 9). The excess is limited to typed write kinds on non-`tier0` objects, the same class as TM-R2 | security-architect | With TM-R2; if a write kind can change a security descriptor |
| TM-R16 | **R-T0SET-1, accepted after narrowing.** An object that became `tier0` through a *set* basis since the connector's last verification is not refused by the connector. The set bases are: C9 reach other than direct links, C13 groups without a well-known RID, C12's DC list, E3's privileged-app list, and TM-D25 reach through a group (a group made eligible, or a designated group's new nested member, since the snapshot; direct schedules on the target are read live, TM-D25 rule 3) | Recomputing these per write means walking reach, the schema or the app graph. The server's guard runs first and is recomputed on every sync. The window is at most 26 hours, and it is exploitable only by a compromised server *after* a third party made the change. Rule 10 makes direct C9 links live. CC-WRITE-16 pins what is left | directory-engineer (classifier, T-0093) | T-0096 measures the cost of a V7 run (13-hour age); a new set basis |
| TM-R18 | **Foreign app owners, accepted (T-0111).** The owners of a multi-tenant app in its *home* tenant can add credentials to the application object ([addKey](https://learn.microsoft.com/en-us/graph/api/application-addkey?view=graph-rest-1.0)), then act as its service principal in the customer tenant. The customer tenant cannot read that object, so E3 treats a foreign app (404) as having no owners. If such an app holds a role or a deny-listed permission here, its home-tenant owners are invisible `tier0` | We cannot read another tenant's directory, and they are not accounts activeDIQ can write: the risk is that the app itself is Tier 0 in the customer's tenant, not that we reset its owners. Onboarding and health list every foreign service principal that holds a directory role or a deny-listed permission, so the customer can review it ([protect M365](https://learn.microsoft.com/en-us/entra/architecture/protect-m365-from-on-premises-attacks)) | security-architect | Graph exposes home-tenant owners; a write kind that targets foreign SPs |
| TM-R19 | **Dynamic-group guard sees only our writes, accepted (T-0230).** Customer admins, SELF writes to synced attributes, HR feeds and expiring licences can still move a user into a closure dynamic group. Rule evaluation is asynchronous, so our post-write re-read cannot prove the outcome. Create, invite and licence writes stop while a closure dynamic group exists | The guard stops *our* contribution only. Onboarding reports each closure dynamic group, its rule properties and who can write them, as Microsoft advises ([dynamic membership rules](https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership)). The availability cost is the fail-closed default (TM-D2) and is shown in connection health | security-architect | A sound lexer-level proof that a rule cannot match a new object (narrows 7d) |
| TM-R17 | **R-T0RACE-1, accepted.** An object that becomes `tier0` between the connector's step-7 read and the write can be written. Examples: added to Domain Admins, granted DCSync, or a DC moved into its OU | LDAP cannot make a modify conditional on membership, ancestry or a DACL elsewhere ([RFC 4511 §4.6](https://www.rfc-editor.org/rfc/rfc4511#section-4.6)). This is the same window as ADR-0005 rule 7 and lasts milliseconds to seconds. Detection: `tier0_after_write` and its alert (TM-D23 rule 11) | security-architect | A directory feature for conditional writes on other objects |
| TM-R20 | **R-EXO-1, accepted.** An Exchange role-group (or Exchange RBAC for Applications) assignment to the connector's service principal is made in Exchange, not Entra, so `appRoleAssignments` does not show it. With `Exchange.ManageAsApp` denied, the connector holds no way to reach Exchange, but a customer admin could still assign the role to the service principal | Microsoft: RBAC for Applications grants "are independent of the unscoped grants in Microsoft Entra ID" ([Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)). Without the Entra-side `Exchange.ManageAsApp` consent the token cannot call Exchange PowerShell; Graph-side Exchange roles (`Application Mail.ReadWrite` and similar) do not need it and are not visible to us. Documented at onboarding: do not assign Exchange roles to this service principal (`Test-ServicePrincipalAuthorization` lists them). Lab G15 checks visibility | security-architect | An Exchange-side read for roles of our service principal, if Microsoft exposes one to Graph |
| TM-R21 | **R-C19-DEPTH, accepted (T-0235).** C19 is depth 1. A principal that controls only a *controller* of a Domain Admins group (for example WriteDACL on a help-desk user who holds WP `member` on Domain Admins) is not `tier0`; the controller is | A transitive closure over ACL edges makes most of a real directory `tier0` and the guard unusable; BloodHound's Tier Zero is likewise a curated set, not a closure `[UNVERIFIED — current definition]`. Two hops of control still need one compromised hop first, and the first hop is `tier0` and refused | security-architect | an exposure-path view (TM-Q30); a customer asking for depth 2 |
| TM-R22 | **R-C19-SYSVOL, accepted (T-0235).** Control of a `tier0` GPO's SYSVOL folder is not read by the classifier | It is an SMB ACL on every DC; reading it needs a second channel and more rights than the connector may hold. The GPO object ACL and the links are covered | security-architect | TM-Q30 scan |
| TM-R23 | The guarded table is only as complete as our knowledge: a schema extension, a new Windows attribute or an ADCS change can add a sign-in-granting write we do not list. Entra SSPR contact rows are conservative until lab G17 | Closed tables cannot know the future; B1 makes every addition a reviewed diff and the nightly schema grep flags credential-like attributes (§6.9a) | security-architect | Lab G17 (T-0075) |
| TM-R24 | **In-place rollback of integration credentials, accepted (T-0178).** An attacker with application-role database write can replace a DM-63 / DM-82 / DM-85 `sealed_credentials` blob with an older one for the same cell and DEK version, and `Open` accepts it (TM-D29) | Edited in place by design because rules, runs and schedules reference the connection. The older token was revoked at its source when the admin rotated it, so the likely effect is a failed use that audit and `last_test` show; a source that did not revoke it gives the attacker an older credential, not a new one. A counter in the same row would not help (rolled back with the blob) | security-architect | If a source is found that cannot revoke a replaced credential, or the integrations move to new-row-on-change |
| TM-R25 | **R-KEYADM-1, accepted (T-0623).** A hidden Key Admins (526) or Enterprise Key Admins (527) on a domain below functional level 2016 that has a 2016+ PDC emulator is not detected: `protectedList` accepts their absence below level 7, but they exist from the first 2016 PDC | Level ≥ 7 implies a 2016+ PDC, so only the mixed migration state is affected; the attacker needs WRITE_DAC/WRITE_OWNER on the group; the exact fail-closed rule needs the PDC emulator OS version (new connector code and lab matrix); the ratchet (TM-D23 rule 8) covers a group read earlier in the epoch (§6.4 signed note) | security-architect | **Narrowed by T-0631:** a 2016+ PDC emulator now fails closed; remaining residual is a domain whose PDC role moved back to a pre-2016 DC after the groups were created (§6.4). Revisit when the Windows lab gains a mixed-level forest or a customer reports the state |
| R-AN8-1 | Break-glass guessing is delayed per (name, source prefix) only (§7.6 rules 2f and 3): an attacker with many sources faces no ceiling on one name, and one behind the owner's own source (shared NAT, or a proxy not listed in `ACTIVEDIQ_TRUSTED_PROXIES`) can keep that source delayed | "Throttled, never locked" (rule 3) trades lockout for delay; a hard lock or a name-wide delay would let anyone on L1 disable recovery (E2.13 D10) | security-architect | second factor, 12-character minimum, owner alerts (every success, 10 failures/hour, above 100 per name in 24 h), CIDR allow-list (rule 4); revisit on a name alert from a real deployment, or a customer asking for a second recovery path |
| R-AN8-2 | Multi-source and shared-address saturation of the AN-8 in-flight gate (T-0809, §7.6 rule 2d): an attacker with 4 sources (4 IPv4 addresses, or an IPv6 /62) holds all 4 slots and every other source gets the `429`; an attacker sharing an address with the break-glass admin (same NAT/CGNAT, or a proxy not listed in `ACTIVEDIQ_TRUSTED_PROXIES`) holds that address's one slot | A slot gate cannot tell sources apart beyond the address; per-source share lifts the bar from one client to four distinct prefixes, each also held to the §7.8 per-IP `auth` rate. A larger global cap costs 64 MiB per slot | security-architect | console source-CIDR allow-list (§7.6 rule 4), per-IP `auth` rate (§7.8), edge rate limits (TM-O8), uniform name-independent `429`; revisit if a deployment reports a break-glass lock-out, or when prefix lengths are tightened (§7.8 rule 3) |

| TM-R26 | **External report schedule with a stolen second factor, accepted (T-0893).** An attacker holding a hijacked session and the victim's MFA factor can still create a schedule that mails owner-scope data outside the organisation | Step-up cannot defend a stolen factor; the schedule is visible to its owner and `manage_all` holders, every write, fire and delivery is audited with the confirmed addresses, and the owner-authority rule pauses it when the owner is disabled (TM-D30) | security-architect | If customers ask for four-eyes on external delivery, add an optional approval gate for SX-1 writes |
| TM-R28 | **TM-D33, accepted.** Where a customer grants R15 (b), the connection identity's credential, and a compromised server through kind-6 Plans by GUID, can enumerate every deleted object of that domain (name, DN, GUID, class) and read each one's attributes as far as its retained descriptor allows | The only grant that makes the restore gate work (T-1633). Bounded by retained descriptors (measured for explicit ACEs). The identity already reads the live directory; deleted members of live groups are visible to anyone through control 2065. Password hashes are never LDAP-readable; that confidential attributes still need CONTROL_ACCESS on a deleted object is **measured** (T-1734: `msLAPS-Password` and `unixUserPassword` on a deleted computer were returned only to the identity holding Control Access, exactly as live; and an inherited deny on the OU applies to the deleted child, whose descriptor is byte-identical to its live one, so TM-D33 rule 7's triggers did not fire). Optional and per domain; activeDIQ issues no listing (TM-F-RIGHTS (b)); every Plan audited | security-architect | A deleted object more readable than it was live, or a secret-bearing attribute readable on a deleted object without its live right (TM-D33 rule 7) |
| TM-R29 | **TM-D35, accepted.** An attacker who controls the verify helper host, or obtains the helper gMSA, holds `DS-Replication-Manage-Topology` on the partition heads the customer delegated: they can call `DsReplicaVerifyObjects` with `ulOptions = 0` (expunge) and the DRS topology methods from any host `[UNVERIFIED — LAB: Windows, T-1121 §10 L3]`. Our read-only guarantee is about our code (TM-F-LINGER), not the right | The right is not read-only; the API offers no weaker one | security-architect; customer (host hardening) | A weaker right is found in the lab, or the 2b removal Action is specified |
| TM-R30 | **R-GM-1, accepted (T-1918, TM-D36).** Removing a member from an undesignated group that is used in a deny rule widens access without step-up | No "where is this group used" read exists; the closed `restrictive-v1` set plus tenant designation covers what we can name | security-architect | A reliable group-usage read |

### 16.2 Decisions owed to the CEO (not asked now)

Each goes through the `ceo-decisions` skill in business terms when its trigger arrives.

| Decision | Why it is the CEO's | Must be decided before |
| --- | --- | --- |
| Password-filter fail mode: fail-open (passwords allowed if our check cannot run) or fail-closed (password changes refused) | Customer-affecting risk acceptance | The M4 password-filter build (T-0145/T-0146 follow-up) |
| Code-signing certificates and HSM/KMS for release keys | Money | Signing work in T-0140/T-0141 |
| External security commitments: `SECURITY.md`, disclosure address and policy, advisory SLA (same-day advisories with CVSS matching the CNA record), independent pentest attestation | They leave the building (SB §10); ME-SEC §4.4 lists what buyers will ask for | First customer release (prepared in T-0079). **Disclosure half decided** (option a, as targets) and published in T-0258: `SECURITY.md`, `.well-known/security.txt`, gate `fitness-disclosure`. T-0260: severity-to-deadline table, advisory template and the advisory-equals-record gate (`runbooks/security-disclosure.md`), CNA application ready (`runbooks/cna-application.md`; the CEO submits it, Board actions). GitHub private vulnerability reporting enabled (D-0006 a), verified 2026-10-29 in T-0265. Still open: CNA submission, pentest (Decision 2) |

---
## 17. Open items

| ID | Item | Constraint set here | Decided in |
| --- | --- | --- | --- |
| TM-Q1 | Enrolment integrity of the v1 end-user TOTP page | User's own AD authentication; notice to existing contact data (TM-TB1-T13) | ENH-09 spec |
| TM-Q2 | Rate limits and size caps per operation | Declared per operation in the contract; default numbers per class set by TM-D22 (§7.8) | `fitness-api` A12 (T-0017); numbers T-0032; limiter T-0054 |
| TM-Q3 | **Answered (T-0212): console-sso.md §6.1 SSO-D4 and §7.1 SSO-D5, amended in §7.2a.** IdP claim-to-role mapping; MFA claims from the IdP | `tenant-owner` and `control_plane` never from a claim (MAP-2, MAP-2a); IdP MFA never skips AN-10 for them (MFA-5) | closed |
| TM-Q4 | Secret-reveal thresholds and alerts | Per-technician rate limit + burst alert | E2.5 helpdesk spec |
| TM-Q5 | Password in notifications | Off by default; own review | E2.5 helpdesk spec |
| TM-Q6 | Change-volume limits for HR-driven lifecycle | Through Plan and approvals | E2.9 lifecycle spec |
| TM-Q7 | KEK recovery path; backup encryption; bundled DB backup | No plaintext fallback | E2.12 PRD |
| TM-Q8 | Fleet stream limits; per-tenant issuing CA in SaaS | No secret pushed over fleet (TM-D8) | Connector spec |
| TM-Q9 | Blob isolation probe | Tenant-prefixed keys only | T-0134: T4 `blob-*` rules, done |
| TM-Q10 | Log/metric/cache tenant isolation probe | Tenant ID on every line | T-0135 (extends P4; `tools/fitness/profiles/p4.go`) |
| TM-Q11 | Update protocol details; courier telemetry; OCI apply without Docker socket | §10 rules | T-0138 (ENH-07 spec) |
| TM-Q12 | Hardening wizard delegation plan; "remove delegation" plan on uninstall | Never holds WRITE_DAC (TM-D3) | ENH-08 spec |
| TM-Q13 | LAPS decryptor group for non-DC policies | Never DCs, never via Domain Admins (§6.3 R10) | ADM-060 spec + Windows lab |
| TM-Q14 | Entra password reset if a role is required | No directory role in v1 (TM-D5) | ADM-162 spec + lab G1–G9 (T-0075) |
| TM-Q15 | Restricting where the Entra app may sign in | Customer option, documented | ADM-159 spec |
| TM-Q16 | Per-role-family connector identities for coarse AD attribution | Allowed by TM-D6(c) | ADM-134 spec |
| TM-Q17 | L7 vs L4 edge | Security preference: L7 + schema validation both ends | M4 SSPR spec |
| TM-Q18 | RADIUS over TLS | `Message-Authenticator` mandatory regardless | M4 RADIUS spec |
| TM-Q19 | Password-filter IPC content; agent-policy key rotation | §12; TM-D13, TM-D14 | T-0145 + T-0142 |
| TM-Q20 | Password-filter fail mode | CEO decision (§16.2) | ceo-decisions, before the M4 build |
| TM-Q21 | SaaS quotas, operations break-glass, launch revision of this model | §13 | E5.6 |
| TM-Q22 | Feed the ad-expert corrections back into FEAS §2.3 (Get-Changes over-reads; property-set over-grant; Delete-Tree; Reanimate JIT; LAPS/DSRM; GPCO not Tier 0) | §6.3, §6.4 | T-0077 (ad-expert) |
| TM-Q23 | Windows-lab confirmation of every `[UNVERIFIED — lab]` / `[LAB]` item here | **AD half done (T-0076):** the AD items are confirmed or corrected in place. Left: Entra items (G6–G18, Connect flows, E5, Graph rows) → T-0075; Samba-runtime `[LAB]`; krb5 acceptor replay/channel binding | T-0075 (Entra lab) |
| TM-Q24 | Hybrid-trust attestation UX, monitor poll interval, directory-audit activity names | Delegated, single scope, token discarded, at most 90 days; an open tenant is reason `tenant_takeover_open` (TM-D17, DM-10.I7) | Hybrid/ADM-169 spec + lab G8, G10; G8, G10 in T-0075; DM alignment done (T-0078) |
| TM-Q25 | The `sidecars/exchange` leg to Exchange [M3] (TB14 covers only launcher ↔ sidecar) | **Exchange Online:** app-only through `Exchange.ManageAsApp`, authorised by a **custom Exchange role group assigned to the service principal, with a write scope** — never an Entra directory role, which TM-D5 forbids ("Option 2: Assign custom role groups to the application using service principals", [EXO app-only](https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2)). The page says the custom group lets you "use a Write scope to limit which recipients can be modified". EXO app-only needs "an exportable and available private key (.pfx)" from a CSP provider ("CNG certificates aren't supported"), so TM-D8's "non-exportable" cannot hold for it: a separate certificate, ideally a separate app registration, never the Graph credential. **On-premises Exchange:** the connector identity is never in Organization Management, nor in Exchange Windows Permissions or Exchange Trusted Subsystem (both C13); a scoped management role assignment instead. PowerShell only through `psx` (SP) | M3 Exchange spec |
| TM-Q26 | Whether `radius` runs in `cmd/server` or `cmd/radius` | TM-D20 triggers: an EAP method, a non-Go TLS stack or a missed fuzz or flood budget forces `cmd/radius` and an ADR-0002 amendment | M4 RADIUS spec |
| TM-Q27 | Whether restore (§6.3 R9) needs to list `CN=Deleted Objects` or can address the tombstone by the GUID inventory holds | Never take ownership of the container by default; **Answered (T-0076): GUID addressing works, no list right needed** ([T-0076 lab log](../runbooks/windows-lab-runs/T-0076-ad-lab-confirmation-20261028.md)) | T-0077 FEAS correction |
| TM-Q28 | Migration database-adapter mode (customer dump vs live read-only connection) and the ADMP table allow-list per build | TM-D21; TM-TB18-T4/T5: allow-list plus CI deny list, read-only, sealed credential, upload deleted at job end | E2.11 migration spec + lab |
| TM-Q29 | **Answered (T-0235): C19 and TM-D27.** Residual scope left open as TM-Q30 | §6.4 TM-D27 | closed |
| TM-Q30 | Optional SYSVOL folder-ACL scan of `tier0` GPOs (TM-R22) and an optional multi-hop "exposure path" view with a hop cap and a truncated flag (TM-R21) | §6.4 TM-D27 rules 6 and 9 | reporting / ENH spec (security-architect, with ad-expert) |

---

## 18. Sources

Internal: ADR-0001, ADR-0002, BP, SP, FEAS, DM, ME-SEC, SB (table at the top); the ad-expert consult
and the Graph least-privilege research for old T-0007 (consult answers to security-architect,
2026-10-02, whose claims are carried above with their sources and tags).

External, in order of first use:

 1. https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-259a
 2. https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model
 3. https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a
 4. https://www.rfc-editor.org/rfc/rfc2865
 5. https://nvd.nist.gov/vuln/detail/CVE-2024-3596
 6. https://www.blastradius.fail/
 7. https://www.rfc-editor.org/rfc/rfc6614
 8. https://learn.microsoft.com/en-us/security-updates/securityadvisories/2012/2743314
 9. https://www.rfc-editor.org/rfc/rfc2759
10. https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-managedpassword
11. https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection
12. https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-account-restrictions
13. https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory
14. https://www.samba.org/samba/security/CVE-2018-14628.html
15. https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/non-administrators-view-deleted-object-container
16. https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference
17. https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory
18. https://github.com/SpecterOps/TierZeroTable
19. https://www.semperis.com/blog/golden-gmsa-attack/
20. https://learn.microsoft.com/en-us/entra/architecture/protect-m365-from-on-premises-attacks
21. https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-install-prerequisites
22. https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept
23. https://learn.microsoft.com/en-us/entra/identity/hybrid/how-to-user-source-of-authority-configure
24. https://learn.microsoft.com/en-us/windows/win32/adschema/a-allowedattributeseffective
25. https://learn.microsoft.com/en-us/windows/win32/adschema/a-sdrightseffective
26. https://learn.microsoft.com/en-us/graph/api/organization-get?view=graph-rest-1.0
27. https://learn.microsoft.com/en-us/graph/api/subscribedsku-list?view=graph-rest-1.0
28. https://learn.microsoft.com/en-us/graph/api/user-assignlicense?view=graph-rest-1.0
29. https://learn.microsoft.com/en-us/graph/api/group-assignlicense?view=graph-rest-1.0
30. https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0
31. https://learn.microsoft.com/en-us/graph/api/user-update?view=graph-rest-1.0
32. https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-delete?view=graph-rest-1.0
33. https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-restore?view=graph-rest-1.0
34. https://learn.microsoft.com/en-us/graph/api/user-delete?view=graph-rest-1.0
35. https://learn.microsoft.com/en-us/graph/api/user-post-manager?view=graph-rest-1.0
36. https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0
37. https://learn.microsoft.com/en-us/graph/api/invitation-post?view=graph-rest-1.0
38. https://learn.microsoft.com/en-us/graph/api/group-post-groups?view=graph-rest-1.0
39. https://learn.microsoft.com/en-us/graph/api/group-update?view=graph-rest-1.0
40. https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0
41. https://learn.microsoft.com/en-us/graph/api/user-delta?view=graph-rest-1.0
42. https://learn.microsoft.com/en-us/graph/api/group-delta?view=graph-rest-1.0
43. https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0
44. https://learn.microsoft.com/en-us/graph/api/onpremisesdirectorysynchronization-get?view=graph-rest-1.0
45. https://learn.microsoft.com/en-us/graph/api/resources/groups-overview?view=graph-rest-1.0
46. https://learn.microsoft.com/en-us/graph/permissions-reference
47. https://learn.microsoft.com/en-us/graph/permissions-overview
48. https://learn.microsoft.com/en-us/graph/api/resources/users?view=graph-rest-1.0#who-can-perform-sensitive-actions
49. https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-restricted-management
50. https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference
51. https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-assign-roles
52. https://learn.microsoft.com/en-us/graph/api/application-addkey?view=graph-rest-1.0
53. https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity
54. https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-service-principal-sign-ins
55. https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview
56. https://shenaniganslabs.io/2019/01/28/Wagging-the-Dog.html
57. https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0
58. https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-temporary-access-pass
59. https://learn.microsoft.com/en-us/windows/win32/adschema/r-self-membership
60. https://pkg.go.dev/runtime/secret
61. https://learn.microsoft.com/en-us/windows/win32/api/sspi/ns-sspi-sec_winnt_auth_identity_exw
62. https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-kerberos
63. https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers
64. https://theupdateframework.github.io/specification/latest/
65. https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2
66. https://www.rfc-editor.org/rfc/rfc9110#section-9.3.1
67. https://www.rfc-editor.org/rfc/rfc4511#section-4.6
68. https://learn.microsoft.com/en-us/training/modules/plan-design-integration-of-enterprise-apps-for-sso/5-design-implement-app-management-roles
69. https://kubernetes.io/docs/reference/setup-tools/kubeadm/kubeadm-join/
70. https://www.rfc-editor.org/rfc/rfc7469
71. https://pkg.go.dev/crypto/x509#CertPool.AppendCertsFromPEM
72. https://pkg.go.dev/crypto/tls#Config
73. https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups
74. https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-eligibilityschedules?view=graph-rest-1.0
75. https://learn.microsoft.com/en-us/graph/api/privilegedaccessgroup-list-assignmentschedules?view=graph-rest-1.0
76. https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals
77. https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-users-groups
78. https://learn.microsoft.com/en-us/graph/api/resources/group?view=graph-rest-1.0
79. https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership
80. https://bloodhound.specterops.io/resources/edges/write-dacl
81. https://learn.microsoft.com/en-us/windows/win32/adschema/a-sidhistory
82. https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5
83. https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc772633(v=ws.10) (not re-read, `[UNVERIFIED]`)
84. https://learn.microsoft.com/en-us/windows/win32/adschema/extended-rights (T-0235)
85. https://bloodhound.specterops.io/ (T-0235; Tier Zero definition not re-read, `[UNVERIFIED]`)
86. https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/ (T-0388; `msDS-KeyCredentialLink`)
87. https://support.microsoft.com/kb/5014754 (T-0388; `altSecurityIdentities` formats, weak and strong)
88. https://support.microsoft.com/kb/305144 (T-0388; UAC flag names; hex values `[UNVERIFIED]`)
89. https://thehacker.recipes/ad/movement/dacl/targeted-kerberoasting (T-0388; SPN write)
90. https://learn.microsoft.com/en-us/entra/identity/authentication/concept-certificate-based-authentication-certificateuserids (T-0388; `certificateUserIds` in `authorizationInfo`, who can update)
91. https://learn.microsoft.com/windows/win32/adschema/a-accountexpires (T-0388)
92. https://learn.microsoft.com/en-gb/windows/win32/ad/security-properties (T-0388; `logonHours`, `userWorkstations`)
93. https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0 (T-0388; not re-read, `[UNVERIFIED]`)
94. https://thehacker.recipes/ad/movement/kerberos/asreproast (T-0388; not re-read, `[UNVERIFIED]`)
95. https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-additionaldnshostname (T-1646; System-Only True, set by the system)
96. https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/28ca4eca-0e0b-4666-9175-a37ccb8edada (T-1646; SPN hostname rule)
97. https://learn.microsoft.com/en-us/windows/win32/adschema/validated-writes (T-1646)

## Changelog

- 2026-11-14 · T-1918 (review of T-1899). §6.9a gains DECISION TM-D36 (ruling R-GM-1): kind 12 stays class `none`; removal from a closed `restrictive-v1` set or a tenant-designated group needs conditional step-up; honest preview; audit flag; residual TM-R30. `reset_computer` accepted with three requirements (most-specific-class matching, a 25-computer bulk cap, the value never leaves the connector). §7.4 gains two rows and the bulk note. Build routed in the ticket note.
- 2026-11-13 · T-1899. TM-D28 `guarded-v1` gains `reset_computer: unicodePwd[computer]` (key is attribute plus target class; `reset_password` is `unicodePwd[user]`) and §7.4 gains the computer account reset row, for connector-contract §8.10 kinds 11 to 13. Kinds 11 and 12 are class `none` and are guarded by TM-D18 on the group; the deny-group removal residual R-GM-1 is routed to security-architect (T-1918).
- 2026-11-13 · T-1907 (T-1892 nits). TM-F-LINGER row added to the §15 fitness table with owners by build-order step; ruling 3 control 3 pins the `ntdsapi` allowlist to exact symbols (`DsBindWithCredW` removed); TM-D35 stub in §6.2.
- 2026-11-13 · T-1892 (Tier-0 review of T-1121 §9). New boundary TB20 (§5.20, rows TM-TB20-T1 to T14: lingering-object verify helper, its gMSA, `DsReplicaVerifyObjects`, Directory Service log read); §6.3 R16 (optional, off by default, write-capable right, own identity); DECISION TM-D35 ([lingering-object-detection-tier0-ruling.md](../decisions/lingering-object-detection-tier0-ruling.md)); TM-R29; proof TM-F-LINGER (L1 to L8). Ephemeral Domain Admin rejected; on-DC agent and native RPC rejected. Follow-ups: product-manager (reports-2a §9 A4 wording), solution-architect (helper contract).
- 2026-11-12 · T-1646. `msDS-AdditionalDnsHostName` and `msDS-AdditionalSamAccountName` are `denied` in §6.9 rule 5 and the `guarded-v1` block (not `rename_logon`), with sources 95 to 97; connector-contract 8.10.4 gains both names in the same change. Reviewed name attributes listed in rule 5.
- 2026-11-07 · T-1643. New basis C20 (connector's own identity and registered service identities, refused for every write kind), §6.5 step 6 (V7e: the identity must not control itself), DECISION TM-D34 in [connector-own-identity-tm-d34.md](connector-own-identity-tm-d34.md), threats TM-D34-T1..T10. Contract §8.1, §8.10.3, CC-WK-27/28/36-40.

- 2026-11-05 · T-1621 (review of T-1581 write kinds). §7.4 gains the directory password reset row (`USER_PASSWORD_RESET`, TM-D28 `reset_password`), which is the source for `StepUp = true`. `OBJECT_CREATE` of a USER with a password stays outside §7.4 (TM-D28 rule 3). Rulings on delete, restore, `SecretValue` and unlock are in [connector-contract.md](connector-contract.md) §8.10.9.
- 2026-11-04 · T-1475: §7.6 rule 3 cites RULING AN8-A1 (owner alert rides the `authn_authority_notices` outbox, drained to notify; break-glass succeeds when the channel is down, alert retried, failure audited); new residual R-AN8-3 in the ruling; T-0801 split into four chained builds.

- 2026-11-04 · T-1142. §5.4a and DECISION TM-D32 (directory-data amplification into derived tables): rows TM-TB3-T13 and TM-TB4-T11, the bound rule (declared row and decision-work budgets, finding-not-failure, no displacement of privileged groups, read-time CTE covered), a per-table budget and test table (closure, dirty set, policy CTE T-1073, PSO applies, ancestry rewrite), proof TM-F-AMPLIFY (§15), residual TM-R27. Gaps ticketed as T-1528.
- 2026-10-30 · T-0938 (MFA-2b security review). §7.2a adds MFA-2b, which refuses single-factor Microsoft, AD FS, SAML 1.x (`am:` and `urn:ietf:rfc:`) and REFEDS SFA values and OASIS case/whitespace variants as SAML evidence; it is built and tested. It also adds MFA-2c: the SAML evidence attribute is an allow-list, because a constant claim such as Entra `tenantid` bypassed MFA-2a/2b in a probe. Bug T-0974 filed.
- 2026-10-30 · T-0893 (reports schedule security review). New DECISION TM-D30 in [reports-schedules-security-review.md](reports-schedules-security-review.md): conditional, kernel-enforced step-up for schedule writes whose after-state has an external recipient (no `policy.yaml` row: the condition is in the input), step-up for allowed-recipient-domain and SMTP relay changes, account-address classification and confirmed-external at fire. §5.15 rows TM-TB15-T9 to T11; two §7.4 rows; TM-R26. Contract defects R1-R6 in `reports.yaml` filed as T-0979; kernel predicate T-0980; spec alignment T-0981.
- 2026-10-30 · T-0212 (ADM-143 spec review). Every `[OPEN → ADM-143 spec]` marker now points at `console-sso.md`: §7.2 MFA-asserting (SSO-D4), TM-TB8-T7 (SSO-D5), TM-D19 rule 3 and AN-9 (SPNEGO offered in v1, SSO-D7); TM-F-SSO cites the console-sso.md §10 corpus, fuzz oracle and FIT-SSO-1/2. TM-Q3 closed. New §7.2a: SSO-D4, MFA-5, SSO-D5 and SSO-D7 accepted with amendments MFA-1a (OIDC `amr` evidence is an allow-list), MFA-2a (no OASIS `ac:classes` value is SAML MFA evidence), MAP-2a (a role that gains `control_plane` revokes its claim sessions; evaluator filter) and NEG-4a (Kerberos authority counts from session creation); NEG-7 residual recorded. Bug T-0912 filed for MFA-1a/2a in the built config checks; MAP-2a and NEG-4a noted on T-0570 and T-0493.
- 2026-10-28 · T-0544 (from the T-0469 review). §7.7 TM-D18 extension: D18-1 synced Entra groups are judged from their matched AD source's `diq_broadMembershipWrite` (unknown unless the pair is matched, attested, fresh within 26 h and the fact is known and false; computed in one read, never stored on the Entra row); D18-2 dynamic-membership groups never grant in v1. Nine cases added to TM-F-AUTHZ. Residual R-D18-1; lab G18 routed to T-0075. Build changes routed to T-0541 and a new judge ticket.
- 2026-10-27 · T-0495 (from the T-0206 review). §7.6 rule 10: AN-9 refuses AD-disabled, expired, locked-out, deleted or SID-changed principals by an inventory pre-check plus an authoritative live connector read at sign-in, failing closed; no ticket-age bound (authtime is the TGT logon time). Residual R-AN9-1 (DC replication lag), R-AN9-2 (timing). TM-F-SSO adds `an9_refuses_ad_disabled`.
- 2026-10-27 · T-0388. §6.9 rule 5 rewritten from five changes to the closed `guarded v1` table (AD and Entra classes, a `denied` set, a tightening exemption), each with a source. New §6.9a DECISION TM-D28: typed constructors, one class per Action, a runtime check in `client.Write`, and fitness function `fitness-backing` rules B1 to B9 with a machine-readable `guarded-v1` block. New proof TM-F-BACKING, residual TM-R23, lab G17 (routed to T-0075), sources 86 to 94. DM-30.I7 updated to match.
- 2026-10-26 · T-0395 (D-0007 follow-up). §6.6 adds lab G16. It reads Graph's live `appRoles` to confirm the name and role id of `Sites.Manage.All` (expected `0c0bf378-…`, from Microsoft's permissions reference). It asserts EV3 `ENTRA_DENY_LIST_PERMISSION`, with role ids, for the seven T-0369 values in a real tenant, and EV5 for the read-only counterparts. `Sites.Manage.All` now waits for G16, not G15 (G15 covers only the non-Graph grants). Routed to T-0075.
- 2026-10-27 · T-0359 (from the T-0193 review). §7.6 rule 2 gains sub-rules a to g and §7.8 splits the `auth` per-account row: AN-8 is throttled by no-evaluation plus the rule 3 delay and the uniform `401`, keyed on the normalised submitted name (HMAC, every name, bounded table, fail closed); AN-10 keeps `429` on the pending handle. New residual R-AN8-1. TM-F-ABUSE names the five tests below (§7.6 proof note). Build ticket T-0200 must pass them.
- 2026-10-26 · T-0369 (from T-0303). §6.6 deny list adds `Mail.ReadWrite`, `Mail.Send`, `Mail-Advanced.ReadWrite.All`, `MailboxItem.ReadWrite.All`, `MailboxItem.ImportExport.All`, `Files.ReadWrite.All`, `Sites.ReadWrite.All` (any resource, EV3 block); the T-0303 gap sentence is replaced; TM-F-RIGHTS row updated; onboarding guidance: dedicated registration, Exchange RBAC for Applications. `Sites.Manage.All` waits for lab G15.
- 2026-10-23 · T-0240 (from the T-0238 review). TM-D25 7e: group-membership writes are licence writes (refused under `assignedPlans`, `mail`, `proxyAddresses` or any RefuseAll); `ASSIGN_LICENSE` also refused on `mail` and `proxyAddresses`. 7g: `preferredLanguage`, `countryCode` and device OS rows fixed (the earlier "none for preferredLanguage" was wrong); canonical-key rule added. New proofs T0-DYN-LIC-GROUPMEMBER and T0-DYN-KEY; lab G14 added to T-0075.
- 2026-10-23 · T-0230 (from the T-0225 review). TM-D25 rule 7 rewritten as 7a to 7h: it covers every dynamic group in a designated closure (nested at any depth, not only designated seeds); `Direct Reports for` rules depend on `user.manager`; create and invite are writes of every property (the new object matches rules by absence), so they are refused while a closure dynamic group exists; licence assignment (user and group) writes `assignedPlans`; synced AD writes, moves and `userAccountControl` are Entra property writes and go through the same `CheckPropertyWrite`; closed mapping table `ruleprops v1` from rule property to Graph write path and AD attribute. New TM-R19; TM-F-T0GUARD extended with the T-0230 proof table. Connector contract §8.9 and T-0098 guard contract updated. Sources: dynamic membership rules, Entra Connect synchronized attributes, Graph user resource, device update.
- 2026-10-23 · T-0227 (from the T-0093 review). §6.4: new C17 (WriteDACL, WriteOwner, GenericAll, GenericWrite, all-property or `gPLink` WriteProperty, ownership, on the domain, Configuration and Schema heads and AdminSDHolder) and C18 (privileged `sIDHistory`, by RID); C8 gains `dSHeuristics`; C13 is matched by RID, SID or pinned GUID, never by name. New DECISION TM-D26: ten rules (callback ACEs 0x09 and 0x0B count as unconditional allows; the owner is `tier0` whatever OWNER RIGHTS says; ACE trustees match on `sIDHistory`; fail closed; live bases) and sixteen named tests added to TM-F-T0GUARD. Build ticket raised for `internal/connector/tier0`.
- 2026-10-23 · T-0111 (from the T-0095 review). §6.4: E2 now counts PIM-for-Groups eligible and scheduled members and owners. New DECISION TM-D25 adds nine rules: the reach closure, including group-type eligible principals; which schedules count; the reads, with a live per-target check; fail mode, where a failed read refuses every Entra write and the members-only option is rejected; the unlicensed tenant, empty only when the lab-pinned response and `subscribedSkus` agree; designated groups, whose transitive members and owners are `tier0` (Entra and AD); dynamic designated groups, guarded by a rule lexer; the hybrid reach in C16 and E5; Conditional Access candidates. §6.6: new required RT-4 row `PrivilegedEligibilitySchedule.Read.AzureADGroup` + `PrivilegedAssignmentSchedule.Read.AzureADGroup`; new optional row `Policy.Read.ConditionalAccess`; the deny list gains `RoleManagementPolicy.ReadWrite.*`; lab tests G11 to G13. TM-F-T0GUARD extended. TM-R16 extended; new TM-R18 (foreign app owners). Sources 73 to 79. Build ticket T-0225 (directory-engineer); G11 to G13 routed to T-0075.
- 2026-10-29 · T-0738 (from ADR-0008, T-0713). New rows TM-TB6-T15 (server CA compromise), T16 (key use without key theft), T17 (endpoint set or pin tampering), T18 (chain and EKU confusion). §9.1 lists both fleet CAs, §9.2.1 gains the fleet server CA key row, TM-D24 rule D pins the server CA, TM-A11 splits into client-CA and server-CA keys, TM-F-FLEET (D) gains the two-tenant same-pin case. Proof: `make fitness-fleet-ca-scope`.
- 2026-10-23 · T-0179 (from the T-0152 review). New tunnel-level rows TM-TB6-T10 to T13: `CallOpen.method` confusion, `call_id` hijack, untrusted `CallClose` text, and CA-bundle content (including first-`Enroll` MITM). New row TM-TB12-T16: agents on the same tunnel, cross-kind methods. New §9.8 DECISION TM-D24: rules A (dispatch), B (call identity), C (status text) and D (CA pin before token; CA bundle built and parsed strictly). TM-F-FLEET gains failing conditions (A) to (D). New subject ticket T-0209, the tunnel multiplexer; D goes to T-0155 and T-0158.
- 2026-10-24 · T-0116. §6.6 adds TM-D5a: `full_access_as_app`, `Exchange.ManageAsApp` and `Sites.FullControl.All` join the deny list (value match, any resource); other non-Graph roles stay EV5 warn; tenant-wide Graph data permissions are a gap routed to T-0303; code in T-0302. Lab cases for G6 (service principal in a role-assignable group), G7 (`key` via alternate-key addressing) and new G15. Residual TM-R20 (Exchange role-group membership is invisible to Graph) is recorded in §6.6; it is in §16.1.
- 2026-10-22 · T-0108. §6.2 adds TM-D23. It confirms connector contract v1.1 D10 (the Tier-0 context, F1 to F6), D11 (the write gate and override), and D16 (statement age 15 minutes, verification age 26 hours). It adds tightenings 7 to 11: `computed_at` is an as-of time; the connector's set ratchets, with `correlated_tier0` and a `tier0_set_shrink` record; override admissions are logged; direct C9 links are read live; `tier0_after_write` raises an alert. An unexpired `ENTRA_PASSWORD_CREDENTIAL` becomes EV3 block. §6.4 states how C16, E5 and designations are enforced. TM-TB6-T4's residual names TM-R14 and TM-R15. §16.1 adds TM-R14 (R-T0CTX-1), TM-R15 (D11), TM-R16 (R-T0SET-1) and TM-R17 (R-T0RACE-1). Contract changes are routed to T-0122. Sources 67 and 68 added.
- 2026-10-22 · T-0080. Owners of the earlier-board proofs and follow-ups re-cut onto live tickets: T-0130 (operation fitness O1–O8), T-0131 (operation kernel), T-0132 (audit chain), T-0133 (fitness-audit, TM-F-AUDIT), T-0134 (blob probe, TM-Q9), T-0135 (log/metric/cache probe, TM-Q10), T-0136 (TM-F-HOST), T-0137 (TM-F-PORTS), T-0138/T-0139 (ENH-07 spec and TM-F-UPDATE), T-0140/T-0141 (release signing design and HSM decision prep), T-0142/T-0143/T-0144 (agent host, `fileserver` spec, TM-F-AGENTCMD), T-0145/T-0146 (password-filter spike and fail-mode decision prep), T-0147 (credential provider), T-0148 (CBT acceptance), T-0149 (SD primitive), T-0150 (export encoders), T-0151 (E2.11 migration spec). Existing fitness jobs are named by path. Remaining `old T-xxxx` marks are citations of sources and history only. No control, threat or decision changed.
- 2026-10-22 · T-0055. Ticket references swept to the live board. Proof owners filed before the re-cut as old T-0053 to old T-0056 are re-filed as T-0066–T-0073 (TM-F-RIGHTS/T0GUARD, HYBRID, NTLM, FLEET, SEAL, EGRESS, AUTHZ, SESSION/SSO/ABUSE); the Entra lab claims G1–G10 are T-0075, lab confirmation T-0076, FEAS corrections T-0077, DM alignment T-0078, security-commitments decision prep T-0079. API fitness rows name the live `fitness-api` tickets (T-0011, T-0017, T-0018). Every other earlier-board ID is marked `old T-xxxx`; T-0080 re-cuts their owners. No control, threat or decision changed.
- 2026-10-21 · T-0051 (from the T-0043 security review). §7.8: the per-IP limiter key is a network prefix. IPv4 is keyed at /32 (configurable /24 to /32) and IPv6 at /64 (configurable /48 to /64, never finer). Before masking: zone stripped, IPv4-mapped unmapped, NAT64 `64:ff9b::/96` keyed by the embedded IPv4. Unparseable sources share one bucket, and the bucket table is bounded with a throttling overflow bucket. Residual stated (a /48 is 65,536 buckets; per-account gates and `edge` remain the control). Proof cases added to TM-F-SESSION. Adapter build ticket T-0054.
- 2026-10-21 · v0.4 (T-0044). §7.6 AN-1 lists the operations `getLiveness` and `getReadiness` (T-0034, platform scope, class `anonymous`) next to the non-API probes. New rules 8 (health responses carry no `detail`, dependency, host, version or error text) and 9 (a request body on a `BodyNone` operation is refused with 413, RFC 9110 §9.3.1). TM-F-ANON names `TestHealthProblemsCarryNoDetail` and `TestBodyNoneRefusesBody` (T-0050). "Which rows are in `policy.yaml` today" adds the AN-1 operations. §7.8: the `anonymous` row names the AN-1 operations; the floor row names only the non-API probes.

- 2026-10-21 · v0.3 (T-0032, RT-7). §7.6: AN-8 local break-glass sign-in, AN-9 SPNEGO sign-in, AN-10 sign-in second factor, with listener, shape and gate per row and rules 1–7 (no session before MFA, enumeration resistance, break-glass throttled never locked, Kerberos only). Which rows `policy.yaml` carries today. New §7.8 and TM-D22: default rate and burst per class (`anonymous`, `auth`, `read`, `write`, `bulk`, `reveal`, `secret`), answering TM-Q2's numbers and closing the old T-0046 OPEN on TB1-T10 and TB2-T7.
- 2026-10-02 · ADR-0005 rework 1 (old T-0047, security-architect concurring): AG-2 states the failure-record residual during a database outage; AG-4 carves out `audit_head` (`UPDATE` plus a genesis-only `INSERT`).
- 2026-10-02 · v0.2 (old T-0007 review round 2). TM-D17 rule 4 (g) corrected: only a correlation that first became eligible **after** the tenant's first `attested` state, while the state was `open` or `stale`, needs a `tenant-owner` re-confirmation. The install-time population (correlations eligible before the first attested state, through `unattested` or `open`) becomes `matched` on that attestation, under TM-R11 and with TM-D19 rule 2 as the AD-side control. Two TM-F-HYBRID cases added (§6.8, §15). The TB7-T9 residual and TM-R11 extended to match. §6.6: RMAU members are protected from every property write (verbatim quotes). §6.9 rule 6: the RMAU Programmability consequence is stated as intended. §4.1 diagram: `radius` is on its own line. §8.1: RadSec (TCP) would be a new L-row through RT-6.
- 2026-10-02 · v0.1 (old T-0007 rework after the solution-architect review). New boundaries TB18 (ManageEngine source ↔ migration importer, scanner, comparator; TM-D21) and TB19 (RADIUS; TM-D20, co-location bounded). `fileserver` agent rows TM-TB12-T10…T15 and TM-D13 extended to it; `fpolicy` and `t0-connector` out of scope with an RT-6 trigger. Authentication-plane residual closed by TM-D19 (activeDIQ-held authority factor anchored in the AD plane; TM-TB8-T8, TM-R12). TM-D17 aligned to DM-10.I7 and D-0009: 90 days, optional monitor, DM vocabulary and permissions, old T-0061. §6.3 R9 Deleted Objects finding (TM-Q27). §6.4 C rows reordered. New proofs TM-F-MIGRATE and TM-F-RADIUS; RT-18; TM-R13; TM-Q25 (Exchange leg) to TM-Q28. §18 regenerated (65 URLs).
- 2026-10-02 · v0 (old T-0007). 17 trust boundaries with STRIDE tables; minimum AD rights R1–R13 and Graph allow and deny lists; the `tier0` set for AD (C1–C16) and Entra (E1–E5), answering DM Q1 and confirming DM-23.I5; the hybrid correlation gate (TM-D17), which confirms DM-20.I4 and tightens it, with (f) attested because Graph has no app-only read; role-granting groups as escalation objects (TM-D18, the DM-36.I2 referral); decisions TM-D1–D18; follow-up tickets old T-0053 to old T-0060. Status `review`.
- 2026-11-07 · T-1730. §6.3 R15 split: (a) report and listing use stays never-requested (TM-D31 rule 6, amended pointer); (b) DECISION TM-D33: kind 6 restore ships, gated on an optional, customer-applied `LC`+`RC` ACE on `CN=Deleted Objects` to the connection identity only, proven from the container DACL, never inferred; R9 note; TM-F-RIGHTS (b) tightened, cases (e)-(g); §16.1 TM-R28. Evidence: T-1633 lab. Contract §8.10.3 kind 6 and §8.10.9 R2 amended in the same change. Round 2 (solution-architect review): TM-F-RIGHTS (b) restated as (b1) deleted-target read and (b2) container-descriptor read, two base-scope functions with allow-listed callers (step 7; step 7 and VerifyConnection), failing fixtures named; owners T-1737 ((b), (f)), T-1735 ((e), (g)).
- 2026-11-12 · T-1751. TM-D33 rule 8 and contract §8.10.3 kind 6 step 4a: a deleted restore target is checked by `objectSid` and each `sIDHistory` against the trustee, owner and RBCD SIDs of C17, C19, C12 and C13 (unresolved SIDs included, replication rights singly, fail closed); CC-WK-41..44.
- 2026-11-04 · T-1125. §6.3 R14 (optional replication-monitoring read for SYS-03) and R15 (Deleted Objects read: never requested), DECISION TM-D31 with fallback behaviour and TM-F-RIGHTS cases; reports-2 §4.1 rule 7b not built in v1. Spec edit ticketed as T-1511 (product-manager); SYS-03 build, RBAC permission and TM-F-RIGHTS cases (a)-(d) as T-1512 (reporting-engineer); lab case T-1510. ID renumbered from TM-D30 (taken by T-0893).
- 2026-10-24 · T-0235 (answers TM-Q29, ad-expert consult). §6.4: new C19 (control of a C1 or C13 group, `krbtgt`, a DC computer object, the Domain Controllers OU and DC-holding containers, and `tier0` GPOs) and DECISION TM-D27: eleven rules (per-class takeover rights, SDProp not trusted and live DACL read, ownership, ignore list, depth 1, live basis, connector self-check, Samba cannot prove SDProp) and 19 named T0-C19-* / T0-RIGHTS-C19 tests added to TM-F-T0GUARD. New TM-R21 (depth 1) and TM-R22 (SYSVOL ACL) accepted; TM-Q30 opened. Windows-lab items stay `[UNVERIFIED]`.
- 2026-10-28 · T-0178: §9.2.1 and TM-D29 (rollback of sealed values): no seal counter in the AAD (it rolls back with the blob); per column new-row-on-change plus terminal rows hold no secret (CHECK and trigger), detective or ADR-bounded for key material, TM-R24 accepted for DM-63/82/85. TM-F-SEAL extended.
- 2026-10-28 · T-0404: §6.4 records what a Windows DC returns for a denied Read (an attribute-less entry, not no-such-object); fail-closed confirmed on the lab; naming gap filed as T-0626.
- 2026-10-28 · T-0623: §6.4 carries the security-architect-signed note accepting the Key Admins / Enterprise Key Admins residual on a pre-2016-level domain with a 2016+ PDC emulator; new TM-R25 in §16.1; narrowing ticket T-0631 (P3).
- 2026-10-28 · T-0631: §6.4 note and TM-R25 narrowed — 526/527 absence below level 7 now fails closed when the PDC emulator is 2016+ or unreadable; residual is a PDC role moved back to a pre-2016 DC.
- 2026-10-28 · T-0633: T-0130 cancelled as superseded; operation-fitness proof cells repointed to the live `make fitness-operation` checks (O1/O2/O4/O9) or the ticket that lands each pending check (O3 T-0391, O5–O7 T-0392, O8 T-0393).
- 2026-10-30 · T-0809: §7.6 rule 2d in-flight gate has a per-source fair share (1 of 4 slots) keyed by the shared §7.8 source prefix (`limiter.SourcePrefix`: NAT64, mapped, operator prefix lengths); claim narrowed to "one source cannot hold more than 1 of 4"; new residual R-AN8-2 (multi-source and shared-address saturation); proof note names the new tests.
- 2026-12-09 · M2d-W1A-DOCS: TM-TB2-T11 to T16 (M2d-F1: e2-8 §9 a to e and the approvals-switch row), new section 5.2a TM-WF-PARTY (eight `authenticated` workflow operations, residual: reassignment to a sock-puppet), TM-TB9-T11 to T16 (M2d-F4) and T17 to T20 (lifecycle), T3 corrected (no inbound ITSM route), T4 closed by T18, TM-TB2-T9 proof `connection_cannot_approve`, TM-F-EGRESS cases `pinned_host_refuses_other` and `redirect_refused`. Text proposed with ADR-0005 amendments of the same date.
