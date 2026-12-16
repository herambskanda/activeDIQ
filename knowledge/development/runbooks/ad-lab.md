---
title: "Runbook: the AD lab (Samba 4 AD DC in Docker)"
date: 2026-10-02
updated: 2026-11-04
status: draft
owner: devops-engineer
ticket: T-0012, T-0183, T-1070
---

# Runbook: the AD lab (Samba 4 AD DC in Docker)

One command gives you a real Active Directory-compatible domain controller with LDAPS and a seeded
organisation of about 5,000 users. It is the base for every directory test and demo. Samba is
**GPL-3.0 and test-only**: the image stays on your machine or CI runner and is never pushed,
bundled or shipped (licence register: `knowledge/business/licensing/open-source-license-register.md`).

Companion references: `.claude/skills/testing-playbook/reference/ad-lab.md` (tiers, Windows and Entra
labs), `knowledge/development/architecture/build-feasibility/ad-technical-feasibility.md` §5.2
(Samba fidelity). Code: `lab/` (README there is the 30-second version).

## 1. Quick start

Needs Docker with Compose v2 (Docker Desktop, OrbStack or Linux Docker), `openssl` and `make` on the
host. Nothing else.

```bash
make lab-up        # first run: build image, provision, seed, snapshot, start (111 s measured, no image cache); later runs: seconds
make lab-test      # unit tests of the seed generator + live checks + a reset round trip
make lab-reset     # back to the exact seeded state (~7 s)
make lab-down      # stop (state kept)      make lab-destroy   # delete everything incl. credentials
make lab-rebuild   # destroy, then provision and seed from scratch
make lab-status    # health + connection details       make lab-shell    # shell in the DC container
```

A check that needs the lab boots it for its own run and takes it down again, pass or fail
(`make fitness-p3`, `make fitness-oracles-lab`; `lab/bin/lab-for-run.sh`): containers and network, and for a lab
that did not exist before also its volumes, image tag and credentials. A lab you brought up with `make lab-up`
stays, also when you ran `make lab-up` while such a check was going; one you had stopped is stopped again with
its state kept.

`make lab-up` ends by printing the connection details. Credentials are random per lab, written to
`lab/.lab.env` (gitignored, mode 0600), and never printed. The DC's CA certificate is exported to
`lab/.lab-ca.pem`.

| Thing | Value |
| --- | --- |
| Domain / NetBIOS | `lab.activediq.test` (RFC 2606 reserved) / `LAB` |
| Base DN, product's OU | `DC=lab,DC=activediq,DC=test`, `OU=Managed,DC=lab,DC=activediq,DC=test` |
| LDAPS | `ldaps://localhost:<LAB_LDAPS_PORT>` — per worktree, in `lab/.lab.env` (cert SANs `dc1.lab.activediq.test`, `lab.activediq.test`, `localhost`, `127.0.0.1`, `::1`) |
| Other ports (loopback only) | `LAB_GC_LDAPS_PORT` GC over TLS, `LAB_LDAP_PORT` LDAP (StartTLS only — simple bind refused), `LAB_KRB_PORT` Kerberos, `LAB_KPASSWD_PORT` kpasswd — a free 5-port block in 20000–39999 chosen by `lab-env` |
| Product service account | `svc-activediq@lab.activediq.test`, password `LAB_SVC_PASSWORD`. Delegated on `OU=Managed` only (never Domain Admins) |
| Seeded users | `<sAMAccountName>@lab.activediq.test`, password `LAB_USER_PASSWORD` (same for all, per lab) |
| Seeding/admin identity | `Administrator`, password `LAB_ADMIN_PASSWORD` — used for provisioning only, not by product code |

**Per-worktree isolation (T-0373):** `lab/bin/lab-env` derives the compose project (`activediq-lab-<hash of the worktree path>`), container name (`LAB_CONTAINER`) and a free port block, and records them in `lab/.lab.env`; every `make lab-*` target passes `-p` with the same project, so worktrees never share a volume, container or port and can `make lab-up` concurrently. To move a port that clashes, edit it in `lab/.lab.env` and `make lab-up` again.

**Lab tests fail, not skip:** `internal/testlab` reads `lab/.lab.env` and `lab/.lab-ca.pem`; with `-tags lab` and no reachable lab the tests FAIL with a `make lab-up` message. An old `.lab.env` is completed in place on the next `make lab-up`. Before this ticket, `lab-up` in two worktrees raced on the single `activediq-lab` volume (`Unable to open tdb sam.ldb`).

(also `LAB_GC_LDAPS_PORT`, `LAB_LDAP_PORT`, `LAB_KRB_PORT`, `LAB_KPASSWD_PORT`).

**Always connect over LDAPS with `lab/.lab-ca.pem` trusted. Never skip certificate verification,
not even in tests** — the habit leaks into product code.

```bash
LDAPTLS_CACERT=lab/.lab-ca.pem ldapsearch -H ldaps://localhost:636 -x \
  -D svc-activediq@lab.activediq.test -w "$LAB_SVC_PASSWORD" \
  -b OU=Managed,DC=lab,DC=activediq,DC=test -s one dn      # after: . lab/.lab.env
```

**Rule 5 end-to-end (T-0421):** `go test -tags lab ./internal/compose/server -run TestLabRule5` needs the lab up and Docker for Postgres. It makes its own OUs and users with the lab admin (cleaned up after) and drives the real rbac authorizer, root resolver and `client.ConnectorReads` over a real `read.Handler` on the lab DC; it records which DC (DSA GUID) served each pinned and unpinned read. Samba has one DC, so the unpinned-vs-pinned consistency residual (two replicas of one NC) is a Windows-lab case. `TestLabRule5ResetOfBackingObjectIsRefusedThroughTheRunner` is expected-to-fail while T-0465 and T-0466 are open and fails when it starts passing.

## 2. What is seeded (tier `standard`, seed `20261002`)

Everything is synthetic: names come from fixed lists, mail is `@example.com`, and the company is
invented. Same seed + same reference day gives byte-identical LDIF
(`lab/tests/test_generate.py`). The generator is `lab/seed/generate.py`; `manifest.json`, written
beside the LDIF and kept in the lab at `/var/lib/samba/lab-manifest.json`, lists the expected
counts that `make lab-test-live` asserts against the live directory.

| Content | Detail |
| --- | --- |
| OUs | `OU=Managed` → 14 departments (Engineering … Research), each with `Users` (and `Users/Contractors`), `Computers`, `Groups`; plus `Servers`, `OrgGroups`, `EdgeCases`, 12 empty OUs, `Ops, Field` (comma) and `Sales #Q4+Plan` (`#`, `+`). `OU=ServiceAccounts` sits outside `Managed` |
| Users | 5,000 generated + 17 edge-case users + the service account |
| User states | 3 % disabled, 8 % stale (no logon 180–900 days), 2 % account expired, 1 % expiring within 30 days, 2 % password never expires, 0.5 % must change, 2 % password expired (> 90 days), 2 % password expiring (80–89 days), 2 % never logged on, **25 locked out** (real failed binds past the threshold), the rest normal. Each department's first user is its manager |
| Computers | 1,500 workstations (≈ 3 % disabled, ≈ 10 % stale) + 40 servers |
| Contacts | one mail contact, `CN=Supplier\, Nadia` in `OU=EdgeCases` (`nadia.supplier@example.com`, company `Example Supplies`); `lab/e2e/object-pages.sh` opens it, `GG-Servers` and `SRV-APP-001` in the console |
| Groups | ≈ 150: per department `GG-<Dept>-All`, `-Managers`, project groups, a domain-local share group (global→domain-local nesting) and a distribution group; `GG-All-Staff` and `GG-Leadership` (nested); a 6-deep nesting chain; **circular** `GG-Cycle-A→B→C→A`; `GG-Empty`; **`GG-Big` with 3,000 members** (ranged retrieval); groups with specials and Unicode in the CN |
| Schema (CC-SCH-02 custom case) | custom `attributeSchema` **`activediqLabConfidential`** with `searchFlags` = 512 (0x200) only, added offline by `lab/seed/schema-seed.sh` with `ldbadd --option="dsdb:schema update allowed=true"` because Samba refuses LDAP schema adds. Idempotent; the override is confined to that script (`lab/tests/test_schema_seed.sh` fails if it appears elsewhere). `TestLabSchemaDrivenSecretAttrs` asserts it is secret |
| Edge-case users (`OU=EdgeCases`) | comma, leading `#`, `+`, double quotes, backslash, `<>;=`, `()*`, accents NFC and NFD, CJK, non-BMP (emoji, math letters), 64-character CN, 20-character sAMAccountName, dot/hyphen, leading and trailing space in the CN |
| Group-dataset oracle (T-1070, `OU=GroupOracle`) | `GG-Oracle-Top` → `Mid` → `Low` → back to `Top` (three levels and a cycle; two disabled users, a computer, a user reachable by two branches); `GG-Oracle-1501` and `GG-Oracle-6000` (users then computers, `manifest.oracle.n1501/n6000`); `GG-Oracle-Primary` (two users whose `primaryGroupID` points at it) and `GG-Oracle-PrimaryOnly` (one such user, **no `member` value at all**). The primary-group switch is a protocol step in `lab/seed/post-start.sh` (it needs the user to be a member first; the directory then removes the explicit `member` value and refuses to add it back). Foreign security principals cannot be created on Samba: Windows lab only. |
| Password policy | complexity on, max age **90 days**, lockout after **5** bad passwords (until an admin unlocks) |

The lockout, PSO and expiry cases the report engine must match, with expected results and which run on Samba, are the LAB-LK, LAB-PS, LAB-PW and LAB-AX rows of [`domain/account-state-lab-rows.md`](../domain/account-state-lab-rows.md) (T-1016). They are specified, not yet seeded or run.

**Reports ground truth (T-1480, spec reports-2a AC-23):** `go test -tags lab ./internal/compose/server -run TestLabReportsMatchLDAPGroundTruth` syncs the lab through the real `sync.full` job, runs every USR-01/02/03/05 preset through the reports router, and compares each run's object GUIDs with a direct LDAP query of the lab (filters over `lastLogonTimestamp`, `accountExpires`, `userAccountControl`, `servicePrincipalName`, `whenCreated`; lockout from the DC's own `msDS-User-Account-Control-Computed`). It adds SPNs to three seeded users for the run (the seed has none) and removes them after. A mismatch prints GUIDs only. Samba logon behaviour it pins: the first successful bind writes `lastLogonTimestamp` at once and leaves `lastLogon` 0; a second bind seconds later changes neither. Presets blocked by a filed product bug (`knownBugs` in the test) are expected to differ and fail the run the moment they start matching.

Ages ("stale", "expiring") are relative to the day the lab was **built** (`manifest.json` → `now`).
A snapshot ages like a real directory: after about a month the "expiring" users have expired. Run
`make lab-rebuild` to refresh, or write your own timestamps in tests. Set `LAB_SEED_NOW=<unix>` for a
pinned, reproducible build.

`LAB_TIER=small make lab-up` builds the 300-user tier for faster CI loops (`lab-destroy` first when switching tier; the tier is part of the seed version). The `scale`
tier (50k users) and a second DC (`2dc`) are not built yet — see §8.

## 3. How it works

- **Image** (`lab/samba/Dockerfile`): Debian 13 pinned by digest; Debian's `samba` 4.22.x plus
  `ldb-tools`, `ldap-utils`, `faketime`. Runs on linux/arm64 (Apple silicon) and linux/amd64.
- **State** lives in two named Docker volumes, not a macOS bind mount, because Samba needs
  xattr/ACL support on sysvol: `<project>_lab-state` (the live `/var/lib/samba`) and
  `<project>_lab-snapshots` (`state.tar`).
- **Init** (`entrypoint.sh init`, only when the volume is empty or the seed version changed):
  provision → generate our own CA and server cert with SANs → load the seed **offline** into the
  stopped `sam.ldb` with `ldbadd`/`ldbmodify` (about a minute for 5,000 users; far faster than
  per-user `samba-tool`) → start Samba → delegate `OU=Managed` and lock out the listed accounts through the
  protocol → stop → tar the state as the snapshot.
- **Reset** (`make lab-reset`): stop the DC, wipe the state, untar the snapshot, start. The
  directory is bit-for-bit what it was at the end of init (same GUIDs, SIDs, USNs, timestamps).
  A fresh `lab-rebuild` yields identical *content* but new GUIDs/SIDs/timestamps — never hard-code
  those in tests.
- **Seed version** = hash of the generator, post-start script, entrypoint and Dockerfile + tier + the
  credentials file's id. Changing any of them makes the next `make lab-up` rebuild the state;
  a stale snapshot is never reused.
- **Why faketime:** Samba accepts `pwdLastSet` only as 0 or -1 over LDAP/ldb, so password ages are
  produced by adding each user while the clock reads the password-set day (`loadplan.txt`, one
  `ldbadd` per age bucket). `lastLogon`, `lastLogonTimestamp`, `accountExpires` are written
  directly. As a side effect `whenCreated` of a seeded user or computer is its password-set day; the service account and edge-case users carry the real build time.
- **Lab audit log:** Samba's JSON auth/dsdb audit lines go to the container log
  (`make lab-logs`). It is not a Windows event log (§6).

## 4. Using the lab in tests

- **Group datasets vs the directory (T-1070):** `make lab-test-groups` (standard-tier lab; tag `lab`).
  `internal/compose/server/lab_groups_test.go` reads every principal and every ranged `member` list over
  LDAPS with the production connector, loads them into PostgreSQL 16 and 18 through `Populate`, then compares
  `inventory.group_members`, `inventory.groups` and `inventory.users` with (1) `tokenGroups` of every account
  (security groups; distribution groups are never in a token, so they use (2)), (2) an independent walk over
  the LDAP `member` values plus `primaryGroupID`, (3) `ldapsearch` run inside the DC container with explicit
  `member;range=` pages. The Windows twin is `TestLabGroupDatasetsMatchLDAPAndTokenGroupsWindows` (tags
  `lab,windowslab`; seeded on dc1 by `lab/windows/bin/group-oracle-seed`, windows-lab.md §28; run 2026-11-25 passes). Measured times are logged
  as `TIMING` lines. Samba reference run: populate of 6,761 objects incl. closure 1m46s (pg16) / 2m16s (pg18);
  `inventory.groups` 2.5-3.2 s; `inventory.group_members` (40,219 rows) 3.0-3.4 s; reference ranged
  ldapsearch 0.3-0.7 s; tokenGroups of 6,562 accounts 24 s.

- Integration tests connect with the lab CA and the **service account**, not Administrator, so
  permission errors appear as they will at customers.
- A test that writes creates its own OU under `OU=Managed` (`OU=t-<test>-<rand>`) and deletes it;
  run `make lab-reset` between suites. Never rely on GUIDs, SIDs, USNs or `whenCreated`.
- Tests may not edit the seed to make a test pass: change `generate.py` (this changes the seed
  version) and add a unit test.
- Tests needing Windows are tagged (`windowslab`) so CI on Samba skips them loudly (§6).
- ScopedSearch RPC over a real session (T-0695): `go test -tags lab ./internal/connector/read -run TestLabScopedSearch`
  (`internal/connector/read/search_lab_test.go`). It seeds `OU=t0695*` trees (nested OUs, hostile RDNs, 1600 users plus a
  1600-member group, a deleted root), compares the bufconn RPC with an admin LDAP query and deletes its OUs.
  The 1600-user test takes ~5 min on a loaded host (`-short` skips it). Samba does not range `member`; the
  first-range `complete=false` it asserts is the handler's 1500 cap. DC-side ranging needs the Windows lab.

- ChangeFeed RPC over a real session (T-1194): `go test -tags lab ./internal/connector/read -run TestLabFeed -v -timeout 10m`
  (`internal/connector/read/feed_lab_test.go`). Covers prime, resume, the cookie pre-checks (CC-FEED-01/03/07-12), the
  refusals and the tombstone mandatory set (CC-FEED-17/18), issuer-down is UNREACHABLE never STALE (CC-FEED-13, through a
  TCP relay) and the stuck-DC bound (a relay that rewrites DirSync results to MoreData). Windows-only (not provable on
  Samba): the `0000203D` diagnostic text of a rejected cookie (the result code is 2 or 12), MoreResults and mid-cycle cookies, non-admin tombstone reads,
  Recycle Bin DELETED vs RECYCLED.

## 5. Entra lab (Microsoft 365 Developer sandbox) — T-0183

**Dev-only.** This is the Entra ID P1+P2 sandbox from the Microsoft 365 Developer Program (D-0001): 25
users, one Global Admin. It is **never** a customer's tenant and the scripts refuse a tenant whose
initial domain is not `*.onmicrosoft.com`; the interactive run also makes you type the domain back.
The CEO never pastes a password: sign-in is a device code, in the CEO's own browser.

| Step | Command | Who |
| --- | --- | --- |
| Bootstrap (once per sandbox, and again after it is recreated) | `make entra-lab-bootstrap` — open the URL it prints, enter the code, sign in as the sandbox Global Admin, approve the Microsoft Graph Command Line Tools consent | CEO |
| Verify the handover | `make entra-lab-verify` | anyone with `lab/.entra-lab.*` |
| Rotate the certificate | `lab/bin/entra-lab-bootstrap --rotate` (device-code sign-in again) | CEO |
| Unit proof, no tenant needed | `make lab-test-unit` (`lab/tests/test_entra_lab.py`, runs the real scripts against `lab/tests/mock_graph.py`; part of `make ci`) | CI |

**What bootstrap does** (plain HTTPS to Graph with `curl`, `openssl`, `jq`; no SDK, no `az`):

1. Creates the app registration `activeDIQ-lab` (single tenant) with a **certificate credential, no client
   secret and no owners**, and its service principal. No Entra directory role is assigned to it.
2. Grants admin consent to **exactly** the application permissions in `lab/entra/permissions.txt` (the
   threat-model §6.6 allow list). Missing ones are added, unexpected ones removed. `User.ReadWrite.All` is
   left out on purpose so test G2 is meaningful; T-0075 adds a line to that file if a test needs it.
3. Seeds, idempotently, by name: `lab-user-01..05`, `lab-disabled` (disabled), `lab-admin-active`
   (Helpdesk Administrator, active), `lab-admin-eligible` (PIM-eligible only), group `lab-sg-members`
   (3 members), role-assignable group `lab-rag-privileged` (1 member). Seed-user passwords are random,
   used once at creation and thrown away; tests reset them through Graph.
4. Writes `lab/.entra-lab.env` (`ENTRA_TENANT_ID`, `ENTRA_APP_ID`, `ENTRA_CERT_PATH`, `ENTRA_LAB_DOMAIN`,
   `ENTRA_BOOTSTRAPPED_AT`) and `lab/.entra-lab.pem` (private key + certificate), both mode 0600 and
   gitignored. Nothing secret is printed: bearer tokens go to `curl` through a 0600 temp file, not argv.

**What verify checks:** it signs a client assertion with the certificate, obtains an app-only token and
compares the token's `roles` claim to `permissions.txt` (reports MISSING and EXTRA by name); the app's
service principal has no directory role and the application has no client secret; both files are 0600.

**The 90-day risk.** The developer sandbox can expire or be recreated about every 90 days. When it is,
the old tenant id and certificate are dead (`entra-lab-verify` fails with "token refused"). Run
`make entra-lab-bootstrap` again against the new tenant: it finds no app, creates a new one, issues a new
certificate, reseeds the same objects and overwrites `lab/.entra-lab.env`. The certificate itself lasts
365 days; a re-run within 30 days of expiry replaces it. Tell the board when a recreation is due; tests
that need the tenant (T-0075) start from `make entra-lab-verify`.

**Not verified yet.** The bootstrap has run against the offline mock only. The first real run is a
CEO action and is the proof for: that the "Microsoft Graph Command Line Tools" public client
(`14d82eec-204b-4c2f-b7e8-296a70dab67e`, overridable with `ENTRA_LAB_BOOTSTRAP_CLIENT_ID`) accepts these
scopes in the sandbox, and the exact Graph behaviour of the PIM eligibility request `[UNVERIFIED]`.

**G9 is out of scope here.** Test G9 (does an Entra-side reset with password writeback reach an AD
account in a protected group) needs a Windows lab AD with Entra Connect synchronising to this tenant. That
lab does not exist, so G9 stays `[UNVERIFIED]` until it does (§6).

## 6. What the lab cannot test — and what needs a Windows lab

Samba's fidelity table is in feasibility §5.2. Below, **Measured** means we observed it in this lab
(`make lab-test-live` pins it); the rest comes from the cited docs and is `[UNVERIFIED]` until
proven in a Windows lab.

| Not covered by the Samba lab | Why it matters | Needs a Windows lab for |
| --- | --- | --- |
| **Windows Security/System event logs** and audit policy (4720, 4738, 4740, 4625, 5136, 4662…) — Samba writes JSON audit logs instead ([ports/audit](https://wiki.samba.org/index.php/Samba_AD_DC_Port_Usage)) | Event collectors and ADAudit-class reports | event pipeline and audit tickets; T-0026 (ingest benchmark) can use recorded EVTX fixtures instead |
| **ADWS (port 9389) and the `ActiveDirectory` PowerShell module** — absent from Samba's port list ([source](https://wiki.samba.org/index.php/Samba_AD_DC_Port_Usage)) | The sidecar tier (ADR-0001) and anything calling AD cmdlets | the PowerShell/sidecar tickets |
| **Password filter in LSASS, credential provider in LogonUI**, LSA protection, Authenticode/LSA signing | Native tier | T-0024, T-0025, T-0027 |
| **GPO client-side processing**, `gpresult`-style reporting; SYSVOL is not replicated between Samba DCs `[UNVERIFIED]` | GPO reporting | GPO tickets |
| **WS2025 hardening defaults** (confidential-attribute encryption, SAMR blocking, RC4 TGT refusal, LDAP signing/CBT "Always" enforcement as Windows implements it) | Connector hardening interop | T-0023 (LDAP GSSAPI bind with channel binding): Samba ≥ 4.21 supports channel bindings, so develop against Samba, then prove on WS2025 |
| **Windows diagnostic strings and error codes**, exact referral/`busy` behaviour under load | User-facing error mapping | per-feature, in the platform matrix |
| **Name comparison rules** — AD ignores case, width, kana and accents (MS-ADTS sort keys); Samba may not. A uniqueness test can **false-pass** on Samba (José vs Jose) — see `knowledge/memory/lessons.md` | Uniqueness checks in the safe primitives and create/rename flows | any uniqueness or rename test |
| **Unranged multi-valued reads (Measured):** a plain read of `member` on `GG-Big` returns all 3,000 values on Samba; Windows ranges a large attribute by itself (MaxValRange, default value `[UNVERIFIED]`). Explicit `member;range=0-1499` / `1500-*` paging works on Samba | A connector that forgets to page **passes on Samba and fails on Windows**. Test paging with explicit ranges, and review that code never reads multi-valued attributes unranged | the group-membership connector ticket |
| Recycle Bin undelete parity, multi-domain forests and trusts, functional levels above 2008 R2 (opt-in), Windows LAPS, AD FS, AD CS | Lifecycle, cross-forest and CA features | respective tickets |
| **DirSync (Measured, T-1193):** (1) the plain connector identity (`svc-activediq`) sees every live change but **no tombstone** unless it can read `CN=Deleted Objects` (List Contents, Read Property, Read Control: `(A;;LCRPRC;;;<svc>)`, granted by `lab/seed/post-start.sh`, T-2056); with that single ACE the delete and the removed member arrive through `IncrementalCycle` with no resync, and Replicating Directory Changes was not needed on Samba (CC-FEED-20; the Windows right is `[UNVERIFIED]`, T-2185); (2) Samba includes deleted objects even without the show-deleted control, so a Samba pass does not prove the control is attached (CC-FEED-23 does, on the wire); (3) one cycle is one response (`MoreData` never set); (4) a removed member arrives as `member;range=0-0`, an added one as `member;range=1-1`, and with the extended-DN control (T-2056) each member value carries `<GUID=…>` so the edge is patched without a resync; (5) `parentGUID` is returned on create, rename and move when `name` is requested, not on a plain modify; (6) a cleared attribute and a tombstone's stripped attributes arrive as the attribute with no values. Windows forms of (1), (3), (4) remain `[UNVERIFIED]` | DirSync / ChangeFeed | CC-FEED-04, 19 to 22 on Windows |
| Domain Controller **replication** — the lab has one DC, so `uSNChanged`/DirSync tests see one USN space and no per-DC attributes | Sync correctness across DCs | the `2dc` tier (§8), then Windows |
| **Scale** — 5k users is not 50k+ | Performance budgets | `scale` tier (§8) |

The Windows lab is built from local evaluation VMs on KVM (D-0003, free): see `windows-lab.md` (T-0254). The Entra test tenant needs an account, so it was a **CEO matter**. Until they exist, Windows-only tests are written, tagged, and recorded as
**unverified** in the ticket — never claimed as passing.

## 7. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `Docker daemon is not running` | Start Docker Desktop / OrbStack (`orbctl start`) |
| `port is already allocated` on 636/88/389 | Another service owns it: edit the port in `lab/.lab.env` (§1) |
| `make lab-up` seems to re-seed every time | `lab/.lab.env` or the lab files changed (new seed version) — expected once |
| LDAPS handshake fails with certificate errors | Use `lab/.lab-ca.pem` and connect as `localhost`, `127.0.0.1` or `dc1.lab.activediq.test` (add `127.0.0.1 dc1.lab.activediq.test` to `/etc/hosts` for the last) |
| `Strong(er) authentication required` on port 389 | Intended: simple bind over plain LDAP is refused like on a hardened DC. Use LDAPS or StartTLS |
| Container unhealthy | `make lab-logs`; if the state is damaged `make lab-reset`; as a last resort `make lab-rebuild` |
| `lab-up` stalls at `loading seed offline into sam.ldb`, or `lab-destroy` cannot remove the network (T-1858) | A one-off `…-dc-run-…` container from an interrupted `make lab-up` is still holding the project network. `lab-up` and `lab-destroy` now remove such containers (compose label `oneoff=True`) automatically; re-run `make lab-destroy && make lab-up LAB_TIER=small`. Measured on a quiet 12-core host: `LAB_TIER=small` reaches healthy in ~62 s. With host load >10 (several worktree labs running) the seed load is CPU-bound and is much slower — stop idle labs (`make lab-down` in other worktrees) first |
| Kerberos from the host | Samba's DNS is not exposed. Add the DC name to `/etc/hosts` and point `krb5.conf` `kdc = 127.0.0.1` (port `LAB_KRB_PORT`) |

CI: the same commands work on a Linux runner with Docker; wiring `make lab-test` into the pipeline
belongs to the CI ticket (T-0015).

## 7a. Large tier: 500k synthetic candidates for per-DC read calibration (T-2195)

The `standard` tier (5,000 users) cannot reach the 250k per-DC read cap. For USR-04 / PWD-03 calibration (T-1500)
the candidates are loaded **DB-side**: the run's stage 1 reads `public.directory_objects`, so 500k synthetic `user`
rows go straight into Postgres. Lab/CI only; never a migration, never shipped.

```bash
# the tenant, the connection (ad_forest) and the naming-context GUID must exist; DSN = table-owner login of the LAB database
export ACTIVEDIQ_LAB_DSN='postgres://<owner>@localhost:5432/<db>'     # never commit it
lab/seed/load-synthetic.sh <tenant-uuid> <connection-uuid> <nc-uuid> 500000 a
# -> synthetic users inserted: 500000 (requested 500000, seed a) in <n>s
```

* Guards: the seed must match `^[a-z0-9]{1,16}$`; the DSN host must be exactly `localhost`, `127.0.0.1`, `::1`, `lab`, `postgres` or `db` (else `LAB_SYNTH_ALLOW_HOST=1`); all values reach psql as quoted variables. Proof: `sh lab/seed/load-synthetic_test.sh`.

* Rows: `sam synth<seed>-<i>`, `@lab.activediq.test`, `OU=Synthetic,<nc dn>`, 4% disabled, `observed_dsa='lab-synthetic'`
  (use that to find or sweep them; the runtime role cannot delete, the owner can). GUIDs derive from (seed, i), so a
  rerun inserts nothing; a different seed adds a disjoint set. The lab DC does **not** hold these objects.
* **Measured** (`ACTIVEDIQ_LAB_SYNTH_ROWS=500000 go test ./internal/directory/inventory -run TestLabSyntheticLoaderTiming -v`,
  Docker Postgres, all migrations applied, 2026-11-15): 500,000 rows in **28.7 s (PG 18)** and **70.4 s (PG 16,
  cold image/volume)**. Expect tens of seconds, not minutes.
* Proof it works: `go test ./internal/directory/inventory -run TestLabSyntheticLoader` (idempotent, disjoint seeds,
  refuses bad n/seed); removing `ON CONFLICT` from the SQL makes it fail.
* **Not done here:** the bufconn connector with a measured per-read latency from the lab DC. It needs the `ReadPerDC`
  handler (T-1143, unmerged), so it is a follow-up ticket; T-1500 times stage 1/3/4 with this load plus that reader.

## 8. Known limits and follow-ups

- Samba is the Debian 13 package (4.22.x). The feasibility doc names 4.25 as latest stable; newer
  Samba (e.g. 4.24's AES-only enctype default) needs a build from source or a newer base — a
  follow-up if a test needs it.
- Tiers `scale` (50k users, 5,000 groups, 500 OUs) and `2dc` (second DC) from the testing playbook
  are follow-up tickets; the generator already takes a tier table and per-tier counts.
- Snapshots live in a Docker volume. CI caching of snapshots by seed version (playbook §4) is part
  of the CI integration ticket.
- Lab ages drift with real time (§2); `make lab-rebuild` refreshes.

## 9. Account-state rows (T-1135)

`make lab-test-account-state` (Samba lab up, ~6 min) creates deterministic fixtures in `OU=LabAccountState`,
runs the LAB-LK / LAB-PS / LAB-PW / LAB-AX rows against the DC as oracle (`lab/tests/account_state_live.py`,
`account-state.sh`), exports a snapshot to `lab/.account-state/`, runs the engine comparison
(`internal/directory/inventory/account_state_lab_test.go`, tag `lab`) and then `make lab-reset`. A missing
snapshot is a failure, not a skip. Results and the row-to-test map: `knowledge/development/domain/account-state-lab-rows.md` §8.
Windows W rows: `lab/windows/bin/account-state-windows` (see windows-lab.md).

## O8 pipeline suite (T-0788)

ADR-0005 fitness row O8 is pinned by `internal/platform/operation/o8_manifest_test.go`, which maps each
clause to named tests and fails if a named test disappears. Postgres tests run in
`go test ./internal/platform/operation/...` (both PG versions); the Samba arm is
`go test -tags lab ./internal/compose/server -run TestLabO8` (needs `make lab-up`; it moves a user out of
the delegated OU with `labadmin.Admin.Move`). The group_members, administrative_unit and
include_correlated root kinds are not evaluated by the product (bug T-0824): their assertions are written
but skipped with that ticket id (`TestO8RemovedFromScopeNonAncestryRoots`, `TestO8UnknownRootIsRefused`;
delete the `t.Skip` lines when it is fixed) and the manifest lists those clauses as Gaps, not coverage; the
Entra arm then also needs a Graph fake. Open gaps: T-0830
(undo of a failed item), T-0831 (Provenance implementation).

`make fitness-operation` (T-0393) runs every manifest test on each invocation (Docker needed) and fails if one is
missing, failed or skipped; add `-o8-lab` (`go run ./tools/fitness/operation -o8-lab`, lab up) to run the Samba
arm too. See ci-and-build.md, `fitness-operation`.

## 11. FullCycle on the lab (T-1243)

`make lab-test-fullcycle` (Samba, standard tier, ~5 min per PostgreSQL version) runs the real `sync.full` job through the
real connector (in-process, real gRPC hop, LDAPS) and compares the inventory with ground truth read by a **separate**
LDAPS session: `internal/compose/server/fullcycle_lab_test.go`. Pinned: the object set (GUID for GUID, 7,045 listed + 14 delivered
with an unlisted parent); each object's parent, nearest-first ancestry and `ancestry_complete`; the `inventory_ancestors`
edge count; the stored DN of every object (7 special-character and 7 non-ASCII DNs); `enabled`, account expiry and lockout of
every user and computer; the member edges of every group from the ranged read (GG-Big 3,000, GG-Oracle-1501/6000, nested and
`GG-Cycle-*`); primary-group edges (group → user) from `primaryGroupID`.

| Case | Samba | Windows (`windowslab` tag, `TestLabFullCycleGroundTruthWindows`) |
| --- | --- | --- |
| objects, ancestry, DN, account state, member and primary-group counts | asserted | same oracle; needs `make windows-lab-up`, `gssapi-lab keytab`, `OU=GroupOracle` seeded (>1,500-member group) |
| ranged member retrieval | Samba returns all values of an unranged read, so the connector's own paging is proven by the 6,000-member group via explicit ranges | Windows ranges by itself (MaxValRange); the same group proves the connector follows the range |
| foreign security principals as members | their S-1-5-x objects are not delivered; the edge is kept, target undelivered | FSP rows delivered (T-1070 seed adds one to GG-Oracle-Top) |
| deleted objects (Recycle Bin) | not in the full read by design | not in the full read; DirSync tombstones are T-1193's |
| bind | simple bind over verified LDAPS | GSSAPI + channel binding from the keytab |

The Windows arm is written and vet-clean but **not run here**: no Windows lab is up in this environment, so it is PENDING
until `make windows-lab-up` is available; it fails (never skips) when the lab, keytab or seed is missing.

## 12. Connector reconnect on the lab (M2a-F1 S6)

`make lab-test-redial` (Samba lab up; run under the docker lock; about 6 min) **stops, starts and network-cuts the lab DC** and
rotates the password of its own lab account `svc-t0703-conn`. It runs, with `ADIQ_LAB_DESTRUCTIVE=1`, every `TestLab*` test
whose name has `DCRestart`, `NetworkCut`, `BadKeytab` or `KeytabFixed`, in `internal/compose/server` (the lab server's
in-process connector) and `internal/compose/connector` (`redial_lab_test.go`: the production `connector.Run` assembly, with only
the enrolment load and the dial-out substituted, called through a real tunnel mux).

| Test | Pins |
| --- | --- |
| `TestLabProdConnectorDCRestart` | DC stop/start: calls fail while it is down, then succeed on a new session with no process restart |
| `TestLabProdConnectorNetworkCutIdle` | `docker network disconnect` with no call: the session is replaced after the cut (idle bound about 25 s); after `connect` the next calls succeed |
| `TestLabProdConnectorNetworkCutInFlight` | a call at the cut returns an error within the 30 s request timeout; after `connect` the next calls succeed |
| `TestLabProdConnectorBadKeytabRefusesAtStart` | a refused keytab: `ErrCredentialRefused`, `refused.mark` 0600 without credential material; a second start makes zero opens; a fixed keytab starts normally (not destructive, runs under plain `-tags lab` too) |
| `TestLabProdConnectorKeytabFixedInPlaceAfterLatch` | the DC refuses the keytab while running: calls fail at once with no further binds; the file replaced in place clears the latch within seconds, no restart |

Samba does not prove Windows KDC error text or account-lockout counting; both are the dc1 run and are not claimed here. The
network cut needs the DC on one docker network (it is, in the compose file); the test puts it back with its IP and aliases.

### Operating a connector that refuses a credential (for the install guide)

- The connector exits with **status 78** (`EX_CONFIG`) when the DC refused its keytab at start, or when an earlier start did and the
  keytab and `connector.json` are unchanged. Set the supervisor not to restart on 78, so a refused credential is not retried into an
  account lockout: systemd `RestartPreventExitStatus=78`; a Windows service recovery action that does not restart on this code
  (the installer sets it). Any other exit may be restarted.
- A refusal that starts while the connector is running does not exit: it keeps serving errors and binds no more until the keytab or
  `connector.json` changes (checked about once a second), then re-dials by itself.
- The mark is `DataDir/refused.mark`. Replacing the keytab or the configuration clears it by itself at the next start. When the
  keytab is fine and the **account** was fixed (for example the CLIENT_REVOKED state), the files do not change: stop the connector,
  **delete `DataDir/refused.mark`**, start it.
