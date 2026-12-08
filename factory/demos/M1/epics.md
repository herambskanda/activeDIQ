---
title: M1 epics, done or moved (record)
date: 2026-12-07
updated: 2026-12-08
status: draft
owner: factory-director
---

# M1 epics: every one is done, moved or dropped, with the reason

**Status: accepted 2026-12-08 (by delegation, see `decisions-log.md`). 3b moved to M2 (the user, 2026-12-08 12:3x), superseding the 09:51 hold.**

Source of the epic list: `knowledge/business/scoping/roadmap-skeleton.md` (M1, E1.1 to E1.10). Evidence is from the
files named; "no ticket found" means a search by title and a read of the epic's text, not a proof of absence.
The CEO's answers C1 to C5 and Q-A/Q-B of 2026-12-07 are in `knowledge/memory/decisions-log.md`.

| Epic | Verdict | What is on `main` | Reason for anything not done |
|---|---|---|---|
| E1.1 ADRs | **Done** | ADR-0001 `accepted` (`fitness-stack`); ADR-0002 `ratified` (`fitness-tenancy`, `fitness-profiles`); ADR-0003, 0004, 0005, 0008 to 0017 `ratified` or `accepted` | The platform-agent module contract (ADR-0006, ADR-0007) is `proposed` by design: the roadmap ratifies it before M3 |
| E1.2 Lab | **Done in part; the rest moved** | Samba 4 compose for CI (`lab/`); a Windows Server 2025 lab, dc1 on Proxmox VM 119, run under `with-dc1-lock` (D-0003, 2026-10-28) | Azure Terraform/Packer lab: dropped, the CEO chose no paid Azure (Q5, 2026-10-23). Entra/M365 test tenant: deferred past M1 (A-0026), re-filed at acceptance. **Golden-fixture recorder: no ticket found, moved to M2** (no M1 criterion needs it). **Windows CI runner: GitHub-hosted `windows-2022` jobs exist (`release.yml`, `chartimg.yml`), but there is no runner for the Windows lab tests; those run by hand on dc1. Moved to M2** |
| E1.3 ME lab installs | **Moved** | An ADMP 8043 lab trial was installed earlier [UNVERIFIED: no record on `main`] | **ADAudit Plus and ADSelfService Plus installs: not done; they come with their migration-kit milestones (ADAP in M3, ADSSP in M4, `roadmap-skeleton.md` migration-kit row).** **Importer study of the ADMP export and database formats: moved to M2 with E2.11 (spec `knowledge/product/specs/e2-11-migration-importer.md`).** Counsel review (`[CEO-PENDING Q5]`) goes with it. The ADMP trial has very likely expired `[UNVERIFIED]` |
| E1.4 v1-gating spikes | **Done in part; fallbacks recorded** | 3a LDAP signing + CBT: met (T-0148, T-0566). 3d LAPS: fallback 2026-11-02 | 3b Graph + EXO certificate smoke test: **moved to M2** (the user, 2026-12-08 12:3x; supersedes the 09:51 move back into M1; needs the Entra test tenant, A-0026). 3c and 3d stay deferred. 3c effective-permissions golden test: deferred to the milestone that ships ENH-08. The 2026-11-02 "every other gate is green" entry is corrected. All in `decisions-log.md` 2026-12-07. A-0026 (Entra test tenant) re-filed as a note 2026-12-08: needed for 3b, now in M2. |
| E1.5 Later long-pole spikes | **Moved out of M1** (2026-12-07) | Credential provider spike only in `garage/credprov-spike/` (T-0147 blocked) | Password filter in audit mode, event ingest at 5k eps, GPO parsing: no ticket found, never started. **Microsoft LSA plug-in signing: research only** (C4): feasible, about USD 350-1,000/yr plus liability insurance, lead time unpublished; no enrolment, no spend (`workflow/plans/research-lsa-signing.md`, outside this repository) |
| E1.6 Foundation skeletons | **Done** | `internal/platform` (tenancy, authz, audit, operation, jobs, keys, apihost and others), `internal/directory`, `internal/connector`, `internal/modules`, `internal/compose`, OpenAPI contract and codegen (ADR-0004) | Two hardening slices land beside this demo: M1-F1 (key scanner, `tools/fitness/keycustody`) and M1-F3 (lab connector reconnect). Known limit, the production reconnect after a DC outage, is C1: first M2 item |
| E1.7 Design direction | **Done, CEO accepted the look (Q-A, 2026-12-07)** | Brand Harbor Teal (D-0032), tokens `web/src/ds/tokens.css`, console prototype `web/src/prototype/`, benchmark `top-admin-tasks-benchmark.md` | The one change the CEO asked for, removing the "PROTOTYPE · SAMPLE DATA" label from the banner, is made (this slice) |
| E1.8 UX baseline | **Moved to M2** (C2) | none | T-0673 and T-1395 were cancelled on 2026-12-01. M2 exit criterion 4 needs the baseline; M2 budgets about 2 h of CEO time on a fresh ADMP trial |
| E1.9 Partner discovery | **Deferred** (Q-B) | Questionnaire refreshed, `knowledge/business/partnerships/partner-discovery-questionnaire.md`, still `draft` | Ready and unsent: no partner exists yet (user, 2026-12-08). Deferred until the CEO names a partner. `v1-scope-options.md` stays `draft` |
| E1.10 Security programme start | **Done in part; the rest moved** | Threat model v0 (`architecture/threat-model.md`, `review`); disclosure policy (`SECURITY.md`, `runbooks/security-disclosure.md`, `fitness-disclosure`); CycloneDX SBOM built and signed on a release tag (`release.yml`, `tools/release/sbom`) and exercised by `tools/ci/proof.sh` | **Pentest vendor: not chosen.** D-0005 (2026-10-23): full independent test before the first customer release, est. USD 15k-40k, not quoted; scope prep is `decisions/pentest-programme-prep.md`; vendor and booking are the CEO's call mid-M2 (Q4). **SBOM on every CI run: today only at release and in the proof, not per merge: moved to M2** |

## Tickets dropped

- **T-1653 and T-2626** (evening and nightly fuzz tuning for the old merge gate) are dropped. They tuned the retired factory
  merge gate. The nightly fuzz is covered by `make fitness-nightly` (`tools/ci/ci.mk`, target `fitness-nightly`).

## Exit criteria

| # | Criterion | Verdict |
|---|---|---|
| 1 | ADRs ratified with fitness functions | Met (to be re-run at the demo SHA, scene 1) |
| 2 | Walking skeleton on WS2025, signing and CBT enforced, no Domain Admin | To be re-proved on today's code (scenes 2 and 3; the page now reads the synced inventory, T-1474) |
| 3 | E1.4 gates green or an explicit fallback each | 3a met; 3b, 3c, 3d fallbacks recorded (scene 4); the CEO accepts them at the sitting |
| 4 | Clickable prototype with budgets; CEO accepts the look | Look accepted (Q-A); banner label removed; flow QA in scene 5 |
| 5 | ADMP baseline timings | **Moved to M2** (C2) |
| 6 | Discovery back from one account | **Deferred** (Q-B); questionnaire ready and unsent, no partner exists yet (user, 2026-12-08); deferred until the CEO names a partner |
