---
title: M1 demo, how to try it yourself
date: 2026-12-07
updated: 2026-12-07
status: draft
owner: factory-director
---

# How to rerun the M1 demo

This page lists the entry points. The full steps, expected screens and recovery are in [`script.md`](script.md). Limits are in
[`known-limitations.md`](known-limitations.md). Every command below was checked to exist in this tree; the Samba path below was run
once in S3 (2026-12-07) and passed (small tier, `lab-up` 64 s, proof 34 s, `lab-down` ran). The Windows path and the prototype were not re-run from this
page. The rehearsals are recorded in `script.md`.

## Prerequisites

- The build host, at its desktop (a visible Chromium). Docker, Go, Node.
- Once: `npm ci --prefix web` and `make playwright-install`.
- Take the repository root of the demo tree as the working directory.
- Account names only: `svc-activediq` (service account), `lab-user-01` (the demo user). Passwords and the keytab live in the
  main checkout, are gitignored and are never printed. Do not copy them into a worktree.
- Nobody else may run Docker-heavy jobs at the same time on a shared host.

## Scene 1: the decisions

```bash
make fitness-stack
```

Expected: it ends without `FAIL`. Optional: `make fitness-keys` (pending parts are listed by design, see the limits).

## Samba path (no Windows needed)

Use the small tier. The standard tier takes about 6 min 15 s to sync, and the test wait is 90 s.

```bash
LAB_TIER=small make lab-up                      # 64 s when the images were cached; allow 3 to 4 min the first time
lab/e2e/run-skeleton-proof.sh samba             # boots the real server, signs in, finds lab-user-01
make lab-down                                   # stop the lab; use make lab-reset to restore the seed
```

Evidence goes to the directory in `ADIQ_E2E_EVIDENCE_DIR`; set it so old runs are not overwritten. Search is empty until the first
sync ends: wait and reload. Other lab targets: `make lab-status`, `make lab-logs`, `make lab-destroy`.

## Windows path (dc1, VM 119)

Scripted run. It holds the dc1 lock, and its first step is `lab/windows/bin/dc1-policy check`, which stops the run unless LDAP signing
and channel binding are both at 2:

```bash
lab/e2e/run-skeleton-proof.sh windows
```

It needs `WIN_LAB_ENV` and `WIN_LAB_CA` from the main checkout. The server binds with the `svc-activediq` keytab.
The by-hand run (take the lock with `lab/windows/bin/with-dc1-lock`, boot with `lab/e2e/boot-lab-server.sh up`, run
`npx playwright test demo-console --retries=0` in `web/`, stop with `lab/e2e/boot-lab-server.sh down`) is in `script.md`, scene 3,
with the "if dc1 does not answer" steps. Follow it there. It is not copied here so the two do not drift.

## Prototype (scene 5)

```bash
cd web && npm run storybook
```

Open **Prototype / Console / End To End** (port 6006). Steps are in `script.md`, scene 5.

## Clean up

Stop the lab or the boot you started. Leave the dc1 lock shell with `exit`. Remove the per-boot directory printed by
`boot-lab-server.sh up`; it holds a database password.
