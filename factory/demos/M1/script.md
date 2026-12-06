---
title: M1 demo script — Foundation & direction
date: 2026-10-29
updated: 2026-11-07
status: draft
owner: factory-director
---

# M1 demo — Foundation & direction

This script is incomplete: the director adds the other scenes when the milestone nears demo-ready. Scene 4 below is the design-prototype scene (roadmap demo criterion 4, ticket T-0672).

## Scene 4 — A clickable design prototype with interaction budgets
- **Proves:** T-0672: "the stories for search, object view and the help-desk reset flow are clickable end to end"; the reset + unlock stage from the user page stays within 3 interactions.
- **Run:** `cd web && npm run storybook`, open **Prototype / Console / End To End**. Design note: [`knowledge/product/design-system/console-prototype.md`](../../../knowledge/product/design-system/console-prototype.md). Budgets for all 20 tasks: [`top-admin-tasks-benchmark.md` §2.1](../../../knowledge/product/specs/top-admin-tasks-benchmark.md).
- **Steps:** 1. Press `/`, type `priya r`, Enter. 2. Press `R`. 3. Type `482916` (the sample code shown in the sheet), Enter. 4. Read the counter at the top: 6 of 7, 3 of 3 from the user page. 5. Open **Reset Protected Account**, **Reset Permission Denied** and **Reset No Factor Fallback** to see the safeguards.
- **Expected on screen:** the new passphrase with a phonetic read-out, an "unlocked" banner, and a History row.
- **Narration:** Everything is sample data. The point is how few steps a help-desk call takes, and what the tool refuses to do.
- **CEO decision:** accept the look and flow, or redirect (criterion 4).
- **QA:** pending.

## Scene 2 — The walking skeleton: type a name in the console, find the real user
- **Proves:** T-0671 (roadmap demo criterion 2): the real console calls the real API, which reads a real lab DC with a service account that is not a Domain Admin.
- **Run:** `lab/e2e/run-skeleton-proof.sh samba` (any host with Docker, after `make lab-up`) or `lab/e2e/run-skeleton-proof.sh windows` (VM 119; see runbook `windows-lab.md` §14).
- **Evidence:** [`factory/demos/evidence/T-0671/`](../evidence/T-0671/). Windows lab (dc1, VM 119, WS2025): screen video [`windows-run.webm`](../evidence/T-0671/windows-run.webm) (sign-in, type `lab-user-01`, the real user appears; no lab password on screen), screenshots `windows-1-signed-in-idle.png`, `windows-2-found.png`, `windows-3-no-match.png`, `windows-server.log.txt` (scanned: no lab password), and the dc1 proof before the run [`windows-dc1-before.txt`](../evidence/T-0671/windows-dc1-before.txt) and after it [`windows-dc1-proof.txt`](../evidence/T-0671/windows-dc1-proof.txt): LDAPServerIntegrity=2 and LdapEnforceChannelBindingTokens=2 both times, `svc-activediq` token = Domain Users + Users only (Domain Admin: NO, Tier-0 groups: none), no events 2887/3039/3074/3075 in the run window. The server's own bind is a simple bind over verified LDAPS (D-0020): it does not use channel binding; channel binding on the GSSAPI path is proven by T-0148. Samba lab: `samba-2-found.png`, `samba-server.log.txt`.
- **CEO decision:** accept the skeleton, or redirect (criterion 2).
- **QA:** pending.

## Live demo — boot the real server against dc1 and find lab-user-01 by hand (T-1350)
- **Proves:** the same thing as Scene 2, but a person does it: a real lab-built server on dc1 (VM 119, Windows Server 2025, LDAP signing and channel binding enforced), the real console, `lab-user-01` typed by hand, the real user on screen.
- **Where:** the build host (`khushi@` the lab box), at its desktop: the browser is a visible Chromium on that host. Needs Docker, Go, Node, a desktop session (`echo $DISPLAY` is not empty), `npm ci --prefix web` done once and `make playwright-install` done once. The server's certificate is trusted by that browser only (its key is pinned); another browser will warn.
- **Sign-in, honestly:** the console signs in with a password, then a passkey (or a TOTP code). There is no passkey registration screen yet (T-0573), so the demo uses a **lab passkey**: the helper makes a throw-away console account and a passkey for it, puts the private half in Chromium's virtual authenticator, and types the account name and password for you. You click **Use a security key**. Nothing secret is printed: the account password is random, typed by the helper, and shown masked; the dc1 service-account password is read from the lab env file into an environment variable and is never echoed.

**Before you start (30 s)**
1. dc1 answers: `ip neigh show 192.168.1.250` shows `lladdr bc:24:11:6e:fd:32`, and `nc -zw3 192.168.1.250 636 && echo up` prints `up`. If not, see "If dc1 does not answer" below.
2. Nobody else is using dc1: step 2 takes the shared dc1 lock and tells you who holds it if it is busy (it waits up to an hour).

**Commands** (run from the repository root, one terminal; paste in order)

```bash
# 1. Where the lab credentials live: the MAIN checkout (gitignored files; never copy them into a worktree).
MAIN=/home/khushi/AD/activeDIQ
export WIN_LAB_DC_ADDR=192.168.1.250 WIN_LAB_TLS_NAME=dc1.win.activediq.test WIN_LAB_CA="$MAIN/lab/windows/.win-lab-ca.pem"
export WIN_LAB_SVC_PASSWORD="$(sed -n 's/^WIN_LAB_SVC_PASSWORD=//p' "$MAIN/lab/windows/.win-lab.env" | head -1 | tr -d '"')"
test -n "$WIN_LAB_SVC_PASSWORD" && echo "lab env loaded (value not shown)"

# 2. Take the dc1 lock for the whole demo. This opens a new shell; everything below runs inside it, `exit` releases the lock.
DIQ_DC1_LOCK_WHO="M1 live demo (T-1350) $(id -un)" lab/windows/bin/with-dc1-lock -- bash

# 3. Boot the real server (builds the console and the lab server, starts PostgreSQL in Docker, activates the dc1 connection, listens).
DEMO=$(lab/e2e/boot-lab-server.sh up)      # about 1-3 minutes; prints the directory it used
. "$DEMO/env"                              # ADIQ_BASE_URL=https://localhost:<port>, the server binary, its certificate

# 4. Open the console and sign in.
cd web && ADIQ_DEMO=1 npx playwright test demo-console --retries=0; cd ..
```

**What you do and see**
1. A Chromium window opens on the sign-in screen, the name and masked password already filled, and stops at **Use a security key**. The terminal says which window to use.
2. Click **Use a security key**. The console opens on **Users** with the search box.
3. Type `lab-user-01`. One row appears, **Enabled**, from dc1. Type `no-such-user-zz` to show the empty state.
4. Close the Chromium window when you are done (the `npx playwright` command then ends).

**Stop the demo** (always; it leaves a PostgreSQL container and the server running otherwise)
```bash
lab/e2e/boot-lab-server.sh down "$DEMO"    # stops the server, removes the PostgreSQL container
exit                                       # leaves the locked shell: dc1 is free for the others
rm -rf "$DEMO"                             # optional: the per-boot database password and KEK passphrase live there
```
If the terminal was closed first: `docker ps --filter ancestor=postgres:16-alpine` shows the container, `docker stop <id>` removes it, and `pkill -f 'tmp.*/server$'` is NOT safe on a shared host: kill only the pid in `$DEMO/server.pid`.

**If dc1 does not answer** (boot prints `the server exited` or the log says it cannot reach the directory)
1. `ping -c1 192.168.1.250 >/dev/null; ip neigh show 192.168.1.250`. A healthy dc1 prints `lladdr bc:24:11:6e:fd:32 REACHABLE` (or `STALE`, which is fine). `FAILED` or `INCOMPLETE`: the VM is off or asleep. Start it (`lab/proxmox/bin/proxmox-lab start 119`, runbook `windows-lab.md` §10) and wait about two minutes for Active Directory to come up, then try again.
2. A **different** MAC at 192.168.1.250: the address moved (it has before, A-0032) and something else holds it. Do not use it. Find dc1: `ip neigh | grep -i bc:24:11:6e:fd:32` prints its current IP; export that as `WIN_LAB_DC_ADDR` and go back to step 3.
3. Still nothing: `lab/windows/bin/dc1-policy check` (under the lock) says whether dc1 is serving LDAPS with signing required; the server log is `$DEMO/server.log` (it never contains the lab password).

**Rehearsal without a person** (QA and the evidence): the same commands, with step 4 replaced by
`ADIQ_DEMO_SCRIPTED=1 ADIQ_E2E_EVIDENCE_DIR=../factory/demos/evidence/T-1350 ADIQ_DEMO=1 xvfb-run -a npx playwright test demo-console --retries=0`.
The spec then clicks the key and types the name itself, records a video, and fails unless the real user is in the API response and on screen.
- **Evidence:** [`factory/demos/evidence/T-1350/`](../evidence/T-1350/)
- **CEO decision:** accept the hand-run path, or redirect.
- **QA:** pending.
