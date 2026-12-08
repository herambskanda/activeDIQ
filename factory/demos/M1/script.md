---
title: M1 demo script, Foundation and direction
date: 2026-10-29
updated: 2026-12-08
status: draft
owner: factory-director
---

# M1 demo: Foundation and direction

**Goal.** Show the CEO, live, that the foundation stands and the direction is set: the architecture decisions are binding, a name typed
in the real console finds the real user on a hardened Windows lab DC, the gates that are not proven have recorded fallbacks,
and the clickable prototype shows the look and the interaction budgets. The CEO then accepts M1 or redirects.

**Format.** Live (CEO C5, 2026-12-07): no recording, no `demo.mp4`. Every number on screen comes from the run itself.

| | |
|---|---|
| Where | the build host, at its desktop (a visible Chromium); Storybook in a second browser tab |
| Runtime | about 35 minutes: scene 1 (5), 2 (3, the run is shown, not waited for), 3 (10), 4 (7), 5 (7), 6 (3) |
| Build SHA | rehearsed on main `46e3b1f44d89bf50de9f9224da7c347c54dafdf9` (S3, 2026-12-07; the worktree had only docs and a test fix on top). **Set the final demo SHA to the exact `git rev-parse HEAD` of the demo tree and re-check before the sitting** |
| Rehearsed | Samba: S2 and the S3 re-run of `how-to-try.md` (passed). Windows dc1: S3, 2026-12-07: skeleton proof passed twice in a row, the scripted Playwright walk passed (then, 2026-12-08 11:04 UTC, a person walked scene 3 on dc1 through the browser view; the robot runs remain the repeatable evidence); `lab/e2e/live-user-search.sh` failed first (cause not proven; it passed on rerun with the first-sync wait added), then **passed** with the wait added (S3, same day, supporting evidence only: criterion 2 rests on the two retries=0 Windows skeleton proofs on dc1 (S3, 2026-12-07); the scripted walk with screenshots in `factory/demos/evidence/M1/s3-2026-12-07/` is supporting evidence, and DC_MAC was unset in the lab env (MAC checked by hand 2026-12-07); 1 test passed in 15 s, `lab-user-01` listed, no 2887/3039/3074, service account not an admin) |
| QA tally | S5 QA walk-through (2026-12-07, HEAD 801f741de): scenes 1, 2, 4, 6 pass; scene 3 pass with documented deviations; scene 5 pass on S1 evidence only (see each scene's QA line) |
| Related | [`epics.md`](epics.md) (every M1 epic: done or moved), `known-limitations.md` and `how-to-try.md` (written in S5) |

The search page in these scenes reads the **synced inventory**, not a live LDAP query (T-1474, `web/src/modules/README.md`). After a
fresh boot the first sync can still be running.

---

## Scene 1: The decisions are binding (criterion 1)
- **Proves:** ADR-0001 (technology stack) is `accepted` and ADR-0002 (deployment model) is `ratified`, each with a fitness function that runs in CI.
- **Show:** the `status:` line of [`0001-technology-stack.md`](../../../knowledge/development/decisions/0001-technology-stack.md) (fitness `fitness-stack`) and of [`0002-deployment-model.md`](../../../knowledge/development/decisions/0002-deployment-model.md) (fitness function section: `fitness-tenancy`, `fitness-profiles`). Run `make fitness-stack` in the repository root: it ends without `FAIL`.
- **Say:** two self-hosted profiles (Windows installer, Linux/Docker) from one codebase, multi-tenant from migration 1, SaaS by composition, standalone from UEM. One deferral, P2-msi, expires 2027-01-30 (`tools/fitness/profiles/manifest.json`).
- **Expected:** both ADRs show their status; `fitness-stack` passes. Record the date and the SHA when it was seen to pass: ______ (S3).
- **CEO decision:** none; criterion 1.
- **QA (S5):** pass. `make fitness-stack` re-run on HEAD 801f741de: `fitness-stack: ok (F1,F2,F3,F4,F5)`. Minor: the blank "Record the date and the SHA ______ (S3)" above was never filled; the QA run on 801f741de, 2026-12-07 is that record.

## Scene 2: The walking skeleton, scripted (criterion 2)
- **Proves:** the real console calls the real API, which reads a real lab DC with a service account that is not a Domain Admin. On Windows the server binds with the `svc-activediq` **keytab** (Kerberos with channel binding, T-1267), not a password.
- **Run:** `lab/e2e/run-skeleton-proof.sh windows` (dc1; holds the dc1 lock; first step `dc1-policy check`, which stops the run unless LDAP signing and channel binding are both at 2) or `lab/e2e/run-skeleton-proof.sh samba` (after `make lab-up`). Output: `factory/demos/evidence/M1/` (set `ADIQ_E2E_EVIDENCE_DIR`; never overwrite the old runs under `T-0671/` and `T-1350/`).
- **The server log is saved only after two scans:** no lab password is in it (fixed-string), and none of the keytab's contents is in it (`lab/e2e/keytab-log-scan.py`, run with `python3 -I`: refuses the whole file in base64 and any 16-byte window of the keytab that is not all printable text, raw or as hex). The scan is tested offline by `lab/windows/tests/test_keytab_log_scan.sh`. **Run once by hand in S3 (2026-12-07), `python3 -I lab/e2e/keytab-log-scan.py`, on copies of a real dc1 server log:** the unchanged log exited 0 (clean); the same log with 16 key bytes of the real keytab appended as lower-case hex exited 1 ("the log holds keytab contents: 16 keytab bytes as hex"), and as upper-case hex also exited 1. Nothing secret was printed. (The skeleton proof saved its two server logs only after this scan passed them.)
- **Evidence from older builds** (the page then read live LDAP; shown only as history): `factory/demos/evidence/T-0671/` and `T-1350/`. Fresh evidence (S3, 2026-12-07): `factory/demos/evidence/M1/s3-2026-12-07/` (README there). `skeleton-1/` and `skeleton-2/`: `run-skeleton-proof.sh windows` passed twice in a row with `--retries=0` (the keytab was accepted; dc1 at LDAPServerIntegrity=2 and CBT=2 before and after, 0 events 2887/3039/3074/3075, `svc-activediq` token groups Users + Domain Users only). `live-user-search/`: **failed** (the spec had no first-sync wait, so on dc1 the row was not there within 5 s; its dc1 checks still passed). After the fix (`waitForFirstSync`, bounded at 600 s for dc1 through `ADIQ_E2E_FIRST_SYNC_MS`, 90 s by default) the re-run is in `factory/demos/evidence/M1/s3-2026-12-07-live-search/`: **passed**, 1 test in 15 s, `lab-user-01` listed, `RESULT: PASS`, no 2887/3039/3074, `svc-activediq` not an admin. **QA correction (S5):** the screenshot of that run (`live-results.png`) still shows "The directory inventory has not synced yet." with the user row listed, so the first sync was **not** finished when it passed; the wait ended on the user row, which shows early on dc1 (the long full-sync wait was not exercised).
- **Say:** dc1 (Windows Server 2025) enforces signing and channel binding; before and after the run `windows-dc1-proof.txt` shows `LDAPServerIntegrity=2`, `LdapEnforceChannelBindingTokens=2`, the service account is Domain Users + Users only, and the Directory Service log has no events 2887, 3039, 3074 or 3075 in the run window. The Kerberos + channel-binding bind itself is proven by T-0148 and T-0566, and the lab server now uses the same bind (T-1267). The older note that the skeleton uses a simple bind (D-0020) no longer applies on Windows; the Samba lab keeps its password bind.
- **Expected:** `walking-skeleton` passes with `--retries=0`, twice in a row from a clean boot, and the real user `lab-user-01` is on screen.
- **CEO decision:** accept the skeleton, or redirect (criterion 2).
- **QA (S5):** pass. Evidence read: `s3-2026-12-07/skeleton-1,2/windows-dc1-proof.txt` (signing 2, CBT 2, Domain Users + Users only, Domain Admin NO, 0 events 2887/3039/3074/3075), `windows-2-found.png` (lab-user-01 listed), README (17.8 s and 16.8 s, --retries=0). `live-user-search` failure and later pass (`s3-2026-12-07-live-search/summary.txt` RESULT: PASS, playwright.log 1 passed 15.0 s) match the text, except the first-sync claim corrected above. `first-sync.spec.ts` re-run: 3 passed (fixtures, no lab). Evidence scanned: no passwords, keytab bytes or cookie values (only the cookie file path); IPs only 192.168.1.250 and 127.0.0.1. Not re-run on dc1 (by instruction).

## Scene 3: The hand run: boot the real server on dc1 and find the user yourself
- **Proves:** the same as scene 2, but a person does it: a lab-built server on dc1 (VM 119), the real console, `lab-user-01` typed by hand, the real user on screen.
- **Where:** the build host at its desktop (`echo $DISPLAY` is not empty). Needs Docker, Go, Node, `npm ci --prefix web` once and `make playwright-install` once. The server's certificate is trusted by that browser only; another browser will warn.
- **Sign-in, honestly:** the console signs in with a password, then a passkey or an authenticator code. There is no passkey registration screen yet (T-0573), so the demo uses a **lab passkey**: the helper makes a throw-away console account and a passkey for it, holds the private half in Chromium's virtual authenticator, and types the account name and password for you (masked). You click **Use a security key**. The dc1 service identity is a keytab file read from the main checkout; no password is exported, and nothing secret is printed.

**Before you start (30 s)**
1. dc1 answers: `ip neigh show 192.168.1.250` shows `lladdr bc:24:11:6e:fd:32`, and `nc -zw3 192.168.1.250 636 && echo up` prints `up`. If not, see "If dc1 does not answer".
2. The keytab exists: `test -s /home/khushi/AD/activeDIQ/lab/windows/.win-lab-svc.keytab && echo keytab present`. If not, or if dc1 was rebuilt: `lab/windows/bin/gssapi-lab keytab` (under the dc1 lock; rehearsed in S3).
3. Nobody else uses dc1: step 2 below takes the shared dc1 lock and tells you who holds it (it waits up to an hour).

**Commands** (repository root of the demo tree, one terminal, in order)

```bash
# 1. Lab files live in the MAIN checkout (gitignored; never copy them into a worktree). Only paths are exported.
MAIN=/home/khushi/AD/activeDIQ
export WIN_LAB_DC_ADDR=192.168.1.250 WIN_LAB_TLS_NAME=dc1.win.activediq.test WIN_LAB_CA="$MAIN/lab/windows/.win-lab-ca.pem"
export WIN_LAB_SVC_KEYTAB="$MAIN/lab/windows/.win-lab-svc.keytab"
unset WIN_LAB_SVC_PASSWORD
test -s "$WIN_LAB_SVC_KEYTAB" && echo "keytab found (contents not shown)"

# 2. Take the dc1 lock for the whole demo. This opens a new shell; `exit` releases the lock.
DIQ_DC1_LOCK_WHO="M1 live demo $(id -un)" lab/windows/bin/with-dc1-lock -- bash

# 3. Boot the real server (builds the console and the lab server, starts PostgreSQL in Docker, binds to dc1, listens).
DEMO=$(lab/e2e/boot-lab-server.sh up)      # about 1-3 minutes; prints the directory it used
. "$DEMO/env"                              # ADIQ_BASE_URL=https://localhost:<port>, the server binary, its certificate

# 4. Open the console and sign in.
cd web && ADIQ_DEMO=1 npx playwright test demo-console --retries=0; cd ..
```

**What you do and see**
1. A Chromium window opens on the sign-in screen, the name and masked password filled in, and stops at **Use a security key**.
2. Click **Use a security key**. The console opens on **Users**.
3. **If the list is empty, the first sync is still running: wait and reload.** (The page reads the synced inventory; the first sync after a boot takes from under a minute to several minutes, depending on the directory size. On dc1, about 12,500 objects, S3 saw the user row about 16 s after sign-in and the page note "The directory inventory has not synced yet." for about 6 minutes; it then changed to "Directory inventory as of ...".) Type `lab-user-01`. A row for `lab-user-01` appears with its distinguished name `CN=lab-user-01,OU=Managed,...` from dc1. **What S3 saw differs from the old text:** the Status column and display name are empty (also after the sync ended), so the screen does **not** say "Enabled". Do not say it. Typing `no-such-user-zz` does **not** show an empty state: the fuzzy match still lists `lab-user-01` ("1 user found"; the known fuzzy limit in `known-limitations.md`). Say so, or skip that step.
4. Close the Chromium window when you are done; the `npx playwright` command then ends.

**On the build host** there is no desktop, so the demo is shown through a browser view: run `workflow/bin/demo-screen.sh start` (outside this repository), open an SSH tunnel to port 6080, then browse to http://localhost:6080/vnc.html. The view has a password; take it from the host's secret store and never write it in a record.

**Stop the demo** (always: it leaves a PostgreSQL container and the server running otherwise)
```bash
lab/e2e/boot-lab-server.sh down "$DEMO"    # stops the server, removes the PostgreSQL container
exit                                       # leaves the locked shell: dc1 is free for the others
rm -rf "$DEMO"                             # the per-boot database password and KEK passphrase live there
```
If the terminal was closed first: `docker ps --filter ancestor=postgres:16-alpine` shows the container, `docker stop <id>` removes it, and kill only the pid in `$DEMO/server.pid` (a `pkill` by name is not safe on a shared host).

**If dc1 does not answer** (boot prints `the server exited`, or the log says it cannot reach the directory)
1. `ping -c1 192.168.1.250 >/dev/null; ip neigh show 192.168.1.250`. A healthy dc1 prints `lladdr bc:24:11:6e:fd:32 REACHABLE` (or `STALE`). `FAILED` or `INCOMPLETE`: the VM is off. Start it (`lab/proxmox/bin/proxmox-lab start 119`, runbook [`windows-lab.md`](../../../knowledge/development/runbooks/windows-lab.md) section 10) and wait about two minutes for Active Directory.
2. A **different** MAC at 192.168.1.250: the address moved (it has, A-0032). Do not use it. `ip neigh | grep -i bc:24:11:6e:fd:32` prints dc1's current IP; export it as `WIN_LAB_DC_ADDR` and go back to step 3.
3. Still nothing: `lab/windows/bin/dc1-policy check` (under the lock) says whether dc1 serves LDAPS with signing required. The server log is `$DEMO/server.log` (it holds neither the password nor the keytab contents).
4. The server boots but says the bind was refused: the keytab is stale (its key version no longer matches dc1). Remake it with `lab/windows/bin/gssapi-lab keytab` under the lock, then boot again. A server whose bind was refused stays refused until it is restarted (M1-F3).

**Fallback if the live run fails on the day:** the scripted run (below) on the same boot, or the evidence of the last good rehearsal in `factory/demos/evidence/M1/`.

**Rehearsal without a person** (QA and evidence): the same commands, with step 4 replaced by
`ADIQ_DEMO_SCRIPTED=1 ADIQ_E2E_EVIDENCE_DIR=../factory/demos/evidence/M1 ADIQ_DEMO=1 xvfb-run -a npx playwright test demo-console --retries=0`.
The spec clicks the key and types the name itself, records a video, and fails unless the real user is in the API response and on screen. After S2 it waits for the first sync (bound 90 s, the same as `tools/fitness/host/hostcheck/p6.go`).
- **Evidence:** `factory/demos/evidence/M1/` (S3); the old hand-run path from T-1350 is in `factory/demos/evidence/T-1350/`.
- **CEO decision:** accept the hand-run path, or redirect.
- **S3 scripted walk (2026-12-07) and person walk (2026-12-08):** Status: **Person walk (11:04 UTC, 2026-12-08):** a person did the scene 3 hand walk on dc1 (2026-12-08 11:04 UTC, tree 30765fa07), seen through a browser view (noVNC) because the build host has no desktop. Seen: Users page, search "lab", "1 user found", `lab-user-01` with DN `CN=lab-user-01,OU=Managed,DC=win,...`; display name and Status empty; the note "The directory inventory has not synced yet." (both as documented). Not reported: closing the window, and a search after the sync ended. The robot runs (two retries=0 skeleton proofs, 2026-12-07) remain the repeatable evidence. The scripted walk below was the stand-in before that. The commands above are how a person would do it. One scripted walk of the steps above on dc1 against this build, in a visible Chromium driven by Playwright (the lab passkey; the person-clicks-and-closes part was not done by a person). Boot, sign-in, "Use a security key", Users list, `lab-user-01` found, then `no-such-user-zz` as described above. Screenshots: `factory/demos/evidence/M1/s3-2026-12-07/` (README there), `hand-walk/` (`walk-3-empty-first-sync.png` is the empty list before the first sync). Two earlier walks the same night were cut short while the first sync still ran; the third ended at 3 minutes with the note still showing; the fourth waited until the sync note changed (about 6 min 10 s after the first row). A real person closing the window was not exercised.
- **QA (S5):** pass with deviations, all in `known-limitations.md`. Screenshots viewed: `hand-walk/walk-4-found.png` (lab-user-01 row, DN from dc1, empty display name and Status, "Directory inventory as of Dec 7, 2026, 10:34 PM"), `walk-5-empty-state.png` (`no-such-user-zz` shows 1 user found, lab-user-01: fuzzy match, as documented), the pre-sync note in `s3-2026-12-07-live-search/live-results.png`. A person later walked scene 3 on dc1 (2026-12-08 11:04 UTC, browser view); closing the window and a search after the sync ended were not reported.

## Scene 4: The gates, and what stands in for the ones not proven (criterion 3)
Show [`decisions-log.md`](../../../knowledge/memory/decisions-log.md), entries of 2026-12-07. Say plainly which is proven and which is a fallback.

| Gate | State | What to say |
|---|---|---|
| 3a LDAP signing and channel binding under "Always" on WS2025 and Samba | **Proven** | T-0148 and T-0566 acceptance runs (`knowledge/development/runbooks/windows-lab-runs/`); scene 2 shows dc1 at signing 2, CBT 2 and no 2887/3039/3074 events |
| 3b Graph + Exchange Online certificate sign-in from a Linux container | **Not run. Fallback:** deferred past M1 | There is no Entra tenant (deferred, A-0026) and no Exchange code yet; T-0440 ran against a fake Microsoft server and T-0302 is a deny list, so neither proves it. Nothing is claimed about a Microsoft login from Linux. The smoke test is the first Entra action after M1 acceptance; the tenant action is re-filed then |
| 3c Effective permissions against Windows (ENH-08 golden test) | **Not run. Fallback:** deferred to the milestone that ships ENH-08 | Only attribute reads are proven (`internal/connector/ad/windows_lab_dcrights_test.go`). The 1,000-case comparison with Windows Effective Access that the feasibility study asks for was never run. M1 claims attribute reads, nothing about computed rights |
| 3d Windows LAPS decryption from Linux | **Fallback (2026-11-02)** | Still `[UNVERIFIED]`; resolved before any feature shows a LAPS password |

The 2026-11-02 log entry said every other gate was green; that was wrong for 3b and unproven for 3c, and the entry is corrected in the log (2026-12-07). Say so first.
- **CEO decision:** accept the three fallbacks (3b, 3c, 3d), or redirect. Whatever is said is written in the log verbatim.
- **QA (S5):** pass as documentation. The table states 3b and 3c as not run and 3d `[UNVERIFIED]`; those fallbacks are in `known-limitations.md`. Gate 3a claim matches the scene 2 evidence. Nothing here is runnable.

## Scene 5: The clickable prototype (criterion 4)
- **Proves:** the stories for search, the user page and the help-desk reset are clickable end to end, within the interaction budgets. The CEO has already accepted the look (Q-A, 2026-12-07): Harbor Teal, the search-first home. The banner no longer carries the "PROTOTYPE · SAMPLE DATA" label; the interaction counter stays.
- **Run:** `cd web && npm run storybook`, open **Prototype / Console / End To End**. Design note: [`console-prototype.md`](../../../knowledge/product/design-system/console-prototype.md). Budgets for all 20 tasks: [`top-admin-tasks-benchmark.md` section 2.1](../../../knowledge/product/specs/top-admin-tasks-benchmark.md).
- **Steps:** 1. Press `/`, type `priya r`, wait for the row, Enter. 2. Press `R`. 3. Type `482916` (the sample code shown in the sheet), Enter. 4. Read the counter at the top: **6 of 7** for the whole task (ManageEngine: 8), **3 of 3** from the user page. 5. Close the sheet (Esc) and press **Restart**: the counter returns to 0 of 7. 6. Open **Reset Protected Account**, **Reset Permission Denied** and **Reset No Factor Fallback** to see the safeguards.
- **Expected on screen:** the new passphrase with a phonetic read-out, an "unlocked" banner, a History row. Every name, code and number is sample data from `web/src/prototype/fixtures.ts`; it is not the product screen.
- **Checked in S1 (2026-12-07, Storybook build, headless Chromium at 1440 x 900):** the counter read 1, 3 and 6 of 7 and 3 of 3 from the user page as above; Restart brought it to 0; every control tried on the home and the reset stories changed the screen (tabs, copy link, new code, cancel, approval requests, close, copy password, hide, done); no console errors. Screenshots: `/home/khushi/AD/workflow/logs/f4-s1/`. An automated test (`web/src/prototype/Console.test.tsx`) covers the missing label, the counter and the 3-interaction reset. A full pass over the UI checklist (themes, widths, axe) is the QA agent's, in S5.
- **CEO decision:** the look is accepted; confirm the flow and the budgets, or redirect.
- **QA (S5):** partial pass. Only the S1 evidence exists (counter 1/3/6 of 7 and 3 of 3, every control tried, no console errors); `Console.test.tsx` re-run on HEAD: 3 passed. Storybook was not re-opened and the themes, widths and axe pass of the UI checklist was **not tested** in S5.

## Scene 6: Close
1. M1 against the six criteria, using the table in [`epics.md`](epics.md): 1 met; 2 re-proved today (scene 2's two retries=0 skeleton proofs; the scripted walk of scene 3 is supporting only); 3 with the fallbacks of scene 4; 4 look accepted; **5 moved to M2** (the ADManager Plus timing needs a fresh trial, about 2 h of the CEO's time); **6 deferred** (the questionnaire is ready and unsent: no partner exists yet).
2. Moved out of M1 with reasons, in `epics.md`: E1.2 golden-fixture recorder and Windows CI runner, E1.3 ADAP/ADSSP installs and importer study, E1.5 (LSA signing is research only), E1.8, E1.10 pentest vendor and per-merge SBOM. T-1653 and T-2626 are dropped.
3. **Known limits to say out loud** (the full list is `known-limitations.md`, S5):
   - After a domain controller outage, the production server does not reconnect by itself; the lab server does (M1-F3). The production fix is the first M2 item (C1).
   - A lab server whose service password was refused needs a restart after the password is fixed. Kerberos refusals still back off 2 to 10 s and retry.
   - A silent network cut (no TCP close) is not detected; a refused keytab is not recognised as such and is retried on the backoff.
   - First sync speed: the S2 rehearsal measured about 6 min 15 s for the standard Samba tier (5,022 users, about 17 objects/s) and about 37 s for the small tier (S2 record). S3 checks: the small-tier Samba skeleton proof (`how-to-try.md` commands) passed with the test finishing in 33 s after sign-in, consistent with about 37 s; not re-timed to the second. **On dc1 the first sync took about 6 min** (about 12,500 objects; the note "has not synced yet" was still on screen 3 minutes after boot and gone at about 6 min 20 s), so on dc1 the user shows early but the page says the inventory is not synced for about 6 min. The bounded wait in the tests is 90 s and the Windows proof waits only for the user row, so rehearsal uses the small tier or accepts the early row; an M2 performance item.
4. **Questions for the CEO:** (a) Accept M1, with the fallbacks 3b, 3c, 3d? (b) Confirm the flow and budgets of the prototype (the look is accepted). (c) Confirm that the partner questionnaire (`knowledge/business/partnerships/partner-discovery-questionnaire.md`) stays unsent because no partner exists yet, and that criterion 6 stays deferred until you name a partner (user, 2026-12-08).
5. After acceptance: the Entra tenant action is re-filed (A-0026); the answers are written to `decisions-log.md` verbatim.
- **QA (S5):** pass. The limits listed match `known-limitations.md` and the S3 evidence (about 6 min first sync on dc1; flaky tests; no silent-cut detection; criteria 5 and 6 moved). Every cut or deviation found in S3 is in `known-limitations.md`.

**Recorded 2026-12-08.** No live demo was held. The CEO, via the user, said: "hes tlling me to use you for the best recommeneded deciosns". The sitting's answers were therefore the orchestrator's recommendations (the M1 acceptance brief of 2026-12-08):
1. Criterion 2 accepted on the robot runs (two retries=0 skeleton proofs on dc1; no person walked).
2. Criterion 3: 3b, 3c and 3d deferred to M2. A-0026 (Entra test tenant) is re-filed as a note, needed for 3b.
3. Criterion 6 deferred until the CEO names a partner. The questionnaire stays unsent.
4. Known limitations accepted as listed. M2 starts with the production connector reconnect fix (C1) and search speed at 50k (T-2627, M2a).
5. **M1 accepted, 2026-12-08 (by delegation).**

**Updated 2026-12-08 11:1x.** (a) Criterion 2 now also rests on a person's walk: a person did the scene 3 hand walk on dc1 (2026-12-08 11:04 UTC, tree 30765fa07), seen through a browser view (noVNC) because the build host has no desktop. Seen: Users page, search "lab", "1 user found", `lab-user-01` with DN `CN=lab-user-01,OU=Managed,DC=win,...`; display name and Status empty; the note "The directory inventory has not synced yet." (both as documented). Not reported: closing the window, and a search after the sync ended. The robot runs still stand as repeatable evidence; the answer to 1 above is annotated, not rewritten. (b) The CEO, via the user, moved criterion 3b (Graph + Exchange Online certificate sign-in from a Linux container) back into M1 at 09:51: only 3b; 3c and 3d stay deferred. This reverses the 3b part of answer 2. Acceptance in 5 is held until 3b is settled. *(Settled 12:3x: the user moved 3b to M2, so answer 2 stands again for 3b and the acceptance in 5 holds.)*
