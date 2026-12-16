---
title: M2a rehearsal runbook
date: 2026-12-15
status: draft
owner: factory-director
---

# M2a rehearsal runbook (Find and report)

Walks `../demo-script.md` scene by scene on the CEO's build. Written from the existing lab scripts; not yet run. Helper: `prepare.sh` in this folder (dry run by default, `--go` executes).

## Ground rules
- Do it in the demo tree: a detached worktree of main. Write its `git rev-parse HEAD` in `demo-script.md` first (exit-checklist step 1).
- Docker work only inside the night lane (23:00-08:00 IST for anything over 15 min; the first `lab-up` and `proof-mail` are over 15 min). `prepare.sh` takes `flock -o /home/khushi/AD/workflow/.docker.lock` itself and refuses if the lock is held. Never bypass the Docker guard.
- Never use port 35007 or touch `/home/khushi/AD/live-product` (the live app). Never `pkill`/`killall`; stop only what `prepare.sh down` records by PID.
- No dc1 unless the controller relays the user's yes (scene 1 is told from the log; rehearsal copy is exit-checklist step 6).
- Do not commit evidence that holds directory rows, server logs, tokens or session files. Screenshots with lab rows go under `factory/demos/evidence/M2a/<date>/` only after a look for tokens.
- Times are IST.

## A. Boot (about 10 min after the first lab-up; 3-4 min extra the first time)
1. `cd <demo tree>`; `bash factory/demos/M2a/rehearsal/prepare.sh lab-up` (dry run), then add `--go`.
2. Scene 4 and 5 need a connected directory, so boot the lab build: `prepare.sh boot-lab --go`. Wait for "booted". It builds the console, the server, PostgreSQL 16 and the Mailpit sink on free loopback ports.
3. `source /home/khushi/AD/workflow/logs/m2a-rehearsal/<sha9>/server/env`. `$ADIQ_BASE_URL` is the console; `$ADIQ_MAIL_API` is the mail sink (open it in the browser to show arrived mail).
4. `prepare.sh mint --go` creates the first local admin and a session; read its output for the sign-in details (the script does not store them). Sign in at `$ADIQ_BASE_URL` with the password and the TOTP code.
5. Wait for the first sync (the Samba lab first read is slow, up to about 15 min on the standard tier; the mail proof comment says so). Do not start the scenes until `/directory/users` lists users.

## B. Order, timing, words
Total about 25 min of talk with the CEO. Say each "not proven" line out loud; it is in the script on purpose.

| # | Scene | Time | Seed state | Do and say |
|---|---|---|---|---|
| 1 | Connector reconnect (F1) | 3 min | none; open the `m2a-dc1-f1/run.log` and `/settings/directories` | Tell it from the log: reopened on its own about 1 s after the DC is back; wrong keytab tried once then stops. Say: network cut on dc1 was NOT RUN. No live restart. |
| 2 | Add a directory (F3) | 6 min | needs the production build with no connection: do NOT use `boot-lab` here. Either play it from `m2a-lock12` screenshots 1-6, or run it live with `prepare.sh proof-add --go` (about 1 min plus build; it boots its own production server) and walk the Playwright run's screenshots. | Empty page, Add a directory, Create draft, Activate greyed out, Issue token (shown once), Verify, Activate, first sync, Users search, All Users report, second admin sees nothing. Say: Samba only; keytab or Windows installer enrolment not proven. |
| 3 | Search speed (F2) | 3 min | the lab build with the first sync done | Type in the search box at `/directory/users`. Quote the numbers in `demo-script.md` scene 3, say they are from tree m2a-land2b not this SHA unless exit-checklist step 5 has been re-run. Say first sync is slow, understood, not fixed. Never quote "17 objects/s". |
| 4 | Object page and history (F4) | 5 min | lab build; shell into the lab container (`docker exec` needs the lock, see below) | Open a user, History tab. In the lab: disable the user, move it to `OU=Managed`, rename it (samba-tool via `docker exec "$LAB_CONTAINER"`, run inside the same flock). Wait for the next sync, refresh: Edited, Moved to, Renamed rows; "who: not recorded". Do not say deletes show. |
| 5 | Export and report e-mail (F5) | 6 min | lab build; mail sink empty | `/settings/mail`: Set up mail (relay `$ADIQ_MAIL_SMTP_HOST`, port `$ADIQ_MAIL_SMTP_PORT`, recipient domain `lab.test`). `/reports/usr-03`: export CSV, XLSX, PDF. Schedule with a recipient. There is no Run now button: fire the schedule through the API (the steps are in `web/e2e/mail-schedule.spec.ts`). Show the mail in the sink with the attachment. |
| 6 | Small items (F7) | 1 min | none | One line from the script. Say the stress runs are NOT YET PROVEN. |
| - | After the walk | 1 min | | Say report proof (16 reports, 91 presets, timing budget) is NOT YET PROVEN; the CEO accepts or redirects. |

Docker commands inside the rehearsal (scene 4 lab edits) need the lock and the Docker guard: take one more `flock -o /home/khushi/AD/workflow/.docker.lock <command>` only if the lock is free; if `prepare.sh` is not holding it any more it is free. Keep each such command short.

## C. If a scene fails
- Do not retry silently or edit product code. Write the scene, time, exact symptom and the last 30 lines of `$state/server/server.log` into `factory/demos/evidence/M2a/<date>/README.md` (no tokens), then go on to the next scene.
- Console shows a spinner or no rows: first sync not finished; wait, do not reboot.
- Sign-in fails: run `prepare.sh mint --go` again (new session; the old server stays up).
- Server exited: read `server.log`, then `prepare.sh down --go` and `boot-lab --go`.
- Scene 2 proof fails: it is the same run as `m2a-lock12` (59 s on tree `aaa93f2bde3c`); record exit code and its evidence directory, report to the controller. Compare with `m2a-lock12/prod-add.log`.
- Scene 5 mail never arrives: check `mail-sink.sh list` (sourced env) and the schedule call; if the sink is empty after 2 min, record and move on. `prepare.sh proof-mail --go` is the full 15 min check, night only.
- A scene that cannot be shown must be said as "not shown" in the CEO sitting, never described as working.

## D. Reset between rehearsals
1. `prepare.sh down --go`: stops the server and PostgreSQL by the saved PIDs and container id, removes the mail sink project, `make lab-down`.
2. `prepare.sh lab-up --go` then `prepare.sh lab-reset --go` (seconds): back to the seeded snapshot (undoes the scene 4 disable/move/rename).
3. Boot again from section A. A new boot has a fresh database, a new console account and an empty mail sink.
4. If `down` leaves a container (check `docker ps` while holding the lock), stop it by the id in `$state/server/pg.cid`, never by pattern.

## E. Evidence to keep
Screenshots per scene, the exit code and last line of each automated proof, the SHA, and a README of what passed and what was said as "not proven". Put them under `factory/demos/evidence/M2a/<date>/`.
