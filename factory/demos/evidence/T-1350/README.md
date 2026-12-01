# T-1350 — hand-run M1 demo, rehearsed once on dc1

Run 2026-11-07 on the build host, following only the "Live demo" section of `factory/demos/M1/script.md`
(steps 1–3 verbatim, step 4 as the scripted rehearsal; dc1 = 192.168.1.250, lock held for the whole run, server and PostgreSQL stopped with `boot-lab-server.sh down`).

| File | What it shows |
| --- | --- |
| `1-key-step.png` | sign-in screen, filled by the helper, stopped at **Use a security key** |
| `2-console.png` | the console on **Users** after the key |
| `3-found.png` | `lab-user-01` typed in the search box: "1 user found", **Enabled**, from dc1 |
| `demo-run.webm` | the whole run, 1280x720 |

Spec result: `1 passed (12.5s)`. The spec also fails unless `/api/v1/directory/users?q=lab-user-01` returned 200 with exactly one
item whose `samAccountName` is `lab-user-01`.
No secret is in the evidence: the dc1 service-account password was searched for (fixed string) in the server log, the script,
the specs and these files, and is absent.
