# M1 S3 evidence: Windows rehearsal on dc1 (2026-12-07)

Main SHA `46e3b1f44d89bf50de9f9224da7c347c54dafdf9`; the runs used the worktree `a749c46db` (main plus the S5 docs and the FIXSYNC test fix; no product code differs from main).
dc1 = VM 119, 192.168.1.250, Windows Server 2025. Times are UTC, from dc1's clock.

| Folder | What | Result |
|---|---|---|
| `skeleton-1/`, `skeleton-2/` | `lab/e2e/run-skeleton-proof.sh windows`, `--retries=0`, twice in a row, each from a fresh boot | both passed (`walking-skeleton` 17.8 s and 16.8 s). dc1 at signing 2 / CBT 2 before and after, no events 2887/3039/3074/3075, service account Domain Users + Users only |
| `live-user-search/` | `lab/e2e/live-user-search.sh` under the dc1 lock | **FAILED** (see below). The dc1 side passed: policy enforced, events 2887/3039/3074 all 0, service account in no admin group |
| `hand-walk/` | one hand walk of the script.md scene 3 path, a Playwright-driven visible Chromium (virtual lab passkey), one boot, about 6 min 20 s | passed; screenshots only |

`live-user-search` failed in this run. `web/e2e/live-user-search.spec.ts` then had no first-sync wait (S2 added it only to
`walking-skeleton.spec.ts` and `demo-console.spec.ts`); 801f741de added it, and the rerun passed: see `../s3-2026-12-07-live-search/`.
**Cause not proven:** the first sync on dc1 took about 6 minutes in the hand walk, but in `skeleton-1` the scoped search returned 12,558 entries
2 s after start, so a still-running sync may not explain this failure. The run is kept as failed evidence, not re-run in place.

Not committed: the Playwright videos (`windows-run.webm`), because their frames were not reviewed for secrets. Every text file here was scanned for the
lab passwords from the env file (fixed strings) and with `lab/e2e/keytab-log-scan.py` against the real keytab: no hit.
