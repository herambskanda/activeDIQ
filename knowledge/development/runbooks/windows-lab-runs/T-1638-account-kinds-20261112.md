---
title: "Windows-lab run: account write kinds (T-1638)"
date: 2026-11-12
status: draft
owner: test-engineer
ticket: T-1638
---

# T-1638: reset, unlock, enable, disable on dc1

Test: `internal/connector/write/account_windows_lab_test.go` (`lab && windowslab`), through the real
`Handler.Plan`/`Apply` over verified LDAPS as `svc-activediq`. Raw output (green and deliberately broken):
`T-1638-account-kinds-20261112.log.txt`. Run under `with-dc1-lock`; from a worktree set `WIN_LAB_ENV` and
`WIN_LAB_CA` to the main checkout's `lab/windows/` files.

| Case | Result on Windows Server 2025 |
| --- | --- |
| CC-WK-26 disable | `APPLIED`, UAC 512 → 514, read-back present; retry `ALREADY_APPLIED` |
| CC-WK-26 enable | only `ACCOUNTDISABLE` cleared (other bit kept); retry `ALREADY_APPLIED` |
| AC2 stale UAC (enable and disable) | `TARGET_CHANGED`, `userAccountControl` unchanged |
| CC-WK-24 unlock | after 4 real bad passwords `lockoutTime` ≠ 0; unlock sends replace-0, `lockoutTime` 0, user binds; retry `ALREADY_APPLIED` |
| CC-WK-19 reset | new password binds; `pwdLastSet` 0 with must-change, the current time without, never -1 |
| CC-WK-21 reset retry | `TARGET_CHANGED`, `uSNChanged` unchanged (no second write) |
| AC3 policy violation | too-short/simple password → `INVALID_ARGUMENT`, rule `PasswordPolicy`; account unchanged |
| CC-WK-19 age and history | with the policy-hints control a reset inside the minimum age, and a reset to the current password (history), are `PasswordPolicy` |

Findings:

- **The policy-hints control is what makes the minimum age bite.** A reset seconds after the password was
  set is refused under the lab's default 1-day minimum age. Product behaviour is right; operators who
  reset a just-changed password will see `PasswordPolicy`. Worth a line in the admin docs.
- **Old password after a reset**: with must-change off, the old password still binds by LDAP simple bind
  right after the reset (Windows keeps the previous password for network logons for a grace period); with
  must-change on it does not. Recorded as an observation, not asserted.
- **AC1 wording vs CC-WK-21**: AC1 says a repeat of each kind returns `ALREADY_APPLIED`; for reset the
  contract (CC-WK-21, `satisfied()`) is `TARGET_CHANGED`, which is what the code does and the test pins.
- The lab domain policy has `lockoutThreshold` 0, so the tests create their own fine-grained policies
  (PSOs, `CN=t1638-*`, removed on cleanup) and leave the domain policy untouched.
- Connector §8.10.7 `[UNVERIFIED]` items for CC-WK-19/21/24/26 are now measured; the contract note can
  drop the tag (ad-expert owns that edit).
