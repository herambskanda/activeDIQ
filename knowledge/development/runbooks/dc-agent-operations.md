---
title: "Runbook: operating the DC agent (activediq-agent)"
date: 2026-10-28
updated: 2026-10-28
status: draft
owner: windows-engineer
ticket: T-0555
---

# Runbook: operating the DC agent

Design: [ADR-0006](../decisions/0006-dc-agent-runs-as-a-virtual-service-account.md), [contract](../architecture/agent-host-addc-contract.md). Rehearsed on a Windows Server DC lab under T-0648 (evidence: [windows-lab-runs/T-0648-agent-20261029.log](windows-lab-runs/T-0648-agent-20261029.log), method in [windows-lab.md](windows-lab.md) §13). Enrolled-agent fault tests remain open (see "Still owed").

## Identity and footprint

- Service `activeDIQAgent` runs as `NT SERVICE\activeDIQAgent`, restricted service SID, `SeChangeNotifyPrivilege` only. It listens on nothing; there is **no inbound firewall rule**, by design. Outbound: the one mTLS endpoint given at enrolment.
- **The MSI does not start the service** (`Start=install` was removed: an unenrolled agent exits at once and raced the installer). Run `agentsetup`/`agent enroll`, then start `activeDIQAgent`.
- Data directory (`%ProgramData%\skenzeriq\agent`): DACL service SID, SYSTEM, Administrators. **Kept on uninstall** (outbox, policy anchor); remove by hand only when decommissioning the DC.
- The `Security` channel ACE (read, `0x1`) is written by the MSI via `agentsetup grant-channel` and removed by `revoke-channel`. A failure aborts the install; it never falls back to LocalSystem.
- **Known residual (T-0732):** `RollbackGrantChannel` runs `revoke-channel`, which removes the service-SID ACE without knowing whether it existed before this install. On a repair, or a major upgrade that fails and rolls back over an installed agent, the previously granted Security read ACE is therefore removed and the still-installed agent reports `CHANNEL_UNREADABLE` until `agentsetup grant-channel` is re-run (or the MSI repair is repeated). Fail-safe direction: reads stop, nothing is over-granted. **Reproduced in the lab (T-0648):** a forced failed major upgrade removed the ACE and `agentsetup grant-channel` recovered it.
- Local ceilings (outbox bytes, batch bytes, events/s) live in `agent.json` beside the executable, writable by Administrators only. A signed policy can narrow them, never widen.

## Application-log events (source "activeDIQ Agent")

| ID | Level | Meaning | Action |
| --- | --- | --- | --- |
| 100 | Info | A signed policy was applied (sequence in the text) | none |
| 101 | Error | Start refused: token holds a privilege outside the pinned list, or the data directory DACL is unsafe | reinstall with the MSI; do not edit the token |
| 103 | Warning | Installed but not enrolled: the service is running and idling, re-checking every 5 s | run `activediq-agent.exe enroll <server:port> <pin>`; the agent picks the enrolment up within seconds (re-check every 5 s, every 1 s while the files are being written), no restart needed |
| 104 | Error | Enrolment state exists but the service refuses it. The text starts `enrolment state cannot be used (<class>)`: `unsafe-permissions` (owner or DACL names someone other than SYSTEM, Administrators and the service; a reparse point), `expired` (the component certificate is past its validity), `corrupt` (incomplete or does not verify). The service keeps running, does not connect, writes this once per class and re-checks every 5 s | `unsafe-permissions`: stop the service, delete `C:\ProgramData\skenzeriq\agent\enrol` and run `activediq-agent.exe enroll` again (state written by a build before T-1249 names the administrator who enrolled and is refused); `expired`/`corrupt`: enrol again with a new token |
| 102 | Warning | The Security channel cannot be read | a GPO may have reset channel access: re-run `agentsetup grant-channel`; the server shows `channel_unreadable` |
| 105 | Error | The 5 % hard CPU cap is lifted only for a connection set-up, at most 5 s per window even if the connection attempt is still stalled; the cap then goes back on by itself. This event means the cap could not be put back. The service retries at once (3 times), then every 2 s, and writes this once per episode. If the cap is still not back after 30 s the service writes it again with the text `exiting` and the process exits non-zero, so the SCM recovery action restarts it with the cap re-applied (if the cap cannot be applied at start, the service stops and the server shows the agent offline) | none: the service restarts itself; if it keeps stopping, send the support bundle. A 105 without `exiting` that is followed by a 106 needs no action |
| 106 | Info | The CPU limit was restored by a retry after a 105 | none |
| 110 | Warning | The tunnel to the server ended: **server unreachable** (refused, timed out, network or firewall) | check the route and firewall to the enrolment endpoint; the agent keeps retrying with backoff |
| 111 | Warning | The server's host name **does not resolve** | check DNS on the DC for the enrolment endpoint's name |
| 112 | Warning | The server's certificate **was not accepted** (not the pinned CA, wrong name, expired) | a changed server certificate or a name mismatch: re-run `agent enroll` with the current pin |
| 113 | Warning | **TLS failed** for another reason, including the server refusing the agent's certificate | check the agent's certificate has not been revoked/expired on the server; re-enrol if so |
| 114 | Warning | The server **rejected the agent's identity** | the agent was removed or revoked in the console; re-enrol |
| 115 | Warning | The server broke the tunnel protocol | version skew or a proxy in the path that rewrites TLS; collect support data |
| 116 | Warning | The tunnel ended for another transport reason | persistent: collect support data |
| 118 / 119 | Warning / Error | Any other warning / error the agent logged (a fixed message, no data) | the message names the condition (for example `installed policy could not be activated`) |

Events 110–119 carry a fixed text (the class and, for 118/119, a code-literal message) and never an address, error string, token or key. Each class writes **at most one event per 15 minutes**; the next one says "(N more since the last report)". A tunnel that comes back and later fails again therefore stays quiet until the interval has passed. Detail (addresses, error text) is on stderr only, which the SCM discards; run `agent.exe` in the foreground to see it.

## Enrolment state and who may read it

`activediq-agent.exe enroll` is run by an administrator, but the service runs as `NT SERVICE\activeDIQAgent`. The enrolment directory and its files are therefore written for the service: owner `BUILTIN\Administrators`, protected DACL granting SYSTEM, Administrators and the service SID, never the administrator's own user SID (the service refuses state that names anyone else). `agentsetup repin` does the same. The service tells "no enrolment yet" (event 103) from "state exists but refused" (event 104).

## Building the MSI

```
wix build Agent.wxs -arch x64 -wx -sw1149 -d Version=<x.y.z> -d AgentExe=<path>\activediq-agent.exe -d SetupExe=<path>\agentsetup.exe -o activediq-agent-<x.y.z>.msi
```

WiX 5.0.2. `-wx` turns every warning into an error, so the build fails on any warning not suppressed on purpose. The one suppression is `-sw1149`: WIX1149 is raised by the **core** `ServiceConfig` itself, the only element that can set `ServiceSid="restricted"` and `RequiredPrivilege` (T-0648 read back on a DC that it applies them). No WiX extension is used: the recovery actions (restart x3, 30 s, reset 1 day) and the `activeDIQ Agent` event source are set by `agentsetup configure-service` (T-0724), because WiX 5.0.2's core `ServiceConfigFailureActions` writes names where Windows Installer wants integers (error 1939) and the util extension adds a DLL custom action and HKLM\SYSTEM rows that `fitness-built-msi` refuses; `sc qfailure activeDIQAgent` reads them back (lab case A6). The release build uses the same flags (`tools/release/build-agent-msi.sh`, `-wx -sw1149`; `tools/wix/build-agent-msi.sh` is the Linux/Wine twin used by the proof). Adding a suppression needs the same justification here and in `Agent.wxs`. `tools/wix/test-agent-msi-gates.sh` proves the gate (the real file builds with no warning; a copy generated without `UpgradeCode` raises WIX1075, a warning, and fails the build; the same copy built with `-wx` stripped from a mutated copy of `build-msi.sh` builds and only warns, so deleting `-wx` makes the proof fail; with `SUPPRESSED` cleared the real file fails on WIX1149) and runs in the release workflow before anything is built; `agent-unenrolled-verify` checks both fixtures on a real DC.

## Install order

The MSI starts the service on install. Install, start (it idles with event 103), then enrol; the agent notices the enrolment within a few seconds (it polls every 5 s, 1 s while an enrolment is being written). Starting before enrolling is expected, not a failure; the SCM recovery action never fires for it.

## Verified in the lab (T-0648) and still owed

Verified on a Windows Server DC (log above): Security channel ACE `0x1` for the service SID and the agent reading Security as that identity; GPO reset, regrant and idempotence; installed token and `sc qprivs` hold `SeChangeNotifyPrivilege` only (A2); corrupt `agent.json`; repair; failed major upgrade (T-0732 residual); data-directory junction/parent refusals; revoke-failure event 4101; uninstall leaves nothing registered and no files; DC stays healthy.

Still owed: fault tests with an enrolled agent (kill the server connection, fill the disk) — T-0814; unenrolled-start behaviour — T-0813; other supported Server versions; Directory Service event placement.
