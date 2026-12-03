---
title: T-1135 — account-state W rows on dc1 (WS2025, functional level 2025)
status: draft
---
# T-1135 run, 2026-11-04

Target: `dc1` (Proxmox VM 119, Windows Server 2025, build 10.0.26100, domain and forest functional level
**Windows2025**, local time zone Pacific Standard Time), over WinRM under the dc1 lock. Command:
`WIN_LAB_ENV=<main checkout>/lab/windows/.win-lab.env lab/windows/bin/account-state-windows --log <file>`
(script `lab/windows/guest/account-state-w-rows.ps1`). Raw values: `T-1135-account-state-w-rows-20261104.log.txt`
(the last of the runs; LAB-PS-07 was run three times with fresh GUIDs and gave the same verdict each time).
Everything the run created (OU `T1135-<n>`, `T1135-*` PSOs) was removed and `maxPwdAge` and
`msDS-ExpirePasswordsOnSmartCardOnlyAccounts` restored; the log's `cleanup` lines prove it. The lab domain's own
values: `maxPwdAge` = −36288000000000 (42 d), `lockoutThreshold` 0, `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` = TRUE as found.

| Row | Measured on Windows | Consequence |
| --- | --- | --- |
| LAB-PS-07 equal precedence | A discriminating set (text-order minimum ≠ wire-byte minimum) needed 3 PSOs. `msDS-ResultantPSO` and `Get-ADUserResultantPasswordPolicy` both returned the **minimum of the raw 16 wire bytes** (`ToByteArray()` order), not the minimum of the GUID text form | The engine's current rule (16 raw wire bytes) is correct; Samba does the same (Samba run, PS-07). Open point (d) closed |
| LAB-PS-08 group scope/type | `Add-ADFineGrainedPasswordPolicySubject` **accepts** a domain-local security, a universal security and a global distribution group without error, but the PSO is **only honoured through a global security group**: for the first three `msDS-ResultantPSO` was empty, for global security it was the PSO | Open point (c) closed. Samba applies domain-local and universal security groups (a Samba/Windows difference, S\*); the engine applies **every** group: bug T-1537 |
| LAB-PW-08 smartcard at level 2016+ | With `msDS-ExpirePasswordsOnSmartCardOnlyAccounts` = TRUE (as found): PE clear, `msDS-UserPasswordExpiryTimeComputed` = `pwdLastSet + maxPwdAge` (a **real date**). With FALSE: expiry `0x7FFF…`. PE bit clear in both | At level 2016+ with the attribute TRUE a smartcard-required user **has an expiry date** though the PE bit is never set. Open point (e) closed in favour of Samba's reading; MS-ADTS' `0x7FFF…` holds only with the attribute FALSE. The engine shows "Not applicable (smartcard required)" always: follow-up |
| LAB-PW-09 stored 0 | `Set-ADObject -Replace @{maxPwdAge=0}` is **refused** ("The parameter is incorrect"); the stored value did not change | A stored domain `maxPwdAge` of 0 cannot occur through LDAP; the codec refusing 0 is right. Open point (a) closed |
| LAB-PW-11 per tool | `Set-ADDefaultDomainPasswordPolicy -MaxPasswordAge 0`, `New-ADFineGrainedPasswordPolicy -MaxPasswordAge 0` and `Set-ADFineGrainedPasswordPolicy -MaxPasswordAge 0` all store **−9223372036854775808 (MinInt64)**. `secedit /configure` with `MaximumPasswordAge = 0` changed nothing (it is not the GPO account-policy path on a DC). ADAC and the GPO editor were not driven (GUI) | "Never" is MinInt64 for the cmdlets. GPO "0 days" and ADAC stay `[UNVERIFIED]` (need an interactive session). Samba's tool also stores MinInt64 (Samba run) |
| LAB-AX-03 accountExpires ±1 s | `now + 10 s` (a 1 s margin cannot survive the bind round trip): simple bind over LDAPS **succeeds**. `now − 1 s`: LDAP 49, `AcceptSecurityContext error, data 701` | The sub-code **701** is confirmed on Windows, same as Samba |
| LAB-AX-04 "end of date" | `Set-ADAccountExpiration -DateTime 2027-01-15` (local midnight) stores `134444736000000000` = 2027-01-15 00:00 **local** (08:00 UTC). ADSI `AccountExpirationDate = 2027-01-20` stores `134449056000000000` = 2027-01-20 00:00 local. The ADUC dialog was **not driven** (GUI) | The cmdlet and ADSI store the instant given, with no "+1 day". ADUC's "End of" convention stays `[UNVERIFIED]`; show the stored instant, never "date − 1" |

Side findings: a Negotiate bind from dc1 to itself fails with a local SSPI error (code 82) and a simple bind on 389 is
refused ("Strong authentication is required"): bind tests on dc1 use LDAPS with the machine's certificate store.
