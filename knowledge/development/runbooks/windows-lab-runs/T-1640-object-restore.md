---
title: "T-1640: object move, rename and restore on dc1"
status: draft
---
# T-1640: move, rename and restore on the Windows lab

Driver: `lab/windows/bin/restore-verify` (run under `with-dc1-lock`; needs `pywinrm requests-ntlm ldap3`).
Tests: `internal/connector/write/object_windowslab_test.go` (`-tags 'lab windowslab'`); the move and rename bodies are
shared with the Samba tests in `object_lab_test.go`. Raw output: `T-1640-object-restore.log.txt`.

The driver takes ownership of `CN=Deleted Objects` for Domain Admins (dsacls, as T-1633/T-1734), so the descriptor
is readable, and always writes the as-found descriptor back (`O:SYG:SYD:PAI(A;;KA;;;SY)(A;;LCRP;;;BA)`, 0x5).
Phase 1 runs before the takeover.

| Behaviour | Result on dc1 |
| --- | --- |
| CC-WK-12 (W) move between two OUs | pass |
| CC-WK-14 (W) rename incl. special-character RDNs, `NameInUse`, `sAMAccountName` unchanged | pass |
| CC-WK-16 restore to last-known and to a new parent, attributes and group link back | pass |
| CC-WK-18 (W) retry is `ALREADY_APPLIED` | pass |
| CC-WK-17 tier-0 refusals: Domain Admins member, `userAccountControl` 8192, `TRUSTED_FOR_DELEGATION`, `adminCount=1`, Tier-0 new parent | pass, stage LIVE_REREAD, still deleted afterwards |
| Unknown GUID | `OBJECT_NOT_FOUND` |
| No grant (owner SYSTEM) | `INSUFFICIENT_RIGHTS` |

Not exercised: Recycle Bin off (cannot be disabled), past the deleted-object lifetime, an RODC computer, an
unreadable `memberOf`. Observation: the 8192 account is classified C8, not C5 (it is not a real DC).
Broken run: with the classifier neutered (`T-1640-object-restore-broken-classifier.log.txt`) `TestWinRestoreTier0Refused`
fails for three of the four cases; the Domain Admins case is still caught by the `member` cross-check.
