---
title: "Extended-DN control on link values and entry names: observed on Windows dc1 (T-1331)"
date: 2026-11-12
updated: 2026-11-12
status: draft
owner: heramb
author: test-engineer
ticket: T-1331
---

# Extended-DN control with `member;range=`: what dc1 returns

Observed on the Windows lab DC (dc1, `TestWindowsLabExtendedDN*`, run 2026-11-12, PASS), 1600-member group, valueless control 1.2.840.113556.1.4.529.

1. **Ranged reads carry the extension on every value.** `member;range=0-1499` returned 1500 values and `member;range=1500-*` returned 100, all as `<GUID=hex>;<SID=hex>;dn`. Attribute names echoed `member;range=0-1499` / `member;range=1500-*`. Form: `<GUID=47d1b7783a257741…>;<SID=0105000000000005150000…>;CN=u1499,OU=…`. The SID is the hex of the binary SID.
2. **GUID byte order.** The hex in `<GUID=…>` equals `objectGUID` octets as stored (test compares to the binary attribute), so `DnValue.guid` built from it is RFC order with no re-ordering. Every member also carried a SID (user principals).
3. **Entry's own name is extended** (`extended=true`, `<GUID=…>;<SID=…>;dn`), as on Samba. The connector strips it with `ad.plainDN`.
4. **DN escaping.** The DC escapes `#` anywhere in a value (`\#`), unlike a minimal escaper; compare DNs semantically, not byte-wise.
5. **Recycled member.** After deleting a member (Recycle Bin on), the link disappears from `member` of the live group: 1 value left, not the recycled one. No GUID-only/deleted-DN form is observable through the group's `member`.
6. **Foreign-domain (FSP) member: not observable in this lab.** dc1 is a single domain with no trust; adding `<SID=S-1-5-11>`, a made-up domain SID, or the FSP DN all fail with `WILL_NOT_PERFORM` (00002147 / problem 5003). The test records these outcomes. **AC2's FSP half stays open** until a lab with a trusted domain exists (follow-up ticket filed).
