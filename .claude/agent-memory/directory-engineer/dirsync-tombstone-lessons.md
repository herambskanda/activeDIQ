---
name: dirsync-tombstone-lessons
description: T-2056 — extended-DN on DirSync, Samba tombstone grant, lab rig traps
metadata:
  type: project
---
- DirSync request: add non-critical extended-DN control so `member` values carry `<GUID=…>`; decode via plainDN.
- Samba hands a non-admin the tombstone once it has `(A;;LCRPRC;;;svc)` on CN=Deleted Objects; RC rights on domain head not needed. samba-tool dsacl can't address that container: use ldbsearch/ldbmodify --show-deleted and splice the ACE before `S:`.
- Lab-up ~16 min; lab tests fail (not skip) without `lab/.lab-ca.pem`. Stale branch rigs miss new permissions (connections.read in reportsrig_lab_test.go).
- Windows right unverified: T-2185.

Post-merge trap (T-2056): when main adds an ad.ChangeState, grep read/feed.go objectChange for the wire mapping; an unmapped state is errBadChange -> PROVIDER_FAILURE for the whole feed, only visible in the lab. Surface FeedError.Err in lab test messages.
