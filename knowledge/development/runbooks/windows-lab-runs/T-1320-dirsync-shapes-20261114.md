---
title: "T-1320: DirSync ObjectChange shapes captured on dc1"
date: 2026-11-14
status: draft
owner: test-engineer
ticket: T-1320
---

# T-1320: DirSync tombstone, recycled and member-delta shapes (dc1, Server 2025, Recycle Bin on)

Run under `with-dc1-lock`, as Administrator over verified LDAPS, through the real ChangeFeed handler
(`internal/connector/read/feed_windows_lab_test.go`, tags `lab windowslab`):

```bash
M=/home/khushi/AD/activeDIQ/lab/windows   # main checkout: a worktree has no gitignored env file
lab/windows/bin/with-dc1-lock -- env WIN_LAB_ENV=$M/.win-lab.env WIN_LAB_CA=$M/.win-lab-ca.pem WIN_LAB_DC_ADDR=<dc1 ip> \
  WIN_CAPTURE_DIR=$PWD/internal/directory/sync/testdata/windows \
  go test -count=1 -tags 'lab windowslab' ./internal/connector/read -run TestWinLabFeed -v
```

Result 2026-11-14: `TestWinLabFeedLifecycleShapes`, `TestWinLabFeedRecycledShape`, `TestWinLabFeedRangedMembers` PASS.

| Capture (`testdata/windows/`) | What it pins |
| --- | --- |
| `created-user`, `created-group`, `created-user-to-delete` | creation carries class, SID, account name, whenCreated, parent_guid; no `cn`, no `isDeleted` |
| `modified-user` | one attribute only |
| `member-added`, `member-removed` | DN-only values, no GUID (bug T-2038) |
| `member-added-ranged` | 1600 values in one attribute, no `;range=` suffix (211 KB) |
| `deleted-user` | tombstone DN, parent_guid = Deleted Objects, only `name` + `lastKnownParent`, no objectClass |
| `created-and-deleted-user` | create+delete in one poll: one DELETED change with the full attribute set |
| `recycled-object` | RECYCLED: tombstone DN, only `accountExpires`, `primaryGroupID`, `pwdLastSet` |

**Side effects on dc1 (restored or harmless).** Each test creates one OU and removes it. The recycled test sets
`msDS-DeletedObjectLifetime` on `CN=Directory Service,…` to 1 day, runs `doGarbageCollection`, and restores the
attribute (it was absent) in a `defer`; objects earlier tickets deleted days ago became **recycled** (irreversible,
lab leftovers). The test wraps the source so the feed's honest cookie-too-old pre-check (CC-FEED-10) does not
trip on the lowered lifetime: the DC's recycling needs a lifetime shorter than the object's age, in days.
Recycling a *fresh* object is impossible in a test run, so the recycled capture is of an older object and
`Test_windows_captured_cycle_gives_the_expected_inventory` re-addresses it to the deleted user (a derived fixture, said so in the test).
