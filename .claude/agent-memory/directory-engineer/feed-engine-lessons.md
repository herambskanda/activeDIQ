---
name: feed-engine-lessons
description: T-1319 FeedCycle — cookie encoding, NeedsRead ordering, test rig recipe, full-package runtime
metadata:
  type: project
---

- The cursor's Cookie bytes are the whole serialized `FeedCookie` (resume needs issuer, USN, format version); `ChangeFeedReader.Read` takes a `*FeedCookie`.
- Batch with `NeedsRead`: commit the apply WITHOUT the cookie, read by GUID (Or of `objectGUID` equals, root = NC head, pinned to the batch's DC), then Ingest + Advance in one tx. A second empty `Apply` records the pass/gate once the batch is whole (first Apply uses MoreBatches=true).
- Test rig: `feedRig` = FullCycle on a 60-object fake forest, then a fake `FeedSource`; `guidReader` wraps the fake connector and answers the Or-filter search. `-run TestFeedCycle` ≈ 45 s; the whole sync package ≈ 20 min (use `-timeout 40m`, background).
- Pre-existing red: `tools/fitness/api` (reverifyStepUp policy row).
- Open: FullCycle does not prime before scanning (T-2034); read users get no primary-group edge (T-2035); job wiring (T-2036).
- Merge (2026-11-23): main's `IncrementalCycle` (T-1198) superseded my `FeedCycle`; the by-GUID read now lives in `engine_incremental_read.go` and `incCycle.batch` (first Apply MoreBatches=true/no PassNCs, then an empty Apply with real options when nothing needs reading). Tests: `engine_incremental_read_test.go` (`guidReader` must also pass `Read` through). `-run TestIncremental` ≈ 3 min.
