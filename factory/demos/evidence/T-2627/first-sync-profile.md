# T-2627 S3: where a first sync spends its time (M2a-F2)

Status: harness written, NOT yet run. The measured tables are appended below by the run in "How to run". Until then
the analysis section is from recorded numbers and code reading only; nothing here is a measurement of this slice.

## What already exists (recorded numbers)

| Figure | Value | Rate | Where recorded |
| --- | --- | --- | --- |
| Samba lab, 5,022 users, whole first sync | 6 min 15 s | about 13/s | /home/khushi/AD/workflow/context/m2a-audit-carried.md section 5 (tracker line 154) |
| dc1, about 12,500 objects | about 6 min | about 35/s | same file |
| Populator only, 50,000 objects (latency seed, batches of 1,000, fsync off, no LDAP) | 25 min pg16, 12 min 48 s pg18 | 33/s, 65/s | same file (T-1102 evidence); evidence README here says 28 and 15 min on the re-run |
| "17 objects/s" | no object count recorded | unknown | audit file: cannot be checked; do not quote |
| lock10/lock11 "sync (54 min)" | the Go test run of the sync package (many tests), not one first sync | not a rate | /home/khushi/AD/workflow/trackers/M2a.md lines 368-387 |
| T-1611 finding | JIT on the recursive walks made a 5,000-object Populate batch 25 s to minutes past about 35,000 objects; about 1.15 s per call | n/a | factory/T-1611 objects.go comment; plans/M2a-F2.md line 96 |

## What the numbers say

1. The Populator alone does 33-65/s at 50k; the Samba lab 5k tier does about 13/s end to end. The slower tier is the one with
   the smaller table, so table growth (which T-1611 targets) cannot explain the lab number. The gap is outside Populate: the
   connector read, and the per-user password-change read (candidate 5: 8 reads in flight, one LDAP round trip per user,
   sync/engine_pwchange.go). That read is the leading suspect for the lab figure and is not measurable without the lab.
2. Inside Populate the Populator-only runs imply 15-30 ms per object. Candidates 1-4 and JIT are not split in any
   recorded number. Only T-1611's JIT/repairCompleteness remark exists, and it concerns scale past 35k, not the 5k tier.
3. Missing: the time split per candidate; JIT on vs off at 5k; the Samba lab split between LDAP read, pwchange read and writes.

## Harness

internal/directory/inventory/first_sync_profile_test.go, `TestProfileFirstSync`. Skips unless ADIQ_FIRST_SYNC_PROFILE_OBJECTS is set.
It calls Populate in batches of 500 (the sync engine's IngestBatchSize), one tenant transaction each, on a connection with no
completed pass (history off, as in a first sync), and times every statement through a wrapper around store.Tx, grouped by SQL text:

1. per-object upsert; 2. repairCompleteness (and rewriteDescendants); 3. member and primary-group edge statements, group dirty marks;
4. RefreshClosure statements (once per batch); search-key write; other. Go time between statements is the remainder.
Three passes on fresh databases: parents first with default JIT; the same with store.DisableJIT in each transaction; children first
(objects before their OUs, the order that makes repairCompleteness walk). Shape: 1% OUs two levels deep, 5% groups of 25 members
(every tenth nests another group), the rest users, every user with Domain Users as primary group.
Not measured here: candidate 5 (connector read) and LDAP; the plan's pg_stat_statements (the test container does not load it).
The wrapper gives the same per-statement totals without changing the server. EXPLAIN of a candidate: add it once the split
names one (S3 close-out), run by hand on the same database.

## How to run (one Postgres container, under the lock, 5k tier first)

```
cd /home/khushi/AD/.leads/m2a-f2-s3 && ACTIVEDIQ_TEST_PG_VERSIONS=18 ADIQ_FIRST_SYNC_PROFILE_OBJECTS=5000 \
ADIQ_FIRST_SYNC_PROFILE_OUT=$PWD/factory/demos/evidence/T-2627/first-sync-profile.md \
flock -o /home/khushi/AD/workflow/.docker.lock go test ./internal/directory/inventory -run '^TestProfileFirstSync$' -count=1 -timeout 40m -v
```

Expected about 3 passes of 1-3 minutes at 5k (about 10 min at 33/s). If the rate is flat, re-run with ADIQ_FIRST_SYNC_PROFILE_OBJECTS=20000
(about 3 x 10 min on pg18 if the rate holds; add 16 by dropping ACTIVEDIQ_TEST_PG_VERSIONS only if time allows). Output is appended to this file.

## Decision rule (plan S4)

Build S4 only if one function dominates and the fix is under 4 h. If the split shows Populate is a small part at 5k, the cost is the
connector read; then the fix is outside the store and S4 is a follow-up ticket, not built.

## Measured results

Run 15 Dec 2026, 11:4x IST, pg18, 5,000 objects, log workflow/logs/m2a-s3-profile.log.

Conclusion (orchestrator): Populate alone takes 114-126 s for 5,001 objects (about 40 objects/s, JIT off about 7% faster).
Cost does not grow with table size (batches 10 s in the middle, last batch the same or one slow outlier). About 70% of the time shows as
"Go work between statements", but the per-object upsert is one batched statement per 500 rows, so the wrapper cannot
attribute its time: that bucket probably holds the upsert itself and is NOT proof of Go-side cost. Measured and attributed:
repairCompleteness 10-12%, member/primary-group edges 15-17%, closure refresh 1-3%.
The Samba lab took 6 min 15 s for 5,022 users (about 13/s), so about two thirds of a lab first sync is outside Populate (LDAP read, per-user reads).
No single function under 4 h is shown to be the fix, so S4 is NOT built; follow-up ticket candidate: split the upsert time out of the unattributed bucket, then decide.

## PostgreSQL 18, 5000 objects requested

### parents first, JIT default

objects 5001, seconds 122.2, rate 40.9 objects/s, 10 batches of 500.

| candidate | statements | seconds | share of Populate |
| --- | ---: | ---: | ---: |
| 1 upsert (per object) | 5001 | 0.08 | 0% |
| 2 repairCompleteness | 5001 | 15.16 | 12% |
| 3 member/primary-group edges | 15898 | 18.89 | 15% |
| 3b group dirty marks | 250 | 0.15 | 0% |
| 4 closure refresh (per batch) | 82 | 3.67 | 3% |
| search keys | 11 | 0.00 | 0% |
| other | 11048 | 0.09 | 0% |
| Go work between statements (validate, key build) | | 84.16 | 69% |

Populate inside the transaction 122.2 s of 122.2 s total (the rest is begin/commit, set tenant, JIT setting).

Batch time (500 objects): first 21.90 s, middle 11.36 s, last 9.87 s, median 11.36 s, max 21.90 s. A last batch much slower than the first means cost grows with table size.

### parents first, JIT off in the transaction

objects 5001, seconds 114.2, rate 43.8 objects/s, 10 batches of 500.

| candidate | statements | seconds | share of Populate |
| --- | ---: | ---: | ---: |
| 1 upsert (per object) | 5001 | 0.08 | 0% |
| 2 repairCompleteness | 5001 | 11.31 | 10% |
| 3 member/primary-group edges | 15898 | 18.45 | 16% |
| 3b group dirty marks | 250 | 0.14 | 0% |
| 4 closure refresh (per batch) | 82 | 3.05 | 3% |
| search keys | 11 | 0.00 | 0% |
| other | 11048 | 0.09 | 0% |
| Go work between statements (validate, key build) | | 81.03 | 71% |

Populate inside the transaction 114.1 s of 114.2 s total (the rest is begin/commit, set tenant, JIT setting).

Batch time (500 objects): first 21.40 s, middle 10.17 s, last 9.57 s, median 10.47 s, max 21.40 s. A last batch much slower than the first means cost grows with table size.

### children first, JIT default

objects 5001, seconds 126.3, rate 39.6 objects/s, 10 batches of 500.

| candidate | statements | seconds | share of Populate |
| --- | ---: | ---: | ---: |
| 1 upsert (per object) | 5001 | 0.09 | 0% |
| 2 repairCompleteness | 5001 | 15.15 | 12% |
| 3 member/primary-group edges | 15898 | 21.91 | 17% |
| 3b group dirty marks | 250 | 0.19 | 0% |
| 4 closure refresh (per batch) | 73 | 0.94 | 1% |
| search keys | 11 | 0.00 | 0% |
| other | 11048 | 0.10 | 0% |
| Go work between statements (validate, key build) | | 87.89 | 70% |

Populate inside the transaction 126.3 s of 126.3 s total (the rest is begin/commit, set tenant, JIT setting).

Batch time (500 objects): first 9.90 s, middle 12.00 s, last 28.24 s, median 11.14 s, max 28.24 s. A last batch much slower than the first means cost grows with table size.

