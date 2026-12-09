# T-2627 S1: where universal search time goes at 50,000 objects (2026-12-09)

Slice S1 of M2a-F2. Measurement only, no fix. Replaces the unverified "the statement alone is 120 ms" note.

Run: `ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 ACTIVEDIQ_SEARCH_LARGE_OUT=$PWD/factory/demos/evidence/T-2627 go test ./internal/modules/directory/latency -run TestSearchPlanProfile50k -count=1 -timeout 150m -v`
(under the shared Docker lock; the output directory must be absolute, the test runs in its package directory). Re-recorded 2026-12-09 on commit 070c075ed (the S1 test as committed, pgx default exec mode,
timed-out 503 responses excluded from the handler median; none occurred, 0 of 15 in every row). Full run log: `run.log` (EXIT=0).
Raw tables with per-node time, rows, loops and buffers: `search-profile-pg16.txt`, `search-profile-pg18.txt`.
Setup is the SE6 benchmark's own: app role, tenant set, container limited to 4 CPUs and 8 GB, ANALYZE of keys and objects, no VACUUM.
Host: 24 CPUs, shared, load 1.2 (pg16) and 6.6 (pg18) at start, so absolute numbers carry noise. 15 queries per class and caller; medians in ms.
"Statement" is planning + execution under EXPLAIN (ANALYZE, BUFFERS) in pgx's default exec mode; EXPLAIN adds instrumentation cost, so it overstates the plain statement a little.
(An earlier recording in QueryExecModeExec, load 11.5 and 5.9, is replaced by this one; the cause did not change.)

| pg | caller | class | handler | statement | handler minus statement | execution | JIT (inside execution) | JIT share | planning | posting rows |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | admin | exact | 350.1 | 266.2 | 83.9 | 255.6 | 174.9 | 68% | 7.3 | 60,973 |
| 16 | admin | prefix | 306.4 | 186.7 | 119.6 | 182.3 | 102.1 | 56% | 5.3 | 28,839 |
| 16 | admin | fuzzy1 | 271.3 | 194.3 | 77.0 | 187.5 | 115.2 | 61% | 4.2 | 48,586 |
| 16 | admin | nomatch | 26.9 | 15.5 | 11.4 | 7.2 | 0.0 | 0% | 8.2 | 1,896 |
| 16 | scoped | exact | 304.0 | 262.7 | 41.3 | 253.0 | 159.7 | 63% | 7.0 | 60,973 |
| 16 | scoped | prefix | 247.0 | 171.0 | 75.9 | 165.3 | 100.1 | 61% | 6.0 | 28,839 |
| 16 | scoped | fuzzy1 | 282.3 | 167.0 | 115.3 | 162.7 | 105.7 | 65% | 5.2 | 48,586 |
| 16 | scoped | nomatch | 25.3 | 14.6 | 10.6 | 6.5 | 0.0 | 0% | 8.4 | 1,896 |
| 18 | admin | exact | 287.7 | 247.2 | 40.5 | 239.6 | 141.5 | 59% | 6.7 | 60,973 |
| 18 | admin | prefix | 231.5 | 164.8 | 66.7 | 161.8 | 101.0 | 62% | 5.6 | 28,839 |
| 18 | admin | fuzzy1 | 213.2 | 158.8 | 54.4 | 154.6 | 81.8 | 53% | 5.7 | 48,586 |
| 18 | admin | nomatch | 20.3 | 13.3 | 7.1 | 4.2 | 0.0 | 0% | 8.4 | 1,896 |
| 18 | scoped | exact | 244.8 | 209.6 | 35.2 | 204.2 | 148.5 | 73% | 7.7 | 60,973 |
| 18 | scoped | prefix | 255.4 | 155.9 | 99.5 | 146.8 | 103.5 | 71% | 7.7 | 28,839 |
| 18 | scoped | fuzzy1 | 202.6 | 128.1 | 74.6 | 124.3 | 85.2 | 69% | 5.0 | 48,586 |
| 18 | scoped | nomatch | 18.6 | 13.6 | 5.0 | 4.4 | 0.0 | 0% | 8.9 | 1,896 |

(Scoped and admin read the same posting rows: the scope trims later, in the object join. Posting rows are the same on both versions: same seed.)

## Cause statement: points to branch A (JIT)

1. JIT dominates the statement. For every class that misses (exact, prefix, fuzzy1) JIT compilation is 53-73% of execution time on both versions
   (e.g. pg16 admin exact: 175 of 256 ms; 82-156 functions compiled per query). nomatch (cost below the JIT threshold) takes 13-16 ms and does not JIT.
   Planning is 4-9 ms: not the problem. Without JIT the statements would run in roughly 60-110 ms.
2. Planning is small, so dropping QueryExecModeExec (branch A, second half) is not indicated.
3. The posting scan is an index-only scan (inventory_search_trigrams_pkey, no sequential scan in any of the 16 rows) reading 29k-61k posting rows.
   Branch C is not the leading cost. Visibility map after the seed and the benchmark's ANALYZE: pg16 trigram table 10,944 of 11,252 pages all-visible,
   pg18 10,331 of 10,331, heap fetches 71-1,343 per query. A production first sync without VACUUM is the A8 case, not measured in S1.
4. Handler minus statement is 5-11 ms on nomatch but 35-120 ms on exact/prefix/fuzzy1. See the S2 finding below.
5. Verdict: branch A, `store.DisableJIT` (transaction-local) in the search transaction, then re-measure.

Caveats: 15 queries per class and caller; shared host under load; the JIT figure is the engine's own reported Timing.Total, not inferred.
Seed took 28 min (pg16) and 15 min (pg18).
