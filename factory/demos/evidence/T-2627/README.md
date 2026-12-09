# T-2627 S1: where universal search time goes at 50,000 objects (2026-12-09)

Slice S1 of M2a-F2. Measurement only, no fix. Replaces the unverified "the statement alone is 120 ms" note.

Run: `ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 ACTIVEDIQ_SEARCH_LARGE_OUT=factory/demos/evidence/T-2627 go test ./internal/modules/directory/latency -run TestSearchPlanProfile50k -count=1 -timeout 120m -v`
(under the shared Docker lock). Full run log: `/home/khushi/AD/workflow/logs/m2a-f2-s1-profile.log` (EXIT=0).
Raw tables with per-node time, rows, loops and buffers: `search-profile-pg16.txt`, `search-profile-pg18.txt`.
Setup is the SE6 benchmark's own: app role, tenant set, container limited to 4 CPUs and 8 GB, ANALYZE of keys and objects, no VACUUM.
Host: 24 CPUs, shared, load 11.5 (pg16) and 5.9 (pg18) at start, so absolute numbers carry noise. 15 queries per class and caller; medians in ms.
"Statement" is planning + execution under EXPLAIN (ANALYZE, BUFFERS), the handler's exec mode (QueryExecModeExec) in the recorded run. The committed test uses pgx's default mode instead, because fitness-tenancy T5 forbids importing pgx in tests (found after the run); execution and JIT are planned the same, a re-run may differ in planning time by a few ms. EXPLAIN adds some instrumentation cost.

| pg | caller | class | handler | statement | JIT (inside execution) | planning | posting rows |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 16 | admin | exact | 297.4 | 258.6 | 165.4 | 6.5 | 60,973 |
| 16 | admin | prefix | 292.0 | 177.8 | 102.3 | 5.6 | 28,839 |
| 16 | admin | fuzzy1 | 246.3 | 170.1 | 90.9 | 4.3 | 48,586 |
| 16 | admin | nomatch | 27.2 | 12.0 | 0 | 5.7 | 1,896 |
| 16 | scoped | exact | 296.8 | 246.6 | 166.2 | 5.8 | 60,973 |
| 16 | scoped | prefix | 261.5 | 146.5 | 90.2 | 6.3 | 28,839 |
| 16 | scoped | fuzzy1 | 230.5 | 190.8 | 101.6 | 5.0 | 48,586 |
| 16 | scoped | nomatch | 26.8 | 12.7 | 0 | 6.1 | 1,896 |
| 18 | admin | exact | 243.9 | 201.3 | 121.6 | 6.9 | 60,973 |
| 18 | admin | prefix | 269.0 | 182.8 | 100.3 | 5.6 | 28,839 |
| 18 | admin | fuzzy1 | 224.5 | 161.7 | 90.7 | 4.6 | 48,586 |
| 18 | admin | nomatch | 14.9 | 9.6 | 0 | 4.6 | 1,896 |
| 18 | scoped | exact | 247.7 | 231.5 | 144.1 | 7.0 | 60,973 |
| 18 | scoped | prefix | 210.1 | 151.3 | 92.2 | 5.1 | 28,839 |
| 18 | scoped | fuzzy1 | 215.1 | 157.5 | 94.0 | 5.7 | 48,586 |
| 18 | scoped | nomatch | 18.4 | 12.2 | 0 | 8.5 | 1,896 |

(Scoped and admin read the same posting rows: the scope trims later, in the object join. Posting rows are the same on both versions: same seed.)

## Cause statement: points to branch A (JIT), with a smaller branch B share

1. JIT dominates the statement. For every class that misses (exact, prefix, fuzzy1) JIT compilation is 53-67% of execution time on both versions
   (e.g. pg16 admin exact: 165 of 254 ms; 100-156 functions compiled per query). Classes that do not JIT (nomatch, cost below the JIT threshold) take 10-27 ms.
   Planning is 4-9 ms: not the problem. Without JIT the statements would run in roughly 70-100 ms.
2. Planning is small, so dropping QueryExecModeExec (branch A, second half) is not indicated.
3. The posting scan is an index-only scan (inventory_search_trigrams_pkey, no sequential scans anywhere) reading 29k-61k posting rows. Branch C is not the leading cost:
   its share is the non-JIT remainder. The visibility map is mostly set (pg16 trigram table 10,011 of 11,252 pages all-visible; pg18 all pages) after the seed
   plus the benchmark's ANALYZE, with heap fetches of 35-1,774 per query; so it is not an index-only miss here. A production first sync without VACUUM is the A8 case, not measured in S1.
4. Branch B is a secondary cost: handler minus statement is 5-15 ms on nomatch (fixed overhead of the extra round trips, metadata query, freshness read)
   but 40-115 ms on exact/prefix/fuzzy1. That extra is not yet attributed: the handler also runs SearchMetadata as a second statement, which may JIT too
   and is not in the EXPLAIN. S2 should confirm this by timing it separately before choosing B; do the A fix first and re-measure.
5. Verdict for S2: branch A, `store.DisableJIT` (transaction-local) in the search transaction, then re-measure handler minus statement to see whether B is still needed.
   Expected effect on the statement alone: pg16 exact 254 -> about 90 ms. The handler total after A is not yet known.

Caveats: 15 queries per class and caller; shared host under load; the JIT cost figure is the engine's own reported Timing.Total, not inferred.
Seed took 26 min (pg16, load 11) and 15 min (pg18).
