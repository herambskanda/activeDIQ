package latency_test

import "testing"

// A trimmed EXPLAIN (ANALYZE, BUFFERS, SETTINGS, FORMAT JSON) of the fuzzy leg: a posting scan under an
// aggregate, a recheck lateral over the key table, planning, JIT and settings.
const fixturePlan = `[{
 "Plan": {"Node Type":"Limit","Actual Rows":5,"Actual Loops":1,"Actual Total Time":40.5,"Plans":[
  {"Node Type":"CTE Scan","Subplan Name":"CTE m_fuzzy","Actual Rows":10,"Actual Loops":1,"Actual Total Time":38.0,"Plans":[
    {"Node Type":"GroupAggregate","Actual Rows":10,"Actual Loops":1,"Actual Total Time":37.0,"Plans":[
      {"Node Type":"Index Only Scan","Relation Name":"inventory_search_trigrams","Index Name":"inventory_search_trigrams_pkey",
       "Actual Rows":2000,"Actual Loops":3,"Actual Total Time":9.0,"Heap Fetches":1500,"Shared Hit Blocks":100,"Shared Read Blocks":7},
      {"Node Type":"Index Scan","Relation Name":"inventory_search_keys","Index Name":"keys_pkey","Actual Rows":1,"Actual Loops":10,
       "Actual Total Time":0.5,"Rows Removed by Index Recheck":2,"Shared Hit Blocks":30,"Shared Read Blocks":0}]}]}]},
 "Settings": {"work_mem":"4MB","jit":"on"},
 "Planning Time": 1.5,
 "JIT": {"Functions": 20, "Timing": {"Generation": 1.0, "Inlining": 5.0, "Optimization": 8.0, "Emission": 6.0, "Total": 20.0}},
 "Execution Time": 41.0
}]`

func TestParsePlanKeepsPostingRowsTimesAndJIT(t *testing.T) {
	f, err := parsePlan([]byte(fixturePlan))
	if err != nil {
		t.Fatal(err)
	}
	if f.postRows != 6000 {
		t.Errorf("posting rows = %v, want 2000 rows x 3 loops = 6000", f.postRows)
	}
	if f.postScan != "Index Only Scan inventory_search_trigrams_pkey" {
		t.Errorf("posting scan = %q", f.postScan)
	}
	if f.postHeapFetches != 1500 {
		t.Errorf("heap fetches = %v", f.postHeapFetches)
	}
	if f.planMS != 1.5 || f.execTimeMS != 41.0 || f.jitMS != 20.0 || f.jitFuncs != 20 {
		t.Errorf("planning %v exec %v jit %v funcs %v", f.planMS, f.execTimeMS, f.jitMS, f.jitFuncs)
	}
	if f.settings["jit"] != "on" {
		t.Errorf("settings = %v", f.settings)
	}
	var post, agg *nodeFact
	for i := range f.nodes {
		switch f.nodes[i].relation + f.nodes[i].typ {
		case "inventory_search_trigramsIndex Only Scan":
			post = &f.nodes[i]
		case "GroupAggregate":
			agg = &f.nodes[i]
		}
	}
	if post == nil || agg == nil {
		t.Fatalf("nodes = %+v", f.nodes)
	}
	if post.ms != 27.0 || post.rows != 6000 || post.cte != "m_fuzzy" || post.read != 7 || post.hit != 100 {
		t.Errorf("posting node = %+v (ms is actual time x loops = 27)", *post)
	}
	if agg.ms != 37.0 {
		t.Errorf("aggregate ms = %v", agg.ms)
	}
}
