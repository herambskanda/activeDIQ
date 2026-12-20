package alerts

import (
	"maps"
	"slices"
	"strconv"

	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
)

// details makes audit details in the strictly increasing key order the chain requires.
func details(m map[string]string) []chain.Detail {
	out := make([]chain.Detail, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, chain.Detail{Key: k, Value: m[k]})
	}
	return out
}

func countDetails(m map[string]string, c Counts) {
	for k, n := range map[string]int{"failed": c.Failed, "succeeded": c.Succeeded, "skipped": c.Skipped, "blocked": c.Blocked,
		"cancelled": c.Cancelled, "total": c.Total} {
		m["counts."+k] = strconv.Itoa(n)
	}
}
