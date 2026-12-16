package server

import (
	"slices"
	"testing"
)

// A deleted object is judged by its last known parent; anything unproven is incomplete.
func TestLastKnownFacts(t *testing.T) {
	const obj, nc, par, top = "o", "n", "p", "t"
	for name, c := range map[string]struct {
		parent   string
		anc      []string
		complete bool
		want     []string
		ok       bool
	}{
		"live parent":           {par, []string{top, nc}, true, []string{par, top, nc}, true},
		"parent is the nc head": {nc, nil, false, []string{nc}, true},
		"parent not provable":   {par, nil, false, []string{par}, false},
		"no parent":             {"", nil, false, nil, false},
		"own parent":            {obj, nil, true, nil, false},
		"chain holds object":    {par, []string{obj, nc}, true, []string{par, obj, nc}, false},
	} {
		got := lastKnownFacts(obj, nc, c.parent, c.anc, c.complete)
		if got.AncestorsComplete != c.ok || got.Exists != (c.want != nil) || !slices.Equal(got.Ancestors, c.want) {
			t.Errorf("%s: %+v, want %v complete=%v", name, got, c.want, c.ok)
		}
	}
}
