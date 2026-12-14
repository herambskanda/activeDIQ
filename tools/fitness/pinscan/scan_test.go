package main

import (
	"strings"
	"testing"
)

// TestPlantedUnpinnedReadIsFlagged runs the scanner on testdata/planted, a module with one pinned read
// and one planted read that passes no pins. The planted one must be UNPINNED, the other must not.
func TestPlantedUnpinnedReadIsFlagged(t *testing.T) {
	for _, cg := range []string{"cha", "vta"} {
		cfg := Config{
			Dir:       "testdata/planted",
			Patterns:  []string{"./..."},
			Roots:     []RootSpec{{PkgSuffix: "planted/op", Recv: "Runner", Func: `^Submit$`, Phase: "submit"}},
			ReadNames: []string{"Object"}, ReadSigTypes: []string{"authority.Pins"},
			CG: cg,
		}
		res, err := scan(cfg)
		if err != nil {
			t.Fatalf("%s: %v", cg, err)
		}
		if len(res.Sites) != 2 {
			t.Fatalf("%s: want 2 sites, got %d: %+v", cg, len(res.Sites), res.Sites)
		}
		for _, s := range res.Sites {
			planted := strings.Contains(s.Caller, "advisory")
			if planted && s.Class != "UNPINNED" {
				t.Errorf("%s: planted read at %v classed %q, want UNPINNED", cg, s.Pos, s.Class)
			}
			if !planted && s.Class == "UNPINNED" {
				t.Errorf("%s: pinned read at %v wrongly UNPINNED", cg, s.Pos)
			}
			if len(s.Phases) != 1 || s.Phases[0] != "submit" {
				t.Errorf("%s: phases %v, want [submit]", cg, s.Phases)
			}
		}
	}
}
