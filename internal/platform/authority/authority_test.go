package authority

import (
	"errors"
	"testing"
)

func TestUnionMergesAndFailsClosed(t *testing.T) {
	tg := TargetRef{Connection: "c", GUID: "g", Class: "user"}
	r1, r2 := Root{Kind: "ou", ID: "1"}, Root{Kind: "group", ID: "2"}
	a := FactsQuery{Target: tg, Roots: []Root{r1}, Tier0: true}
	b := FactsQuery{Target: tg, Roots: []Root{r2, r1}, Ancestry: true}
	u, err := a.Union(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Roots) != 2 || u.Roots[0] != r1 || u.Roots[1] != r2 || !u.Tier0 || !u.Ancestry || u.Target != tg {
		t.Fatalf("union = %+v", u)
	}
	if one, err := a.Union(); err != nil || len(one.Roots) != 1 || !one.Tier0 {
		t.Fatalf("union of one = %+v %v", one, err)
	}
	other := FactsQuery{Target: TargetRef{Connection: "c", GUID: "other", Class: "user"}}
	if _, err := a.Union(other); !errors.Is(err, ErrUnion) {
		t.Fatalf("different targets = %v", err)
	}
	// an unanswered root stays in the merged roots and is Unknown for the merged read
	f := Facts{Roots: map[Root]Membership{r1: Member}}
	found := false
	for _, r := range u.Roots {
		if r == r2 {
			found = true
			if f.Of(r) != Unknown {
				t.Fatal("unanswered merged root must be Unknown")
			}
		}
	}
	if !found {
		t.Fatal("merged query dropped a root")
	}
	if f.Of(r1) != Member {
		t.Fatal("answered root lost")
	}
	// the inputs are not modified
	if len(a.Roots) != 1 || len(b.Roots) != 2 {
		t.Fatal("input mutated")
	}
}
