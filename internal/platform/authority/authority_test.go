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
	// a root unknown for either permission stays unknown for the merged query
	f := Facts{Roots: map[Root]Membership{r1: Member}}
	if f.Of(r2) != Unknown {
		t.Fatal("unanswered root must be Unknown")
	}
	for _, r := range u.Roots {
		if r == r2 && f.Of(r) != Unknown {
			t.Fatal("merged root lost")
		}
	}
	// the inputs are not modified
	if len(a.Roots) != 1 || len(b.Roots) != 2 {
		t.Fatal("input mutated")
	}
}
