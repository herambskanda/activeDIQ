package store

import (
	"regexp"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
)

// The constant party predicate must say what requests.PartyPredicate says: the same tenant test and the
// same three ways of being a party, over the same columns. (TestPredicatesMatchRequestsFragments proves
// the row sets equal in PostgreSQL.) The alias r. is the only difference.
func TestPartyConstantNamesTheFragmentsColumns(t *testing.T) {
	frag, err := requests.PartyPredicate(requests.Viewer{Tenant: "t", Principal: "p"}, requests.DefaultColumns, 1)
	if err != nil {
		t.Fatal(err)
	}
	col := regexp.MustCompile(`[a-z_]+_?(?:assignees|id|state)\b`)
	want := map[string]bool{}
	for _, c := range col.FindAllString(frag.SQL, -1) {
		want[c] = true
	}
	got := strings.ReplaceAll(partyR, "r.", "")
	for c := range want {
		if !strings.Contains(got, c) {
			t.Errorf("party constant lacks column %s of the fragment %q", c, frag.SQL)
		}
	}
	if len(frag.Args) != 4 || strings.Count(frag.SQL, "ANY(") != 2 {
		t.Errorf("fragment shape changed (args %d): update partyR with it: %s", len(frag.Args), frag.SQL)
	}
	admin, _ := requests.PartyPredicate(requests.Viewer{Tenant: "t", Principal: "p", Admin: true}, requests.DefaultColumns, 1)
	if strings.Contains(admin.SQL, "requester_id") || !strings.Contains(partyR, "$3::boolean OR") {
		t.Errorf("admin handling changed: fragment %q", admin.SQL)
	}
}
