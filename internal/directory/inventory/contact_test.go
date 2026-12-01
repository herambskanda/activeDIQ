package inventory_test

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func (e *env) contactFacts(t *testing.T, g string, since time.Time) inventory.ContactFacts {
	t.Helper()
	var cf inventory.ContactFacts
	r := inventory.NewReader(e.db, nil)
	var err error
	cf, err = r.ContactFacts(context.Background(), e.a, e.adA, inventory.GUID(g), []string{"mail", "mobile"}, since)
	if err != nil {
		t.Fatalf("contact facts: %v", err)
	}
	return cf
}

// ENH-09 4.13 fallback: a change record for mail after the cut-off marks mail changed; mobile, untouched,
// is not; an unknown object is not observed.
func Test_contact_facts_changed_since(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		u := sSrchUser(1, "ann", "Ann A")
		u.Attributes = map[string]any{"mail": "ann@example.test", "mobile": "+15550100"}
		if _, err := e.populate(t, e.adA, hBase, u); err != nil {
			t.Fatal(err)
		}
		// The baseline pass writes no change row: nothing changed, values are synced.
		cf := e.contactFacts(t, hGUID(1, 1), hBase.Add(-time.Hour))
		if !cf.Observed || cf.Synced["mail"] != "ann@example.test" || cf.Synced["mobile"] != "+15550100" || len(cf.ChangedSince) != 0 {
			t.Fatalf("baseline %+v", cf)
		}
		if err := e.pass(t, e.adA, hDom, hBase.Add(30*time.Minute)); err != nil {
			t.Fatal(err)
		}
		u.Attributes = map[string]any{"mail": "evil@example.test", "mobile": "+15550100"}
		if _, err := e.populate(t, e.adA, hBase.Add(time.Hour), u); err != nil {
			t.Fatal(err)
		}
		cf = e.contactFacts(t, hGUID(1, 1), hBase)
		if !cf.ChangedSince["mail"] || cf.ChangedSince["mobile"] || cf.Synced["mail"] != "evil@example.test" {
			t.Fatalf("after edit %+v", cf)
		}
		if cf = e.contactFacts(t, hGUID(1, 1), hBase.Add(2*time.Hour)); len(cf.ChangedSince) != 0 {
			t.Fatalf("an edit older than the cut-off still counts: %+v", cf)
		}
		if cf = e.contactFacts(t, hGUID(1, 9), hBase); cf.Observed {
			t.Fatalf("unknown object observed: %+v", cf)
		}
	})
}
