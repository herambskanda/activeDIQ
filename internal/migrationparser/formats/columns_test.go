package formats

import (
	"bytes"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// With Columns set the parser returns the header cells and nothing from any data row.
func TestColumnsModeReturnsOnlyTheHeader(t *testing.T) {
	j := job
	j.Columns = true
	var got []string
	err := All()["csv"](bytes.NewReader([]byte("givenName, sn ,samAccountName\nTesty,McExample,testy\nSample,Person,sample\n")), j, func(r wire.Record) error {
		if r.Kind != wire.KindColumn || r.Script != "" {
			t.Errorf("record %+v", r)
		}
		got = append(got, r.Ref+"="+r.Name)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"t1c1=givenName", "t1c2=sn", "t1c3=samAccountName"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
