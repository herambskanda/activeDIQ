package library_test

import (
	"encoding/json"
	"io/fs"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/reports/library"
)

// specSixteen are the 16 reports of reports-2a 6.2 (USR 5, PWD 3, GRP 4, CMP 2, OU 1, CTC 1).
var specSixteen = []string{"usr-01", "usr-02", "usr-03", "usr-04", "usr-05", "pwd-01", "pwd-02", "pwd-03",
	"grp-01", "grp-02", "grp-03", "grp-04", "cmp-01", "cmp-02", "ou-01", "ctc-01"}

// wantSixteenPresets is the total number of presets across the newest shipped version of the 16 reports.
// reports-2a 6.2 states 54 ME names over the 16 reports (the run plan's 91 is not in the spec). Counted from the
// embedded definitions, so the test needs no Postgres.
const wantSixteenPresets = 54

// wantLibraryPresets is the total across every shipped report (the 16 plus the 14 second-slice reports): the run plan's 91.
const wantLibraryPresets = 91

func Test_reports_library_preset_total_of_the_sixteen(t *testing.T) {
	files, err := fs.Glob(library.Shipped(), "*.json")
	if err != nil {
		t.Fatal(err)
	}
	newest := map[string]struct {
		version, presets int
	}{}
	for _, f := range files {
		b, err := fs.ReadFile(library.Shipped(), f)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			ID      string            `json:"id"`
			Version int               `json:"version"`
			Presets []json.RawMessage `json:"presets"`
		}
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if cur, ok := newest[d.ID]; !ok || d.Version > cur.version {
			newest[d.ID] = struct{ version, presets int }{d.Version, len(d.Presets)}
		}
	}
	all := 0
	for _, e := range newest {
		all += e.presets
	}
	if all != wantLibraryPresets {
		t.Errorf("presets across all %d shipped reports = %d, want %d", len(newest), all, wantLibraryPresets)
	}
	total := 0
	for _, id := range specSixteen {
		e, ok := newest[id]
		if !ok {
			t.Fatalf("%s is not in the shipped library", id)
		}
		total += e.presets
	}
	t.Logf("presets across the 16 spec reports: %d", total)
	if total != wantSixteenPresets {
		t.Errorf("presets across the 16 spec reports = %d, want %d", total, wantSixteenPresets)
	}
}
