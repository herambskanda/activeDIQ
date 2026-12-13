package server

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/operation"
)

const composableFile = "../../../tools/fitness/operation/composable.json"

type composableList struct {
	About      string                                      `json:"about"`
	Composable []operation.ActionID                        `json:"composable"`
	Composites map[operation.ActionID][]operation.ActionID `json:"composites"`
}

// composableDrift lists every difference between the catalogue and composable.json (O5).
func composableDrift(catalogue []operation.Descriptor, file composableList) []string {
	var out []string
	composable := map[operation.ActionID]bool{}
	composites := map[operation.ActionID][]operation.ActionID{}
	for _, d := range catalogue {
		if d.Composable {
			composable[d.ID] = true
		}
		if d.Target == operation.TargetComposite {
			composites[d.ID] = d.Members
		}
	}
	listed := map[operation.ActionID]bool{}
	for _, id := range file.Composable {
		listed[id] = true
		if !composable[id] {
			out = append(out, fmt.Sprintf("composable.json lists %q, which is no Composable Action", id))
		}
	}
	for id := range composable {
		if !listed[id] {
			out = append(out, fmt.Sprintf("%q is Composable and not listed in composable.json", id))
		}
	}
	sorted := func(ids []operation.ActionID) []operation.ActionID { return slices.Sorted(slices.Values(ids)) }
	for id, members := range composites {
		if want, ok := file.Composites[id]; !ok || !slices.Equal(sorted(members), sorted(want)) {
			out = append(out, fmt.Sprintf("composite %q has Members %v, composable.json says %v", id, members, want))
		}
	}
	for id := range file.Composites {
		if _, ok := composites[id]; !ok {
			out = append(out, fmt.Sprintf("composable.json lists composite %q, which is not registered", id))
		}
	}
	slices.Sort(out)
	return out
}

func Test_composable_catalogue_matches_file(t *testing.T) {
	f, err := os.Open(composableFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var file composableList
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		t.Fatal(err)
	}
	for _, v := range composableDrift(catalogue(t), file) {
		t.Error(v)
	}
}

func Test_composable_drift_check_bites(t *testing.T) {
	member := operation.Descriptor{ID: "test.member.a", Composable: true}
	comp := operation.Descriptor{ID: "test.composite.run", Target: operation.TargetComposite, Members: []operation.ActionID{member.ID}}
	both := []operation.Descriptor{member, comp}
	listed := composableList{Composable: []operation.ActionID{member.ID},
		Composites: map[operation.ActionID][]operation.ActionID{comp.ID: {member.ID}}}
	if v := composableDrift(both, listed); len(v) != 0 {
		t.Fatalf("matching list reported drift: %v", v)
	}
	wider := comp
	wider.Members = []operation.ActionID{member.ID, "test.member.b"}
	for name, got := range map[string][]string{
		"unlisted member and composite": composableDrift(both, composableList{}),
		"stale rows":                    composableDrift(nil, listed),
		"members differ":                composableDrift([]operation.Descriptor{member, wider}, listed),
	} {
		if len(got) == 0 {
			t.Errorf("%s: no drift reported", name)
		}
	}
}
