package apihost

import (
	"encoding/json/v2"
	"sort"
	"strings"
	"testing"
)

// TestEveryDiscriminatorMapsKindToVariant is the T-1747 contract check on the served document: every
// oneOf discriminator carries a mapping whose keys are exactly the wire kind values (the const of
// each variant's kind), so a generated client switches on what the server sends ("text"), not on a
// schema name ("ReportCellText").
func TestEveryDiscriminatorMapsKindToVariant(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				OneOf []struct {
					Ref string `json:"$ref"`
				} `json:"oneOf"`
				Discriminator *struct {
					PropertyName string            `json:"propertyName"`
					Mapping      map[string]string `json:"mapping"`
				} `json:"discriminator"`
				Properties map[string]struct {
					Const string `json:"const"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(embeddedDocument, &doc); err != nil {
		t.Fatal(err)
	}
	const pfx = "#/components/schemas/"
	unions := 0
	for name, s := range doc.Components.Schemas {
		if len(s.OneOf) == 0 {
			continue
		}
		unions++
		if s.Discriminator == nil || s.Discriminator.PropertyName != "kind" {
			t.Errorf("%s: oneOf without a kind discriminator", name)
			continue
		}
		want := map[string]string{}
		for _, v := range s.OneOf {
			vn := strings.TrimPrefix(v.Ref, pfx)
			want[doc.Components.Schemas[vn].Properties["kind"].Const] = pfx + vn
		}
		got := s.Discriminator.Mapping
		var diffs []string
		for k, v := range want {
			if got[k] != v {
				diffs = append(diffs, k+" -> "+v+" (found "+got[k]+")")
			}
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				diffs = append(diffs, k+" names no variant")
			}
		}
		sort.Strings(diffs)
		if len(diffs) > 0 {
			t.Errorf("%s: discriminator mapping differs from the variants' kind consts: %v", name, diffs)
		}
	}
	if unions == 0 {
		t.Fatal("no oneOf unions found in the embedded document; the test reads the wrong shape")
	}
}
