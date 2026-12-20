package requests

import "testing"

func TestParseSort(t *testing.T) {
	for in, want := range map[string]Sort{
		"":        {Field: SortSubmitted, Desc: true},
		"number":  {Field: SortNumber},
		"-kind":   {Field: SortKind, Desc: true},
		"state":   {Field: SortState},
		"-number": {Field: SortNumber, Desc: true},
	} {
		if got, ok := ParseSort(in); !ok || got != want {
			t.Errorf("ParseSort(%q) = %+v, %v; want %+v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"-", "requester", "--number", "number; DROP TABLE x"} {
		if _, ok := ParseSort(bad); ok {
			t.Errorf("ParseSort(%q) accepted", bad)
		}
	}
	if (Sort{}).OrDefault() != (Sort{Field: SortSubmitted, Desc: true}) {
		t.Error("zero sort is not newest first")
	}
}
