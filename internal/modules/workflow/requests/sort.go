package requests

import "strings"

// SortField is what a list of Requests is ordered by.
type SortField string

const (
	SortSubmitted SortField = "submitted"
	SortNumber    SortField = "number"
	SortKind      SortField = "kind"
	SortState     SortField = "state"
)

// Sort is a list order; the Request number breaks ties in the same direction. The zero value is the
// default, newest first.
type Sort struct {
	Field SortField
	Desc  bool
}

// OrDefault resolves the zero value.
func (s Sort) OrDefault() Sort {
	if s.Field == "" {
		return Sort{Field: SortSubmitted, Desc: true}
	}
	return s
}

// ParseSort reads the sort query value (a leading minus is descending); empty is the default.
func ParseSort(v string) (Sort, bool) {
	if v == "" {
		return Sort{}.OrDefault(), true
	}
	name, desc := strings.CutPrefix(v, "-")
	switch f := SortField(name); f {
	case SortSubmitted, SortNumber, SortKind, SortState:
		return Sort{Field: f, Desc: desc}, true
	}
	return Sort{}, false
}
