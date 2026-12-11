package contract

import (
	_ "embed"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Where a shape came from.
const (
	Unverified = "unverified" // assumed from community sources
	Recorded   = "recorded"   // taken from a recorded run against a real instance
)

// Shape is what one call of the contract answers: status, the headers that matter and, per JSON path, a type.
type Shape struct {
	ID      string            `json:"id"`
	Source  string            `json:"source"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    map[string]string `json:"body"`
}

//go:embed shapes.json
var shapesJSON []byte

// Shapes returns the committed shapes.json.
func Shapes() ([]Shape, error) {
	var f struct {
		Entries []Shape `json:"entries"`
	}
	if err := json.Unmarshal(shapesJSON, &f, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("contract: shapes.json: %w", err)
	}
	seen := map[string]bool{}
	for _, s := range f.Entries {
		if seen[s.ID] || (s.Source != Unverified && s.Source != Recorded) {
			return nil, fmt.Errorf("contract: shapes.json: entry %q is repeated or has source %q", s.ID, s.Source)
		}
		seen[s.ID] = true
	}
	return f.Entries, nil
}

func jsonType(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case nil:
		return "null"
	}
	return "unknown"
}

// walk records the type at every path; array elements share one path, and disagreeing types read "mixed".
func walk(into map[string]string, path string, v any) {
	t := jsonType(v)
	if old, ok := into[path]; ok && old != t {
		t = "mixed"
	}
	into[path] = t
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			walk(into, strings.TrimPrefix(path+"."+k, "."), e)
		}
	case []any:
		for _, e := range x {
			walk(into, path+"[]", e)
		}
	}
}

// Observe returns the shape of every recorded call, in the order first seen.
func Observe(r Recording) []Shape {
	var out []Shape
	for _, x := range r.Exchanges {
		if x.Key == "" {
			continue
		}
		s := Shape{ID: x.Key, Source: Unverified, Status: x.Status, Headers: map[string]string{}, Body: map[string]string{}}
		for name, v := range x.Headers {
			if name == "Content-Type" {
				s.Headers[name] = v
			} else if _, err := strconv.Atoi(v); err == nil {
				s.Headers[name] = "int"
			} else {
				s.Headers[name] = "string"
			}
		}
		if x.Body != nil {
			walk(s.Body, "", x.Body)
		}
		out = append(out, s)
	}
	return out
}

// Compare reports every difference between the expected shapes and the observed ones, in either direction.
func Compare(want, got []Shape) []string {
	var diff []string
	byID := map[string]Shape{}
	for _, s := range got {
		byID[s.ID] = s
	}
	expected := map[string]bool{}
	for _, w := range want {
		expected[w.ID] = true
		g, ok := byID[w.ID]
		if !ok {
			diff = append(diff, fmt.Sprintf("%s (%s): no call answered this shape", w.ID, w.Source))
			continue
		}
		if w.Status != g.Status {
			diff = append(diff, fmt.Sprintf("%s (%s): status %d, observed %d", w.ID, w.Source, w.Status, g.Status))
		}
		diff = append(diff, compareMap(w, "header", w.Headers, g.Headers)...)
		diff = append(diff, compareMap(w, "field", w.Body, g.Body)...)
	}
	for _, g := range got {
		if !expected[g.ID] {
			diff = append(diff, g.ID+": observed but not in shapes.json")
		}
	}
	return diff
}

func compareMap(w Shape, what string, want, got map[string]string) []string {
	var diff []string
	all := maps.Clone(want)
	if all == nil {
		all = map[string]string{}
	}
	maps.Copy(all, got)
	for _, k := range slices.Sorted(maps.Keys(all)) {
		a, inWant := want[k]
		b, inGot := got[k]
		if inWant != inGot || a != b {
			diff = append(diff, fmt.Sprintf("%s (%s): %s %q: expected %q, observed %q", w.ID, w.Source, what, k, a, b))
		}
	}
	return diff
}

// Merge replaces assumed shapes by recorded ones of the same ID, which are then marked Recorded.
func Merge(base, recorded []Shape) []Shape {
	out := slices.Clone(base)
	for _, r := range recorded {
		r.Source = Recorded
		if i := slices.IndexFunc(out, func(s Shape) bool { return s.ID == r.ID }); i >= 0 {
			out[i] = r
		} else {
			out = append(out, r)
		}
	}
	return out
}
