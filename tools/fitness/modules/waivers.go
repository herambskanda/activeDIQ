package main

import (
	"fmt"
	"strings"
)

// A waiver records one known import-rule violation that predates the rule being enforced on main
// (ADR-0017). It is a ratchet, not an exemption:
//   - it matches one (rule, file, imported package), so a new violation anywhere else still fails;
//   - a waiver that no longer matches a violation fails the build (W1), so a fixed violation must delete
//     its row and the list only ever shrinks;
//   - every row names the ticket that retires it.
type waiver struct {
	Rule   string // 2.2, 2.4 or 2.5
	File   string // repository-relative file that carries the import
	Target string // the imported package, repository-relative
	Ticket string // the ticket that removes the waiver
}

// waivers is the closed list (ADR-0017). Do not add to it: fix the import, or amend the rule by ADR.
var waivers = []waiver{ // empty: main retired every row (T-2186, T-2187, T-2188); the ratchet stays for ADR-0017
}

// applyWaivers drops the violations a waiver covers and adds a W1 violation for every waiver that
// covers nothing.
func applyWaivers(vs []Violation, ws []waiver) []Violation {
	used := make([]bool, len(ws))
	var out []Violation
	for _, v := range vs {
		file, _, _ := strings.Cut(v.Pos, ":")
		covered := false
		for n, w := range ws {
			if w.Rule == v.Rule && w.File == file && w.Target == v.Target {
				used[n], covered = true, true
			}
		}
		if !covered {
			out = append(out, v)
		}
	}
	for n, w := range ws {
		if !used[n] {
			out = append(out, Violation{Rule: "W1", Pos: w.File, Msg: fmt.Sprintf("stale waiver (rule %s, imports %s, retired by %s): the violation is gone, delete the row from waivers.go", w.Rule, w.Target, w.Ticket)})
		}
	}
	return out
}

// activeWaivers is what Check applies. Fixture tests, which build synthetic trees, set it to nil.
var activeWaivers = waivers
