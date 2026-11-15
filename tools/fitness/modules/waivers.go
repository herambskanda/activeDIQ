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
var waivers = []waiver{
	// compose/server names three modules that were never put behind the generated list (T-2186).
	{"2.5", "internal/compose/server/attestation.go", "internal/modules/connections", "T-2186"},
	{"2.5", "internal/compose/server/attestation_http_test.go", "internal/modules/connections", "T-2186"},
	{"2.5", "internal/compose/server/authzaudit_test.go", "internal/modules/directory", "T-2186"},
	{"2.5", "internal/compose/server/directory.go", "internal/modules/directory", "T-2186"},
	{"2.5", "internal/compose/server/directory.go", "internal/modules/search", "T-2186"},
	{"2.5", "internal/compose/server/entra/entra.go", "internal/modules/connections", "T-2186"},
	{"2.5", "internal/compose/server/entra/entra_test.go", "internal/modules/connections", "T-2186"},
	{"2.5", "internal/compose/server/readscopes.go", "internal/modules/directory", "T-2186"},
	{"2.5", "internal/compose/server/search_scope_pg_test.go", "internal/modules/search", "T-2186"},
	{"2.5", "internal/compose/server/signin_hardening_pg_test.go", "internal/modules/directory", "T-2186"},
	{"2.5", "internal/compose/server/signin_pg_test.go", "internal/modules/directory", "T-2186"},
	{"2.5", "internal/compose/server/signin_webauthn_pg_test.go", "internal/modules/directory", "T-2186"},
	// modules/directory <-> modules/search and modules/ad -> modules/objects share types directly (T-2187).
	{"2.4", "internal/modules/ad/lifecycle.go", "internal/modules/objects", "T-2187"},
	{"2.4", "internal/modules/ad/lifecycle_test.go", "internal/modules/objects", "T-2187"},
	{"2.4", "internal/modules/directory/search.go", "internal/modules/search", "T-2187"},
	{"2.4", "internal/modules/directory/search_handler_test.go", "internal/modules/search", "T-2187"},
	{"2.4", "internal/modules/search/latency/world_test.go", "internal/modules/directory", "T-2187"},
	// Report-library tests live beside the inventory harness they need (T-2188).
	{"2.2", "internal/directory/inventory/reports_library_batch2_scale_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.5", "internal/directory/inventory/reports_library_batch2_scale_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.2", "internal/directory/inventory/reports_library_batch2_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.5", "internal/directory/inventory/reports_library_batch2_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.2", "internal/directory/inventory/reports_library_batch4_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.5", "internal/directory/inventory/reports_library_batch4_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.2", "internal/directory/inventory/reports_library_batch5_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.5", "internal/directory/inventory/reports_library_batch5_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.2", "internal/directory/inventory/reports_library_test.go", "internal/modules/reports/library", "T-2188"},
	{"2.5", "internal/directory/inventory/reports_library_test.go", "internal/modules/reports/library", "T-2188"},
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
