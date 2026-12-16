package main

import "testing"

func TestPlantedHandBuiltRowBypasses(t *testing.T) {
	plant(t, map[string]planted{
		"row_built_by_hand": {"EX1", "row-built", map[string]string{inDir + "n.go": "package inventory\n\n" + rsImp + `var _ = scanPathItem(reportsql.TreeNodeRow{Rdn: "cn=hidden"})
`}},
		"row_built_by_new": {"EX1", "row-built", map[string]string{inDir + "n.go": "package inventory\n\n" + rsImp + `var _ = new(reportsql.TreeNodeRow)
`}},
		"row_field_written": {"EX1", "row-written", map[string]string{inDir + "n.go": "package inventory\n\n" + rsImp + `func f(r reportsql.TreeNodeRow) ExplorerPathItem { r.Rdn = "cn=hidden"; return scanPathItem(r) }
`}},
		"row_field_address": {"EX1", "row-written", map[string]string{inDir + "n.go": "package inventory\n\n" + rsImp + `func fill(*string) {}

func f(r reportsql.TreeNodeRow) { fill(&r.Rdn) }
`}},
		"row_built_in_a_module": {"EX1", "row-built", map[string]string{"internal/modules/x/x.go": "package x\n\n" + rsImp + `var _ = reportsql.TreeNodeRow{}
`}},
		"item_by_make_and_field_write": {"EX1", "path-item-written", map[string]string{inDir + "n.go": "package inventory\n\n" + `func f(s string) []ExplorerPathItem { p := make([]ExplorerPathItem, 1); p[0].Object = s; return p }
`}},
		"item_field_written": {"EX1", "path-item-written", map[string]string{inDir + "n.go": "package inventory\n\n" + `func f(v ExplorerView, s string) { v.Path[0].Object = s }
`}},
		"item_from_unnamed_struct": {"EX1", "path-item-built", map[string]string{inDir + "n.go": "package inventory\n\n" + `func f(s string) []ExplorerPathItem { return append([]ExplorerPathItem(nil), struct{ Object string }{s}) }
`}},
		"item_decoded_into": {"EX1", "path-item-decoded", map[string]string{inDir + "n.go": "package inventory\n\n" + `func decode(any) {}

func f(v *ExplorerView) { decode(v) }
`}},
	})
}
