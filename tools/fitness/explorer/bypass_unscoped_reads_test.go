package main

import "testing"

func TestPlantedUnscopedReadBypasses(t *testing.T) {
	plant(t, map[string]planted{
		"source_made_in_a_module": {"EX1", "tree-read-caller", map[string]string{"internal/modules/x/x.go": "package x\n\n" + rsImp + `func f() { reportsql.NewTreeSource() }
`}},
		"exec_as_a_value": {"EX1", "tree-read-caller", map[string]string{"internal/modules/x/x.go": "package x\n\n" + rsImp + `var f = reportsql.ExecTree
`}},
		"source_through_local_interface": {"EX1", "tree-read-caller", map[string]string{inDir + "n.go": "package inventory\n\n" + rsImp + `func Source() reportsql.TreeSource { return reportsql.TreeSource{} }
`, "internal/modules/x/x.go": "package x\n\n" + invImp + `type names interface{ SortName() string }

func f() string { var n names = inventory.Source(); return n.SortName() }
`}},
		"port_sort_name_from_another_module": {"EX1", "tree-read-caller", map[string]string{inDir + "n.go": "package inventory\n\n" + `func (ExplorerReader) SortName() string { return "" }
`, "internal/modules/x/x.go": "package x\n\n" + invImp + `func f(r inventory.ExplorerReader) string { return r.SortName() }
`}},
		"exported_wrapper_in_reportsql": {"EX1", "tree-read-export", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `func Peek() string { return NewTreeSource().SortName() }
`}},
		"new_exported_source_method": {"EX1", "tree-read-export", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `func (TreeSource) Names() []string { return nil }
`}},
	})
}
