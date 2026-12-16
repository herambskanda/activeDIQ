package main

import "testing"

func TestPlantedInventoryVarBypasses(t *testing.T) {
	plant(t, map[string]planted{
		"package_var_in_another_file": {"EX1", "explorer-sql", map[string]string{inDir + "n.go": "package inventory\n\n" + `func (ExplorerReader) more() string { return treeSQL }
`, inDir + "h.go": "package inventory\n\n" + `var treeSQL = "SELECT 1 FROM public.directory_objects"
`}},
		"package_var_assigned_in_init": {"EX1", "explorer-sql", map[string]string{inDir + "n.go": "package inventory\n\n" + `func (ExplorerReader) more() string { return treeSQL }
`, inDir + "h.go": "package inventory\n\n" + `var treeSQL string

func init() { treeSQL = "SELECT 1 FROM public.directory_objects" }
`}},
		"struct_var_field": {"EX1", "explorer-sql", map[string]string{inDir + "n.go": "package inventory\n\n" + `func (ExplorerReader) more() string { return stmts.roots }
`, inDir + "h.go": "package inventory\n\n" + `var stmts = struct{ roots string }{"SELECT 1 FROM public.directory_objects"}
`}},
		"fragment_without_a_keyword": {"EX1", "explorer-sql", map[string]string{inDir + "n.go": "package inventory\n\n" + `func (ExplorerReader) more() string { return frag }
`, inDir + "h.go": "package inventory\n\n" + `const frag = "t.parent_guid IS NULL"
`}},
	})
}
