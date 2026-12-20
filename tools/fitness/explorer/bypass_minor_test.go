package main

import (
	"strings"
	"testing"
)

func TestPlantedMinorBypasses(t *testing.T) {
	plant(t, map[string]planted{
		"port_type_from_another_package": {"EX1", "port-leak-name", map[string]string{inDir + "n.go": "package inventory\n\n" + `import "` + mod + `/internal/platform/tenant"` + "\n" + `func (ExplorerView) Deep() tenant.Deep { return tenant.Deep{} }
`, "internal/platform/tenant/t.go": "package tenant\n\ntype Deep struct{ Lineage string }\n"}},
		"port_carries_string_guids": {"EX1", "port-leak-shape", map[string]string{inDir + "n.go": "package inventory\n\n" + `func (ExplorerView) Chain() []string { return nil }
`}},
		"path_level_parameter":             {"EX3", "path-identifier", map[string]string{contractFile: strings.Replace(base()[contractFile], "    get:\n", "    parameters:\n      - {name: dn, in: path, schema: {type: string}}\n    get:\n", 1)}},
		"dn_in_another_file":               {"EX3", "dn-property", map[string]string{contractFile: strings.Replace(base()[contractFile], "modules/directory.yaml#/components/schemas/ExplorerNode", "shared/x.yaml#/components/schemas/Hidden", 1), "api/openapi/shared/x.yaml": "components: {schemas: {Hidden: {type: object, properties: {dn: {type: string}}}}}\n"}},
		"unresolved_reference":             {"EX3", "unresolved-ref", map[string]string{contractFile: strings.Replace(base()[contractFile], "modules/directory.yaml#/components/schemas/ExplorerNode", "shared/none.yaml#/components/schemas/X", 1)}},
		"snake_case_dn":                    {"EX3", "dn-property", map[string]string{contractFile: strings.Replace(base()[contractFile], "name: {type: string}}}", "parent_dn: {type: string}}}", 1)}},
		"explorer_file_behind_a_build_tag": {"EX1", "unjudged-file", map[string]string{inDir + "explorer_win.go": "//go:build windows\n\npackage inventory\n\nconst q = \"SELECT 1 FROM public.directory_objects\"\n"}},
	})
}
