package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "example.test/m"

func base() map[string]string {
	return map[string]string{
		"go.mod":                       "module " + mod + "\n\ngo 1.24\n",
		"internal/platform/authz/a.go": "package authz\n\ntype ReadScope struct{}\n\nfunc (ReadScope) Admits() bool { return true }\nfunc (ReadScope) Terms() int   { return 0 }\n",
		"internal/platform/store/reportsql/r.go": `package reportsql

type builder struct{}

func (builder) planScope() {}
func (builder) scopeSQL()  {}

func Compile()       { builder{}.planScope() }
func CompileCount()  { builder{}.scopeSQL() }
func CompileSearch() { builder{}.scopeSQL() }
func CompileTree()   { builder{}.scopeSQL() }
func CompileObjectHistory() { builder{}.planScope() }

type TreeNodeRow struct{ Object, Rdn string }

type TreeSource struct{}

func NewTreeSource() TreeSource                  { return TreeSource{} }
func (TreeSource) Connections() []string         { return nil }
func (TreeSource) SortName() string              { return "" }
func ExecTree() []TreeNodeRow                    { return nil }
`,
		"internal/directory/inventory/explorer.go": `package inventory

import "` + mod + `/internal/platform/store/reportsql"

type ExplorerPathItem struct{ Object string }
type ExplorerView struct{ Path []ExplorerPathItem }
type Explorer interface{ Node() ExplorerView }

type ExplorerReader struct{}

func (ExplorerReader) Node() ExplorerView {
	reportsql.CompileTree()
	var out ExplorerView
	for _, row := range reportsql.ExecTree() {
		out.Path = append(out.Path, scanPathItem(row))
	}
	return out
}

func scanPathItem(r reportsql.TreeNodeRow) ExplorerPathItem { return ExplorerPathItem{Object: r.Object} }
`,
		"internal/modules/directory/explorer.go": "package directory\n",
		contractFile: `paths:
  /directory/explorer/nodes/{objectGuid}:
    get:
      parameters:
        - $ref: modules/directory.yaml#/components/parameters/Guid
      responses:
        "200": {content: {application/json: {schema: {$ref: "modules/directory.yaml#/components/schemas/ExplorerNode"}}}}
components:
  parameters:
    Guid: {name: objectGuid, in: path, schema: {type: string, format: uuid}}
  schemas:
    ExplorerNode: {type: object, properties: {name: {type: string}}}
`,
	}
}

func tree(t *testing.T, extra map[string]string) string {
	t.Helper()
	files := base()
	for k, v := range extra {
		files[k] = v
	}
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func run(t *testing.T, o Options) *Result {
	t.Helper()
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func expect(t *testing.T, r *Result, check, rule string) {
	t.Helper()
	for _, v := range r.Violations {
		if v.Check == check && v.Rule == rule {
			return
		}
	}
	t.Fatalf("want %s [%s], got %v", check, rule, r.Violations)
}

func TestCleanTreePasses(t *testing.T) {
	r := run(t, Options{Root: tree(t, nil), StaticOnly: true})
	if len(r.Violations) != 0 || len(r.Pending) != 0 {
		t.Fatalf("violations %v pending %v", r.Violations, r.Pending)
	}
}

func TestPlantedStaticViolations(t *testing.T) {
	const inv = "internal/directory/inventory/"
	const rs = "internal/platform/store/reportsql/"
	imp := `import "` + mod + `/internal/platform/store/reportsql"` + "\n"
	az := `import "` + mod + `/internal/platform/authz"` + "\n"
	for name, c := range map[string]struct {
		check, rule string
		files       map[string]string
	}{
		"compiletree_called_outside_inventory": {"EX1", "compile-tree-caller", map[string]string{"internal/modules/x/x.go": "package x\n" + imp + "func f() { reportsql.CompileTree() }\n"}},
		"module_sql":                           {"EX1", "module-sql", map[string]string{"internal/modules/directory/explorer_q.go": "package directory\n\nconst q = \"SELECT 1 FROM t\"\n"}},
		"module_calls_admits":                  {"EX1", "scope-method", map[string]string{"internal/modules/explorer/e.go": "package explorer\n" + az + "func f(s authz.ReadScope) bool { return s.Admits() }\n"}},
		"closed_entry_set_fifth":               {"EX1", "closed-entry-set", map[string]string{rs + "n.go": "package reportsql\n\nfunc CompileFoo() { builder{}.scopeSQL() }\n"}},
		"closed_entry_set_missing":             {"EX1", "closed-entry-set", map[string]string{rs + "r.go": strings.Replace(base()[rs+"r.go"], "func CompileObjectHistory() { builder{}.planScope() }", "func CompileObjectHistory() {}", 1)}},
		"scope_second_emitter":                 {"EX1", "scope-emitter", map[string]string{rs + "n.go": "package reportsql\n\nfunc scopeSQL2() string { return \"ancestry && ARRAY[$1]\" }\n"}},
		"second_definition":                    {"EX1", "second-definition", map[string]string{inv + "n.go": "package inventory\n\nfunc scopeSQL() {}\n"}},
		"explorer_sql_names_ancestry":          {"EX1", "explorer-sql", map[string]string{inv + "explorer_q.go": "package inventory\n\nconst q = \"SELECT ancestry FROM t\"\n"}},
		"explorer_sql_in_another_file": {"EX1", "explorer-sql", map[string]string{inv + "n.go": "package inventory\n\nfunc (ExplorerReader) more() string { return helper() }\n",
			inv + "h.go": "package inventory\n\nfunc helper() string { return \"SELECT 1 FROM public.directory_objects\" }\n"}},
		"port_leaks_ancestry_name":  {"EX1", "port-leak-name", map[string]string{inv + "n.go": "package inventory\n\ntype Deep struct{ AncestorNames []string }\n\nfunc (ExplorerView) Deep() Deep { return Deep{} }\n"}},
		"port_leaks_uuid_slice":     {"EX1", "port-leak-shape", map[string]string{inv + "n.go": "package inventory\n\ntype UUID [16]byte\n\nfunc (ExplorerView) Chain() []UUID { return nil }\n"}},
		"pathitem_built_elsewhere":  {"EX1", "path-item-built", map[string]string{inv + "n.go": "package inventory\n\nvar x = ExplorerPathItem{}\n"}},
		"dn_property":               {"EX3", "dn-property", map[string]string{contractFile: strings.Replace(base()[contractFile], "name: {type: string}}}", "dn: {type: string}}}", 1)}},
		"non_uuid_path_identifier":  {"EX3", "path-identifier", map[string]string{contractFile: strings.Replace(base()[contractFile], "format: uuid", "format: dn", 1)}},
		"explorer_imports_the_wire": {"EX9", "directory-import", map[string]string{inv + "explorer_w.go": "package inventory\n\nimport _ \"" + mod + "/internal/directory/client\"\n", "internal/directory/client/c.go": "package client\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, run(t, Options{Root: tree(t, c.files), StaticOnly: true}), c.check, c.rule)
		})
	}
}

// Every landed binding, one rule per EX2..EX10: a run in which its test fails, skips or does not exist is a
// violation, and a test that landed without its binding is one too.
func TestPlantedBoundViolations(t *testing.T) {
	for _, check := range []string{"EX2", "EX3", "EX4", "EX5", "EX6", "EX7", "EX8", "EX10"} {
		for action, rule := range map[string]string{"fail": "test-failed", "skip": "test-skipped", "": "test-missing"} {
			b := binding{Check: check, Name: "Test_x", Pkg: "./p", Landed: true}
			fake := func(context.Context, string, []string, []string) ([]byte, error) {
				if action == "" {
					return []byte("{}\n"), nil
				}
				return json.Marshal(map[string]string{"Action": action, "Test": "Test_x"})
			}
			expect(t, run(t, Options{Root: tree(t, nil), Bindings: []binding{b}, Runner: fake}), check, rule)
		}
		b := binding{Check: check, Name: "Test_x", Pkg: "./p"}
		expect(t, run(t, Options{Root: tree(t, map[string]string{"p/p_test.go": "package p\n\nfunc Test_x() {}\n"}), Bindings: []binding{b}}), check, "binding-not-landed")
	}
}

// The default table binds every behaviour rule; one with no test yet is pending, never passing.
func TestEveryBehaviourRuleIsBound(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range defaultBindings {
		seen[b.Check] = true
	}
	for _, c := range []string{"EX2", "EX3", "EX4", "EX5", "EX6", "EX7", "EX8", "EX10"} {
		if !seen[c] {
			t.Errorf("%s has no binding", c)
		}
	}
}
