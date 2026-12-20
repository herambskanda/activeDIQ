package main

import "testing"

const (
	inDir  = "internal/directory/inventory/"
	rsDir  = "internal/platform/store/reportsql/"
	hdDir  = "internal/modules/directory/"
	rsImp  = `import "` + mod + `/internal/platform/store/reportsql"` + "\n"
	azImp  = `import "` + mod + `/internal/platform/authz"` + "\n"
	invImp = `import "` + mod + `/internal/directory/inventory"` + "\n"
)

// planted is one tree that breaks a rule: the gate must answer with that rule.
type planted struct {
	check, rule string
	files       map[string]string
}

func plant(t *testing.T, cases map[string]planted) {
	t.Helper()
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			expect(t, run(t, Options{Root: tree(t, c.files), StaticOnly: true}), c.check, c.rule)
		})
	}
}

func TestPlantedScopeValueBypasses(t *testing.T) {
	plant(t, map[string]planted{
		"entry_aliased_by_var": {"EX1", "scope-entry-value", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `var Tree = CompileTree
`}},
		"entry_kept_in_struct_var": {"EX1", "scope-entry-value", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `var Table = struct{ F func() }{CompileTree}
`}},
		"entry_registered_by_value": {"EX1", "scope-entry-value", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `func reg(func()) {}

func init() { reg(CompileSearch) }
`}},
		"func_literal_var_with_scope_sql": {"EX1", "scope-emitter", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `var f = func() string { return "ancestry && ARRAY[$1]" }
`}},
		"exported_func_var_renders_a_scope": {"EX1", "closed-entry-set", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `var Extra = func() { builder{}.scopeSQL() }
`}},
		"func_var_assigned_in_init": {"EX1", "closed-entry-set", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `var Hook func()

func init() { Hook = func() { builder{}.scopeSQL() } }
`}},
		"ancestry_containment_by_hand": {"EX1", "scope-emitter", map[string]string{rsDir + "n.go": "package reportsql\n\n" + `const q = "t.ancestry @> $1::uuid[]"

func other() string { return q }
`}},
	})
}
