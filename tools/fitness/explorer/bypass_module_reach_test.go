package main

import "testing"

func TestPlantedModuleSideBypasses(t *testing.T) {
	plant(t, map[string]planted{
		"module_sql_fragment": {"EX1", "module-sql", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + `const q = " AND ancestry @> $1"
`}},
		"helper_file_with_tree_sql": {"EX1", "module-sql", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + `func g() string { return help() }
`, hdDir + "help.go": "package directory\n\n" + `func help() string { return "SELECT 1 FROM public.directory_objects" }
`}},
		"helper_file_with_admits": {"EX1", "scope-method", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + azImp + `func g(s authz.ReadScope) bool { return help(s) }
`, hdDir + "help.go": "package directory\n\n" + azImp + `func help(s authz.ReadScope) bool { return s.Admits() }
`}},
		"helper_package_with_admits": {"EX1", "scope-method", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + `import "` + mod + `/internal/directory/helper"` + "\n" + azImp + `func g(s authz.ReadScope) bool { return helper.Keep(s) }
`, "internal/directory/helper/h.go": "package helper\n\n" + azImp + `func Keep(s authz.ReadScope) bool { return s.Admits() }
`}},
		"helper_method_behind_an_interface": {"EX1", "module-sql", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + `func g() string { return newQ().q() }
`, hdDir + "help.go": "package directory\n\n" + `type qi interface{ q() string }

type h struct{}

func (h) q() string { return "SELECT 1 FROM public.directory_objects" }

func newQ() qi { return h{} }
`}},
		"admits_through_local_interface": {"EX1", "scope-interface", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + azImp + `type judge interface{ Admits() bool }

func g(s authz.ReadScope) bool { var j judge = s; return j.Admits() }
`}},
		"scope_passed_as_interface": {"EX1", "scope-interface", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + azImp + `func take(any) {}

func g(s authz.ReadScope) { take(s) }
`}},
		"embedded_scope_returned_as_interface": {"EX1", "scope-interface", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + azImp + `type w struct{ authz.ReadScope }

func g(s authz.ReadScope) any { return w{s} }
`}},
		"scope_as_type_argument": {"EX1", "scope-interface", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + azImp + `func ask[T interface{ Admits() bool }](t T) bool { return t.Admits() }

func g(s authz.ReadScope) bool { return ask(s) }
`}},
		"helper_imports_the_wire": {"EX9", "directory-import", map[string]string{hdDir + "explorer_q.go": "package directory\n\n" + `func g() { help() }
`, hdDir + "help.go": "package directory\n\n" + `import "` + mod + `/internal/directory/client"` + "\n" + `func help() { client.Dial() }
`, "internal/directory/client/c.go": `package client

func Dial() {}
`}},
	})
}
