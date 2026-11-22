package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// The Tier-0 override's identifiers. compose/server may not import a module package (ADR-0015 D3 M3a),
// so they are named here; the descriptor lookup below proves the module declares exactly these.
const (
	tier0OverridePermission authz.Permission = "connections.tier0_override.acknowledge"
	tier0OverrideActionID                    = "connections.tier0_override.acknowledge"
)

// ADR-0009 fitness 1: the catalogue's platform set equals what authz.IsPlatformOnly accepts, it holds
// tier0OverridePermission, and the descriptor built from that constant declares platform.
func Test_scope_class_drift_guard(t *testing.T) {
	cat := catalogue(t)
	fromCatalogue := map[authz.Permission]bool{}
	for _, d := range cat {
		if !d.ScopeClass.Valid() {
			t.Errorf("%s declares no scope class", d.ID)
		}
		if d.ScopeClass == authz.ScopePlatform {
			fromCatalogue[d.Permission] = true
		}
	}
	for p, c := range authz.ScopeClasses() {
		if got := authz.IsPlatformOnly(p); got != (c == authz.ScopePlatform) {
			t.Errorf("IsPlatformOnly(%s)=%v but registered %s", p, got, c)
		}
	}
	for p := range fromCatalogue {
		if !authz.IsPlatformOnly(p) {
			t.Errorf("catalogue declares %s platform; authz.IsPlatformOnly refuses it", p)
		}
	}
	for p, c := range authz.ScopeClasses() {
		if c == authz.ScopePlatform && !fromCatalogue[p] && !strings.HasPrefix(string(p), "test.") {
			t.Errorf("authz registers %s as platform but no catalogue descriptor declares it", p)
		}
	}
	if !fromCatalogue[tier0OverridePermission] || !authz.IsPlatformOnly(tier0OverridePermission) {
		t.Fatalf("%s must be platform in the catalogue and in authz", tier0OverridePermission)
	}
	found := false
	for _, d := range cat {
		if d.ID == tier0OverrideActionID {
			found = true
			if d.Permission != tier0OverridePermission || d.ScopeClass != authz.ScopePlatform {
				t.Errorf("%s: permission %s class %s", d.ID, d.Permission, d.ScopeClass)
			}
		}
	}
	if !found {
		t.Error("the tier0 override Action is not in the catalogue")
	}
	// A platform permission needs a row here: adding one without a row fails the build.
	known := map[authz.Permission]bool{tier0OverridePermission: true}
	for p := range fromCatalogue {
		if !known[p] {
			t.Errorf("platform permission %s has no row in the drift guard", p)
		}
	}
}

// Fitness 2: a platform descriptor requires step-up and a declared audit kind.
func Test_platform_descriptors_are_step_up_and_audited(t *testing.T) {
	for _, d := range catalogue(t) {
		if d.ScopeClass == authz.ScopePlatform && (!d.StepUp || d.AuditKind == "") {
			t.Errorf("platform action %s: step-up=%v audit=%q", d.ID, d.StepUp, d.AuditKind)
		}
	}
}

// Fitness 3: a platform permission is in no built-in role and no migration allow-list.
func Test_platform_permissions_are_in_no_role_or_allow_list(t *testing.T) {
	platform := map[string]bool{}
	for _, d := range catalogue(t) {
		if d.ScopeClass == authz.ScopePlatform {
			platform[string(d.Permission)] = true
		}
	}
	for _, r := range rbac.BuiltInRoles() {
		for _, p := range r.Permissions {
			if platform[string(p)] {
				t.Errorf("built-in role %s holds platform permission %s", r.Name, p)
			}
		}
	}
	lit := regexp.MustCompile(`'([a-z0-9_]+(?:\.[a-z0-9_]+)+)'`)
	files, _ := filepath.Glob("../../../migrations/*.sql")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "authz_role_permissions") {
			continue
		}
		for _, m := range lit.FindAllStringSubmatch(string(b), -1) {
			if platform[m[1]] {
				t.Errorf("%s names platform permission %s", filepath.Base(f), m[1])
			}
		}
	}
}

// Fitness 4 (tenant-path half): no principal kind is allowed a platform permission by Authorize, and
// no Role holds one; every tenant permission is still allowed to a role that lists it.
func Test_scope_class_table_over_catalogue_and_principal_kinds(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	ev := authz.Evaluator{Now: func() time.Time { return now }}
	var id authz.ObjectID
	id[0] = 0xAA
	var rootID authz.ObjectID
	rootID[0] = 0xBB
	scope := authz.Scope{Include: []authz.ScopeRoot{{ID: rootID, Complete: true}}}
	tgt := authz.Target{ID: id, Ancestors: []authz.ObjectID{rootID}, Complete: true}
	for _, d := range catalogue(t) {
		p := d.Permission
		kinds := map[string]*authz.Principal{
			"role lists it": {ID: "a", Assignments: []authz.Assignment{{Role: authz.Role{Permissions: []authz.Permission{p}}, Scope: scope}}},
			"tenant owner":  {ID: "b", Assignments: []authz.Assignment{{Role: authz.Role{TenantOwner: true}, Scope: scope}}},
			"derived grant": {ID: "c", AuthorityFactor: true, Assignments: []authz.Assignment{{Role: authz.Role{Permissions: []authz.Permission{p}}, Scope: scope, Via: &authz.Derivation{}}}},
		}
		tok := &authz.Token{Permissions: []authz.Permission{p}, ExpiresAt: now.Add(time.Hour)}
		for name, pr := range kinds {
			for _, withToken := range []bool{false, true} {
				var tk *authz.Token
				if withToken {
					tk = tok
				}
				dec := ev.Authorize(pr, tk, p, tgt)
				if d.ScopeClass == authz.ScopePlatform && dec.Allowed {
					t.Errorf("%s: %s (token=%v) was allowed platform permission %s", d.ID, name, withToken, p)
				}
				if d.ScopeClass == authz.ScopePlatform && authz.ScopeClassOf(p) != authz.ScopePlatform {
					t.Errorf("%s: authz does not class %s as platform", d.ID, p)
				}
			}
		}
		if d.ScopeClass == authz.ScopePlatform && (authz.Role{TenantOwner: true, Permissions: []authz.Permission{p}}).Holds(p) {
			t.Errorf("a Role holds platform permission %s", p)
		}
		if d.ScopeClass == authz.ScopeTenant && !(authz.Role{Permissions: []authz.Permission{p}}).Holds(p) {
			t.Errorf("a Role cannot hold tenant permission %s", p)
		}
	}
	if authz.IsPlatformOnly("no.such.permission") != true {
		t.Error("an unregistered permission must be platform (fail closed)")
	}
}

// PS-12 / no hand-kept list: RegisterScopeClass has no caller outside the operation catalogue, the
// server's permission catalogue and tests; every non-test operation.Descriptor literal names ScopeClass;
// and no []authz.Permission literal in the authz package holds a permission string.
func Test_scope_class_declaration_sites(t *testing.T) {
	root := "../.."
	fset := token.NewFileSet()
	allowedRegister := map[string]bool{
		"platform/operation/registry.go": true, "compose/server/catalogue.go": true, "platform/authz/scopeclass.go": true,
	}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(path, "/authztest/") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "RegisterScopeClass" && !allowedRegister[rel] {
					t.Errorf("%s calls RegisterScopeClass; only the catalogue may (ADR-0009 PS-12)", rel)
				}
			case *ast.CompositeLit:
				if sel, ok := x.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Descriptor" && len(x.Elts) > 0 {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "operation" && !hasKey(x, "ScopeClass") {
						t.Errorf("%s: operation.Descriptor literal without ScopeClass", fset.Position(x.Pos()))
					}
				}
				if strings.HasPrefix(rel, "platform/authz/") && isPermissionSlice(x.Type) {
					for _, e := range x.Elts {
						if bl, ok := e.(*ast.BasicLit); ok && bl.Kind == token.STRING {
							t.Errorf("%s: permission string literal in an authz list (hand-kept list)", fset.Position(bl.Pos()))
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func hasKey(c *ast.CompositeLit, key string) bool {
	for _, e := range c.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == key {
				return true
			}
		}
	}
	return false
}

func isPermissionSlice(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	if !ok {
		return false
	}
	switch el := at.Elt.(type) {
	case *ast.Ident:
		return el.Name == "Permission"
	case *ast.SelectorExpr:
		return el.Sel.Name == "Permission"
	}
	return false
}
