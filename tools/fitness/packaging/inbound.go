package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ServiceNow is polled; activeDIQ takes no inbound call from it (spec e2-10 FR-40, AC-38). fitness-api A13 holds
// the served routes equal to the OpenAPI document, so the document and the module's code are judged here.
var (
	itsmPathRe    = regexp.MustCompile(`(?i)itsm|service[-_]?now`)
	inboundPathRe = regexp.MustCompile(`(?i)/(webhooks?|inbound|callbacks?|hooks?|events)(/|$)`)
)

func checkNoInboundITSM(root string) []string {
	var v []string
	bad := func(s string) { v = append(v, "itsm_no_inbound_route: "+s) }
	readYAML := func(rel string, into any) bool {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			bad(rel + " is missing")
			return false
		}
		if err := yaml.Unmarshal(b, into); err != nil {
			bad(rel + ": " + err.Error())
			return false
		}
		return true
	}

	docs := []string{"api/openapi/openapi.yaml"}
	mods, err := filepath.Glob(filepath.Join(root, "api", "openapi", "*", "*.yaml"))
	if err != nil {
		bad(err.Error())
	}
	for _, m := range mods {
		rel, err := filepath.Rel(root, m)
		if err != nil {
			bad(err.Error())
			continue
		}
		docs = append(docs, filepath.ToSlash(rel))
	}
	for _, rel := range docs {
		var doc struct {
			Paths map[string]map[string]yaml.Node `yaml:"paths"`
		}
		if !readYAML(rel, &doc) {
			continue
		}
		for p, item := range doc.Paths {
			if !itsmPathRe.MatchString(p) && filepath.Base(rel) != "itsm.yaml" {
				continue
			}
			if inboundPathRe.MatchString(p) {
				bad(rel + ": " + p + " is an inbound route")
			}
			for method, node := range item {
				switch method {
				case "get", "put", "post", "delete", "patch", "head", "options", "trace":
				default:
					continue
				}
				var op struct {
					Permission string `yaml:"x-permission"`
				}
				if err := node.Decode(&op); err != nil || !strings.HasPrefix(op.Permission, "itsm.") {
					bad(rel + ": " + method + " " + p + " needs an itsm.* x-permission, has \"" + op.Permission + "\"")
				}
			}
		}
	}

	type row struct {
		Path      string `yaml:"path"`
		Operation string `yaml:"operation"`
	}
	var policy struct {
		Anonymous     []row `yaml:"anonymous"`
		Authenticated []row `yaml:"authenticated"`
		NonAPIRoutes  []row `yaml:"nonApiRoutes"`
	}
	if readYAML("api/openapi/policy.yaml", &policy) {
		for _, rows := range [][]row{policy.Anonymous, policy.Authenticated, policy.NonAPIRoutes} {
			for _, r := range rows {
				if itsmPathRe.MatchString(r.Path) || strings.Contains(strings.ToLower(r.Operation), "itsm") {
					bad("api/openapi/policy.yaml allows " + r.Path + r.Operation + " without an itsm permission")
				}
			}
		}
	}

	module := "internal/modules/itsm"
	// Before the integration is built there is neither contract nor code. Once the contract exists, a missing
	// module means its code moved out of sight of this walk.
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(module))); err != nil {
		_, noContract := os.Stat(filepath.Join(root, "api", "openapi", "modules", "itsm.yaml"))
		if !os.IsNotExist(err) || !os.IsNotExist(noContract) {
			bad(module + " is missing")
		}
		return v
	}
	err = walkFiles(root, module, func(rel string, body []byte) {
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, rel, body, 0)
		if err != nil {
			bad(err.Error())
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, _ := sel.X.(*ast.Ident)
			name := sel.Sel.Name
			serves := name == "HandleFunc" || name == "Handle" || strings.HasPrefix(name, "ListenAndServe")
			if pkg != nil {
				serves = serves || (pkg.Name == "net" && strings.HasPrefix(name, "Listen")) ||
					(pkg.Name == "http" && (name == "Serve" || name == "ServeTLS" || name == "Server" || name == "NewServeMux"))
			}
			if serves {
				bad(fset.Position(sel.Pos()).String() + ": the module mounts a route or opens a listener (" + name + "); its routes come from the OpenAPI document only")
			}
			return true
		})
	})
	if err != nil {
		bad(err.Error())
	}
	return v
}
