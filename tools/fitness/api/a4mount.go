package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// unmountedAllowlistRel lists the tags that may have a contract and a generated api package and
// still be mounted by no compose root. One line each: tag | expires YYYY-MM-DD | T-NNNN | reason.
const unmountedAllowlistRel = "tools/fitness/api/unmounted-allowlist.txt"

// today is the clock of the allow-list expiry; tests replace it.
var today = func() time.Time { return time.Now().UTC() }

var (
	allowTicketRe = regexp.MustCompile(`^T-\d{4,}$`)
)

// tagAPIDir maps an OpenAPI tag to the directory of its generated api package (ADR-0004 rule 1:
// module tag = module id, kernel tag = platform.<package>).
func tagAPIDir(tag string) string {
	if p, ok := strings.CutPrefix(tag, "platform."); ok {
		return "internal/platform/" + p + "/api"
	}
	return "internal/modules/" + tag + "/api"
}

// importAlias is the name a file uses for an import: its explicit name, or the last path element.
func importAlias(im *ast.ImportSpec) string {
	if im.Name != nil {
		return im.Name.Name
	}
	p := strings.Trim(im.Path.Value, "\"`")
	return p[strings.LastIndex(p, "/")+1:]
}

// bindRefs reports whether a file calls any Bind method, and the identifiers X it uses as X.Bind
// (called or passed as a value).
func bindRefs(f *ast.File) (calls bool, recv map[string]bool) {
	recv = map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if s, ok := x.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Bind" {
				calls = true
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Sel.Name == "Bind" {
				recv[id.Name] = true
			}
		}
		return true
	})
	return calls, recv
}

// registersAPI reports whether a non-test file directly in dir hands its api package's Bind to the
// module Registrar: it imports apiDir and calls X.API(<api>.Bind(…)) (ADR-0003 extension point).
func registersAPI(root, dir, apiDir string) bool {
	fset := token.NewFileSet()
	for _, rel := range goFiles(root, dir) {
		if filepath.ToSlash(filepath.Dir(rel)) != dir {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		alias := ""
		for _, im := range f.Imports {
			if strings.Trim(im.Path.Value, "\"`") == modPath+apiDir {
				alias = importAlias(im)
			}
		}
		if alias == "" || alias == "_" {
			continue
		}
		found := false
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || found {
				return !found
			}
			if s, ok := c.Fun.(*ast.SelectorExpr); !ok || s.Sel.Name != "API" || len(c.Args) != 1 {
				return true
			}
			if b, ok := c.Args[0].(*ast.CallExpr); ok {
				if s, ok := b.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Bind" {
					if id, ok := s.X.(*ast.Ident); ok && id.Name == alias {
						found = true
					}
				}
			}
			return !found
		})
		if found {
			return true
		}
	}
	return false
}

// mountedAPIDirs returns the api package directories a compose root mounts. A non-test file under
// internal/compose or cmd mounts an api package when it
//   - imports the api package and references its Bind, or
//   - imports the package that owns it (or one of its sub-packages) and calls a Bind method, or
//   - imports the owning package (the generated module list does) and that package registers
//     the api package through the Registrar: r.API(api.Bind(…)) (ADR-0003 rule 3).
func mountedAPIDirs(root string, apiDirs map[string]bool) map[string]bool {
	mounted := map[string]bool{}
	registered := map[string]bool{} // owning package dirs a compose root imports without binding
	fset := token.NewFileSet()
	for _, rel := range goFiles(root, "internal/compose", "cmd") {
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		binds, recv := bindRefs(f)
		for _, im := range f.Imports {
			p, ok := strings.CutPrefix(strings.Trim(im.Path.Value, "\"`"), modPath)
			if !ok {
				continue
			}
			for d := range apiDirs {
				parent := filepath.ToSlash(filepath.Dir(d))
				switch {
				case p == d && recv[importAlias(im)]:
					mounted[d] = true
				case p == parent || strings.HasPrefix(p, parent+"/"):
					if binds {
						mounted[d] = true
					} else if p == parent && importAlias(im) != "_" {
						registered[d] = true
					}
				}
			}
		}
	}
	for d := range registered {
		if !mounted[d] && registersAPI(root, filepath.ToSlash(filepath.Dir(d)), d) {
			mounted[d] = true
		}
	}
	return mounted
}

// unmountedTags lists the tags that have operations and a generated api package but no compose
// root binding, sorted.
func unmountedTags(t *tree) []string {
	apiDirs := apiPackageDirs(t.root)
	tags := map[string]bool{}
	for _, o := range t.ops {
		if len(o.tags) == 1 {
			tags[o.tags[0]] = true
		}
	}
	mounted := mountedAPIDirs(t.root, apiDirs)
	var out []string
	for tag := range tags {
		if d := tagAPIDir(tag); apiDirs[d] && !mounted[d] {
			out = append(out, tag)
		}
	}
	sort.Strings(out)
	return out
}

type allowEntry struct {
	tag     string
	expires time.Time
	line    int
}

// checkMounted is the ratchet of ADR-0004 A4: a contract tag whose generated api package exists
// must be bound by a compose root, or sit on the dated allow-list with an owning ticket. An entry
// that is expired, malformed, or no longer needed fails too, so the list only shrinks.
func checkMounted(t *tree) []Violation {
	var vs []Violation
	add := func(pos, f string, a ...any) { vs = append(vs, Violation{"A4", pos, fmt.Sprintf(f, a...)}) }
	allow := map[string]allowEntry{}
	if b, err := os.ReadFile(filepath.Join(t.root, filepath.FromSlash(unmountedAllowlistRel))); err == nil {
		for i, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			pos := fmt.Sprintf("%s:%d", unmountedAllowlistRel, i+1)
			p := strings.Split(l, "|")
			for j := range p {
				p[j] = strings.TrimSpace(p[j])
			}
			if len(p) != 4 || p[0] == "" || p[3] == "" {
				add(pos, "allow-list line must be: tag | YYYY-MM-DD | T-NNNN | reason (ADR-0004 A4)")
				continue
			}
			exp, err := time.Parse("2006-01-02", p[1])
			if err != nil {
				add(pos, "allow-list entry %s: expiry %q is not a YYYY-MM-DD date (ADR-0004 A4)", p[0], p[1])
				continue
			}
			if !allowTicketRe.MatchString(p[2]) {
				add(pos, "allow-list entry %s: owning ticket %q is not a ticket id (ADR-0004 A4)", p[0], p[2])
				continue
			}
			if _, dup := allow[p[0]]; dup {
				add(pos, "allow-list entry %s is listed twice (ADR-0004 A4)", p[0])
				continue
			}
			allow[p[0]] = allowEntry{p[0], exp, i + 1}
		}
	}
	un := map[string]bool{}
	for _, tag := range unmountedTags(t) {
		un[tag] = true
		a, ok := allow[tag]
		switch {
		case !ok:
			add(tagAPIDir(tag), "tag %q has operations in the contract and a generated api package, but no compose root mounts it (no non-test file under internal/compose or cmd binds it, directly or through a listed module that calls r.API(api.Bind(…))): its routes are not served. Mount it, or list it in %s with an expiry and an owning ticket (ADR-0004 A4)", tag, unmountedAllowlistRel)
		case today().After(a.expires.AddDate(0, 0, 1)):
			add(fmt.Sprintf("%s:%d", unmountedAllowlistRel, a.line), "tag %q is still mounted by no compose root and its allow-list entry expired on %s (ADR-0004 A4)", tag, a.expires.Format("2006-01-02"))
		}
	}
	for tag, a := range allow {
		if !un[tag] {
			add(fmt.Sprintf("%s:%d", unmountedAllowlistRel, a.line), "tag %q is on the allow-list but is mounted, has no api package, or is not in the contract: remove the entry (the list only shrinks) (ADR-0004 A4)", tag)
		}
	}
	return vs
}
