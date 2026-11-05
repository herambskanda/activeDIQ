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

// mountedAPIDirs returns the api package directories some non-test file under internal/compose or
// cmd binds: it imports the api package itself (api.Bind), or imports the package that owns it (or
// one of its sub-packages) and calls a Bind method.
func mountedAPIDirs(root string, apiDirs map[string]bool) map[string]bool {
	mounted := map[string]bool{}
	fset := token.NewFileSet()
	for _, rel := range goFiles(root, "internal/compose", "cmd") {
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		binds := false
		ast.Inspect(f, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Bind" {
					binds = true
				}
			}
			return !binds
		})
		for _, im := range f.Imports {
			p, ok := strings.CutPrefix(strings.Trim(im.Path.Value, "\"`"), modPath)
			if !ok {
				continue
			}
			for d := range apiDirs {
				parent := filepath.ToSlash(filepath.Dir(d))
				if p == d || (binds && (p == parent || strings.HasPrefix(p, parent+"/"))) {
					mounted[d] = true
				}
			}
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
			add(tagAPIDir(tag), "tag %q has operations in the contract and a generated api package, but no non-test file under internal/compose or cmd binds it: its routes are not served. Mount it, or list it in %s with an expiry and an owning ticket (ADR-0004 A4)", tag, unmountedAllowlistRel)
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
