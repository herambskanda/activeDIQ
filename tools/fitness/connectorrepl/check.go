package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Violation is one broken rule at one place. Rule is the RX id; String always leads with it.
type Violation struct{ Rule, Pos, Msg string }

func (v Violation) String() string { return fmt.Sprintf("%s: [%s] %s", v.Pos, v.Rule, v.Msg) }

// Config locates the subjects. Defaults are the real tree; the tests point it at fixtures.
type Config struct {
	Root        string // repository root (holds go.mod)
	ReplDir     string // the one package allowed to parse DC replication XML, relative to Root
	AllowList   string // xmlusers.txt, relative to Root
	ContractMD  string // the connector-contract page, relative to Root
	ConnectorGo string // tree scanned by RX6, relative to Root
	FuzzTargets []string
}

// DefaultConfig is the real tree.
func DefaultConfig(root string) Config {
	return Config{
		Root:        root,
		ReplDir:     "internal/connector/ad/replxml",
		AllowList:   "tools/fitness/connectorrepl/xmlusers.txt",
		ContractMD:  "knowledge/development/architecture/connector-contract.md",
		ConnectorGo: "internal/connector",
		FuzzTargets: []string{"FuzzDecodeNeighbors", "FuzzDecodePendingOps", "FuzzDecodeFailures", "FuzzDecodeAttrMetaData", "FuzzDecodeValueMetaData"},
	}
}

func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "testdata", "vendor", "web", "factory", "knowledge", ".activeDIQ-worktrees":
		return true
	}
	return false
}

// goFiles lists the Go files below dir (relative to root), tests included only when withTests.
func goFiles(root, dir string, withTests bool) ([]string, error) {
	var out []string
	base := filepath.Join(root, dir)
	if _, err := os.Stat(base); err != nil {
		return nil, nil
	}
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && (withTests || !strings.HasSuffix(p, "_test.go")) {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func isUnder(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

type allowEntry struct{ path, reason string }

func readAllowList(c Config) ([]allowEntry, []Violation) {
	raw, err := os.ReadFile(filepath.Join(c.Root, c.AllowList))
	if err != nil {
		return nil, []Violation{{"RX1", c.AllowList, "the allow-list file is missing: " + err.Error()}}
	}
	var out []allowEntry
	var vs []Violation
	for i, l := range strings.Split(string(raw), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		p, why, ok := strings.Cut(l, "|")
		p, why = strings.TrimSpace(p), strings.TrimSpace(why)
		if !ok || p == "" || why == "" {
			vs = append(vs, Violation{"RX1", fmt.Sprintf("%s:%d", c.AllowList, i+1), "an entry is `<path> | <reason>`; both are required"})
			continue
		}
		out = append(out, allowEntry{p, why})
	}
	return out, vs
}

// importsXML reports whether a Go file imports encoding/xml, under any name.
func importsXML(path string) (bool, error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
	if err != nil {
		return false, err
	}
	for _, im := range f.Imports {
		if im.Path.Value == `"encoding/xml"` {
			return true, nil
		}
	}
	return false, nil
}

// RX1: nothing but replxml parses DC-supplied XML. Any non-test file of the module outside the
// decoder package that imports encoding/xml must be named in xmlusers.txt, and the contract page
// must name the same path (the amendment the allow-list requires). Stale entries fail too.
func CheckRX1(c Config) []Violation {
	allow, vs := readAllowList(c)
	page, _ := os.ReadFile(filepath.Join(c.Root, c.ContractMD))
	allowed := map[string]bool{}
	for _, e := range allow {
		allowed[e.path] = true
		if !strings.Contains(string(page), e.path) {
			vs = append(vs, Violation{"RX1", c.AllowList, e.path + " is allow-listed but the contract page " + c.ContractMD + " does not name it: amend the page in the same change"})
		}
	}
	used := map[string]bool{}
	for _, dir := range []string{"internal", "cmd"} {
		files, err := goFiles(c.Root, dir, false)
		if err != nil {
			return append(vs, Violation{"RX1", dir, err.Error()})
		}
		for _, f := range files {
			if isUnder(f, c.ReplDir) {
				continue
			}
			ok, err := importsXML(filepath.Join(c.Root, f))
			if err != nil {
				vs = append(vs, Violation{"RX1", f, "does not parse: " + err.Error()})
				continue
			}
			if !ok {
				continue
			}
			used[f] = true
			if !allowed[f] {
				vs = append(vs, Violation{"RX1", f, "imports encoding/xml outside " + c.ReplDir + ". Only the replxml package may parse XML a DC constructs (connector-contract §5.7). Move the parsing into replxml, or list the file in " + c.AllowList + " with a reason and amend the contract page"})
			}
		}
	}
	for _, e := range allow {
		if !used[e.path] {
			vs = append(vs, Violation{"RX1", c.AllowList, e.path + " is allow-listed but no longer imports encoding/xml (or is gone): delete the entry"})
		}
	}
	return vs
}

var denyImports = []string{"net", "os", "net/http", "io/ioutil", "os/exec", "plugin", "unsafe", "reflect"}

// RX2: replxml's import list, decoder settings and Directive handling.
func CheckRX2(c Config) []Violation {
	files, err := goFiles(c.Root, c.ReplDir, false)
	var vs []Violation
	if err != nil || len(files) == 0 {
		return []Violation{{"RX2", c.ReplDir, "the decoder package has no Go files; the rule would pass vacuously"}}
	}
	fset := token.NewFileSet()
	newDecoders, directiveReturns := 0, 0
	for _, rel := range files {
		if filepath.Dir(rel) != filepath.Dir(files[0]) { // the package itself, not a sub-package
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(c.Root, rel), nil, parser.SkipObjectResolution)
		if err != nil {
			vs = append(vs, Violation{"RX2", rel, "does not parse: " + err.Error()})
			continue
		}
		xmlName := ""
		for _, im := range f.Imports {
			p := strings.Trim(im.Path.Value, `"`)
			for _, d := range denyImports {
				if p == d {
					vs = append(vs, Violation{"RX2", pos(fset, im.Pos()), "replxml imports " + p + ", which is on the X6 deny list (" + strings.Join(denyImports, ", ") + ")"})
				}
			}
			if p == "encoding/xml" {
				xmlName = "xml"
				if im.Name != nil {
					xmlName = im.Name.Name
				}
			}
		}
		if xmlName == "" {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			n, v := checkDecoderUse(fset, fd, xmlName)
			newDecoders += n
			vs = append(vs, v...)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, e := range cc.List {
				if isSel(e, xmlName, "Directive") {
					if containsReturn(cc.Body) {
						directiveReturns++
					} else {
						vs = append(vs, Violation{"RX2", pos(fset, cc.Pos()), "the xml.Directive case does not return: a DTD or entity declaration must refuse the whole document (X1)"})
					}
				}
			}
			return true
		})
	}
	if newDecoders == 0 {
		vs = append(vs, Violation{"RX2", c.ReplDir, "no call to xml.NewDecoder found; the decoder setting checks would pass vacuously"})
	}
	if directiveReturns == 0 {
		vs = append(vs, Violation{"RX2", c.ReplDir, "no `case xml.Directive:` that returns; the decoder must refuse every directive token (X1)"})
	}
	return vs
}

func pos(fset *token.FileSet, p token.Pos) string {
	ps := fset.Position(p)
	rel := filepath.ToSlash(ps.Filename)
	return fmt.Sprintf("%s:%d", rel, ps.Line)
}

func isSel(e ast.Expr, pkg, name string) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != name {
		return false
	}
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == pkg
}

func containsReturn(body []ast.Stmt) bool {
	found := false
	for _, s := range body {
		ast.Inspect(s, func(n ast.Node) bool {
			if _, ok := n.(*ast.ReturnStmt); ok {
				found = true
			}
			return !found
		})
	}
	return found
}

// checkDecoderUse judges every xml.NewDecoder in fn: the variable it is assigned to must have
// `.Strict = true` set in the same function, and no CharsetReader or Entity may be set to
// anything but nil anywhere in it.
func checkDecoderUse(fset *token.FileSet, fn *ast.FuncDecl, xmlName string) (int, []Violation) {
	var vs []Violation
	decoders := map[string]token.Pos{}
	strict := map[string]bool{}
	count := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) == 1 && len(s.Rhs) == 1 {
				if call, ok := s.Rhs[0].(*ast.CallExpr); ok && (isSel(call.Fun, xmlName, "NewDecoder") || isSel(call.Fun, xmlName, "NewTokenDecoder")) {
					if id, ok := s.Lhs[0].(*ast.Ident); ok {
						decoders[id.Name] = call.Pos()
						count++
					}
				}
				if sel, ok := s.Lhs[0].(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "Strict":
						if id, ok := s.Rhs[0].(*ast.Ident); ok && id.Name == "true" {
							if x, ok := sel.X.(*ast.Ident); ok {
								strict[x.Name] = true
							}
						} else {
							vs = append(vs, Violation{"RX2", pos(fset, s.Pos()), "Strict is set to something other than true (X1)"})
						}
					case "CharsetReader", "Entity", "DefaultSpace":
						if id, ok := s.Rhs[0].(*ast.Ident); !ok || id.Name != "nil" {
							if sel.Sel.Name != "DefaultSpace" {
								vs = append(vs, Violation{"RX2", pos(fset, s.Pos()), sel.Sel.Name + " is set: no transcoding and no entity resolution (X1)"})
							}
						}
					}
				}
			}
		case *ast.CompositeLit:
			for _, el := range s.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && (k.Name == "CharsetReader" || k.Name == "Entity") {
						vs = append(vs, Violation{"RX2", pos(fset, kv.Pos()), k.Name + " is set in a literal: no transcoding and no entity resolution (X1)"})
					}
				}
			}
		}
		return true
	})
	// Decoders created but not bound to a name (for example returned directly) are caught by the
	// count mismatch below.
	total := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && (isSel(call.Fun, xmlName, "NewDecoder") || isSel(call.Fun, xmlName, "NewTokenDecoder")) {
			total++
		}
		return true
	})
	if total != count {
		vs = append(vs, Violation{"RX2", pos(fset, fn.Pos()), "an xml decoder in " + fn.Name.Name + " is not assigned to a variable, so Strict cannot be shown to be true (X1)"})
	}
	names := make([]string, 0, len(decoders))
	for n := range decoders {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !strict[n] {
			vs = append(vs, Violation{"RX2", pos(fset, decoders[n]), "xml.NewDecoder without `" + n + ".Strict = true` in the same function (X1)"})
		}
	}
	return total, vs
}

// RX4 (static half): the five fuzz targets exist as top-level functions in a replxml test file,
// and no test file that declares one calls Skip. The run itself is fuzz.go.
func CheckRX4Static(c Config) []Violation {
	files, _ := goFiles(c.Root, c.ReplDir, true)
	declared := map[string]bool{}
	var vs []Violation
	fset := token.NewFileSet()
	for _, rel := range files {
		if !strings.HasSuffix(rel, "_test.go") || filepath.Dir(rel) != filepath.ToSlash(c.ReplDir) {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(c.Root, rel), nil, parser.SkipObjectResolution)
		if err != nil {
			vs = append(vs, Violation{"RX4", rel, "does not parse: " + err.Error()})
			continue
		}
		hasFuzz := false
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && strings.HasPrefix(fd.Name.Name, "Fuzz") {
				declared[fd.Name.Name] = true
				hasFuzz = true
			}
		}
		if !hasFuzz {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if s, ok := call.Fun.(*ast.SelectorExpr); ok && (s.Sel.Name == "Skip" || s.Sel.Name == "Skipf" || s.Sel.Name == "SkipNow") {
					vs = append(vs, Violation{"RX4", pos(fset, call.Pos()), "a Skip call in a file that declares fuzz targets: a skipped target is a missing target"})
				}
			}
			return true
		})
	}
	for _, t := range c.FuzzTargets {
		if !declared[t] {
			vs = append(vs, Violation{"RX4", c.ReplDir, "fuzz target " + t + " is missing (X8 requires all five)"})
		}
	}
	return vs
}

// RX6 (static half): repsFrom and repsTo appear in no non-test Go file of internal/connector/**.
func CheckRX6Static(c Config) []Violation {
	files, _ := goFiles(c.Root, c.ConnectorGo, false)
	var vs []Violation
	for _, rel := range files {
		raw, err := os.ReadFile(filepath.Join(c.Root, rel))
		if err != nil {
			vs = append(vs, Violation{"RX6", rel, err.Error()})
			continue
		}
		for i, l := range strings.Split(string(raw), "\n") {
			ll := strings.ToLower(l)
			for _, w := range []string{"repsfrom", "repsto"} {
				if strings.Contains(ll, w) {
					vs = append(vs, Violation{"RX6", fmt.Sprintf("%s:%d", rel, i+1), "`" + w + "` appears in a non-test connector file; the binary replication attributes are never requested (§5.6 rule 3)"})
				}
			}
		}
	}
	return vs
}
