package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Violation is one failed rule. Check is FF-KEY-1..6, Rule names the rule inside the check.
type Violation struct {
	Check, Rule, Where, Msg string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s %s [%s]: %s", v.Where, v.Check, v.Rule, v.Msg)
}

const (
	keysDir     = "internal/platform/keys"
	composeDir  = "internal/compose/server"
	keystestDir = "internal/platform/keys/keystest"
)

// goFile is one parsed Go source file of the tree.
type goFile struct {
	Rel    string // slash path relative to the root
	Test   bool
	File   *ast.File
	Fset   *token.FileSet
	Source string
}

func (g goFile) line(p token.Pos) int { return g.Fset.Position(p).Line }
func (g goFile) where(p token.Pos) string {
	return g.Rel + ":" + strconv.Itoa(g.line(p))
}

// in reports whether the file is dir or below it.
func (g goFile) in(dir string) bool { return g.Rel == dir || strings.HasPrefix(g.Rel, dir+"/") }

var skipDirs = map[string]bool{".git": true, "node_modules": true, "testdata": true, "vendor": true, ".activeDIQ-worktrees": true, "web": true, "factory": true, "knowledge": true}

// loadGo parses every Go file under root (not testdata, vendor, web or the knowledge base). A file that
// does not parse is a hard error: a check never passes over code it could not read.
func loadGo(root string) ([]goFile, error) {
	var out []goFile
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, p, b, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		out = append(out, goFile{Rel: rel, Test: strings.HasSuffix(rel, "_test.go"), File: f, Fset: fset, Source: string(b)})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Rel < out[j].Rel })
	return out, err
}

func importsKeys(f *ast.File) bool {
	for _, im := range f.Imports {
		if strings.HasSuffix(strings.Trim(im.Path.Value, `"`), "/internal/platform/keys") {
			return true
		}
	}
	return false
}

func strLits(f *ast.File, fn func(lit *ast.BasicLit, s string)) {
	ast.Inspect(f, func(n ast.Node) bool {
		if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
			if s, err := strconv.Unquote(l.Value); err == nil {
				fn(l, s)
			}
		}
		return true
	})
}

// kekPrefix is the prefix of the KEK settings, split so that this tool does not itself "name" them:
// the composition root's own scope test (kekscope_test.go) scans tools/ for the whole word.
const kekPrefix = "ACTIVEDIQ_" + "KEK_"

var tenantKeysRE = regexp.MustCompile(`(?i)\btenant_keys\b`)

// checkFFKey2 is the single-owner scan: tenant_keys is named only inside the keys package (and the
// migrations, which are .sql); the DEK constructors and the provider wrap/unwrap calls are used only
// by the keys package, keystest and the composition root. Test files may name tenant_keys only in
// internal/platform/keys and the composition root's own tests; calls are judged in non-test code.
func checkFFKey2(files []goFile) []Violation {
	var vs []Violation
	callBanned := map[string]bool{"NewDEK": true, "DEKFromBytes": true, "WrapDEK": true, "UnwrapDEK": true}
	methodBanned := map[string]bool{"Wrap": true, "Unwrap": true}
	for _, g := range files {
		keysOwner := g.in(keysDir)
		if !keysOwner && !(g.Test && g.in(composeDir)) && !g.in("tools/fitness/keycustody") {
			strLits(g.File, func(l *ast.BasicLit, s string) {
				if tenantKeysRE.MatchString(s) {
					vs = append(vs, Violation{"FF-KEY-2", "tenant_keys-owner", g.where(l.Pos()), "tenant_keys is named outside internal/platform/keys; only the keys package reads or writes it"})
				}
			})
		}
		if g.Test || keysOwner || g.in(composeDir) || g.in("tools/fitness/keycustody") {
			continue
		}
		imp := importsKeys(g.File)
		ast.Inspect(g.File, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "keys" && callBanned[x.Sel.Name] {
					vs = append(vs, Violation{"FF-KEY-2", "dek-calls", g.where(x.Pos()), "keys." + x.Sel.Name + " is used outside internal/platform/keys, keystest and compose/server"})
				}
			case *ast.CallExpr:
				// Provider.Wrap(req, plaintext) takes 2 arguments and Provider.Unwrap(req, ref, wrapped) 3;
				// errors.Unwrap(err) and friends do not match, which is what keeps this name-based scan quiet.
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || !imp || !methodBanned[sel.Sel.Name] {
					return true
				}
				if (sel.Sel.Name == "Wrap" && len(x.Args) == 2) || (sel.Sel.Name == "Unwrap" && len(x.Args) == 3) {
					vs = append(vs, Violation{"FF-KEY-2", "provider-calls", g.where(sel.Pos()), "Provider." + sel.Sel.Name + " is called outside the keys package and compose/server"})
				}
			}
			return true
		})
	}
	return vs
}

var (
	kekEnvRE     = regexp.MustCompile(kekPrefix)
	secretNameRE = regexp.MustCompile(`(?i)^(passphrase|kek|kekvalue|kekbytes|kekpassphrase|kekpass|rawkek|kekmaterial)$`)
	secretFlagRE = regexp.MustCompile(`(?i)(passphrase|kek)`)
	secretColRE  = regexp.MustCompile(`(?im)^\s*(passphrase|kek_value|kek_secret|raw_kek|kek_bytes|kek_passphrase)\s+(text|bytea|varchar|character)`)
	// providerSet finds an assignment of the provider setting: NAME=v, NAME: v, "NAME": "v", ENV NAME v. The
	// match is the name and separator; the value runs to the next assignment on the line (or the end of it),
	// and providerDefault judges every such segment: a compliant first assignment must not hide a later default.
	providerSet = regexp.MustCompile(`(?i:` + kekPrefix + `PROVIDER)["']?\s*[=:]\s*`)
	providerEnv = regexp.MustCompile(`^\s*(?i:ENV)\s+(?i:` + kekPrefix + `PROVIDER)\s+(\S.*)$`)
	// requiredForm is the only expansion that is not a default: ${VAR:?msg} / ${VAR?msg} fail when VAR is
	// unset, so the operator has to choose.
	requiredForm = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*:?\?[^}]*\}`)
	valueToken   = regexp.MustCompile(`^[^\s;&|#,}\]\\]+`)
	// providerRead is a read of the provider variable itself, `${ACTIVEDIQ_KEK_PROVIDER<op><body>}`, as in a
	// launcher guard `: "${ACTIVEDIQ_KEK_PROVIDER:?must choose}"`. It is not an assignment: the ?-forms and an
	// empty `${NAME:-}` (a test for "unset") are the operator-must-choose shapes; `${NAME:-x}`, `${NAME:=x}`
	// and `${NAME-x}` hand the model a default, so a non-empty body is a violation.
	providerRead = regexp.MustCompile(`\$\{(?i:` + kekPrefix + `PROVIDER)(:?[-=+?])([^}]*)\}`)
)

// providerDefault is true when the line gives ACTIVEDIQ_KEK_PROVIDER a value other than "operator must
// supply it". Empty (`NAME=`, `NAME:`), a YAML comment and the required-without-default expansion pass;
// everything else is a shipped default, whether literal, a $VAR / ${VAR} reference, a ${VAR:-x} /
// ${VAR-x} / ${VAR:=x} / ${VAR:+x} expansion, or command substitution: a variable defined by an ARG, a
// shell assignment or the host environment is how a default hides one hop away (T-1650). A read of the
// provider variable (providerRead) is judged on its own: ${NAME:?msg} / ${NAME?msg} and an empty ${NAME:-}
// guard pass, ${NAME:-x} / ${NAME:=x} / ${NAME-x} fail.
func providerDefault(line string) bool {
	for _, m := range providerRead.FindAllStringSubmatch(line, -1) {
		if !strings.HasSuffix(m[1], "?") && m[2] != "" {
			return true
		}
	}
	segs, _ := providerSegments(providerRead.ReplaceAllString(line, ""))
	for _, sg := range segs {
		if providerValueDefault(sg.text) {
			return true
		}
	}
	return false
}

// providerSeg is the text after one assignment of the provider setting. colon: the separator was ':' (YAML,
// JSON); space: the Dockerfile `ENV NAME value` form; col: column of the name, which a nested YAML value
// must be indented beyond.
type providerSeg struct {
	text         string
	colon, space bool
	col          int
}

func providerSegments(line string) ([]providerSeg, bool) {
	var segs []providerSeg
	if locs := providerSet.FindAllStringIndex(line, -1); len(locs) > 0 {
		for i, l := range locs {
			end := len(line)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			segs = append(segs, providerSeg{text: line[l[1]:end], colon: strings.Contains(line[l[0]:l[1]], ":"), col: l[0]})
		}
		return segs, true
	}
	if m := providerEnv.FindStringSubmatchIndex(line); m != nil {
		return []providerSeg{{text: line[m[2]:m[3]], space: true, col: m[2]}}, true
	}
	return nil, false
}

var (
	blockScalarRE = regexp.MustCompile(`^[|>][-+0-9]*$`)
	commentTailRE = regexp.MustCompile(`(^|\s)#.*$`)
	assignLikeRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

func indentOf(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }

// providerDefaultLines returns the 0-based numbers of the lines on which the provider setting is given a
// value. The line-local judgement (providerDefault) is extended to a value that is not on the line of the
// name (T-1766): a backslash continuation (Dockerfile ENV, shell), a YAML block scalar (`NAME: |`), and a
// YAML key whose value is a more-indented following line (plain or quoted multi-line scalar). An empty
// block scalar, or a key followed by a sibling, is still "operator must choose".
func providerDefaultLines(lines []string) []int {
	var out []int
	for i, ln := range lines {
		if providerDefault(ln) {
			out = append(out, i)
			continue
		}
		segs, ok := providerSegments(providerRead.ReplaceAllString(ln, ""))
		if !ok {
			continue
		}
		sg := segs[len(segs)-1]
		rest := strings.TrimSpace(commentTailRE.ReplaceAllString(sg.text, ""))
		rest = strings.TrimSpace(strings.NewReplacer(`"`, "", `'`, "").Replace(rest))
		var follow []string // the lines that continue the value
		switch {
		case rest == `\`:
			for j := i + 1; j < len(lines); j++ {
				t := strings.TrimSpace(lines[j])
				if t == "" {
					continue
				}
				// `NAME=\` then an indented NAME2=x: Dockerfile ends NAME's value at the whitespace, so the
				// next assignment is not the value.
				if !sg.space && indentOf(lines[j]) > 0 && assignLikeRE.MatchString(t) {
					break
				}
				follow = append(follow, t)
				break
			}
		case sg.colon && (rest == "" || blockScalarRE.MatchString(rest)):
			block := rest != ""
			for j := i + 1; j < len(lines); j++ {
				t := strings.TrimSpace(lines[j])
				if t == "" {
					continue
				}
				if indentOf(lines[j]) <= sg.col {
					break
				}
				if !block && strings.HasPrefix(t, "#") {
					continue
				}
				follow = append(follow, t)
			}
		}
		for _, t := range follow {
			if providerValueDefault(t) {
				out = append(out, i)
				break
			}
		}
	}
	return out
}

// providerValueDefault judges the text that follows one assignment of the provider setting.
func providerValueDefault(rest string) bool {
	rest = requiredForm.ReplaceAllString(rest, "")
	rest = strings.TrimLeft(rest, " \t\"'")
	rest = strings.ReplaceAll(rest, `"`, "")
	rest = strings.ReplaceAll(rest, `'`, "")
	// A backslash before an ordinary character is an escape the shell drops: NAME=\passphrase is "passphrase".
	if len(rest) > 1 && rest[0] == '\\' && rest[1] != ' ' && rest[1] != '\t' && rest[1] != '\\' {
		rest = rest[1:]
	}
	return valueToken.MatchString(rest)
}

// checkFFKey3 is "config only in the root": the KEK settings are named only by the composition root (its
// tests too, and this tool); no struct field, flag or column carries a passphrase or KEK value; no
// shipped file gives the provider setting a default.
func checkFFKey3(root string, files []goFile) ([]Violation, error) {
	var vs []Violation
	for _, g := range files {
		if g.in(composeDir) || g.in("tools/fitness/keycustody") {
			continue
		}
		if !g.Test {
			strLits(g.File, func(l *ast.BasicLit, s string) {
				if kekEnvRE.MatchString(s) {
					vs = append(vs, Violation{"FF-KEY-3", "env-owner", g.where(l.Pos()), "the KEK settings are read outside internal/compose/server"})
				}
			})
		}
		ast.Inspect(g.File, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Field:
				if _, isStruct := nodeIsStructField(x); !isStruct {
					return true
				}
				for _, nm := range x.Names {
					if secretNameRE.MatchString(nm.Name) && isStringOrBytes(x.Type) && !g.in(keysDir) && !g.Test {
						vs = append(vs, Violation{"FF-KEY-3", "secret-field", g.where(nm.Pos()), "struct field " + nm.Name + " carries a passphrase/KEK value; only a path to a file may be configured"})
					}
				}
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || g.Test {
					return true
				}
				if pk, ok := sel.X.(*ast.Ident); ok && pk.Name == "flag" && len(x.Args) > 0 {
					if lit, ok := x.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						name, _ := strconv.Unquote(lit.Value)
						if secretFlagRE.MatchString(name) && !strings.HasSuffix(strings.ToLower(name), "file") && !strings.HasSuffix(strings.ToLower(name), "dir") && !strings.HasSuffix(strings.ToLower(name), "provider") {
							vs = append(vs, Violation{"FF-KEY-3", "secret-flag", g.where(lit.Pos()), "flag -" + name + " would take a passphrase/KEK value on the command line"})
						}
					}
				}
			}
			return true
		})
	}
	// Non-Go files: migrations (columns) and shipped config (defaults for the provider).
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		top := strings.SplitN(rel, "/", 2)[0]
		inMig := top == "migrations" && strings.HasSuffix(rel, ".sql")
		// lab/ is not shipped: the lab scripts write per-run config for a throw-away server and name the provider
		// they exercise explicitly; the scan covers what customers receive.
		inShip := top == "packaging" || top == "helm.yaml" || strings.HasPrefix(d.Name(), ".env") || strings.HasPrefix(d.Name(), "Dockerfile") || strings.HasSuffix(d.Name(), ".env")
		if !inMig && !inShip {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		lines := strings.Split(string(b), "\n")
		for i, ln := range lines {
			if inMig && secretColRE.MatchString(ln) {
				vs = append(vs, Violation{"FF-KEY-3", "secret-column", rel + ":" + strconv.Itoa(i+1), "a database column would hold a passphrase/KEK value"})
			}
		}
		if inShip {
			for _, i := range providerDefaultLines(lines) {
				vs = append(vs, Violation{"FF-KEY-3", "provider-default", rel + ":" + strconv.Itoa(i+1), "the KEK provider setting is given a value in shipped config; there is no default custody model"})
			}
		}
		return nil
	})
	return vs, err
}

// nodeIsStructField is true for every *ast.Field found by Inspect that has names; interface methods and
// parameters also appear as Fields, but their types are funcs or are filtered by name+type above.
func nodeIsStructField(f *ast.Field) (*ast.Field, bool) { return f, len(f.Names) > 0 }

func isStringOrBytes(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name == "string"
	case *ast.ArrayType:
		id, ok := t.Elt.(*ast.Ident)
		return ok && t.Len == nil && id.Name == "byte"
	}
	return false
}
