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
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	moduleDir   = "internal/modules/migration"
	hostDir     = moduleDir + "/parserhost"
	procDir     = "internal/platform/proc" // the only home of process APIs; the sandbox lives there
	launcher    = "StartParser"            // proc's one way to start a parser
	parserDir   = "internal/migrationparser"
	wireDir     = parserDir + "/wire"
	parserCmd   = "cmd/migration-parser"
	nightlyYML  = ".github/workflows/fitness-nightly.yml"
	ciMk        = "tools/ci/ci.mk"
	nightlyMake = "fitness-migration-fuzz-nightly"
	minFuzz     = 10 * time.Minute
	specFile    = "knowledge/product/specs/e2-11-migration-importer.md"
)

// formats are the importer formats that need a FF-SP5 target now. The dump format joins in S13.
var formats = []string{"csv", "xlsx", "html"}

// documentLibs are third-party document parsers: only the parser process may import them.
var documentLibs = []string{"github.com/xuri/excelize", "github.com/tealeg/xlsx", "github.com/PuerkitoBio/goquery", "github.com/extrame/xls"}

// moduleBanned are libraries that parse or unpack bytes: the migration module (the server side) imports
// none of them. Parsing is the parser process's job.
var moduleBanned = []string{"archive/zip", "archive/tar", "compress", "encoding/csv", "encoding/xml", "golang.org/x/net/html", "github.com/klauspost/compress", "github.com/ulikunitz/xz"}

// scriptLibs are routes that would run code taken from a file (AC-11).
var scriptLibs = []string{"plugin", "text/template", "html/template", "github.com/dop251/goja", "github.com/robertkrimen/otto", "github.com/traefik/yaegi", "github.com/yuin/gopher-lua", "go.starlark.net", "github.com/expr-lang/expr", "github.com/google/cel-go", "github.com/tetratelabs/wazero", "github.com/d5/tengo", "github.com/mattn/anko"}

// sandboxBanned are imports the parser process must not have: network, process start, database.
var sandboxBanned = []string{"net", "net/http", "net/rpc", "net/smtp", "os/exec", "database/sql", "github.com/jackc/pgx", "github.com/lib/pq", "io/ioutil", "syscall", "golang.org/x/sys"}

// osWrites are os functions that write to the file system.
var osWrites = map[string]bool{"Create": true, "CreateTemp": true, "OpenFile": true, "WriteFile": true, "Mkdir": true, "MkdirAll": true, "MkdirTemp": true, "Remove": true, "RemoveAll": true, "Rename": true, "Chmod": true, "Chown": true, "Symlink": true, "Link": true, "Truncate": true}

var shellWords = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "/bin/sh": true, "/bin/bash": true, "cmd": true, "cmd.exe": true, "powershell": true, "powershell.exe": true, "pwsh": true, "pwsh.exe": true, "-c": true, "/c": true, "-Command": true, "-EncodedCommand": true}

type goFile struct {
	rel  string // slash path from the root
	file *ast.File
	fset *token.FileSet
}

func (g goFile) imports() []string {
	var out []string
	for _, im := range g.file.Imports {
		if p, err := strconv.Unquote(im.Path.Value); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func under(rel, dir string) bool { return rel == dir || strings.HasPrefix(rel, dir+"/") }

func matches(imp string, list []string) bool {
	for _, l := range list {
		if imp == l || strings.HasPrefix(imp, l+"/") {
			return true
		}
	}
	return false
}

func loadGo(root string) ([]goFile, error) {
	var out []goFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "testdata", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if perr != nil {
			return nil // a file that does not parse is the compiler's finding, not this check's
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, goFile{filepath.ToSlash(rel), f, fset})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out, err
}

func modulePath(root string) string {
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(l, "module "))
		}
	}
	return ""
}

func isFormatParser(g goFile) bool {
	if under(g.rel, parserDir) && !under(g.rel, wireDir) && under2(g.rel) != parserDir {
		return true
	}
	return slices.ContainsFunc(g.imports(), func(imp string) bool { return matches(imp, moduleBanned) || matches(imp, documentLibs) })
}

// Check runs MP1-MP4 and MZ1 on the tree at root. pending lists parts whose subject does not exist yet.
func Check(root string) (violations, pending []string, err error) {
	files, err := loadGo(root)
	if err != nil {
		return nil, nil, err
	}
	mod := modulePath(root)
	var vs []string
	add := func(rule, rel, format string, a ...any) {
		vs = append(vs, fmt.Sprintf("%s: [%s] %s", rel, rule, fmt.Sprintf(format, a...)))
	}
	isTest := func(g goFile) bool { return strings.HasSuffix(g.rel, "_test.go") }
	inParser := func(rel string) bool { return under(rel, parserDir) || under(rel, parserCmd) }

	var parserSrc, hostSrc, procSrc []goFile
	hostLaunches := false
	for _, g := range files {
		if isTest(g) {
			continue
		}
		if inParser(g.rel) {
			parserSrc = append(parserSrc, g)
		}
		if under(g.rel, hostDir) {
			hostSrc = append(hostSrc, g)
		}
		if under(g.rel, procDir) {
			procSrc = append(procSrc, g)
		}
		// MP3: only the host starts a parser.
		if mod != "" && !under(g.rel, procDir) {
			names := importNames(g, mod+"/"+procDir)
			if slices.Contains(names, ".") {
				add("MP3", g.rel, "dot-imports %s: calls into it must be visible by package name", procDir)
			}
			ast.Inspect(g.file, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == launcher {
					if id, ok := sel.X.(*ast.Ident); ok && slices.Contains(names, id.Name) {
						if under(g.rel, hostDir) {
							hostLaunches = true
						} else {
							add("MP3", g.rel, "%s.%s at %s: only %s may start the parser", id.Name, launcher, g.fset.Position(sel.Pos()), hostDir)
						}
					}
				}
				return true
			})
		}
		for _, imp := range g.imports() {
			local := strings.TrimPrefix(imp, mod+"/")
			// MP1: the server side.
			if !inParser(g.rel) {
				if mod != "" && strings.HasPrefix(imp, mod+"/") && under(local, parserDir) && !under(local, wireDir) {
					add("MP1", g.rel, "imports %s: only %s (the framed protocol) may be imported outside the parser process; parsing in the server process is refused (AC-11)", imp, wireDir)
				}
				if matches(imp, documentLibs) {
					add("MP1", g.rel, "imports %s: a document library belongs in the parser process only", imp)
				}
				if under(g.rel, moduleDir) && matches(imp, moduleBanned) {
					add("MP1", g.rel, "internal/modules/migration imports %s: unpacking and parsing bytes is the parser process's job, never the server's", imp)
				}
			}
			// MP3: no script-execution route in the module or the parser tree.
			if under(g.rel, moduleDir) || inParser(g.rel) {
				if matches(imp, scriptLibs) {
					add("MP3", g.rel, "imports %s: no route may execute text taken from an imported file (AC-11)", imp)
				}
				if (imp == "os/exec" || matches(imp, []string{"syscall", "golang.org/x/sys"})) && !inParser(g.rel) {
					add("MP3", g.rel, "imports %s: only %s may start or signal a process", imp, procDir)
				}
			}
			// MP2: the parser tree takes nothing from the repository but its own packages, so that no database
			// driver, secret or server code comes in through one of them.
			if inParser(g.rel) && mod != "" && (imp == mod || strings.HasPrefix(imp, mod+"/")) && !under(local, parserDir) {
				add("MP2", g.rel, "the parser process imports %s: of this repository it may import only %s and its own packages under %s", imp, wireDir, parserDir)
			}
			// MP2: the parser process sandbox.
			if inParser(g.rel) && matches(imp, sandboxBanned) {
				add("MP2", g.rel, "the parser process imports %s: it has no network, no child process, no database and no file-system write (ADR-0002 parser-process amendment)", imp)
			}
		}
		// A dot import hides the package of every call, so no rule below could see it.
		if under(g.rel, moduleDir) || inParser(g.rel) {
			rule := "MP3"
			if inParser(g.rel) {
				rule = "MP2"
			}
			for _, p := range []string{"os", "os/exec"} {
				if slices.Contains(importNames(g, p), ".") {
					add(rule, g.rel, "dot-imports %s: calls into it must be visible by package name", p)
				}
			}
			osNames := importNames(g, "os")
			ast.Inspect(g.file, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "StartProcess" {
					if id, ok := sel.X.(*ast.Ident); ok && slices.Contains(osNames, id.Name) {
						add("MP3", g.rel, "os.StartProcess at %s: only %s may start a process", g.fset.Position(sel.Pos()), procDir)
					}
				}
				return true
			})
		}
		if inParser(g.rel) {
			osNames := importNames(g, "os")
			ast.Inspect(g.file, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && slices.Contains(osNames, id.Name) && osWrites[sel.Sel.Name] {
					add("MP2", g.rel, "os.%s at %s: the parser process writes nothing to the file system", sel.Sel.Name, g.fset.Position(sel.Pos()))
				}
				return true
			})
		}
		// MP3: no shell in any exec argv.
		if under(g.rel, moduleDir) || inParser(g.rel) || under(g.rel, procDir) {
			execNames := importNames(g, "os/exec")
			ast.Inspect(g.file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); !ok || !slices.Contains(execNames, id.Name) {
					return true
				}
				for _, a := range call.Args {
					if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if v, err := strconv.Unquote(lit.Value); err == nil && shellWords[v] {
							add("MP3", g.rel, "exec argument %s at %s: no shell, no -c: the parser binary is started directly with constant arguments", lit.Value, g.fset.Position(lit.Pos()))
						}
					}
				}
				return true
			})
		}
	}

	// MP2 pending.
	if len(parserSrc) == 0 {
		pending = append(pending, "MP2 parser sandbox (internal/migrationparser and cmd/migration-parser do not exist yet: S2, S3)")
	}
	// MP4.
	if len(hostSrc) == 0 {
		pending = append(pending, "MP4 host isolation (internal/modules/migration/parserhost does not exist yet: S2)")
	} else {
		if !hostLaunches {
			add("MP4", hostDir, "does not start its parser through %s.%s: the limits of %s would not apply", procDir, launcher, procDir)
		}
		linuxLits, windowsLits := map[string]bool{}, map[string]bool{}
		var haveLinux, haveWindows bool
		for _, g := range procSrc {
			switch {
			case strings.HasSuffix(g.rel, "_linux.go"):
				haveLinux = true
				collectTokens(g, linuxLits)
			case strings.HasSuffix(g.rel, "_windows.go"):
				haveWindows = true
				collectTokens(g, windowsLits)
			}
		}
		missing := func(have map[string]bool, want []string) []string {
			var m []string
			for _, w := range want {
				if !have[w] {
					m = append(m, w)
				}
			}
			return m
		}
		if m := missing(linuxLits, linuxLimits); !haveLinux || len(m) > 0 {
			add("MP4", procDir, "no *_linux.go file in code (string literals or identifiers, not comments) naming every cgroup limit; missing %v", m)
		}
		if m := missing(windowsLits, windowsLimits); !haveWindows || len(m) > 0 {
			add("MP4", procDir, "no *_windows.go file in code (string literals or identifiers, not comments) naming every Job Object limit; missing %v", m)
		}
	}

	// MZ1. Its subject is a format parser, not the process skeleton: a package of the parser tree besides the
	// root and the wire, or a parsing library anywhere in the tree.
	if !slices.ContainsFunc(parserSrc, isFormatParser) {
		pending = append(pending, "MZ1 FF-SP5 importer fuzz targets and nightly run (no parser yet: S3; dump format S13)")
	} else {
		vs = append(vs, checkFuzz(root, files)...)
	}
	// MS1: e2-11 §9 must not say a dump is deleted from quarantine: a dump never reaches the blob store (AC-14a).
	if b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(specFile))); err == nil {
		if sent := dumpDeletedSentence(string(b)); sent != "" {
			add("MS1", specFile, "§9 says a dump is deleted (%q): a dump is parsed through a pipe and never stored (§2a item 1, AC-14a)", sent)
		}
	}
	sort.Strings(vs)
	return vs, pending, nil
}

// importNames returns the names a file gives the package: its own name, an alias, or "." for a dot import.
func importNames(g goFile, path string) []string {
	var out []string
	for _, im := range g.file.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == path {
			if im.Name != nil {
				out = append(out, im.Name.Name)
			} else {
				out = append(out, path[strings.LastIndex(path, "/")+1:])
			}
		}
	}
	return out
}

var fuzzTimeRE = regexp.MustCompile(`-fuzz-?time[= ]+([0-9a-z.]+)`)

func checkFuzz(root string, files []goFile) []string {
	var vs []string
	bad := func(format string, a ...any) {
		vs = append(vs, fmt.Sprintf("tools/fitness/migrationparser: [MZ1] %s", fmt.Sprintf(format, a...)))
	}
	nightly, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(nightlyYML)))
	mk, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(ciMk)))
	for _, f := range formats {
		name := "FuzzParse" + strings.ToUpper(f)
		found, ok := false, false
		for _, g := range files {
			if !strings.HasSuffix(g.rel, "_test.go") || !under(g.rel, parserDir) {
				continue
			}
			for _, d := range g.file.Decls {
				fn, isFn := d.(*ast.FuncDecl)
				if !isFn || fn.Recv != nil || fn.Name.Name != name || fn.Body == nil {
					continue
				}
				found = true
				seeded, skipped := false, false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if c, isCall := n.(*ast.CallExpr); isCall {
						if s, isSel := c.Fun.(*ast.SelectorExpr); isSel {
							switch s.Sel.Name {
							case "Add":
								seeded = true
							case "Skip", "SkipNow", "Skipf":
								skipped = true
							}
						}
					}
					return true
				})
				if !seeded {
					if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(under2(g.rel)), "testdata", "fuzz", name)); err == nil {
						seeded = true
					}
				}
				switch {
				case skipped:
					bad("%s in %s skips: a skipped fuzz target is not a target (AC-05)", name, g.rel)
				case !seeded:
					bad("%s in %s has no seeds: call f.Add or commit testdata/fuzz/%s", name, g.rel, name)
				default:
					ok = true
				}
			}
		}
		if !found {
			bad("no func %s(f *testing.F) in a _test.go file under %s: every importer format has a fuzz target (AC-05, FF-SP5)", name, parserDir)
			continue
		}
		if ok && !strings.Contains(string(nightly), nightlyMake) {
			bad("%s is not run nightly: %s must run `make %s`", name, nightlyYML, nightlyMake)
		}
	}
	recipe := makeRecipe(string(mk), nightlyMake)
	switch {
	case recipe == "":
		bad("%s has no target %s: the nightly run of the importer fuzz targets (10 minutes each, AC-05)", ciMk, nightlyMake)
	default:
		if m := fuzzTimeRE.FindStringSubmatch(recipe); m != nil {
			if d, err := time.ParseDuration(m[1]); err != nil || d < minFuzz {
				bad("%s runs the importer fuzz targets for %s: AC-05 needs at least %s each", nightlyMake, m[1], minFuzz)
			}
		} else if !strings.Contains(recipe, "-nightly") {
			bad("%s must pass -nightly (10 minutes per target) or an explicit -fuzz-time of at least %s", nightlyMake, minFuzz)
		}
	}
	return vs
}

// under2 returns the directory of a slash path.
func under2(rel string) string { return filepath.ToSlash(filepath.Dir(rel)) }

// makeRecipe returns the tab-indented recipe lines of a target, or "" when the target is absent.
func makeRecipe(mk, target string) string {
	lines := strings.Split(mk, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, target+":") {
			var out []string
			for _, r := range lines[i+1:] {
				if !strings.HasPrefix(r, "\t") {
					break
				}
				out = append(out, r)
			}
			return strings.Join(out, "\n")
		}
	}
	return ""
}

// linuxLimits and windowsLimits are the concrete limits of the ADR-0002 parser-process amendment, item 4.
var linuxLimits = []string{"memory.max", "pids.max", "cpu.max", "cgroup.kill"}
var windowsLimits = []string{"JOB_OBJECT_LIMIT_PROCESS_MEMORY", "JOB_OBJECT_LIMIT_ACTIVE_PROCESS", "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"}

// collectTokens adds every string literal and identifier of a file (comments are not in the AST walk).
func collectTokens(g goFile, into map[string]bool) {
	ast.Inspect(g.file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if v, err := strconv.Unquote(x.Value); err == nil {
					into[v] = true
				}
			}
		case *ast.Ident:
			into[x.Name] = true
		case *ast.SelectorExpr:
			into[x.Sel.Name] = true
		}
		return true
	})
}

var sentenceSplit = regexp.MustCompile(`[.;:]\s`)

// dumpDeletedSentence returns a sentence of §9 that mentions a dump and deletion without saying it is never
// stored, or "".
func dumpDeletedSentence(spec string) string {
	i := strings.Index(spec, "## 9. ")
	if i < 0 {
		return ""
	}
	sec := spec[i+1:]
	if j := strings.Index(sec, "\n## "); j >= 0 {
		sec = sec[:j]
	}
	for _, s := range sentenceSplit.Split(strings.ReplaceAll(sec, "\n", " "), -1) {
		l := strings.ToLower(s)
		if strings.Contains(l, "dump") && strings.Contains(l, "delet") && !strings.Contains(l, "never") && !strings.Contains(l, "no dump object") {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
