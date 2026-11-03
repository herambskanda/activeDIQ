package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"

	"github.com/skenzeriq/activediq/tools/analyzers/stepescape"
	"github.com/skenzeriq/activediq/tools/fitness/safeprim/scan"
)

// CheckO1Types is the type-aware half of O1: closure capture of a step.Step and a step.Step passed
// to a function with no step.Step parameter (analyzer tools/analyzers/stepescape). It type-checks the
// main module, tests included, once per ship target and once per lab tag set, so platform-specific
// files get the same gate. It needs the module to build; a package that does not type-check is an
// error (exit 2), never a pass. A tree with no go.mod has nothing to check.
func CheckO1Types(root string) ([]Violation, error) {
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return nil, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = r
	}
	targets := append(append([]scan.Target(nil), scan.Targets...),
		scan.Target{GOOS: "linux", GOARCH: "amd64", Tags: scan.TestTags}, scan.Target{GOOS: "windows", GOARCH: "amd64", Tags: scan.TestTags})
	seen := map[string]bool{}
	var out []Violation
	for _, t := range targets {
		cfg := &packages.Config{
			Env: append(os.Environ(), "GOOS="+t.GOOS, "GOARCH="+t.GOARCH, "CGO_ENABLED=0"),
			Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedTypes |
				packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedDeps | packages.NeedModule,
			Dir:   absRoot,
			Tests: true,
		}
		if len(t.Tags) > 0 {
			cfg.BuildFlags = []string{"-tags=" + strings.Join(t.Tags, ",")}
		}
		pkgs, err := packages.Load(cfg, "./...")
		if err != nil {
			return nil, fmt.Errorf("O1 types: loading packages for GOOS=%s: %w", t.GOOS, err)
		}
		var use []*packages.Package
		var loadErr error
		packages.Visit(pkgs, func(p *packages.Package) bool { return p.Module != nil && p.Module.Main }, func(p *packages.Package) {
			if p.Module == nil || !p.Module.Main || (strings.HasSuffix(p.ID, ".test") && len(p.CompiledGoFiles) == 0) {
				return
			}
			if len(p.Errors) > 0 && loadErr == nil {
				loadErr = fmt.Errorf("O1 types: package %s does not type-check (build first): %v", p.PkgPath, p.Errors[0])
			}
			use = append(use, p)
		})
		if loadErr != nil {
			return nil, loadErr
		}
		if len(use) == 0 {
			continue
		}
		g, err := checker.Analyze([]*analysis.Analyzer{stepescape.Analyzer}, use, nil)
		if err != nil {
			return nil, err
		}
		for _, act := range g.Roots {
			if act.Err != nil {
				return nil, fmt.Errorf("O1 types: %s on %s: %w", act.Analyzer.Name, act.Package.PkgPath, act.Err)
			}
			for _, d := range act.Diagnostics {
				// The real position, not the //line-adjusted one: a file that renames itself must not
				// hide its true path from triage or from the dedupe key (T-1423).
				pos := act.Package.Fset.PositionFor(d.Pos, false)
				rel, err := filepath.Rel(absRoot, pos.Filename)
				if err != nil {
					rel = pos.Filename
				}
				v := Violation{Check: "O1", Pos: fmt.Sprintf("%s:%d", filepath.ToSlash(rel), pos.Line), Msg: d.Message}
				if k := v.Pos + v.Msg; !seen[k] {
					seen[k] = true
					out = append(out, v)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pos < out[j].Pos })
	return out, nil
}
