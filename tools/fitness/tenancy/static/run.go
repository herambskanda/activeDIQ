package static

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"
)

// BuildTagSets are the build-tag sets T5 analyses, each as a comma-separated -tags value. "" is the
// production build; "lab" adds the lab-only files (//go:build lab: seeding and bootstrap helpers that
// call provision.FirstRun and the like). A new product build tag must be added here.
var BuildTagSets = []string{"", "lab"}

// Run loads the product packages (cmd/ and internal/, tests included) under root, applies the
// analyzer, scans .sql files and the OpenAPI documents, and checks the registry for stale entries.
func Run(root string, cfg *Config) ([]Finding, error) {
	obs := NewObserved()
	// Load only the trees that exist: a pattern for a missing directory is an error, and the product
	// has no cmd/ or internal/ until its first package lands.
	var patterns []string
	for _, top := range []string{"cmd", "internal"} {
		if st, err := os.Stat(filepath.Join(root, top)); err == nil && st.IsDir() {
			patterns = append(patterns, "./"+top+"/...")
		}
	}
	var fnd []Finding
	seen := map[string]bool{}
	// One pass per (target OS, tag set): the host's then windows (T-1701: files behind //go:build
	// windows), each with every tag set in BuildTagSets (T-1431: files behind a build tag are invisible
	// to a load without it). Findings are deduplicated and Observed is shared, so registry entries
	// naming a function that exists in only one pass are not reported stale.
	type pass struct{ goos, tags string }
	var passes []pass
	for _, goos := range []string{"", "windows"} {
		for _, tags := range BuildTagSets {
			passes = append(passes, pass{goos, tags})
		}
	}
	for _, ps := range passes {
		goos, tags := ps.goos, ps.tags
		if len(patterns) == 0 {
			break
		}
		pkgCfg := &packages.Config{
			Mode:  packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedTypes | packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedDeps,
			Dir:   root,
			Tests: true,
		}
		if tags != "" {
			pkgCfg.BuildFlags = []string{"-tags=" + tags}
		}
		if goos != "" {
			pkgCfg.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		}
		pkgs, err := packages.Load(pkgCfg, patterns...)
		if err != nil {
			return nil, err
		}
		var use []*packages.Package
		for _, p := range pkgs {
			if strings.HasSuffix(p.ID, ".test") {
				continue // the generated test main
			}
			if len(p.Errors) > 0 {
				return nil, fmt.Errorf("package %s does not type-check (GOOS=%q, tags %q; run go build first): %v", p.PkgPath, goos, tags, p.Errors[0])
			}
			use = append(use, p)
		}
		if len(use) == 0 {
			continue
		}
		g, err := checker.Analyze([]*analysis.Analyzer{New(cfg, obs)}, use, nil)
		if err != nil {
			return nil, err
		}
		for _, act := range g.Roots {
			if act.Err != nil {
				return nil, act.Err
			}
			for _, d := range act.Diagnostics {
				pos := act.Package.Fset.Position(d.Pos)
				rel, err := filepath.Rel(root, pos.Filename)
				if err != nil {
					rel = pos.Filename
				}
				f := Finding{Rule: d.Category, File: filepath.ToSlash(rel), Line: pos.Line, Msg: strings.TrimPrefix(d.Message, d.Category+": ")}
				if k := f.String(); !seen[k] {
					seen[k] = true
					fnd = append(fnd, f)
				}
			}
		}
	}
	fnd = append(fnd, staleRegistry(root, cfg, obs)...)
	sf, err := scanSQLFiles(root, cfg)
	if err != nil {
		return nil, err
	}
	fnd = append(fnd, sf...)
	of, _, err := CheckOpenAPI(root)
	if err != nil {
		return nil, err
	}
	fnd = append(fnd, of...)
	sort.SliceStable(fnd, func(i, j int) bool {
		if fnd[i].File != fnd[j].File {
			return fnd[i].File < fnd[j].File
		}
		return fnd[i].Line < fnd[j].Line
	})
	return fnd, nil
}

func staleRegistry(root string, cfg *Config, obs *Observed) []Finding {
	const reg = "registry"
	var out []Finding
	add := func(entry, msg string) { out = append(out, Finding{"registry-stale", reg, 0, entry + ": " + msg}) }
	for _, p := range cfg.Registry.PlatformPaths {
		e := "platformPaths[" + p.Package + "." + p.Function + "]"
		key := p.Package + "." + p.Function
		switch {
		case !obs.Packages[p.Package]:
			add(e, "names a package that does not exist")
		case !obs.Funcs[key]:
			add(e, "names a function that does not exist")
		default:
			if p.WithPlatform && !obs.WithPlat[key] {
				add(e, "is listed with withPlatform but the function no longer calls WithPlatform")
			}
			if p.MintsTenantID && !obs.Mints[key] {
				add(e, "is listed with mintsTenantID but the function no longer mints a tenant.ID")
			}
		}
	}
	for _, j := range cfg.Registry.PlatformJobs {
		if !obs.JobTypes[j.Type] {
			add("platformJobs["+j.Type+"]", "names a type that does not exist or is not a job type (a type with a Kind() string method)")
		}
	}
	for _, g := range cfg.Registry.GlobalTables {
		if st, err := os.Stat(filepath.Join(root, filepath.FromSlash(g.Owner))); err != nil || !st.IsDir() {
			add("globalTables["+g.Table+"]", "owning package directory "+g.Owner+" does not exist")
		}
	}
	return out
}

// scanSQLFiles checks the .sql files outside migrations/ and testdata/ (sqlc query files): no
// set_config or SET text, and no reference to a registered-global table outside its owning package.
func scanSQLFiles(root string, cfg *Config) ([]Finding, error) {
	var out []Finding
	for _, top := range []string{"cmd", "internal"} {
		base := filepath.Join(root, top)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".sql") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			dir := filepath.ToSlash(filepath.Dir(rel))
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			text := string(b)
			line := func(off int) int { return strings.Count(text[:off], "\n") + 1 }
			if dir != cfg.StoreDir {
				for _, re := range []*regexp.Regexp{setConfigRe, setStmtRe} {
					for _, m := range re.FindAllStringIndex(text, -1) {
						out = append(out, Finding{RuleSetConfig, rel, line(m[0]), "SQL file contains set_config/SET text outside the tenancy package " + cfg.StoreDir})
					}
				}
			}
			if !UnderDir(dir, cfg.FleetSQLDir) {
				for _, off := range allIndex(text, PoolFunction) {
					out = append(out, Finding{RulePoolSQL, rel, line(off), "SQL file names " + PoolFunction + "() outside " + cfg.FleetSQLDir + " (F-POOL-1)"})
				}
			}
			if !UnderDir(dir, cfg.AuditSQLDir) {
				for _, m := range AuditEventRe.FindAllStringIndex(text, -1) {
					out = append(out, Finding{RuleAuditSQL, rel, line(m[0]), "SQL file names audit_event outside " + cfg.AuditSQLDir + " (ADR-0005 rule 11)"})
				}
			}
			for _, g := range cfg.Registry.GlobalTables {
				if UnderDir(dir, g.Owner) {
					continue
				}
				for _, m := range TableRef(g.Table).FindAllStringIndex(text, -1) {
					out = append(out, Finding{RuleGlobalSQL, rel, line(m[0]), "SQL references the registered-global table " + g.Table + " outside its owning package " + g.Owner})
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// allIndex returns the offset of every occurrence of sub in text.
func allIndex(text, sub string) []int {
	var out []int
	for off := 0; ; {
		i := strings.Index(text[off:], sub)
		if i < 0 {
			return out
		}
		out = append(out, off+i)
		off += i + len(sub)
	}
}
