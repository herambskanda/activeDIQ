package main

// The allow-lists and the rules beside the read sites: pin.lit, pin.pinner, the Action-call and authorise
// context rules, the step pins, the PerDC import rule and the transport funnel.

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"go/ast"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

const dir = "tools/fitness/pinscan"

// AllowRow is one read site that is allowed to carry no proven pin (forestwide.json).
type AllowRow struct {
	Site     string   `json:"site"` // "<file> <caller> <sink>"
	Rule     string   `json:"rule"`
	Carrier  string   `json:"carrier"`
	Phases   []string `json:"phases_allowed"` // operation phases that may reach it; empty means none
	Test     string   `json:"test"`
	Reviewer string   `json:"reviewer"`
}

// CallerRow is one function allowed to make a restricted call (pin-callers.json).
type CallerRow struct {
	Call   string `json:"call"`
	Caller string `json:"caller"`
	Reason string `json:"reason"`
}

// Reviewed is the verdict on a site only CHA finds (cha-reviewed.json).
type Reviewed struct {
	Site    string `json:"site"`
	Verdict string `json:"verdict"` // real or noise
	Why     string `json:"why"`
}

var rules = []string{"R-DISC", "R-PERDC", "R-CONN", "R-XPORT", "R-DISPLAY", "R-ROOT", "R-STORE", "R-SYNC", "R-ENTRA"}

func load(root, name string, v any) error {
	b, err := os.ReadFile(filepath.Join(root, dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func siteKey(s Site) string { return s.File + " " + s.Caller + " " + s.Sink }

// shortCaller drops the module path from a function name.
func shortCaller(f *ssa.Function) string {
	return strings.ReplaceAll(f.String(), "github.com/skenzeriq/activediq/internal/", "")
}

// enforce judges a scan's sites against the allow-lists and returns the violations.
func enforce(res *Result, root string) ([]string, error) {
	var allow []AllowRow
	var rev []Reviewed
	if err := load(root, "forestwide.json", &allow); err != nil {
		return nil, err
	}
	if err := load(root, "cha-reviewed.json", &rev); err != nil {
		return nil, err
	}
	var out []string
	rows := map[string]AllowRow{}
	for _, a := range allow {
		if !slices.Contains(rules, a.Rule) || a.Carrier == "" || a.Test == "" || a.Reviewer == "" {
			out = append(out, fmt.Sprintf("forestwide.json: row %q needs a known rule, a carrier, a test and a reviewer", a.Site))
		} else if !testExists(root, a.Test) {
			out = append(out, fmt.Sprintf("forestwide.json: row %q names test %s, which does not exist", a.Site, a.Test))
		}
		rows[a.Site] = a
	}
	verdicts := map[string]Reviewed{}
	for _, r := range rev {
		if (r.Verdict != "real" && r.Verdict != "noise") || r.Why == "" {
			out = append(out, fmt.Sprintf("cha-reviewed.json: row %q needs verdict real or noise and a reason", r.Site))
		}
		if r.Verdict == "noise" && !slices.ContainsFunc(noiseGuarded, func(p string) bool { return strings.HasPrefix(r.Site, p) }) {
			out = append(out, fmt.Sprintf("cha-reviewed.json: row %q may not be noise: no import rule keeps operations away from it", r.Site))
		}
		verdicts[r.Site] = r
	}
	used := map[string]bool{}
	for _, s := range res.Sites {
		k := siteKey(s)
		at := fmt.Sprintf("%s:%d %s %s", s.File, s.Pos.Line, s.Caller, s.Sink)
		phases := s.VTAPhases
		if s.CHAOnly {
			v, ok := verdicts[k]
			used["cha "+k] = true
			if !ok {
				out = append(out, at+": unreviewed-cha-only (add a verdict to cha-reviewed.json)")
				continue
			}
			if v.Verdict == "noise" {
				continue
			}
			phases = s.Phases
		}
		if s.Class == "pinned" {
			continue
		}
		a, ok := rows[k]
		if !ok {
			out = append(out, fmt.Sprintf("%s: %s read (%s) with no forestwide.json row; phases %s; path %s", at, s.Class, s.How, phasesStr(s.Phases), s.Via))
			continue
		}
		used[k] = true
		if (a.Rule == "R-ROOT") != (s.Class == "PARTIAL") {
			out = append(out, fmt.Sprintf("%s: %s read (%s) is not what rule %s allows", at, s.Class, s.How, a.Rule))
		}
		for _, p := range phases {
			if operationPhase(p) && !slices.Contains(a.Phases, p) {
				out = append(out, fmt.Sprintf("%s: rule %s does not allow operation phase %q; path %s", at, a.Rule, p, s.Via))
			}
		}
	}
	for k := range rows {
		if !used[k] {
			out = append(out, fmt.Sprintf("forestwide.json: row %q matches no unpinned read site (delete it)", k))
		}
	}
	for k := range verdicts {
		if !used["cha "+k] {
			out = append(out, fmt.Sprintf("cha-reviewed.json: row %q matches no CHA-only site (delete it)", k))
		}
	}
	sort.Strings(out)
	return append(append(out, res.Unmatched...), res.RuleViolations...), nil
}

// noiseGuarded are the sites a noise verdict may skip: an import rule (R-SYNC, R-PERDC in callRules) keeps
// the operation and Action packages away from them, which the call graph cannot prove for a CHA-only site.
var noiseGuarded = []string{"internal/directory/sync/", "internal/directory/client/perdc.go "}

// syncReads are the names of directory/sync that read a directory or drive a read.
var syncReads = []string{"Engine", "FullCycle", "IncrementalCycle", "Reconcile", "Reconciler", "Cycler", "IncrementalCycler"}

// testExists says whether some _test.go under root declares the test.
func testExists(root, name string) bool {
	found := false
	for _, d := range []string{"internal", dir} {
		_ = filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil || found {
				return err
			}
			if e.IsDir() && e.Name() == "testdata" {
				return filepath.SkipDir
			}
			if strings.HasSuffix(p, "_test.go") {
				b, err := os.ReadFile(p)
				found = err == nil && strings.Contains(string(b), "func "+name+"(")
			}
			return nil
		})
	}
	return found
}

// callRules checks who may make the restricted calls, and with which context.
func callRules(pv *prover, pkgs []*packages.Package, fns map[*ssa.Function]bool, root string) ([]string, error) {
	var rows []CallerRow
	if err := load(root, "pin-callers.json", &rows); err != nil {
		return nil, err
	}
	used := make([]bool, len(rows))
	var out []string
	allowed := func(call, caller string) bool {
		ok := false
		for i, r := range rows {
			if r.Call == call && r.Caller == caller && r.Reason != "" {
				used[i], ok = true, true
			}
		}
		return ok
	}
	fail := func(f *ssa.Function, ins ssa.Instruction, format string, a ...any) {
		pos := f.Prog.Fset.Position(ins.Pos())
		out = append(out, fmt.Sprintf("%s:%d %s: ", relFile(root, pos.Filename), pos.Line, shortCaller(f))+fmt.Sprintf(format, a...))
	}
	var sorted []*ssa.Function
	for f := range fns {
		if pv.inMod(f) && !testPkg(f) && source(f) {
			sorted = append(sorted, f)
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].String() < sorted[j].String() })
	for _, f := range sorted {
		path := pkgOf(f).Path()
		inOp := strings.HasSuffix(path, "platform/operation")
		caller := shortCaller(f)
		for _, b := range f.Blocks {
			for _, ins := range b.Instrs {
				if st, ok := ins.(*ssa.Store); ok && inOp {
					if fa, ok := st.Addr.(*ssa.FieldAddr); ok {
						k := fieldKey(fa.X.Type(), fa.Field)
						if (strings.HasSuffix(k, "step.Spec.Pins") || strings.HasSuffix(k, "step.Spec.DSAs")) && !fromHandle(st.Val) && !allowed("step.Spec", caller) {
							fail(f, ins, "step.Spec pins are not Pinned.Pins()/DSAs()")
						}
					}
				}
				forged(f, ins, caller, allowed, fail)
				c, ok := ins.(ssa.CallInstruction)
				if !ok {
					continue
				}
				com := c.Common()
				n := calleeName(com)
				if inOp && (n == "Runner.pinnedOf" || n == "Runner.storePinned" || n == "Pinned.withOther") && !allowed(n, caller) {
					fail(f, ins, "pin.lit: %s is not listed for this caller in pin-callers.json", n)
				}
				if inOp && n == "Runner.recheck" && pv.ctx(com.Args[1]) != kOK && !allowed("authorize", caller) {
					fail(f, ins, "authorise: the ctx does not come from Pinned.StepCtx, so the backing-guard read is unpinned")
				}
				if !com.IsInvoke() {
					continue
				}
				iface, m := namedName(com.Value.Type()), com.Method.Name()
				switch {
				case (iface == "Pinner" || iface == "SitePinner" || iface == "ExactPinner" || iface == "FallbackPinner") && strings.HasPrefix(m, "Pin"):
					if !allowed("pinner."+m, caller) {
						fail(f, ins, "pin.pinner: %s.%s is not listed for this caller in pin-callers.json", iface, m)
					}
				case inOp && iface == "Authorizer" && m == "Authorize" && f.Name() != "recheck":
					if pv.ctx(com.Args[0]) != kOK && !allowed("authorize", caller) {
						fail(f, ins, "authorise: the ctx does not come from Pinned.StepCtx")
					}
				case inOp && actionMethod(m) && strings.HasSuffix(com.Method.Pkg().Path(), "platform/operation"):
					if pv.ctx(com.Args[0]) != kOK && !allowed("action."+m, caller) {
						fail(f, ins, "call-side: %s.%s takes a ctx that does not come from Pinned.PlanCtx/StepCtx", iface, m)
					}
				case iface == "ReadTransport" && m == "Read" && caller != "(*directory/client.ConnectorReads).read":
					fail(f, ins, "R-XPORT: ReadTransport.Read is called outside ConnectorReads.read")
				}
			}
		}
	}
	for i, r := range rows {
		if !used[i] {
			out = append(out, fmt.Sprintf("pin-callers.json: row %s %s matches no call that needs it (delete it)", r.Call, r.Caller))
		}
	}
	// pin.lit (a Pinned literal outside pin.go) and the PerDC import rule.
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		op := strings.HasSuffix(p.PkgPath, "platform/operation")
		user := op || strings.Contains(p.PkgPath, "internal/modules/")
		if !user || p.TypesInfo == nil {
			return
		}
		if _, ok := p.Imports["github.com/skenzeriq/activediq/internal/platform/limiter"]; op && ok {
			out = append(out, p.PkgPath+": O-F4K.nolimiter: the kernel imports platform/limiter (rate limits belong to the handlers)")
		}
		at := func(n ast.Node, msg string) {
			pos := p.Fset.Position(n.Pos())
			if !strings.HasSuffix(pos.Filename, "_test.go") {
				out = append(out, fmt.Sprintf("%s:%d %s", relFile(root, pos.Filename), pos.Line, msg))
			}
		}
		for _, file := range p.Syntax {
			name := filepath.Base(p.Fset.Position(file.Pos()).Filename)
			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if op && name != "pin.go" && len(x.Elts) > 0 && strings.HasSuffix(p.TypesInfo.TypeOf(x).String(), "platform/operation.Pinned") {
						at(x, "pin.lit: a Pinned literal outside pin.go")
					}
				case *ast.Ident:
					if o := p.TypesInfo.Uses[x]; o != nil && o.Pkg() != nil && strings.HasSuffix(o.Pkg().Path(), "directory/client") &&
						(o.Name() == "ConnectorPerDC" || o.Name() == "NewConnectorPerDC") {
						at(x, "R-PERDC: the per-DC reader is used by an operation or Action package")
					}
					if o := p.TypesInfo.Uses[x]; o != nil && o.Pkg() != nil && strings.HasSuffix(o.Pkg().Path(), "directory/sync") &&
						slices.Contains(syncReads, o.Name()) {
						at(x, "R-SYNC: the sync engine is used by an operation or Action package")
					}
				}
				return true
			})
		}
	})
	return out, nil
}

// forged guards the two fields the provenance rule trusts by name (prov.go field). A Pinned field is
// written, or its address handed on, only in pin.go. PlanContext.Pins is filled only from Pinned.Pins()
// (or copied from another PlanContext), else the caller needs a row.
func forged(f *ssa.Function, ins ssa.Instruction, caller string, allowed func(string, string) bool, fail func(*ssa.Function, ssa.Instruction, string, ...any)) {
	inPinGo := filepath.Base(f.Prog.Fset.Position(f.Pos()).Filename) == "pin.go" &&
		strings.HasSuffix(pkgOf(f).Path(), "platform/operation")
	switch x := ins.(type) {
	case *ssa.FieldAddr:
		k := fieldKey(x.X.Type(), x.Field)
		pinned := strings.Contains(k, "platform/operation.Pinned.")
		if !pinned && !strings.HasSuffix(k, "platform/operation.PlanContext.Pins") {
			return
		}
		for _, r := range *x.Referrers() {
			switch u := r.(type) {
			case *ssa.UnOp: // a load
				continue
			case *ssa.Store:
				if u.Addr == x && !pinned && (fromHandle(u.Val) || planPins(u.Val) || allowed("PlanContext.Pins", caller)) {
					continue
				}
			case *ssa.FieldAddr, *ssa.DebugRef:
				continue
			}
			if pinned && !inPinGo {
				fail(f, r, "pin.lit: a Pinned field is written or its address taken outside pin.go")
			} else if !pinned {
				fail(f, r, "pin.plan: PlanContext.Pins is not filled from Pinned.Pins()")
			}
		}
	case *ssa.MapUpdate:
		if planPins(x.Map) {
			fail(f, ins, "pin.plan: PlanContext.Pins is written to")
		} else if !inPinGo && fieldLoad(x.Map, "platform/operation.Pinned.") {
			fail(f, ins, "pin.lit: a Pinned map is written outside pin.go")
		}
	}
}

// planPins says whether v is PlanContext.Pins itself, or a clone of it.
func planPins(v ssa.Value) bool {
	if c, ok := v.(*ssa.Call); ok && calleeName(&c.Call) == "maps.Clone" {
		return planPins(c.Call.Args[0])
	}
	return fieldLoad(v, "platform/operation.PlanContext.Pins")
}

// fieldLoad says whether v is read from a field whose key contains key.
func fieldLoad(v ssa.Value, key string) bool {
	switch x := v.(type) {
	case *ssa.Field:
		return strings.Contains(fieldKey(x.X.Type(), x.Field), key)
	case *ssa.UnOp:
		fa, ok := x.X.(*ssa.FieldAddr)
		return ok && strings.Contains(fieldKey(fa.X.Type(), fa.Field), key)
	}
	return false
}

func actionMethod(m string) bool {
	return m == "Plan" || m == "PlanChunk" || m == "Apply" || m == "Verify" || m == "Observe"
}

func fromHandle(v ssa.Value) bool {
	c, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	n := calleeName(&c.Call)
	return n == "Pinned.Pins" || n == "Pinned.DSAs"
}

func relFile(root, file string) string {
	abs, err := filepath.Abs(root)
	if err == nil {
		if r, err := filepath.Rel(abs, file); err == nil {
			return filepath.ToSlash(r)
		}
	}
	return file
}
