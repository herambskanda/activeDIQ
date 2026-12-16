package main

// pinscan lists every directory-read call site reachable from an operation phase, an HTTP handler, a job
// body or a wired port, and proves how the site chooses its DC (ADR-0005 amendment M2b-F4K, O-F4K.pin).
// With -enforce it fails on any site that is not proven pinned and has no allow-list row.
//
// SINKS: every exported method of ConnectorReads, by receiver type (also through any interface with the same
// method); a method named in ReadNames whose signature carries pins, a FactsQuery or a connector read
// request; every method of the listed directory/client interfaces and every one that takes authority.Pins;
// ReadForestSetting and ForestSetting. Taking a sink as a method value is a violation. The connector process (LDAP, Graph) is behind gRPC and not scanned.
//
// GRAPH: CHA, with a second VTA pass that marks what only CHA finds. A dispatcher's function-value edges
// (job runner, transaction wrappers) are replaced by an edge from the function that builds the closure.
// Reflection and calls across gRPC are not followed.

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// SinkIface names an interface (package path suffix, type name) whose methods are directory reads. An
// empty Methods means every method.
type SinkIface struct {
	PkgSuffix string
	Name      string
	Methods   []string
}

// RootSpec names an entrypoint: a function or method, matched on the package path suffix, an optional
// receiver type name and the function name (regexp), with the phase it stands for.
type RootSpec struct {
	PkgSuffix string
	Recv      string
	Func      string
	Phase     string
}

// ActionRootPkg is a package prefix whose methods named in ActionMethods are roots (the Actions).
type Config struct {
	Dir           string
	Patterns      []string
	Sinks         []SinkIface
	SinkTypes     []SinkIface // concrete types: every exported method is a read, whatever its name
	Roots         []RootSpec
	ActionPkg     string            // package path substring; "" disables the Action roots
	ActionMethods map[string]string // method name -> phase
	ReadNames     []string          // method names that can be a read (signature rule)
	ReadSigTypes  []string          // a read method has a parameter whose type string ends with one of these
	ActionParams  map[string]string // parameter type suffix -> phase: Action bodies reached only through func fields
	CG            string            // "vta" or "cha"
	Strict        bool              // every root and sink spec must match something (the repository scan)
}

// Site is one sink call site.
type Site struct {
	Pos       token.Position
	File      string
	CHAOnly   bool
	VTAPhases []string
	Caller    string
	Sink      string
	Layer     string
	Phases    []string
	How       string
	Class     string
	Via       string // shortest root -> caller chain found
}

// Result is a run's output.
type Result struct {
	RuleViolations []string
	Sites          []Site
	Roots          []string
	SinkCount      int
	Scanned        int
	Unmatched      []string // specs that match nothing: a rename would silently drop them
}

func defaultConfig(dir string) Config {
	op := "internal/platform/operation"
	return Config{
		Dir:      dir,
		Patterns: []string{"./internal/...", "./cmd/..."},
		Sinks: []SinkIface{
			{PkgSuffix: "internal/directory/client", Name: "ObjectReader"},
			{PkgSuffix: "internal/directory/client", Name: "AccountReader"},
			{PkgSuffix: "internal/directory/client", Name: "FactsReader"},
			{PkgSuffix: "internal/directory/client", Name: "Reads"},
			{PkgSuffix: "internal/directory/client", Name: "ReadTransport"},
			{PkgSuffix: "internal/directory/client", Name: "PerDCTransport"},
			{PkgSuffix: "internal/directory/client", Name: "VerifyTransport"},
			{PkgSuffix: "internal/directory/client", Name: "Reader"},
			{PkgSuffix: op, Name: "PinnedFacts"},
			{PkgSuffix: op, Name: "LiveFacts"},
			{PkgSuffix: op, Name: "Observer"},
		},
		SinkTypes: []SinkIface{{PkgSuffix: "internal/directory/client", Name: "ConnectorReads"}},
		Roots: []RootSpec{
			{op, "Runner", `^SubmitDirectory$`, "submit"},
			{op, "Runner", `^planAndRoute$`, "submit/plan"},
			{op, "Runner", `^evaluateItems$`, "evaluate"},
			{op, "Runner", `^authoriseTarget$`, "evaluate"},
			{op, "Runner", `^(Approve|ApproveRequest|approve|checkApprover|requireApproverScope)$`, "approve"},
			{op, "Runner", `^(PlanChunk|startChunkedPlan|finalisePlan|redrivePlanning)$`, "plan-chunk"},
			{op, "Runner", `^(RunStore|RunChunk|exec|applyOne|route|queue)$`, "apply"},
			{op, "Runner", `^(Reconcile|reconcileOne)$`, "reconcile"},
			{op, "Runner", `^(Verify|verifyApplied)$`, "verify"},
			{op, "Runner", `^Sweep$`, "sweep"},
			{op, "Runner", `^(UndoStore|PreviewUndo|planUndo)$`, "undo"},
			{op, "Runner", `^Replan$`, "replan"},
			{op, "Runner", `^(registerJobs)$`, "jobs"},
			{op, "Runner", `^expirePlan$`, "plan-expire"},
		},
		ActionPkg:     "internal/modules/",
		ActionMethods: map[string]string{"Plan": "plan", "PlanChunk": "plan-chunk", "Apply": "apply", "Verify": "verify", "Observe": "observe"},
		ReadNames: []string{"Facts", "Object", "ObjectWithChildCount", "DirectMember", "RecycleBin", "Account", "Observe", "Describe",
			"DescribeSchema", "ScopedSearch", "Read", "ReadPerDC", "Search", "ChildByRDN", "Check", "VerifyConnection"},
		ReadSigTypes: []string{"authority.Pins", "authority.FactsQuery", "connectorv1.ReadRequest", "connectorv1.DescribeRequest",
			"connectorv1.DescribeSchemaRequest", "connectorv1.ScopedSearchRequest", "connectorv1.VerifyConnectionRequest"},
		ActionParams: map[string]string{"operation.PlanContext": "plan(action body)", "step.Step": "apply/verify(action body)", "operation.TypedStep[": "observe/inverse(action body)"},
		CG:           "vta",
		Strict:       true,
	}
}

func scan(cfg Config) (*Result, error) {
	pc := &packages.Config{
		Dir: cfg.Dir,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedTypes |
			packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedDeps | packages.NeedModule,
		Env: append(os.Environ(), "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(pc, cfg.Patterns...)
	if err != nil {
		return nil, err
	}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return nil, fmt.Errorf("package %s does not type-check: %v", p.PkgPath, p.Errors[0])
		}
	}
	prog, _ := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	var mod string
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		if p.Module != nil && p.Module.Main {
			mod = p.Module.Path
		}
	})
	fset := prog.Fset
	inMod := func(f *ssa.Function) bool {
		return f != nil && pkgOf(f) != nil && (mod == "" || strings.HasPrefix(pkgOf(f).Path(), mod))
	}

	allFns := ssautil.AllFunctions(prog)
	var g *callgraph.Graph
	if cfg.CG == "cha" {
		g = cha.CallGraph(prog)
	} else {
		g = vta.CallGraph(allFns, cha.CallGraph(prog))
	}
	g.DeleteSyntheticNodes()
	relink(g, allFns)

	sinkIfaces := resolveSinks(prog, cfg.Sinks)
	sinkIfaces.addTypes(prog, cfg.SinkTypes)

	// roots
	type root struct {
		fn    *ssa.Function
		phase string
	}
	var roots []root
	seenRoot := map[string]bool{}
	addRoot := func(f *ssa.Function, phase string) {
		k := f.String() + "|" + phase
		if !seenRoot[k] {
			seenRoot[k] = true
			roots = append(roots, root{f, phase})
		}
	}
	type rootRe struct {
		RootSpec
		re *regexp.Regexp
	}
	var rres []rootRe
	for _, r := range cfg.Roots {
		rres = append(rres, rootRe{r, regexp.MustCompile(r.Func)})
	}
	matched := map[int]bool{}
	for f := range allFns {
		if !inMod(f) || !source(f) {
			continue
		}
		path := pkgOf(f).Path()
		recv := ""
		if f.Signature.Recv() != nil {
			recv = namedName(f.Signature.Recv().Type())
		}
		name := f.Name()
		if cfg.ActionParams != nil {
			for i := 0; i < f.Signature.Params().Len(); i++ {
				ts := f.Signature.Params().At(i).Type().String()
				for suf, ph := range cfg.ActionParams {
					if strings.Contains(ts, suf) && strings.Contains(path, "internal/modules/") {
						addRoot(f, ph)
					}
				}
			}
		}
		for i, r := range rres {
			if strings.HasSuffix(path, r.PkgSuffix) && r.Recv == recv && r.re.MatchString(name) {
				matched[i] = true
				addRoot(f, r.Phase)
			}
		}
		if cfg.ActionPkg != "" && recv != "" && strings.Contains(path, cfg.ActionPkg) && !strings.HasSuffix(path, "_test") {
			if ph, ok := cfg.ActionMethods[name]; ok && f.Object() != nil {
				addRoot(f, ph)
			}
		}
	}
	discoverRoots(prog, allFns, inMod, addRoot)
	sort.Slice(roots, func(i, j int) bool {
		if a, b := roots[i].fn.String(), roots[j].fn.String(); a != b {
			return a < b
		}
		return roots[i].phase < roots[j].phase
	})

	isRoot := map[*ssa.Function]bool{}
	for _, r := range roots {
		isRoot[r.fn] = isRoot[r.fn] || stopRoot(r.phase)
	}
	// reachability: function -> phases. A walk does not cross into another root (that root is its own
	// phase), so a phase lists only the sites it reaches without passing through another entrypoint.
	reach := map[*ssa.Function]map[string]bool{}
	via := map[*ssa.Function][]string{} // shortest chain root -> function over all roots
	for _, r := range roots {
		start := g.Nodes[r.fn]
		if start == nil {
			continue
		}
		queue := []*callgraph.Node{start}
		parent := map[*callgraph.Node]*callgraph.Node{}
		visited := map[*callgraph.Node]bool{start: true}
		fromHandler := r.phase == "handler" && !dispatcher(r.fn) && submits(start, inMod)
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			if reach[n.Func] == nil {
				reach[n.Func] = map[string]bool{}
			}
			reach[n.Func][r.phase] = true
			if fromHandler {
				reach[n.Func]["handler-submit"] = true
			}
			if old, have := via[n.Func]; !have || chainLen(parent, n)+1 < len(old) {
				var ch []string
				for x := n; x != nil; x = parent[x] {
					ch = append([]string{shortFn(x.Func)}, ch...)
				}
				via[n.Func] = ch
			}
			for _, e := range n.Out {
				if !visited[e.Callee] && inMod(e.Callee.Func) && (!isRoot[e.Callee.Func] || e.Callee.Func == r.fn) && !testPkg(e.Callee.Func) {
					visited[e.Callee] = true
					parent[e.Callee] = n
					queue = append(queue, e.Callee)
				}
			}
		}
	}

	res := &Result{Scanned: len(reach)}
	if cfg.Strict {
		for i, r := range cfg.Roots {
			if !matched[i] {
				res.Unmatched = append(res.Unmatched, fmt.Sprintf("root spec %s %s %s matches nothing (renamed?)", r.PkgSuffix, r.Recv, r.Func))
			}
		}
		res.Unmatched = append(res.Unmatched, sinkIfaces.unmatched(cfg)...)
	}
	pv := newProver(g, allFns, inMod)
	type found struct {
		fn  *ssa.Function
		ins ssa.CallInstruction
	}
	var sinks []found
	for _, r := range roots {
		res.Roots = append(res.Roots, fmt.Sprintf("%s (%s)", r.fn.String(), r.phase))
	}
	sinkNames := map[string]bool{}
	seen := map[string]bool{}
	for fn := range reach {
		if !source(fn) && fn.Synthetic != "package initializer" {
			continue
		}
		for _, b := range fn.Blocks {
			for _, ins := range b.Instrs {
				cc, ok := ins.(ssa.CallInstruction)
				if !ok {
					continue
				}
				com := cc.Common()
				if _, _, hit := sinkOf(com, cfg, sinkIfaces); !hit {
					continue
				}
				pv.judged[cc] = true
				sinks = append(sinks, found{fn, cc})
			}
		}
	}
	sort.Slice(sinks, func(i, j int) bool { return sinks[i].fn.String() < sinks[j].fn.String() })
	for _, f := range sinks {
		com := f.ins.Common()
		name, layer, _ := sinkOf(com, cfg, sinkIfaces)
		pos := fset.Position(f.ins.Pos())
		key := fmt.Sprintf("%s:%d:%d|%s", pos.Filename, pos.Line, pos.Column, name)
		phases := reach[f.fn]
		if seen[key] {
			// same site reached through another function instance (generics): merge phases
			for i := range res.Sites {
				if res.Sites[i].Pos == pos && res.Sites[i].Sink == name {
					res.Sites[i].Phases = mergePhases(res.Sites[i].Phases, phases)
				}
			}
			continue
		}
		seen[key] = true
		sinkNames[name] = true
		how, class := classify(pv, com, name)
		if sinkIfaces.picksDC(com) {
			how, class = "no pins parameter: the connector picks the DC", "UNPINNED"
		}
		res.Sites = append(res.Sites, Site{Pos: pos, File: relFile(cfg.Dir, pos.Filename), Caller: shortCaller(f.fn), Sink: name, Layer: layer,
			Phases: mergePhases(nil, phases), How: how, Class: class, Via: strings.Join(via[f.fn], " > ")})
	}
	if res.RuleViolations, err = callRules(pv, pkgs, allFns, cfg.Dir); err != nil {
		return nil, err
	}
	res.RuleViolations = append(res.RuleViolations, methodValues(allFns, inMod, cfg, sinkIfaces, cfg.Dir)...)
	res.SinkCount = len(sinkNames)
	sort.Slice(res.Sites, func(i, j int) bool {
		a, b := res.Sites[i].Pos, res.Sites[j].Pos
		if a.Filename != b.Filename {
			return a.Filename < b.Filename
		}
		return a.Line < b.Line
	})
	return res, nil
}

func chainLen(p map[*callgraph.Node]*callgraph.Node, n *callgraph.Node) int {
	l := 0
	for x := n; x != nil; x = p[x] {
		l++
	}
	return l
}

func testPkg(f *ssa.Function) bool {
	if pkgOf(f) == nil {
		return false
	}
	p := pkgOf(f).Path()
	return strings.HasSuffix(p, "test") || strings.Contains(p, "/clienttest") || strings.Contains(p, "/operationtest")
}

func mergePhases(have []string, add map[string]bool) []string {
	set := map[string]bool{}
	for _, p := range have {
		set[p] = true
	}
	for p := range add {
		set[p] = true
	}
	var out []string
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func namedName(t types.Type) string {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if n, ok := t.(*types.Named); ok {
		return n.Obj().Name()
	}
	return ""
}

func shortFn(f *ssa.Function) string {
	s := f.String()
	return strings.TrimPrefix(s, "github.com/skenzeriq/activediq/")
}

type sinkSet struct {
	ifaces []*types.Named
	spec   []SinkIface
	typed  map[string][]*types.Signature // exported methods of cfg.SinkTypes, by name
	found  map[string]bool               // SinkTypes names that resolved
}

func (s *sinkSet) addTypes(prog *ssa.Program, specs []SinkIface) {
	s.typed, s.found = map[string][]*types.Signature{}, map[string]bool{}
	for _, p := range prog.AllPackages() {
		for _, sp := range specs {
			if !strings.HasSuffix(p.Pkg.Path(), sp.PkgSuffix) {
				continue
			}
			if o := p.Pkg.Scope().Lookup(sp.Name); o != nil {
				s.found[sp.Name] = true
				ms := types.NewMethodSet(types.NewPointer(o.Type()))
				for i := 0; i < ms.Len(); i++ {
					if m := ms.At(i).Obj(); m.Exported() {
						s.typed[m.Name()] = append(s.typed[m.Name()], m.Type().(*types.Signature))
					}
				}
			}
		}
	}
}

// unmatched names the sink interfaces and types that resolve to nothing.
func (s *sinkSet) unmatched(cfg Config) []string {
	var out []string
	for _, sp := range cfg.Sinks {
		if !slices.ContainsFunc(s.ifaces, func(n *types.Named) bool {
			return n.Obj().Name() == sp.Name && strings.HasSuffix(n.Obj().Pkg().Path(), sp.PkgSuffix)
		}) {
			out = append(out, fmt.Sprintf("sink interface %s.%s matches nothing (renamed?)", sp.PkgSuffix, sp.Name))
		}
	}
	for _, sp := range cfg.SinkTypes {
		if !s.found[sp.Name] {
			out = append(out, fmt.Sprintf("sink type %s.%s matches nothing (renamed?)", sp.PkgSuffix, sp.Name))
		}
	}
	return out
}

// typedRead says whether (name, sig) is a method of a sink type: the type itself, or an interface it fills.
func (s *sinkSet) typedRead(name string, sig *types.Signature) bool {
	for _, m := range s.typed[name] {
		if types.Identical(m, sig) {
			return true
		}
	}
	return false
}

// picksDC is a sink-type read that takes no pins: no ctx pins it, the request is built with none.
func (s *sinkSet) picksDC(com *ssa.CallCommon) bool {
	name := ""
	if com.IsInvoke() {
		name = com.Method.Name()
	} else if f := com.StaticCallee(); f != nil {
		name = f.Name()
	}
	return s.typedRead(name, com.Signature()) && !takesPins(com.Signature())
}

func takesPins(sig *types.Signature) bool {
	for i := 0; i < sig.Params().Len(); i++ {
		if strings.HasSuffix(sig.Params().At(i).Type().String(), "authority.Pins") {
			return true
		}
	}
	return false
}

// methodValues flags a sink taken as a value (r.Object, Reader.Object): the call through it has no callee
// the scan can judge. The sealed handle is exempt, it carries its pins with it.
func methodValues(fns map[*ssa.Function]bool, inMod func(*ssa.Function) bool, cfg Config, s *sinkSet, root string) []string {
	set := map[string]bool{}
	for f := range fns {
		if !inMod(f) || testPkg(f) || !source(f) {
			continue
		}
		for _, b := range f.Blocks {
			for _, ins := range b.Instrs {
				for _, op := range ins.Operands(nil) {
					w, ok := (*op).(*ssa.Function)
					if !ok {
						continue
					}
					var recv types.Type
					switch {
					case strings.HasSuffix(w.Name(), "$bound") && len(w.FreeVars) == 1:
						recv = w.FreeVars[0].Type()
					case strings.HasSuffix(w.Name(), "$thunk") && len(w.Params) > 0:
						recv = w.Params[0].Type()
					}
					m, isFn := w.Object().(*types.Func)
					if recv == nil || !isFn {
						continue
					}
					rn := namedName(recv)
					if rn == "Pinned" || rn == "PinnedFacts" {
						continue
					}
					if _, _, hit := s.method(recv, m.Name(), m.Type().(*types.Signature), cfg); !hit {
						continue
					}
					pos := f.Prog.Fset.Position(ins.Pos())
					set[fmt.Sprintf("%s:%d %s: method-value: %s.%s is taken as a value, so its read cannot be judged; call it directly",
						relFile(root, pos.Filename), pos.Line, shortCaller(f), rn, m.Name())] = true
				}
			}
		}
	}
	out := slices.Collect(maps.Keys(set))
	sort.Strings(out)
	return out
}

func resolveSinks(prog *ssa.Program, specs []SinkIface) *sinkSet {
	out := &sinkSet{spec: specs}
	for _, p := range prog.AllPackages() {
		path := p.Pkg.Path()
		for _, s := range specs {
			if strings.HasSuffix(path, s.PkgSuffix) {
				if o := p.Pkg.Scope().Lookup(s.Name); o != nil {
					if n, ok := o.Type().(*types.Named); ok {
						if _, isI := n.Underlying().(*types.Interface); isI {
							out.ifaces = append(out.ifaces, n)
						}
					}
				}
			}
		}
	}
	return out
}

func (s *sinkSet) methodListed(n *types.Named, m string) bool {
	for _, sp := range s.spec {
		if sp.Name == n.Obj().Name() && n.Obj().Pkg() != nil && strings.HasSuffix(n.Obj().Pkg().Path(), sp.PkgSuffix) {
			if len(sp.Methods) == 0 {
				return true
			}
			for _, x := range sp.Methods {
				if x == m {
					return true
				}
			}
		}
	}
	return false
}

// sinkOf says whether the call is a sink and names it. A sink is a method of a sink type; a method whose
// name is in ReadNames and whose signature carries a read type (a pins map, a FactsQuery or a connector read
// request); plus the explicit SinkIface list. The signature rule finds ports declared in any package (rbac
// declares its own FactsReader), which a fixed list of interfaces would miss.
func sinkOf(com *ssa.CallCommon, cfg Config, s *sinkSet) (name, layer string, ok bool) {
	if com.IsInvoke() {
		return s.method(com.Value.Type(), com.Method.Name(), com.Signature(), cfg)
	}
	callee := com.StaticCallee()
	if callee == nil || callee.Signature.Recv() == nil {
		return "", "", false
	}
	return s.method(callee.Signature.Recv().Type(), callee.Name(), callee.Signature, cfg)
}

// method judges one method of a receiver type.
func (s *sinkSet) method(recv types.Type, m string, sig *types.Signature, cfg Config) (name, layer string, ok bool) {
	rn := namedName(recv)
	if rn == "" {
		return "", "", false
	}
	hit := s.typedRead(m, sig) || forestRead(m) || readSig(m, sig, cfg)
	if n, isN := recv.(*types.Named); isN && types.IsInterface(recv) {
		hit = hit || s.methodListed(n, m) || clientPinsMethod(n, sig)
	}
	if !hit {
		return "", "", false
	}
	return rn + "." + m, layerOf(rn), true
}

func readSig(name string, sig *types.Signature, cfg Config) bool {
	found := false
	for _, n := range cfg.ReadNames {
		if n == name {
			found = true
		}
	}
	if !found {
		return false
	}
	for i := 0; i < sig.Params().Len(); i++ {
		ts := sig.Params().At(i).Type().String()
		for _, suf := range cfg.ReadSigTypes {
			if strings.HasSuffix(ts, suf) {
				return true
			}
		}
	}
	return false
}

func layerOf(iface string) string {
	switch iface {
	case "ReadTransport", "PerDCTransport", "VerifyTransport", "Reader", "ConnectorPerDC":
		return "transport"
	case "Reads", "FactsReader", "LiveFacts", "PinnedFacts", "ConnectorFacts", "ConnectorReads", "Client":
		return "facts"
	case "Observer":
		return "observe"
	}
	return "port"
}

func forestRead(m string) bool { return m == "ReadForestSetting" || m == "ForestSetting" }

// clientPinsMethod is any directory/client interface method that takes pins (m1).
func clientPinsMethod(n *types.Named, sig *types.Signature) bool {
	if n.Obj().Pkg() == nil || !strings.HasSuffix(n.Obj().Pkg().Path(), "internal/directory/client") {
		return false
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if strings.HasSuffix(sig.Params().At(i).Type().String(), "authority.Pins") {
			return true
		}
	}
	return false
}

// submits says whether a walk from n reaches a Runner entrypoint that starts or moves a write.
func submits(n *callgraph.Node, inMod func(*ssa.Function) bool) bool {
	re := regexp.MustCompile(`^(Submit|Preview|Approve|Undo|Replan)`)
	visited := map[*callgraph.Node]bool{n: true}
	for queue := []*callgraph.Node{n}; len(queue) > 0; queue = queue[1:] {
		f := queue[0].Func
		if f.Signature.Recv() != nil && namedName(f.Signature.Recv().Type()) == "Runner" && re.MatchString(f.Name()) &&
			strings.HasSuffix(pkgOf(f).Path(), "platform/operation") {
			return true
		}
		for _, e := range queue[0].Out {
			if !visited[e.Callee] && inMod(e.Callee.Func) {
				visited[e.Callee] = true
				queue = append(queue, e.Callee)
			}
		}
	}
	return false
}

// classify proves how the DC is chosen at the site: by the pins argument where the port takes one, by the
// sealed handle, else by the context.
func classify(pv *prover, com *ssa.CallCommon, sink string) (how, class string) {
	args := com.Args
	if !com.IsInvoke() && len(args) > 0 {
		args = args[1:]
	}
	sig := com.Signature()
	for i := 0; i < sig.Params().Len() && i < len(args); i++ {
		if strings.HasSuffix(sig.Params().At(i).Type().String(), "authority.Pins") {
			return "pins " + pinDesc(args[i]), pv.pins(args[i]).class()
		}
	}
	if strings.HasPrefix(sink, "Pinned.") || strings.HasPrefix(sink, "PinnedFacts.") {
		return "sealed handle", "pinned"
	}
	if len(args) > 0 && args[0].Type().String() == "context.Context" && pv.ctx(args[0]) == kOK {
		return "pinned ctx", "pinned"
	}
	return "no pins parameter and no pinned ctx", "UNPINNED"
}

func pinDesc(v ssa.Value) string {
	switch x := v.(type) {
	case *ssa.Const:
		return "nil"
	case *ssa.MakeMap:
		return "map built here"
	case *ssa.Parameter:
		return "param " + x.Name()
	case *ssa.UnOp:
		return pinDesc(x.X)
	case *ssa.FieldAddr:
		return "field " + fieldKey(x.X.Type(), x.Field)[strings.LastIndex(fieldKey(x.X.Type(), x.Field), "/")+1:]
	case *ssa.Call:
		return "call " + calleeName(&x.Call)
	case *ssa.Phi:
		return "phi"
	}
	return fmt.Sprintf("%T", v)
}
