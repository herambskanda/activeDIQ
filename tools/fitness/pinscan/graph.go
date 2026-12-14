package main

// The call graph edges and the roots that the graph alone cannot give (ADR-0005 amendment M2b-F4K P10
// roots c, d, e and the closure-edge linking of round 4, check 3 C1).

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"
)

// dispatcher says whether f runs function values handed to it (a job runner, a transaction wrapper). Its
// function-value edges would join every closure in the program to every caller.
func dispatcher(f *ssa.Function) bool {
	for f.Parent() != nil {
		f = f.Parent()
	}
	if pkgOf(f) == nil || f.Signature.Recv() == nil {
		return false
	}
	p, recv := pkgOf(f).Path(), namedName(f.Signature.Recv().Type())
	switch {
	case strings.HasSuffix(p, "platform/jobs"):
		return (recv == "Runner" && f.Name() == "Execute") || (recv == "TenantTx" && f.Name() == "Run")
	case strings.HasSuffix(p, "platform/apihost"):
		return recv == "Server" && f.Name() == "routeHandler" // runs every registered route; each handler is its own root
	case strings.HasSuffix(p, "platform/store"):
		return recv == "DB" && (f.Name() == "run" || f.Name() == "WithTenant" || f.Name() == "WithPlatform")
	}
	return false
}

// funcRefs lists the functions f hands on as values: a closure it builds, or a named function or method
// value it passes, stores or returns.
func funcRefs(f *ssa.Function) []*ssa.Function {
	var out []*ssa.Function
	var ops []*ssa.Value
	for _, b := range f.Blocks {
		for _, ins := range b.Instrs {
			ops = ins.Operands(ops[:0])
			call, isCall := ins.(ssa.CallInstruction)
			for _, op := range ops {
				g, ok := (*op).(*ssa.Function)
				if !ok || (isCall && !call.Common().IsInvoke() && op == &call.Common().Value) {
					continue
				}
				out = append(out, g)
			}
		}
	}
	return out
}

// relink replaces the dispatchers' function-value edges with an edge from the function that builds or
// passes the value (its lexical parent), and from nothing else.
func relink(g *callgraph.Graph, fns map[*ssa.Function]bool) {
	for _, n := range g.Nodes {
		keep := n.Out[:0]
		for _, e := range n.Out {
			if e.Site != nil {
				c := e.Site.Common()
				if !c.IsInvoke() && c.StaticCallee() == nil {
					txFunc := false
					if t, ok := c.Value.Type().(*types.Named); ok {
						txFunc = t.Obj().Name() == "txFunc"
					}
					if txFunc || dispatcher(e.Caller.Func) {
						continue
					}
				}
			}
			keep = append(keep, e)
		}
		n.Out = keep
	}
	for f := range fns {
		for _, ref := range funcRefs(f) {
			callgraph.AddEdge(g.CreateNode(f), nil, g.CreateNode(ref))
		}
	}
}

// operationPhase says whether a phase is a step of an operation, as opposed to an HTTP handler, a job body
// or a port the composition root wires.
func operationPhase(p string) bool { return p != "handler" && p != "job" && p != "wiring" }

// stopRoot says whether a walk from another root stops at a root of this phase. Wiring and handler roots
// are walked through: they are ports and entry points, not phases that own what they reach.
func stopRoot(p string) bool { return p != "handler" && p != "wiring" }

// discoverRoots adds the roots (c) compose wiring, (d) HTTP handlers and (e) job bodies.
func discoverRoots(prog *ssa.Program, fns map[*ssa.Function]bool, inMod func(*ssa.Function) bool, add func(*ssa.Function, string)) {
	exported := func(t types.Type, phase string) {
		ms := prog.MethodSets.MethodSet(t)
		for i := 0; i < ms.Len(); i++ {
			if ms.At(i).Obj().Exported() {
				if m := prog.MethodValue(ms.At(i)); m != nil && inMod(m) && m.Synthetic == "" {
					add(m, phase)
				}
			}
		}
	}
	// (c) every concrete value compose/server turns into a port of operation.Config, and (d) the server
	// interfaces the API packages declare.
	var ports, servers []*types.Interface
	for _, p := range prog.AllPackages() {
		path := p.Pkg.Path()
		if strings.HasSuffix(path, "platform/operation") {
			for _, n := range []string{"Authorizer", "Pinner", "LiveFacts", "CredentialSource"} {
				if o := p.Pkg.Scope().Lookup(n); o != nil {
					if i, ok := o.Type().Underlying().(*types.Interface); ok {
						ports = append(ports, i)
					}
				}
			}
			if o := p.Pkg.Scope().Lookup("Config"); o != nil {
				if s, ok := o.Type().Underlying().(*types.Struct); ok {
					for k := 0; k < s.NumFields(); k++ {
						if i, ok := s.Field(k).Type().Underlying().(*types.Interface); ok && i.NumMethods() > 0 {
							ports = append(ports, i)
						}
					}
				}
			}
		}
		if strings.HasSuffix(path, "/api") {
			for _, n := range p.Pkg.Scope().Names() {
				if strings.HasSuffix(n, "ServerInterface") {
					if i, ok := p.Pkg.Scope().Lookup(n).Type().Underlying().(*types.Interface); ok && i.NumMethods() > 0 {
						servers = append(servers, i)
					}
				}
			}
		}
	}
	for f := range fns {
		if !inMod(f) || testPkg(f) {
			continue
		}
		compose := strings.Contains(pkgOf(f).Path(), "internal/compose/server")
		if pr := f.Signature.Params(); source(f) && pr.Len() == 2 && pr.At(0).Type().String() == "net/http.ResponseWriter" && pr.At(1).Type().String() == "*net/http.Request" {
			add(f, "handler")
		}
		for _, b := range f.Blocks {
			for _, ins := range b.Instrs {
				if mi, ok := ins.(*ssa.MakeInterface); ok && compose {
					for _, i := range ports {
						if types.Implements(mi.X.Type(), i) {
							exported(mi.X.Type(), "wiring")
						}
					}
				}
				// (e) a job body: the function stored as jobs.Kind.Run or RunManaged.
				if st, ok := ins.(*ssa.Store); ok {
					fa, ok := st.Addr.(*ssa.FieldAddr)
					if !ok || !strings.HasSuffix(fa.X.Type().String(), "platform/jobs.Kind") {
						continue
					}
					v := st.Val
					if ct, ok := v.(*ssa.ChangeType); ok {
						v = ct.X
					}
					switch x := v.(type) {
					case *ssa.Function:
						add(x, "job")
					case *ssa.MakeClosure:
						add(x.Fn.(*ssa.Function), "job")
					}
				}
			}
		}
	}
	for _, p := range prog.AllPackages() {
		for _, m := range p.Members {
			t, ok := m.(*ssa.Type)
			if !ok || types.IsInterface(t.Type()) || !strings.Contains(p.Pkg.Path(), "/internal/") || strings.HasSuffix(p.Pkg.Path(), "/api") {
				continue
			}
			ptr := types.NewPointer(t.Type())
			for _, i := range servers {
				if types.Implements(ptr, i) {
					ms := prog.MethodSets.MethodSet(ptr)
					for k := 0; k < i.NumMethods(); k++ {
						if s := ms.Lookup(i.Method(k).Pkg(), i.Method(k).Name()); s != nil {
							if fn := prog.MethodValue(s); fn != nil && fn.Synthetic == "" {
								add(fn, "handler")
							}
						}
					}
				}
			}
		}
	}
}

// pkgOf is f's package: a generic instance, and a closure inside one, take their origin's.
func pkgOf(f *ssa.Function) *types.Package {
	for ; f != nil; f = f.Parent() {
		if f.Pkg != nil {
			return f.Pkg.Pkg
		}
		if o := f.Origin(); o != nil && o.Pkg != nil {
			return o.Pkg.Pkg
		}
	}
	return nil
}

// source says whether f is written in the source: a generic instance counts, a wrapper does not.
func source(f *ssa.Function) bool { return f.Synthetic == "" || f.Origin() != nil }
