package main

// Pin provenance (ADR-0005 amendment M2b-F4K P10): a read is pinned only when its pins argument, traced
// through phis, fields, parameters and returns, comes from the sealed handle, from PlanContext.Pins, or
// from a step's own DC and DSA; a context only when it is derived from Pinned.StepCtx or PlanCtx, or wraps
// such pins. Anything else is nil (UNPINNED), a ctx-carried pin nobody proves (PARTIAL) or UNPROVEN.

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"
)

type kind uint8

const (
	kOK      kind = 1 << iota // proven
	kNil                      // nil or empty on some path
	kCtx                      // authority.PinsFrom of a ctx nothing proves
	kUnknown                  // anything else
)

func (k kind) class() string {
	switch {
	case k&kUnknown != 0:
		return "UNPROVEN"
	case k&kCtx != 0:
		return "PARTIAL"
	case k&kNil != 0:
		return "UNPINNED"
	}
	return "pinned"
}

type prover struct {
	g      *callgraph.Graph
	inMod  func(*ssa.Function) bool
	stores map[string][]ssa.Value       // struct field -> every value stored into it
	judged map[ssa.CallInstruction]bool // calls checked where they are: a parameter fed by one is not traced further
	seen   map[ssa.Value]bool
}

func newProver(g *callgraph.Graph, fns map[*ssa.Function]bool, inMod func(*ssa.Function) bool) *prover {
	p := &prover{g: g, inMod: inMod, stores: map[string][]ssa.Value{}, judged: map[ssa.CallInstruction]bool{}}
	for f := range fns {
		if !inMod(f) || testPkg(f) {
			continue
		}
		for _, b := range f.Blocks {
			for _, ins := range b.Instrs {
				if st, ok := ins.(*ssa.Store); ok {
					if fa, ok := st.Addr.(*ssa.FieldAddr); ok {
						k := fieldKey(fa.X.Type(), fa.Field)
						p.stores[k] = append(p.stores[k], st.Val)
					}
				}
			}
		}
	}
	return p
}

func deref(t types.Type) types.Type {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		return p.Elem()
	}
	return t
}

func fieldKey(t types.Type, i int) string {
	t = deref(t)
	if s, ok := t.Underlying().(*types.Struct); ok {
		return types.TypeString(t, nil) + "." + s.Field(i).Name()
	}
	return ""
}

// calleeName is "Recv.Name" or "pkg.Name" of a static call.
func calleeName(c *ssa.CallCommon) string {
	f := c.StaticCallee()
	if f == nil {
		return ""
	}
	if o := f.Origin(); o != nil {
		f = o
	}
	if f.Signature.Recv() != nil {
		return namedName(f.Signature.Recv().Type()) + "." + f.Name()
	}
	if f.Pkg == nil {
		return f.Name()
	}
	return f.Pkg.Pkg.Name() + "." + f.Name()
}

func (p *prover) pins(v ssa.Value) kind { p.seen = map[ssa.Value]bool{}; return p.val(v) }
func (p *prover) ctx(v ssa.Value) kind  { p.seen = map[ssa.Value]bool{}; return p.ctxVal(v) }

func (p *prover) join(vs []ssa.Value, f func(ssa.Value) kind) kind {
	if len(vs) == 0 {
		return kUnknown
	}
	var k kind
	for _, v := range vs {
		k |= f(v)
	}
	return k
}

// args are the values the callers pass for a parameter; judged callers are skipped (they are checked at
// their own site). ok is false when the function has no caller at all.
func (p *prover) args(x *ssa.Parameter) (out []ssa.Value, ok bool) {
	fn := x.Parent()
	idx := -1
	for i, q := range fn.Params {
		if q == x {
			idx = i
		}
	}
	n := p.g.Nodes[fn]
	if n == nil || idx < 0 {
		return nil, false
	}
	for _, e := range n.In {
		if e.Site == nil || !p.inMod(e.Caller.Func) || testPkg(e.Caller.Func) {
			continue
		}
		ok = true
		if p.judged[e.Site] {
			continue
		}
		c := e.Site.Common()
		i := idx
		if c.IsInvoke() {
			i--
		}
		if i >= 0 && i < len(c.Args) {
			out = append(out, c.Args[i])
		}
	}
	return out, ok
}

// cell is every value stored into a local variable or a captured one.
func cell(addr ssa.Value) []ssa.Value {
	if fv, ok := addr.(*ssa.FreeVar); ok {
		var out []ssa.Value
		for _, b := range bindings(fv) {
			out = append(out, cell(b)...)
		}
		return out
	}
	var out []ssa.Value
	if rs := addr.Referrers(); rs != nil {
		for _, r := range *rs {
			if st, ok := r.(*ssa.Store); ok && st.Addr == addr {
				out = append(out, st.Val)
			}
		}
	}
	return out
}

func bindings(fv *ssa.FreeVar) []ssa.Value {
	fn := fv.Parent()
	var out []ssa.Value
	if fn.Parent() == nil {
		return nil
	}
	for _, b := range fn.Parent().Blocks {
		for _, ins := range b.Instrs {
			if mc, ok := ins.(*ssa.MakeClosure); ok && mc.Fn == fn {
				for i, q := range fn.FreeVars {
					if q == fv {
						out = append(out, mc.Bindings[i])
					}
				}
			}
		}
	}
	return out
}

func returns(f *ssa.Function, i int) []ssa.Value {
	var out []ssa.Value
	for _, b := range f.Blocks {
		if r, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && i < len(r.Results) {
			out = append(out, r.Results[i])
		}
	}
	return out
}

func (p *prover) field(t types.Type, i int) kind {
	k := fieldKey(t, i)
	switch {
	case strings.HasSuffix(k, "operation.PlanContext.Pins"), strings.HasSuffix(k, "operation.Pinned.pins"), strings.HasSuffix(k, "operation.Pinned.dsas"):
		return kOK
	}
	return p.join(p.stores[k], p.val)
}

// stepDC says whether v is the host or DSA of a step's own pin.
func stepDC(v ssa.Value) bool {
	ex, ok := v.(*ssa.Extract)
	if !ok || ex.Index != 0 {
		return false
	}
	c, ok := ex.Tuple.(*ssa.Call)
	if !ok {
		return false
	}
	n := calleeName(&c.Call)
	return n == "Step.DC" || n == "Step.DSA"
}

func (p *prover) val(v ssa.Value) kind {
	if p.seen[v] {
		return 0 // a cycle adds no origin
	}
	p.seen[v] = true
	switch x := v.(type) {
	case *ssa.Const:
		if x.IsNil() {
			return kNil
		}
	case *ssa.MakeMap:
		var k kind
		n := 0
		for _, r := range *x.Referrers() {
			if mu, ok := r.(*ssa.MapUpdate); ok && mu.Map == x {
				n++
				if stepDC(mu.Value) {
					k |= kOK
				} else {
					k |= kUnknown
				}
			}
		}
		if n == 0 {
			return kNil
		}
		return k
	case *ssa.Call:
		n := calleeName(&x.Call)
		switch n {
		case "Pinned.Pins", "Pinned.DSAs":
			return kOK
		case "authority.PinsFrom", "authority.DSAPinsFrom":
			saved := p.seen
			k := p.ctxVal(x.Call.Args[0])
			p.seen = saved
			if k == kOK {
				return kOK
			}
			return kCtx
		case "maps.Clone":
			return p.val(x.Call.Args[0])
		}
		if f := x.Call.StaticCallee(); f != nil && p.inMod(f) {
			return p.join(returns(f, 0), p.val)
		}
	case *ssa.Extract:
		if c, ok := x.Tuple.(*ssa.Call); ok {
			if f := c.Call.StaticCallee(); f != nil && p.inMod(f) {
				return p.join(returns(f, x.Index), p.val)
			}
		}
	case *ssa.Phi:
		return p.join(x.Edges, p.val)
	case *ssa.ChangeType:
		return p.val(x.X)
	case *ssa.Field:
		return p.field(x.X.Type(), x.Field)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			if fa, ok := x.X.(*ssa.FieldAddr); ok {
				return p.field(fa.X.Type(), fa.Field)
			}
			return p.join(cell(x.X), p.val)
		}
	case *ssa.FreeVar:
		return p.join(bindings(x), p.val)
	case *ssa.Parameter:
		vs, called := p.args(x)
		if !called {
			return kUnknown
		}
		var k kind
		for _, a := range vs {
			k |= p.val(a)
		}
		if len(vs) == 0 {
			return kOK // fed only by judged calls
		}
		return k
	}
	return kUnknown
}

func (p *prover) ctxVal(v ssa.Value) kind {
	if p.seen[v] {
		return 0
	}
	p.seen[v] = true
	bad := func(k kind) kind {
		if k == kOK {
			return kOK
		}
		return kUnknown
	}
	switch x := v.(type) {
	case *ssa.Call:
		n := calleeName(&x.Call)
		switch {
		case n == "Pinned.StepCtx" || n == "Pinned.PlanCtx":
			return kOK
		case n == "authority.WithPins" || n == "authority.WithDSAPins":
			saved := p.seen
			p.seen = map[ssa.Value]bool{}
			k := p.val(x.Call.Args[1])
			p.seen = saved
			return bad(k)
		case strings.HasPrefix(n, "context.With") || strings.HasPrefix(n, "authority.With"):
			return p.ctxVal(x.Call.Args[0])
		}
	case *ssa.Extract:
		return p.ctxVal(x.Tuple)
	case *ssa.Phi:
		return p.join(x.Edges, p.ctxVal)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return p.join(cell(x.X), p.ctxVal)
		}
	case *ssa.FreeVar:
		return p.join(bindings(x), p.ctxVal)
	case *ssa.Parameter:
		// A closure handed to a wrapper (a transaction) takes the ctx that wrapper was given.
		if outer := handedTo(x); len(outer) > 0 {
			return p.join(outer, p.ctxVal)
		}
		vs, called := p.args(x)
		if !called {
			return kUnknown
		}
		var k kind
		for _, a := range vs {
			k |= p.ctxVal(a)
		}
		if len(vs) == 0 {
			return kOK
		}
		return k
	}
	return kUnknown
}

// handedTo is the ctx argument of every call a closure is passed to, for the closure's ctx parameter.
func handedTo(x *ssa.Parameter) []ssa.Value {
	fn := x.Parent()
	if fn.Parent() == nil || x.Type().String() != "context.Context" {
		return nil
	}
	var out []ssa.Value
	for _, b := range fn.Parent().Blocks {
		for _, ins := range b.Instrs {
			c, ok := ins.(ssa.CallInstruction)
			if !ok {
				continue
			}
			passed := false
			for _, a := range c.Common().Args {
				if ct, ok := a.(*ssa.ChangeType); ok {
					a = ct.X
				}
				if mc, ok := a.(*ssa.MakeClosure); (ok && mc.Fn == fn) || a == fn {
					passed = true
				}
			}
			if !passed {
				continue
			}
			for _, a := range c.Common().Args {
				if a.Type().String() == "context.Context" {
					out = append(out, a)
					break
				}
			}
		}
	}
	return out
}
