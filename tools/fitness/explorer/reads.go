package main

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"
)

// The tree's reads that draw no scope: Connections and SortName answer for rows the caller may not see, and
// NewTreeSource and ExecTree are what reach them. Only the inventory, behind its port, uses them.
var (
	treeReads     = []string{"NewTreeSource", "Connections", "SortName", "ExecTree"}
	sourceMethods = []string{"Connections", "SortName"}
)

// reads: the unscoped tree reads stay between reportsql and the inventory (EX1).
func (c *checker) reads() {
	rs := c.pkgs[reportsqlDir]
	isSource := func(t types.Type) bool {
		if t == nil {
			return false
		}
		if p, ok := t.Underlying().(*types.Pointer); ok {
			t = p.Elem()
		}
		n, ok := types.Unalias(t).(*types.Named)
		return ok && n.Obj().Name() == "TreeSource" && c.dirOf(n.Obj().Pkg()) == reportsqlDir
	}
	// read is the unscoped read o is, "" for anything else.
	read := func(o types.Object) string {
		f, ok := o.(*types.Func)
		if !ok || c.dirOf(f.Pkg()) != reportsqlDir || !slices.Contains(treeReads, f.Name()) {
			return ""
		}
		r := f.Signature().Recv()
		if (r != nil) != slices.Contains(sourceMethods, f.Name()) || r != nil && !isSource(r.Type()) {
			return ""
		}
		return f.Name()
	}

	for dir, p := range c.pkgs {
		if dir == reportsqlDir || dir == inventoryDir {
			continue
		}
		for _, f := range p.Syntax {
			file := c.file(p, f)
			ast.Inspect(f, func(n ast.Node) bool {
				if e, ok := n.(ast.Expr); ok && isSource(p.TypesInfo.TypeOf(e)) {
					c.add("EX1", "tree-read-caller", p, e.Pos(), "a reportsql.TreeSource is held outside "+inventoryDir+": its reads draw no scope")
				}
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				o := p.TypesInfo.Uses[id]
				if name := read(o); name != "" {
					c.add("EX1", "tree-read-caller", p, id.Pos(), "reportsql."+name+" is used outside "+inventoryDir+": it draws no scope")
				}
				// The port's SortName draws no scope either: its one caller is the Explorer handler.
				if m, ok := o.(*types.Func); ok && m.Name() == "SortName" && c.dirOf(m.Pkg()) == inventoryDir && m.Signature().Recv() != nil && !explorerFile(file) {
					c.add("EX1", "tree-read-caller", p, id.Pos(), "the Explorer port's SortName is used outside the Explorer files: it draws no scope")
				}
				return true
			})
		}
	}

	// Inside reportsql no other exported function may hand the reads on, and TreeSource gains no new one.
	for o, d := range c.funcs {
		if d.dir != reportsqlDir || !o.Exported() {
			continue
		}
		if r := o.Signature().Recv(); r != nil && isSource(r.Type()) && !slices.Contains(sourceMethods, o.Name()) {
			c.add("EX1", "tree-read-export", rs, d.decl.Pos(), "TreeSource exports "+o.Name()+": its exported reads are exactly "+strings.Join(sourceMethods, ", "))
		}
	}
	for o := range c.bodies {
		if c.dirOf(o.Pkg()) != reportsqlDir || !o.Exported() || read(o) != "" {
			continue
		}
		if v, ok := o.(*types.Var); ok && !carriesCode(v.Type()) {
			continue
		}
		for r := range c.reach([]types.Object{o}, inReportsql, false) {
			if name := read(r); name != "" {
				c.add("EX1", "tree-read-export", rs, c.bodies[o][0].node.Pos(), o.Name()+" hands "+name+" on: an unscoped read is exported only under its own name")
				break
			}
		}
	}
}
