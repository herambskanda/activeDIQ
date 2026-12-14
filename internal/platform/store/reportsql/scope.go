package reportsql

import (
	"fmt"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
)

// This file renders a ReadScope and a Narrowing into SQL (contract §4.3, §4.4). Every part is
// parenthesised, every place where SQL could yield NULL is closed explicitly, and nothing that
// cannot be rendered renders as TRUE.

type term struct {
	kind       authz.TermKind
	conn, root string // canonical GUID text, bound as uuid
}

type layer struct{ include, exclude []term }

// scopePlan is the ReadScope after the fail-closed decisions (§4.3): grants that can admit
// something, the token layer, or "empty" meaning the whole scope renders FALSE.
type scopePlan struct {
	empty  bool
	grants []layer
	policy []layer // the automation policy's grants, AND-ed; nil when the chain has no automation hop
	token  *layer
}

func knownKind(k authz.TermKind) bool {
	return k == authz.TermNamingContext || k == authz.TermSubtree || k == authz.TermOneLevel
}

func (b *builder) reason(r string) {
	for _, have := range b.reasons {
		if have == r {
			return
		}
	}
	b.reasons = append(b.reasons, r)
}

func toTerm(t authz.ScopeTerm) term {
	return term{kind: t.Kind, conn: report.GUIDString(t.Connection), root: report.GUIDString(t.Root)}
}

func (b *builder) planScope(s authz.ReadScope) (*scopePlan, error) {
	p := &scopePlan{}
	if s.Empty() {
		b.reason("scope_empty")
		p.empty = true
		return p, nil
	}
	grants := s.Terms()
	tok, hasTok := s.Token()
	pol, hasPol := s.Policy()
	n := 0
	for _, g := range append(append([]authz.ScopeGrant{}, grants...), pol.Grants...) {
		n += len(g.Include) + len(g.Exclude)
	}
	n += len(tok.Include) + len(tok.Exclude)
	if n > MaxScopeTerms {
		return nil, ErrScopeTooLarge
	}
	p.grants = b.planGrants(grants)
	if len(p.grants) == 0 {
		p.empty = true
		return p, nil
	}
	if hasPol {
		// The policy layer is a union of grants AND-ed with the requester's: a grant that cannot
		// admit anything drops alone, and a layer left with none admits nothing.
		p.policy = b.planGrants(pol.Grants)
		if len(p.policy) == 0 {
			p.empty = true
			return p, nil
		}
	}
	if hasTok {
		var l layer
		for _, t := range append(append([]authz.ScopeTerm{}, tok.Include...), tok.Exclude...) {
			if t.Connection.IsZero() || t.Root.IsZero() {
				b.reason("scope_term_invalid")
				p.empty = true
			} else if !knownKind(t.Kind) {
				b.reason(fmt.Sprintf("scope_term_unsupported:%d", t.Kind))
				p.empty = true
			}
		}
		if p.empty {
			return p, nil
		}
		for _, t := range tok.Include {
			l.include = append(l.include, toTerm(t))
		}
		for _, t := range tok.Exclude {
			l.exclude = append(l.exclude, toTerm(t))
		}
		p.token = &l
	}
	return p, nil
}

// domainWide keeps of the plan only what admits a whole naming context: in every layer (grants, policy and
// token) the naming-context terms of the grants that have no exclude. It gates text that can name places
// outside an object's current position, such as the DN of an earlier move. A layer left with nothing makes
// the plan empty, never absent, and a subtree or one-level term never counts whatever its root, because the
// plan cannot know that the root is the domain head: any doubt renders FALSE.
func (p *scopePlan) domainWide() *scopePlan {
	whole := func(layers []layer) []layer {
		var out []layer
		for _, l := range layers {
			if len(l.exclude) > 0 {
				continue
			}
			var w layer
			for _, t := range l.include {
				if t.kind == authz.TermNamingContext {
					w.include = append(w.include, t)
				}
			}
			if len(w.include) > 0 {
				out = append(out, w)
			}
		}
		return out
	}
	d := &scopePlan{empty: true}
	if p.empty {
		return d
	}
	if d.grants = whole(p.grants); len(d.grants) == 0 {
		return d
	}
	if len(p.policy) > 0 {
		if d.policy = whole(p.policy); len(d.policy) == 0 {
			return d
		}
	}
	if p.token != nil {
		t := whole([]layer{*p.token})
		if len(t) == 0 {
			return d
		}
		d.token = &t[0]
	}
	d.empty = false
	return d
}

// domainWideSQL is the predicate "the caller holds the whole naming context of the row at alias, in every
// scope layer" (domainWide): the gate on a stored DN of an earlier position.
func (b *builder) domainWideSQL(a *anchor, alias string) string {
	full := b.plan
	b.plan = full.domainWide()
	defer func() { b.plan = full }()
	return b.scopeSQL(a, alias)
}

// planGrants keeps the grants that can admit something. A grant with a zero term, or an exclude of
// an unknown kind, is dropped whole (an exclude that cannot be bound never widens); an include of an
// unknown kind matches nothing; a grant left with no include admits nothing.
func (b *builder) planGrants(grants []authz.ScopeGrant) []layer {
	var out []layer
	for _, g := range grants {
		var l layer
		dropped := false
		for _, t := range g.Include {
			switch {
			case t.Connection.IsZero() || t.Root.IsZero():
				b.reason("scope_term_invalid")
				dropped = true
			case !knownKind(t.Kind):
				b.reason(fmt.Sprintf("scope_term_unsupported:%d", t.Kind))
			default:
				l.include = append(l.include, toTerm(t))
			}
		}
		for _, t := range g.Exclude {
			switch {
			case t.Connection.IsZero() || t.Root.IsZero():
				b.reason("scope_term_invalid")
				dropped = true
			case !knownKind(t.Kind):
				b.reason(fmt.Sprintf("scope_term_unsupported:%d", t.Kind))
				dropped = true
			default:
				l.exclude = append(l.exclude, toTerm(t))
			}
		}
		if !dropped && len(l.include) > 0 {
			out = append(out, l)
		}
	}
	return out
}

// scopeSQL is scope(a) of §4.3 over the alias, closed to a definite boolean (never NULL), for
// value positions (in_scope, CASE WHEN).
func (b *builder) scopeSQL(a *anchor, alias string) string {
	return "COALESCE(" + b.scopePredicate(a, alias) + ", false)"
}

// scopePredicate is scopeSQL left open: it may evaluate to NULL, which a WHERE clause treats as
// "no". Use it only as a top-level WHERE conjunct, or under AND/OR, never under NOT. Unwrapped, the
// planner sees the subtree arms and can use a GIN index on ancestry (T-1031).
func (b *builder) scopePredicate(a *anchor, alias string) string {
	if b.plan.empty {
		return "FALSE"
	}
	s := "(" + alias + "." + a.done + ") AND (" + b.grantsSQL(a, alias, b.plan.grants) + ")"
	if len(b.plan.policy) > 0 {
		s += " AND (" + b.grantsSQL(a, alias, b.plan.policy) + ")"
	}
	if b.plan.token != nil {
		s += " AND (" + b.layerSQL(a, alias, *b.plan.token) + ")"
	}
	return s
}

// rowScopeSQL is scopePredicate (open: a top-level WHERE conjunct only) for the base RowAnchor, plus the scope_class rule (spec §5.3) when the dataset
// has one: a directory row needs the delegation scope; a store or tenant row needs the permission held
// tenant-wide; any other value, or NULL, is never visible. The class is read from the row, never from the
// runner's input, and every comparison is bound.
func (b *builder) rowScopeSQL(id report.AnchorID, a *anchor, alias string) string {
	sc := b.d.src.ScopeClass
	if sc == "" || id != "t" {
		return b.scopePredicate(a, alias)
	}
	col := alias + "." + quote(sc) + "::text" // a PostgreSQL enum column compares as text
	dir := "(" + col + " = " + b.bind("text", report.ScopeDirectory) + " AND " + b.scopePredicate(a, alias) + ")"
	if !b.tenantWide {
		return dir
	}
	wide := "(" + col + " = ANY(" + b.bindList("text[]", []string{report.ScopeStore, report.ScopeTenant}) + "))"
	return dir + " OR " + wide
}

// grantsSQL ORs the grants, each parenthesised.
func (b *builder) grantsSQL(a *anchor, alias string, grants []layer) string {
	g := make([]string, 0, len(grants))
	for _, l := range grants {
		g = append(g, "("+b.layerSQL(a, alias, l)+")")
	}
	return strings.Join(g, " OR ")
}

// layerSQL is inc(...) [AND NOT exc(...)] for a grant or the token layer.
func (b *builder) layerSQL(a *anchor, alias string, l layer) string {
	s := "(" + b.termsSQL(a, alias, l.include, "false") + ")"
	if len(l.exclude) > 0 {
		s += " AND NOT (" + b.termsSQL(a, alias, l.exclude, "true") + ")"
	}
	return s
}

// termsSQL ORs the terms. An exclude term is closed with COALESCE(term, true): its NULL is
// "excluded", and it sits under NOT, so the closure is needed. An include term (unknown "false") is
// left bare: every include sits only under AND/OR, which are monotone, and the callers close the
// whole expression (scopeSQL's outer COALESCE(..., false), or a WHERE clause), so a NULL include
// is "no" exactly as COALESCE(term, false) would make it. Bare, the subtree arms
// (conn AND (obj = root OR ancestry @> ARRAY[root])) are visible to the planner, which can answer
// them with a BitmapOr of the object key and a GIN index on ancestry (T-1031).
func (b *builder) termsSQL(a *anchor, alias string, ts []term, unknown string) string {
	if len(ts) == 0 {
		return "FALSE"
	}
	parts := make([]string, 0, len(ts))
	for _, t := range ts {
		if unknown == "false" {
			parts = append(parts, b.termSQL(a, alias, t))
			continue
		}
		parts = append(parts, "(COALESCE("+b.termSQL(a, alias, t)+", "+unknown+"))")
	}
	return strings.Join(parts, " OR ")
}

func (b *builder) termSQL(a *anchor, alias string, t term) string {
	conn := alias + "." + a.conn + " = " + b.bind("uuid", t.conn)
	root := b.bind("uuid", t.root)
	switch t.kind {
	case authz.TermNamingContext:
		return "(" + conn + " AND " + alias + "." + a.nc + " = " + root + ")"
	case authz.TermSubtree:
		return "(" + conn + " AND (" + alias + "." + a.obj + " = " + root + " OR " + alias + "." + a.anc + " @> ARRAY[" + root + "]::uuid[]))"
	case authz.TermOneLevel:
		return "(" + conn + " AND " + alias + "." + a.parent + " = " + root + ")"
	}
	return "FALSE" // unreachable: planScope drops unknown kinds
}

// narrowSQL is narrowing(t) of §4.4: it narrows, it never renders TRUE, and an empty narrowing
// renders nothing ("").
func (b *builder) narrowSQL(n report.Narrowing, a *anchor, alias string) string {
	var parts []string
	if len(n.Connections) > 0 {
		ids := make([]string, 0, len(n.Connections))
		for _, c := range n.Connections {
			ids = append(ids, report.GUIDString(c))
		}
		parts = append(parts, "("+alias+"."+a.conn+" = ANY("+b.bindList("uuid[]", ids)+"))")
	}
	conv := func(rs []report.NarrowRoot) []term {
		out := make([]term, 0, len(rs))
		for _, r := range rs {
			k := authz.TermSubtree
			if r.Depth == report.DepthOneLevel {
				k = authz.TermOneLevel
			}
			out = append(out, term{kind: k, conn: report.GUIDString(r.Connection), root: report.GUIDString(r.Root)})
		}
		return out
	}
	if len(n.Include) > 0 {
		parts = append(parts, "("+b.termsSQL(a, alias, conv(n.Include), "false")+")")
	}
	if len(n.Exclude) > 0 {
		parts = append(parts, "NOT ("+b.termsSQL(a, alias, conv(n.Exclude), "true")+")")
	}
	return strings.Join(parts, " AND ")
}

// checkNarrowing refuses a zero GUID or an unknown depth: a 400, never a silently dropped clause.
func checkNarrowing(n report.Narrowing) error {
	bad := report.ValidationError{Code: report.CodeBadNarrowing, Path: "narrowing"}
	for _, c := range n.Connections {
		if c.IsZero() {
			return bad
		}
	}
	for _, list := range [][]report.NarrowRoot{n.Include, n.Exclude} {
		for _, r := range list {
			if r.Connection.IsZero() || r.Root.IsZero() || (r.Depth != report.DepthSubtree && r.Depth != report.DepthOneLevel) {
				return bad
			}
		}
	}
	return nil
}
