package authz

import "slices"

// grantReaches reports whether a grant can admit anything in connection conn: its excludes are all
// usable and one of its includes is usable, in conn, and not a one-level root that is the connection.
func grantReaches(g ScopeGrant, conn ObjectID) bool {
	if slices.ContainsFunc(g.Exclude, func(t ScopeTerm) bool { return !termUsable(t) }) {
		return false
	}
	return slices.ContainsFunc(g.Include, func(i ScopeTerm) bool {
		return termUsable(i) && i.Connection == conn && !(i.Kind == TermOneLevel && i.Root == conn)
	})
}

func policyReaches(grants []ScopeGrant, conn ObjectID) bool {
	return slices.ContainsFunc(grants, func(g ScopeGrant) bool { return grantReaches(g, conn) })
}

func termUsable(t ScopeTerm) bool {
	if t.Connection.IsZero() || t.Root.IsZero() {
		return false
	}
	switch t.Kind {
	case TermNamingContext, TermSubtree, TermOneLevel:
		return true
	}
	return false
}
