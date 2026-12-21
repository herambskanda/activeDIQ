package server

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/unicodepwd"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// accountIDShape matches an account id, a UUID; a token or policy principal may be named otherwise.
var accountIDShape = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Every error below refuses the approval (ADR-0005 rule 8): missing data is never "not tied".
var (
	errProvenanceNoAccount  = errors.New("server: provenance: a principal has no account")
	errProvenanceUnknown    = errors.New("server: provenance: a directory object is not in the inventory")
	errProvenanceUnresolved = errors.New("server: provenance: a past write names an object that was never recorded")
)

// provenance serves operation.Provenance. Each table owner reads its own tables; this combines them.
//
// Rule 8 (c), "bound or rebound its directory_ref", is false by construction: the only binding is made
// at sign-in by the system, and a ref is never rewritten (fitness-operation holds both).
type provenance struct {
	db   *store.DB
	corr inventory.CorrelationSource
}

var _ operation.Provenance = provenance{}

func newProvenance(db *store.DB) operation.Provenance {
	return provenance{db: db, corr: inventory.NewReader(db, nil)}
}

type provAccount struct {
	authn.Account
	found bool
}

// account reads a principal's account. Only an API token or an automation policy may have none.
func (p provenance) account(ctx context.Context, tx store.Tx, t tenant.ID, who authority.Principal) (provAccount, error) {
	if accountIDShape.MatchString(string(who.ID)) {
		a, found, err := authn.LookupAccount(ctx, tx, t, strings.ToLower(string(who.ID)))
		if err != nil || found {
			return provAccount{a, found}, err
		}
	}
	if who.Kind == authority.APIToken || who.Kind == authority.Automation {
		return provAccount{}, nil
	}
	return provAccount{}, errProvenanceNoAccount
}

// createdTie is rule 8 (a), with the ADR-0005 erratum for accounts the system account records as their
// creator: a local one made in the window is tied to whoever was ever tenant-owner, and to every other
// such account.
func createdTie(ctx context.Context, tx store.Tx, t tenant.ID, actor authority.Principal, a, s provAccount, since time.Time) (bool, error) {
	if s.CreatedAt.Before(since) {
		return false, nil
	}
	if strings.EqualFold(s.CreatedBy, string(actor.ID)) {
		return true, nil
	}
	if !a.found || s.Kind != authn.KindLocal || s.CreatedBy != "system" {
		return false, nil
	}
	if a.Kind == authn.KindLocal && a.CreatedBy == "system" && !a.CreatedAt.Before(since) {
		return true, nil
	}
	return rbac.EverTenantOwner(ctx, tx, t, a.ID)
}

// objects are the directory objects an account acts as: its directory_ref and that object's matched peers.
func (p provenance) objects(ctx context.Context, t tenant.ID, a provAccount) ([]inventory.Ref, error) {
	if !a.found || a.Ref == nil {
		return nil, nil
	}
	self := inventory.Ref{Connection: inventory.ConnectionID(strings.ToLower(a.Ref.ConnectionID)), Object: inventory.GUID(strings.ToLower(a.Ref.ObjectGUID))}
	c, err := p.corr.CorrelationsFor(ctx, t, self)
	if err != nil {
		return nil, fmt.Errorf("server: provenance: correlations: %w", err)
	}
	out := []inventory.Ref{self}
	for _, l := range c.Links {
		if l.State == inventory.StateMatched {
			out = append(out, l.Peer)
		}
	}
	return out, nil
}

// approveGroups returns the roles that may grant operation.approve and the groups assigned one.
func approveGroups(ctx context.Context, tx store.Tx, t tenant.ID, edits []operation.RoleEdit) (roles []string, groups []rbac.GroupGrant, err error) {
	edited := make([]string, len(edits))
	for i, e := range edits {
		edited[i] = e.Role
	}
	if roles, err = rbac.ApproveRoles(ctx, tx, t, edited); err != nil {
		return nil, nil, err
	}
	groups, err = rbac.GroupGrants(ctx, tx, t, roles)
	return roles, groups, err
}

// climb returns every group that contains start, over the inventory's links and the extra edges
// (member to groups).
func climb(ctx context.Context, tx store.Tx, t tenant.ID, connection, start string, extra map[string][]string) (map[string]bool, error) {
	up := map[string]bool{}
	for frontier := []string{start}; len(frontier) > 0; {
		edges, err := inventory.LinkParents(ctx, tx, t, connection, frontier)
		if err != nil {
			return nil, err
		}
		var parents []string
		for _, e := range edges {
			parents = append(parents, e.Group)
		}
		for _, m := range frontier {
			parents = append(parents, extra[m]...)
		}
		frontier = nil
		for _, g := range parents {
			if !up[g] {
				up[g] = true
				frontier = append(frontier, g)
			}
		}
		if len(up) > inventory.MaxGroups {
			return nil, inventory.ErrTooMany
		}
	}
	return up, nil
}

// addedEdges are the group adds activeDIQ made in one connection, member to groups.
func addedEdges(writes []operation.HistoryWrite, connection string) map[string][]string {
	out := map[string][]string{}
	for _, w := range writes {
		if w.Connection != connection || w.Object == "" {
			continue
		}
		for _, m := range w.Members {
			out[m] = append(out[m], w.Object)
		}
	}
	return out
}

func inConnection(groups []rbac.GroupGrant, connection string) []rbac.GroupGrant {
	var out []rbac.GroupGrant
	for _, g := range groups {
		if g.Connection == connection {
			out = append(out, g)
		}
	}
	return out
}

// Tied implements operation.Provenance.
func (p provenance) Tied(ctx context.Context, t tenant.ID, actor, subject authority.Principal, since time.Time) (bool, error) {
	var (
		tied bool
		s    provAccount
	)
	err := p.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		a, err := p.account(ctx, tx, t, actor)
		if err != nil {
			return err
		}
		if s, err = p.account(ctx, tx, t, subject); err != nil || !s.found {
			return err
		}
		tied, err = createdTie(ctx, tx, t, actor, a, s, since)
		return err
	})
	if err != nil || tied || !s.found {
		return tied, err
	}
	objects, err := p.objects(ctx, t, s)
	if err != nil {
		return false, err
	}
	err = p.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		tied, err = grantedOrWritten(ctx, tx, t, actor.ID, s.ID, objects, since)
		return err
	})
	return tied, err
}

// grantedOrWritten is rule 8 (b), (d) and (e).
func grantedOrWritten(ctx context.Context, tx store.Tx, t tenant.ID, actor authority.PrincipalID, subject string, objects []inventory.Ref, since time.Time) (bool, error) {
	edits, err := operation.RoleEdits(ctx, tx, t)
	if err != nil {
		return false, err
	}
	roles, groups, err := approveGroups(ctx, tx, t, edits)
	if err != nil {
		return false, err
	}
	var added []string // roles the actor added operation.approve to
	for _, e := range edits {
		if e.AddsApprove && e.By(actor) && !e.At.Before(since) {
			added = append(added, e.Role)
		}
	}
	if ok, err := rbac.GrantedRole(ctx, tx, t, string(actor), subject, since, roles); err != nil || ok {
		return ok, err
	}
	if ok, err := rbac.HoldsRole(ctx, tx, t, subject, added); err != nil || ok {
		return ok, err
	}
	if len(objects) == 0 {
		return false, nil // no directory object: nothing to put in a group, no directory password
	}
	writes, err := operation.WriteHistory(ctx, tx, t, since, unicodepwd.Attribute)
	if err != nil {
		return false, err
	}
	is := func(connection, guid string) bool {
		return slices.Contains(objects, inventory.Ref{Connection: inventory.ConnectionID(connection), Object: inventory.GUID(guid)})
	}
	unresolved := false
	for _, w := range writes {
		if !w.By(actor) {
			continue
		}
		if (w.Credential || w.Binding) && is(w.Connection, w.Object) { // (e)
			return true, nil
		}
		unresolved = unresolved || (w.Unresolved && (w.Credential || w.Binding || len(groups) > 0))
	}
	for _, o := range objects { // (d)
		connection, object := string(o.Connection), string(o.Object)
		granting := inConnection(groups, connection)
		if len(granting) == 0 {
			continue
		}
		if known, err := inventory.ObjectKnown(ctx, tx, t, connection, object); err != nil {
			return false, err
		} else if !known {
			return false, errProvenanceUnknown
		}
		extra := addedEdges(writes, connection) // the sync may not have seen an add yet
		up, err := climb(ctx, tx, t, connection, object, extra)
		if err != nil {
			return false, err
		}
		for _, g := range granting {
			if up[g.Group] && slices.Contains(added, g.Role) {
				return true, nil
			}
		}
		for _, w := range writes {
			if !w.By(actor) || w.Connection != connection || w.Object == "" {
				continue
			}
			if !slices.ContainsFunc(w.Members, func(m string) bool { return m == object || up[m] }) {
				continue
			}
			above, err := climb(ctx, tx, t, connection, w.Object, extra)
			if err != nil {
				return false, err
			}
			if slices.ContainsFunc(granting, func(g rbac.GroupGrant) bool { return g.Group == w.Object || above[g.Group] }) {
				return true, nil
			}
		}
	}
	if unresolved {
		return false, errProvenanceUnresolved
	}
	return false, nil
}

// Unexplained implements operation.Provenance.
func (p provenance) Unexplained(ctx context.Context, t tenant.ID, approver authority.Principal, since time.Time) (bool, error) {
	var a provAccount
	err := p.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		a, err = p.account(ctx, tx, t, approver)
		return err
	})
	if err != nil {
		return false, err
	}
	objects, err := p.objects(ctx, t, a)
	if err != nil || len(objects) == 0 {
		return false, err
	}
	found := false
	err = p.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		edits, err := operation.RoleEdits(ctx, tx, t)
		if err != nil {
			return err
		}
		_, groups, err := approveGroups(ctx, tx, t, edits)
		if err != nil || len(groups) == 0 {
			return err
		}
		writes, err := operation.WriteHistory(ctx, tx, t, since, unicodepwd.Attribute)
		if err != nil {
			return err
		}
		for _, o := range objects {
			connection, object := string(o.Connection), string(o.Object)
			granting := inConnection(groups, connection)
			if len(granting) == 0 {
				continue
			}
			up, err := climb(ctx, tx, t, connection, object, nil)
			if err != nil {
				return err
			}
			members := []string{object}
			for g := range up {
				members = append(members, g)
			}
			adds, err := inventory.MemberAddsSince(ctx, tx, t, connection, members, since)
			if err != nil {
				return err
			}
			ours := addedEdges(writes, connection)
			for _, e := range adds {
				if !up[e.Group] || slices.Contains(ours[e.Member], e.Group) {
					continue
				}
				above, err := climb(ctx, tx, t, connection, e.Group, nil)
				if err != nil {
					return err
				}
				if slices.ContainsFunc(granting, func(g rbac.GroupGrant) bool { return g.Group == e.Group || above[g.Group] }) {
					found = true
					return nil
				}
			}
		}
		return nil
	})
	return found, err
}
