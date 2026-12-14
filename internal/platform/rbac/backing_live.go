package rbac

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ErrSourceIncomplete is returned by an AccountIndex or PeerIndex that could not read its source in
// full (a bound exceeded, a corrupt row). The answer is then incomplete and the guard refuses.
var ErrSourceIncomplete = errors.New("rbac: backing source not read in full")

// ObjectRef names a directory object: connection ID and objectGUID, canonical lower-case UUID text.
type ObjectRef struct{ Connection, GUID string }

// AccountIndex lists the console accounts that rest on a directory object: its directory account and
// the sso accounts bound to it (DM-30). Implemented over the authn store.
type AccountIndex interface {
	AccountsBackedBy(ctx context.Context, t tenant.ID, o ObjectRef) ([]string, error)
}

// PeerIndex lists the objects correlated to a directory object in either direction, in every DM-20
// state except removed (candidate, matched and broken). Implemented over the inventory store.
type PeerIndex interface {
	PeersOf(ctx context.Context, t tenant.ID, o ObjectRef) ([]ObjectRef, error)
}

type liveBacking struct {
	accounts AccountIndex
	peers    PeerIndex
}

// NewBacking returns the Backing over the account and correlation sources (DM-30.I7). The accounts
// of an object are those on the object itself plus those on each correlated peer; the answer is
// Complete only when every one of those reads succeeded in full.
func NewBacking(accounts AccountIndex, peers PeerIndex) (Backing, error) {
	if accounts == nil || peers == nil {
		return nil, errors.New("rbac: backing needs an account index and a peer index")
	}
	return &liveBacking{accounts: accounts, peers: peers}, nil
}

func (b *liveBacking) BackedBy(ctx context.Context, t tenant.ID, target authority.TargetRef) (BackedAccounts, error) {
	self := ObjectRef{Connection: target.Connection, GUID: target.GUID}
	if t.IsZero() || self.Connection == "" || self.GUID == "" {
		return BackedAccounts{}, nil // not a directory object: nothing is known, so not complete
	}
	peers, err := b.peers.PeersOf(ctx, t, self)
	if errors.Is(err, ErrSourceIncomplete) {
		return BackedAccounts{}, nil
	}
	if err != nil {
		return BackedAccounts{}, fmt.Errorf("rbac: reading correlations: %w", err)
	}
	seen := map[string]bool{}
	var ids []string
	for _, o := range append([]ObjectRef{self}, peers...) {
		got, err := b.accounts.AccountsBackedBy(ctx, t, o)
		if errors.Is(err, ErrSourceIncomplete) {
			return BackedAccounts{}, nil
		}
		if err != nil {
			return BackedAccounts{}, fmt.Errorf("rbac: reading backed accounts: %w", err)
		}
		for _, id := range got {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	return BackedAccounts{Accounts: ids, Complete: true}, nil
}

// FactsReader is the live facts read of the directory client (operation.LiveFacts' shape).
type FactsReader interface {
	Facts(ctx context.Context, pins authority.Pins, q authority.FactsQuery) (authority.Facts, error)
}

// RootNCs says which naming context an OU root lives in, from the synced inventory (the K-S3 ScopeReader
// row of the root object, ADR-0005 amendment M2b-F4K P4c 25a). ok is false when the inventory does not know
// the object. It reads no directory.
type RootNCs interface {
	NCOf(ctx context.Context, t tenant.ID, connection, guid string) (nc authority.NamingContextID, ok bool, err error)
}

// RootOption configures NewRootResolver.
type RootOption func(*liveRoots)

// WithRootNCs lets an OU root be read on the pinned DC of its naming context. Without it, only a
// NamingContext root (whose GUID is its context) is known to be in a pinned context and every other root is
// read under R-ROOT.
func WithRootNCs(n RootNCs) RootOption { return func(r *liveRoots) { r.ncs = n } }

type liveRoots struct {
	facts FactsReader
	ncs   RootNCs
}

// NewRootResolver returns the RootResolver that reads a root's ancestor chain live through the
// directory client, never from storage or the request. A root whose chain was not read in full
// resolves as not Complete, which authz refuses. The read is a plain read of a container, not a
// write, so it carries no DC pins: the connector read adapter picks the DC.
func NewRootResolver(f FactsReader, opts ...RootOption) (RootResolver, error) {
	if f == nil {
		return nil, errors.New("rbac: root resolver needs a facts reader")
	}
	r := &liveRoots{facts: f}
	for _, o := range opts {
		o(r)
	}
	return r, nil
}

func (r *liveRoots) Resolve(ctx context.Context, t tenant.ID, root Root) (authz.ScopeRoot, error) {
	id, err := authz.ParseObjectID(root.GUID)
	if err != nil {
		return authz.ScopeRoot{}, err
	}
	switch root.Kind {
	case EntraTenant, Tier0Scope:
		// A tenant or a connection is the head of its own tree: no ancestors to read.
		return authz.ScopeRoot{ID: id, Complete: true}, nil
	case NamingContext, OUSubtree, OUOneLevel:
	default:
		return authz.ScopeRoot{}, fmt.Errorf("rbac: unknown root kind %q", root.Kind)
	}
	if root.Connection == "" {
		return authz.ScopeRoot{}, errors.New("rbac: root has no connection")
	}
	q := authority.FactsQuery{Target: authority.TargetRef{Connection: root.Connection, GUID: root.GUID}, Ancestry: true}
	// A root in a naming context the operation is pinned in is read on that DC: this read decides a write
	// (backing guard, ADR-0005 amendment M2b-F4K P4c 25a). A root in any other context is read unpinned,
	// rule R-ROOT, an accepted residual: an incomplete chain fails closed (ReasonBackingIncomplete), but a
	// lagging DC returns a complete old chain, so for up to one replication window after a root is moved out
	// of the caller's scope the old position can still grant. This covers roots outside the pinned naming
	// contexts, the Store grant paths and preauth. A NamingContext root is its own context; an OU root's
	// context is the one the inventory row of the root names (RootNCs).
	var pins authority.Pins
	held := authority.PinsFrom(ctx)
	nc, in := pinnedRootNC(root, held)
	if !in && root.Kind != NamingContext && r.ncs != nil && len(held) > 0 {
		rnc, ok, err := r.ncs.NCOf(ctx, t, root.Connection, root.GUID)
		if err != nil {
			return authz.ScopeRoot{}, fmt.Errorf("rbac: reading root naming context: %w", err)
		}
		if ok && held[rnc] != "" {
			nc, in = rnc, true
		}
	}
	if in {
		q.Target.NC = nc
		pins = held
	}
	f, err := r.facts.Facts(ctx, pins, q)
	if err != nil {
		return authz.ScopeRoot{}, fmt.Errorf("rbac: reading root ancestry: %w", err)
	}
	if !f.Exists {
		return authz.ScopeRoot{}, errors.New("rbac: scope root no longer exists")
	}
	out := authz.ScopeRoot{ID: id, Complete: f.AncestorsComplete}
	for _, a := range f.Ancestors {
		aid, err := authz.ParseObjectID(a)
		if err != nil {
			return authz.ScopeRoot{}, fmt.Errorf("rbac: ancestor is not a GUID: %w", err)
		}
		out.Ancestors = append(out.Ancestors, aid)
	}
	return out, nil
}

// pinnedRootNC returns the key in pins of the naming context root is the head of, when pins holds it.
func pinnedRootNC(root Root, pins authority.Pins) (authority.NamingContextID, bool) {
	if root.Kind != NamingContext {
		return "", false
	}
	for nc, host := range pins {
		if host != "" && strings.EqualFold(string(nc), root.GUID) {
			return nc, true
		}
	}
	return "", false
}
