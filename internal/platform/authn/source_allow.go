package authn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.authn_source_allow", Entity: "DM-30", Kind: tablekind.Tenant})

// The console source-CIDR allow-list (threat model §7.6 rule 4, §8.1, ADM-145). AN-8 consults it before any
// name-dependent work: a source outside a non-empty list gets the uniform ErrSignInRefused, no throttle row
// and one audit event with reason source_not_allowed. An unset or empty list restricts nothing.

// KindSignInSourceNotAllowed is audited for an AN-8 request from outside the allow-list.
const KindSignInSourceNotAllowed audit.Kind = "authn.signin.source_not_allowed"

// KindSourceAllowChanged is audited when the allow-list is saved.
const KindSourceAllowChanged audit.Kind = "authn.source_allow.changed"

// MaxSourceAllowEntries bounds the list (the table CHECK repeats it).
const MaxSourceAllowEntries = 256

// ErrBadSourceCIDR is returned by ParseSourceAllow and SourceAllow.Set for an entry that is not a canonical CIDR.
var ErrBadSourceCIDR = errors.New("authn: not a valid source CIDR")

// ParseSourceAllow parses the entries strictly. Every entry must be a canonical CIDR (host bits zero), IPv4 or
// IPv6, not a /0 (that would be allow-all spelled as a list), not zoned and not an IPv4-mapped IPv6 prefix.
// Any bad entry refuses the whole list, so a typo is never read as allow-all or silently dropped.
func ParseSourceAllow(entries []string) ([]netip.Prefix, error) {
	if len(entries) > MaxSourceAllowEntries {
		return nil, fmt.Errorf("%w: more than %d entries", ErrBadSourceCIDR, MaxSourceAllowEntries)
	}
	out := make([]netip.Prefix, 0, len(entries))
	for i, e := range entries {
		p, err := netip.ParsePrefix(strings.TrimSpace(e))
		switch {
		case err != nil:
			return nil, fmt.Errorf("%w: entry %d", ErrBadSourceCIDR, i+1)
		case p.Bits() == 0:
			return nil, fmt.Errorf("%w: entry %d allows every address", ErrBadSourceCIDR, i+1)
		case p.Addr().Zone() != "" || p.Addr().Is4In6():
			return nil, fmt.Errorf("%w: entry %d", ErrBadSourceCIDR, i+1)
		case p != p.Masked():
			return nil, fmt.Errorf("%w: entry %d has host bits set", ErrBadSourceCIDR, i+1)
		}
		out = append(out, p)
	}
	return out, nil
}

// SourceAllowed reports whether from may reach AN-8 under list. An empty list allows every source; a
// non-empty list allows only an address inside it, and an invalid address is outside it.
func SourceAllowed(list []netip.Prefix, from netip.Addr) bool {
	if len(list) == 0 {
		return true
	}
	if !from.IsValid() {
		return false
	}
	from = from.Unmap().WithZone("")
	for _, p := range list {
		if p.Contains(from) {
			return true
		}
	}
	return false
}

// SourceAllow stores the tenant's allow-list.
type SourceAllow struct {
	Audit audit.Sink
	Clock func() time.Time // nil: the real clock
}

// Get reads the list; none saved is an empty list. A stored entry that no longer parses is an error, never an
// empty list, so damage cannot turn the control off.
func (SourceAllow) Get(ctx context.Context, tx store.Tx, t tenant.ID) ([]netip.Prefix, error) {
	var raw []string
	err := tx.QueryRow(ctx, `SELECT cidrs FROM public.authn_source_allow WHERE tenant_id = $1::uuid`, t.String()).Scan(&raw)
	if store.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseSourceAllow(raw)
}

// Set replaces the list after validating it; an empty list clears the restriction. A malformed entry
// refuses the save with ErrBadSourceCIDR and changes nothing. It is a configuration write (ADR-0005 rule 10),
// so it takes the step of the Action that authorises it and writes only in that step's transaction; the
// actor is the step's initiator chain.
func (s SourceAllow) Set(ctx context.Context, st step.Step, t tenant.ID, entries []string) error {
	if err := st.Valid(); err != nil {
		return err
	}
	return s.set(ctx, st.Tx(), t, entries, st.Actor())
}

// set is Set's body, split out so tests can drive it without a runner-minted step.
func (s SourceAllow) set(ctx context.Context, tx store.Tx, t tenant.ID, entries []string, by authority.Chain) error {
	list, err := ParseSourceAllow(entries)
	if err != nil {
		return err
	}
	canon := make([]string, len(list))
	for i, p := range list {
		canon[i] = p.String()
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.authn_source_allow (tenant_id, cidrs) VALUES ($1::uuid, $2)
ON CONFLICT (tenant_id) DO UPDATE SET cidrs = EXCLUDED.cidrs, updated_at = now()`, t.String(), canon); err != nil {
		return err
	}
	if s.Audit == nil {
		return errors.New("authn: SourceAllow has no audit sink")
	}
	now := time.Now().UTC()
	if s.Clock != nil {
		now = s.Clock().UTC()
	}
	var id string
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		return err
	}
	ev := audit.Event{
		ID: "authn.source_allow." + id, Kind: KindSourceAllowChanged, At: now, Actor: by,
		Target:    authority.TargetRef{GUID: t.String(), Class: "signin"},
		Component: "authn", Outcome: audit.Success, Reason: "saved",
		Details: []audit.Detail{{Key: "cidrs", Value: strings.Join(canon, ",")}},
	}
	if err := s.Audit.Append(ctx, tx, ev); err != nil {
		return fmt.Errorf("authn: audit source allow-list: %w", err)
	}
	return nil
}

// refuseSource reports whether from is outside the tenant's non-empty allow-list and, if so, audits it
// (reason source_not_allowed, the source address, no name) in the same transaction. A list that cannot be
// read is an error, never "allowed": the request fails closed as an infrastructure fault.
func (l *LocalCredentials) refuseSource(ctx context.Context, t tenant.ID, from netip.Addr) (bool, error) {
	refused := false
	err := l.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		list, err := l.Sources.Get(ctx, tx, t)
		if err != nil {
			return err
		}
		if SourceAllowed(list, from) {
			return nil
		}
		refused = true
		var id string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
			return err
		}
		details := []audit.Detail{}
		if from.IsValid() {
			details = append(details, audit.Detail{Key: "client_ip", Value: from.Unmap().String()})
		}
		ev := audit.Event{
			ID: "authn.signin." + id, Kind: KindSignInSourceNotAllowed, At: l.now(),
			Actor:     authority.Chain{Requester: authority.Principal{ID: "authn-password", Kind: authority.System}},
			Target:    authority.TargetRef{GUID: t.String(), Class: "signin"},
			Component: "authn", Outcome: audit.Failure, Reason: "source_not_allowed", Details: details,
		}
		if err := l.Audit.Append(ctx, tx, ev); err != nil {
			return fmt.Errorf("authn: audit refused source: %w", err)
		}
		return nil
	})
	return refused, err
}
