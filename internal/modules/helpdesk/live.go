package helpdesk

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The production adapters of the Verifier's ports, built from the kernel services every module receives
// (ADR-0003 rule 4): the connector read, the inventory, RBAC, the tenant key, the relay and the shared
// limiter store. The composition root names none of this module (ADR-0015 D3, M3a).

// contactAttrs are what the destination read asks the directory for. objectClass rides on every read.
var contactAttrs = []string{"mail", "userAccountControl", "adminCount"}

const uacDisabled = 0x2 // ACCOUNTDISABLE

// attributeReader is the live connector read of named attributes (*client.ConnectorReads).
type attributeReader interface {
	Attributes(ctx context.Context, target authority.TargetRef, guid string, attrs []string) (client.ObjectRead, error)
}

// contactSource is the inventory's synced view of an object's contact attributes.
type contactSource interface {
	ContactFacts(ctx context.Context, tid tenant.ID, conn inventory.ConnectionID, obj inventory.GUID, attrs []string, since time.Time) (inventory.ContactFacts, error)
}

// liveAccounts is the AccountSource over the connector and the inventory.
//
// The 24-hour rule (4.13) cannot read replication metadata yet, so it takes the spec's fallback: the live
// mail must equal the value the last sync observed and no change record of it may be newer than 24 hours.
// Any doubt (no observation, a differing value) leaves ContactChangeKnown false, which denies. A failed
// read is an error, which denies. The OU scope is the Authorizer's; InScope here means "is an account".
type liveAccounts struct {
	reads attributeReader
	inv   contactSource
	now   func() time.Time
}

func (l liveAccounts) Account(ctx context.Context, t tenant.ID, target Target) (Account, error) {
	ctx = authority.WithTenant(ctx, t.String())
	ref := authority.TargetRef{Connection: target.ConnectionID, GUID: target.ObjectGUID, Class: "user"}
	o, err := l.reads.Attributes(ctx, ref, target.ObjectGUID, contactAttrs)
	if err != nil {
		return Account{}, errors.New("helpdesk: directory read failed")
	}
	if !o.Exists {
		return Account{}, nil
	}
	uac, uacErr := strconv.ParseInt(o.Attrs["useraccountcontrol"], 10, 64)
	a := Account{
		Exists:    true,
		Enabled:   uacErr == nil && uac&uacDisabled == 0,
		InScope:   uacErr == nil, // no userAccountControl: not an account, or unreadable
		Protected: o.Tier0 || o.Attrs["admincount"] == "1",
		Mail:      strings.TrimSpace(o.Attrs["mail"]),
	}
	if a.Mail == "" {
		return a, nil
	}
	now := l.now()
	cf, err := l.inv.ContactFacts(ctx, t, inventory.ConnectionID(target.ConnectionID), inventory.GUID(target.ObjectGUID), []string{"mail"}, now.Add(-ContactChangeWindow))
	if err != nil {
		return Account{}, errors.New("helpdesk: inventory read failed")
	}
	if cf.Observed && strings.EqualFold(strings.TrimSpace(cf.Synced["mail"]), a.Mail) {
		a.ContactChangeKnown = true
		if cf.ChangedSince["mail"] {
			a.ContactChanged = now
		}
	}
	return a, nil
}

// rbacScope is the ScopeCheck: the technician holds the permission over the target through the same RBAC
// evaluation the Actions use (live ancestry, Tier-0 refusal). Every failure is an error or false.
type rbacScope struct {
	az    operation.Authorizer
	facts rbac.FactsReader
}

func (s rbacScope) Holds(ctx context.Context, t tenant.ID, technician, permission string, target Target) (bool, error) {
	ctx = authority.WithTenant(ctx, t.String())
	chain := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(technician), Kind: authority.Human}}
	ref := authority.TargetRef{Connection: target.ConnectionID, GUID: target.ObjectGUID, Class: "user"}
	perm := authz.Permission(permission)
	f, err := s.facts.Facts(ctx, nil, s.az.FactsQuery(chain, perm, ref))
	if err != nil || !f.Exists {
		return false, err
	}
	return s.az.Authorize(ctx, chain, perm, ref, f) == nil, nil
}

// accountIdentities is Identities over the console account index.
type accountIdentities struct{ idx *authn.AccountIndex }

func (i accountIdentities) DirectoryObject(ctx context.Context, t tenant.ID, technician string) (*Target, error) {
	own, err := i.idx.RefOf(ctx, t, technician)
	if err != nil || own == nil {
		return nil, err
	}
	return &Target{ConnectionID: strings.ToLower(own.ConnectionID), ObjectGUID: strings.ToLower(own.ObjectGUID)}, nil
}

// tenantRelays is RelaySource over the tenant's notify settings.
type tenantRelays struct {
	db   *store.DB
	keys settings.DEKSource
}

func (r tenantRelays) Relay(ctx context.Context, t tenant.ID) (settings.Relay, mail.Auth, error) {
	var set settings.Settings
	var auth mail.Auth
	if err := r.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		auth.Password.Destroy() // a retried transaction starts clean
		set, auth.Password, err = (settings.Store{Keys: r.keys}).ForSend(ctx, t, tx)
		return err
	}); err != nil {
		auth.Password.Destroy()
		return settings.Relay{}, mail.Auth{}, err
	}
	if set.Relay == nil {
		return settings.Relay{}, mail.Auth{}, errors.New("helpdesk: no relay configured")
	}
	if set.Relay.PasswordSet {
		auth.Username = set.Relay.Username
	}
	return *set.Relay, auth, nil
}

// newLiveVerifier builds the engine over the kernel services. ok is false when the install has not wired
// one of them (no connector transport, say): the module then mounts nothing rather than a degraded engine.
func newLiveVerifier(deps platform.Deps, dir directory.Services, now func() time.Time) (v *Verifier, ok bool, err error) {
	ar, isReader := dir.Reads.(attributeReader)
	if deps.DB == nil || deps.Audit == nil || deps.Authz == nil || deps.Facts == nil || deps.Keys == nil ||
		deps.Throttle == nil || deps.Mail == nil || deps.Jobs == nil || dir.Inventory == nil || !isReader {
		return nil, false, nil
	}
	idx, err := authn.NewAccountIndex(deps.DB)
	if err != nil {
		return nil, false, fmt.Errorf("helpdesk: account index: %w", err)
	}
	dests, err := NewDestinations(liveAccounts{reads: ar, inv: dir.Inventory, now: now}, WithClock(now))
	if err != nil {
		return nil, false, err
	}
	auth, err := NewAuthorizer(rbacScope{az: deps.Authz, facts: deps.Facts}, accountIdentities{idx})
	if err != nil {
		return nil, false, err
	}
	mt, err := NewMailTransport(tenantRelays{db: deps.DB, keys: deps.Keys}, deps.Mail)
	if err != nil {
		return nil, false, err
	}
	snd, err := NewSender(mt, nil, nil) // no SMS gateway exists: an SMS send is a delivery failure
	if err != nil {
		return nil, false, err
	}
	mk, err := NewTenantMACKey(deps.DB, deps.Keys)
	if err != nil {
		return nil, false, err
	}
	v, err = NewVerifier(Config{DB: deps.DB, Audit: deps.Audit, Destinations: dests, Authorizer: auth, Sender: snd, Keys: mk})
	if err != nil {
		return nil, false, err
	}
	return v, true, nil
}
