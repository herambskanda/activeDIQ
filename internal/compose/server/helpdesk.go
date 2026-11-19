package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/ad"
	"github.com/skenzeriq/activediq/internal/modules/helpdesk"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/limiter"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailaddr"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The caller-verification ports of the help desk module, built here because they need what only the
// composition root holds: the connector read, the inventory, RBAC, the tenant key and the mail relay
// (ENH-09; ports in internal/modules/helpdesk/ports.go).

// contactAttrs are what the destination read asks the directory for. objectClass rides on every read.
var contactAttrs = []string{"mail", "userAccountControl", "adminCount"}

// hygieneWindow is the 24 hours a changed destination attribute is not used for (ENH-09 4.13).
const hygieneWindow = 24 * time.Hour

const (
	uacDisabled = 0x2 // ACCOUNTDISABLE
	macPurpose  = "helpdesk.caller-verification.mac"
)

// attributeReader is the live connector read of named attributes (*client.ConnectorReads).
type attributeReader interface {
	Attributes(ctx context.Context, target authority.TargetRef, guid string, attrs []string) (client.ObjectRead, error)
}

// contactSource is the inventory's synced view of an object's contact attributes (the 4.13 fallback while
// the connector delivers no per-attribute replication metadata).
type contactSource interface {
	ContactFacts(ctx context.Context, tid tenant.ID, conn inventory.ConnectionID, obj inventory.GUID, attrs []string, since time.Time) (inventory.ContactFacts, error)
}

// helpdeskDestinations is helpdesk.Destinations: the held destination, read live from AD at issue time.
//
// The 24-hour rule (4.13) cannot read replication metadata yet, so it takes the spec's fallback: the live
// value must equal the value the last sync observed and no change record of that attribute may be newer
// than 24 hours. Any doubt (no observation, a differing value, a failed read) is ErrNoDestination.
// SMS is never offered: no SMS gateway exists (EP-9).
type helpdeskDestinations struct {
	reads attributeReader // nil: nothing can be read, nothing is offered
	inv   contactSource
	now   func() time.Time
}

var _ helpdesk.Destinations = helpdeskDestinations{}

func (d helpdeskDestinations) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// eligibleMail returns the live mail address of the target when the target may be verified through it.
func (d helpdeskDestinations) eligibleMail(ctx context.Context, t tenant.ID, target helpdesk.Target) (string, error) {
	if d.reads == nil || d.inv == nil {
		return "", helpdesk.ErrNoDestination
	}
	ctx = authority.WithTenant(ctx, t.String())
	ref := authority.TargetRef{Connection: target.ConnectionID, GUID: target.ObjectGUID, Class: "user"}
	o, err := d.reads.Attributes(ctx, ref, target.ObjectGUID, contactAttrs)
	if err != nil || !o.Exists || o.Tier0 {
		return "", helpdesk.ErrNoDestination // unknown, unreadable or a Tier-0 object: no shortcut (P6)
	}
	// Accounts need userAccountControl: its absence means the object is no account, or was unreadable.
	uac, err := strconv.ParseInt(o.Attrs["useraccountcontrol"], 10, 64)
	if err != nil || uac&uacDisabled != 0 {
		return "", helpdesk.ErrNoDestination
	}
	if o.Attrs["admincount"] == "1" { // AdminSDHolder-protected: privileged now or once
		return "", helpdesk.ErrNoDestination
	}
	live := strings.TrimSpace(o.Attrs["mail"])
	if live == "" {
		return "", helpdesk.ErrNoDestination
	}
	cf, err := d.inv.ContactFacts(ctx, t, inventory.ConnectionID(target.ConnectionID), inventory.GUID(target.ObjectGUID), []string{"mail"}, d.clock().Add(-hygieneWindow))
	if err != nil || !cf.Observed || cf.ChangedSince["mail"] || !strings.EqualFold(strings.TrimSpace(cf.Synced["mail"]), live) {
		return "", helpdesk.ErrNoDestination
	}
	return live, nil
}

// Offered implements helpdesk.Destinations.
func (d helpdeskDestinations) Offered(ctx context.Context, t tenant.ID, target helpdesk.Target) ([]helpdesk.Factor, error) {
	if _, err := d.eligibleMail(ctx, t, target); err != nil {
		return nil, err
	}
	return []helpdesk.Factor{helpdesk.FactorEmailOTP}, nil
}

// Resolve implements helpdesk.Destinations.
func (d helpdeskDestinations) Resolve(ctx context.Context, t tenant.ID, target helpdesk.Target, f helpdesk.Factor) (helpdesk.Destination, error) {
	if f != helpdesk.FactorEmailOTP {
		return helpdesk.Destination{}, helpdesk.ErrNoDestination
	}
	addr, err := d.eligibleMail(ctx, t, target)
	if err != nil {
		return helpdesk.Destination{}, err
	}
	a, err := mailaddr.Parse(addr)
	if err != nil {
		return helpdesk.Destination{}, helpdesk.ErrNoDestination
	}
	return helpdesk.Destination{Address: a.String(), Masked: maskMail(a)}, nil
}

// maskMail shows the first character of the local part and the domain: j***@example.com (4.14).
func maskMail(a mailaddr.Address) string {
	l := []rune(a.Local())
	if len(l) == 0 {
		return "***@" + a.Domain()
	}
	return string(l[:1]) + "***@" + a.Domain()
}

// accountDirectory finds the directory object an account rests on.
type accountDirectory interface {
	RefOf(ctx context.Context, t tenant.ID, accountID string) (*authn.DirectoryRef, error)
}

// helpdeskAuthorizer is helpdesk.Authorizer: the technician needs the reset-password permission over the
// target, scoped by OU through the same RBAC evaluation the reset Action uses (live ancestry, Tier-0
// refusal), and its own directory object is reported so the engine can refuse a self-verification.
type helpdeskAuthorizer struct {
	az       *rbac.Authorizer
	facts    rbac.FactsReader
	accounts accountDirectory
}

var _ helpdesk.Authorizer = helpdeskAuthorizer{}

// MayVerify implements helpdesk.Authorizer. Every failure, including a read error, denies.
func (a helpdeskAuthorizer) MayVerify(ctx context.Context, t tenant.ID, technician string, target helpdesk.Target) (*helpdesk.Target, error) {
	ctx = authority.WithTenant(ctx, t.String())
	chain := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(technician), Kind: authority.Human}}
	ref := authority.TargetRef{Connection: target.ConnectionID, GUID: target.ObjectGUID, Class: "user"}
	f, err := a.facts.Facts(ctx, nil, a.az.FactsQuery(chain, ad.PermResetPassword, ref))
	if err != nil || !f.Exists {
		return nil, helpdesk.ErrNotAuthorised
	}
	if err := a.az.Authorize(ctx, chain, ad.PermResetPassword, ref, f); err != nil {
		return nil, helpdesk.ErrNotAuthorised
	}
	own, err := a.accounts.RefOf(ctx, t, technician)
	if err != nil {
		return nil, helpdesk.ErrNotAuthorised
	}
	if own == nil {
		return nil, nil
	}
	return &helpdesk.Target{ConnectionID: strings.ToLower(own.ConnectionID), ObjectGUID: strings.ToLower(own.ObjectGUID)}, nil
}

// relayDialer is what the mail sender needs of the egress client.
type relaySettings interface {
	Get(ctx context.Context, tx store.Tx) (settings.Settings, error)
}

// helpdeskSender is helpdesk.Sender over the tenant's SMTP relay (DM-82) and the egress-guarded mail sender.
// There is no SMS transport: an SMS send is a delivery failure, never a silent drop.
type helpdeskSender struct {
	db       *store.DB
	settings relaySettings
	mail     *mail.Sender
}

var _ helpdesk.Sender = helpdeskSender{}

// Send implements helpdesk.Sender. The transport's reason is not returned: the engine only needs to know
// that the message was not delivered (4.17).
func (s helpdeskSender) Send(ctx context.Context, t tenant.ID, f helpdesk.Factor, to helpdesk.Destination, m helpdesk.Message) error {
	if f != helpdesk.FactorEmailOTP {
		return helpdesk.ErrDelivery
	}
	var set settings.Settings
	if err := s.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		set, err = s.settings.Get(ctx, tx)
		return err
	}); err != nil || set.Relay == nil {
		return helpdesk.ErrDelivery
	}
	from, err := mailaddr.Parse(set.Relay.From)
	if err != nil {
		return helpdesk.ErrDelivery
	}
	rcpt, err := mailaddr.Parse(to.Address)
	if err != nil {
		return helpdesk.ErrDelivery
	}
	if _, err := s.mail.Send(ctx, *set.Relay, mail.Message{From: from, To: rcpt, Subject: m.Subject, Text: m.Body}); err != nil {
		return helpdesk.ErrDelivery
	}
	return nil
}

// helpdeskKeys is helpdesk.MACKey: a key derived from the tenant's active data key (DM-38.I2), so no extra
// secret is stored and a shredded tenant key takes the MACs with it.
type helpdeskKeys struct {
	db  *store.DB
	src *keys.KeySource
}

var _ helpdesk.MACKey = helpdeskKeys{}

// Key implements helpdesk.MACKey.
func (k helpdeskKeys) Key(ctx context.Context, t tenant.ID) ([]byte, error) {
	var out []byte
	err := k.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		dek, err := k.src.DEK(ctx, tx, t, 0)
		if err != nil {
			return err
		}
		defer dek.Destroy()
		out, err = dek.Derive(macPurpose)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("server: helpdesk MAC key: %w", err)
	}
	return out, nil
}

// helpdeskStack is what the composition root keeps of the help desk: its routes and the engine that the
// retention job purges through.
type helpdeskStack struct {
	Tag      apihost.TagHandlers
	Verifier *helpdesk.Verifier
}

// buildHelpdesk wires the caller-verification module: the four ports, the engine and the two routes. reads
// may be nil (no connector source): the routes then answer "cannot verify this caller" for every target.
func buildHelpdesk(db *store.DB, sink audit.Sink, az *rbac.Authorizer, facts rbac.FactsReader, reads client.Reads,
	keySrc *keys.KeySource, throttle limiter.PrincipalStore) (helpdeskStack, error) {
	idx, err := authn.NewAccountIndex(db)
	if err != nil {
		return helpdeskStack{}, fmt.Errorf("server: helpdesk account index: %w", err)
	}
	eg, err := egress.New(egress.Config{})
	if err != nil {
		return helpdeskStack{}, fmt.Errorf("server: helpdesk egress: %w", err)
	}
	var ar attributeReader
	if cr, ok := reads.(*client.ConnectorReads); ok {
		ar = cr
	}
	v := &helpdesk.Verifier{
		DB: db, Audit: sink,
		Destinations: helpdeskDestinations{reads: ar, inv: inventory.NewReader(db, nil)},
		Authorizer:   helpdeskAuthorizer{az: az, facts: facts, accounts: idx},
		Sender:       helpdeskSender{db: db, settings: settings.Store{}, mail: &mail.Sender{Dialer: eg}},
		Keys:         helpdeskKeys{db: db, src: keySrc},
	}
	if throttle == nil {
		return helpdeskStack{}, errors.New("server: helpdesk needs the shared rate-limit store")
	}
	return helpdeskStack{Tag: helpdesk.Handlers{Service: v, Throttle: throttle}.Bind(), Verifier: v}, nil
}
