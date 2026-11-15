package server

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/modules/helpdesk"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// helpdeskPorts are the four ports the caller-verification Verifier needs (ENH-09, T-2143). A nil field
// refuses the build: the server never runs the help desk degraded.
type helpdeskPorts struct {
	Destinations helpdesk.Destinations
	Authorizer   helpdesk.Authorizer
	Sender       helpdesk.Sender
	Keys         helpdesk.MACKey
}

// buildHelpdesk wires the Verifier, failing closed: any nil port, or a missing store or audit sink, is an
// error that Run returns before the listener opens.
func buildHelpdesk(db *store.DB, sink audit.Sink, p helpdeskPorts) (*helpdesk.Verifier, error) {
	v, err := helpdesk.NewVerifier(helpdesk.Config{DB: db, Audit: sink, Destinations: p.Destinations, Authorizer: p.Authorizer, Sender: p.Sender, Keys: p.Keys})
	if err != nil {
		return nil, fmt.Errorf("server: help desk: %w", err)
	}
	return v, nil
}

// tenantDEKs is the helpdesk.DEKSource over the key store: it reads the tenant's active wrapped DEK inside
// the tenant's own transaction and unwraps it through the KEK provider, which is not in the database.
type tenantDEKs struct {
	db *store.DB
	ks *keys.KeySource
}

func (d tenantDEKs) ActiveDEK(ctx context.Context, t tenant.ID) (keys.DEK, error) {
	var dek keys.DEK
	err := d.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		dek, err = d.ks.DEK(ctx, tx, t, 0)
		return err
	})
	return dek, err
}

// helpdeskMACKey is the MACKey port: derived from the tenant's DEK, held apart from the database.
func helpdeskMACKey(db *store.DB, ks *keys.KeySource) (helpdesk.MACKey, error) {
	if db == nil || ks == nil {
		return nil, fmt.Errorf("server: help desk MAC key needs the store and the key source")
	}
	return helpdesk.NewMACKey(tenantDEKs{db, ks})
}
