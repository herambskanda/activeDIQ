package helpdesk

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// MinKeyBytes is the shortest MAC key the Verifier accepts (ENH-09 4.10).
const MinKeyBytes = 32

const macPurpose = "helpdesk.caller-verification.mac.v1"

// DEKSource gives the tenant's active data-encryption key; the caller destroys it. The composition root
// implements it over keys.KeySource inside the tenant's transaction, which reads only the wrapped DEK.
type DEKSource interface {
	ActiveDEK(ctx context.Context, t tenant.ID) (keys.DEK, error)
}

type derivedKey struct{ src DEKSource }

// NewMACKey returns the MACKey port: HKDF-SHA256 of the tenant's DEK, bound to the tenant and the purpose,
// 32 bytes. The key is derived per call and never stored: the database holds the DEK only wrapped under
// the KEK, which lives in the keystore beside the process, so the MAC key is held apart from the database.
func NewMACKey(src DEKSource) (MACKey, error) {
	if src == nil {
		return nil, errors.New("helpdesk: MAC key needs a DEK source")
	}
	return derivedKey{src}, nil
}

func (k derivedKey) Key(ctx context.Context, t tenant.ID) ([]byte, error) {
	if t.IsZero() {
		return nil, errors.New("helpdesk: no MAC key for the tenant")
	}
	dek, err := k.src.ActiveDEK(ctx, t)
	if err != nil {
		return nil, errors.New("helpdesk: no MAC key for the tenant")
	}
	defer dek.Destroy()
	key, err := dek.Derive(t, macPurpose, MinKeyBytes)
	if err != nil {
		return nil, errors.New("helpdesk: no MAC key for the tenant")
	}
	return key, nil
}

// tenantDEKs is the DEKSource over the key store: it reads the tenant's active wrapped DEK inside the
// tenant's own transaction and unwraps it through the KEK provider, which is not in the database.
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

// NewTenantMACKey is the MACKey port for the server: derived from the tenant's DEK, held apart from the
// database. Either source nil is an error (fail closed).
func NewTenantMACKey(db *store.DB, ks *keys.KeySource) (MACKey, error) {
	if db == nil || ks == nil {
		return nil, errors.New("helpdesk: MAC key needs the store and the key source")
	}
	return NewMACKey(tenantDEKs{db, ks})
}
