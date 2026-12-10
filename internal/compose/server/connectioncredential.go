package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/connector/credential/sealed"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// credentialRefs is connection.CredentialRefs over the sealed store, which only the composition root
// and the connector may import.
type credentialRefs struct{ store *sealed.Store }

// BindCredential implements connection.CredentialRefs in the creating Step's transaction.
func (r credentialRefs) BindCredential(ctx context.Context, st step.Step, tid tenant.ID, conn connection.ID, ref connection.CredentialID, generate bool) error {
	if generate {
		if err := r.store.CreateConnectorLocal(ctx, st, tid, string(ref)); err != nil {
			return fmt.Errorf("server: connector-local credential: %w", err)
		}
	}
	_, err := r.store.Bind(ctx, st, string(ref), string(conn))
	var ce *credential.Error
	if errors.As(err, &ce) && (ce.Code == credential.NotFound || ce.Code == credential.Conflict) {
		return fmt.Errorf("%w: %w", connection.ErrCredentialUnusable, err)
	}
	return err
}
