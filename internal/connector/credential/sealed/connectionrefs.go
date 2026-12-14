package sealed

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// connectionRefs is connection.CredentialRefs over a Store with no key source, so it can write and
// bind a reference and can unseal nothing.
type connectionRefs struct{ store Store }

// NewConnectionRefs returns the credential binding the server hands to the connection routes. It is a
// value, because only internal/connector may name a directory-credential type.
func NewConnectionRefs() connection.CredentialRefs { return &connectionRefs{} }

// BindCredential implements connection.CredentialRefs in the creating Step's transaction.
func (r *connectionRefs) BindCredential(ctx context.Context, st step.Step, conn connection.ID, ref connection.CredentialID, generate bool) error {
	if generate {
		if err := r.store.CreateConnectorLocal(ctx, st, string(ref)); err != nil {
			return fmt.Errorf("sealed: connector-local credential: %w", err)
		}
	}
	_, err := r.store.Bind(ctx, st, string(ref), string(conn))
	var ce *credential.Error
	if errors.As(err, &ce) && (ce.Code == credential.NotFound || ce.Code == credential.Conflict) {
		return fmt.Errorf("%w: %w", connection.ErrCredentialUnusable, err)
	}
	return err
}
