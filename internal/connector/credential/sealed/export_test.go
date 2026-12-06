package sealed

import (
	"context"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Tests have no runner-minted Step (only the operation runner mints one), so they drive the unexported
// transaction bodies of the Step-taking writers directly, as internal/platform/personal's tests do.

func (s *Store) CreateEntraTx(ctx context.Context, tx store.Tx, tid tenant.ID, in EntraNew) (credential.Metadata, error) {
	return s.createEntra(ctx, tx, tid, in)
}
func (s *Store) AttachCertificateTx(ctx context.Context, tx store.Tx, id string, der []byte) (credential.Metadata, error) {
	return s.attachCertificate(ctx, tx, id, der)
}
func (s *Store) ActivateTx(ctx context.Context, tx store.Tx, id string) (credential.Metadata, error) {
	return s.activate(ctx, tx, id)
}
func (s *Store) MarkExpiringTx(ctx context.Context, tx store.Tx, id string, w time.Duration) (credential.Metadata, error) {
	return s.markExpiring(ctx, tx, id, w)
}
func (s *Store) BindTx(ctx context.Context, tx store.Tx, id, conn string) (credential.Metadata, error) {
	return s.bind(ctx, tx, id, conn)
}
func (s *Store) ReplaceTx(ctx context.Context, tx store.Tx, id string, at time.Time) (credential.Metadata, error) {
	return s.replace(ctx, tx, id, at)
}
func (s *Store) RevokeTx(ctx context.Context, tx store.Tx, id string) (credential.Metadata, error) {
	return s.revoke(ctx, tx, id)
}
func (s *Store) RewrapTx(ctx context.Context, tx store.Tx, tid tenant.ID, id string) (credential.Metadata, error) {
	return s.rewrap(ctx, tx, tid, id)
}
