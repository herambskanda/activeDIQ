package authn

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// LookupAccount reads one account, deleted ones included, inside the caller's tenant transaction. It
// serves the sock-puppet check of ADR-0005 rule 8: who created it, when, and its directory_ref.
func LookupAccount(ctx context.Context, tx store.Tx, t tenant.ID, id string) (Account, bool, error) {
	if t.IsZero() || !validAccount(id) {
		return Account{}, false, fmt.Errorf("authn: lookup account: bad tenant or account")
	}
	a, err := scanAccount(t, tx.QueryRow(ctx, sqlAccountByID, t.String(), id))
	if store.IsNoRows(err) {
		return Account{}, false, nil
	}
	if err != nil {
		return Account{}, false, fmt.Errorf("authn: lookup account: %w", err)
	}
	return a, true, nil
}
