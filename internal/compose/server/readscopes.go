package server

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// accountUUID is the shape of an authn account id. An id of any other shape is no account, and is
// answered before the database, so a malformed id is "inactive" rather than a cast error.
var accountUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// accountOwnerStatus serves rbac.OwnerStatus from the authn account store, in the caller's transaction.
type accountOwnerStatus struct{}

// Active reports whether account is an active account of t. An invited, disabled or deleted account,
// an account of another tenant and an unknown or malformed id are all not active.
func (accountOwnerStatus) Active(ctx context.Context, tx store.Tx, t tenant.ID, account string) (bool, error) {
	if tx == nil || t.IsZero() {
		return false, errors.New("server: owner status needs a tenant transaction")
	}
	if !accountUUID.MatchString(account) {
		return false, nil
	}
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.authn_accounts
		WHERE tenant_id = $1::uuid AND id = $2::uuid AND state = 'active')`, t.String(), account).Scan(&active)
	if err != nil {
		return false, fmt.Errorf("server: reading account state: %w", err)
	}
	return active, nil
}

// accountState serves rbac.AccountStatus: accountOwnerStatus in its own short transaction, on a context
// detached from the caller's, because Authorize is called from inside the runner's tenant transaction.
type accountState struct{ db *store.DB }

// Active implements rbac.AccountStatus.
func (s accountState) Active(_ context.Context, t tenant.ID, account string) (active bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), accountStateTimeout)
	defer cancel()
	err = s.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		active, err = accountOwnerStatus{}.Active(ctx, tx, t, account)
		return err
	})
	return active, err
}

const accountStateTimeout = 5 * time.Second

// accountMail serves delivery.Accounts from the authn account store, in the caller's tenant transaction (RLS
// scopes the read). Only an active account with an address has one: a message is never sent to a disabled
// or deleted account.
type accountMail struct{}

// MailAddress implements delivery.Accounts.
func (accountMail) MailAddress(ctx context.Context, tx store.Tx, account string) (string, error) {
	if tx == nil || !accountUUID.MatchString(account) {
		return "", delivery.ErrNoAddress
	}
	var email *string
	err := tx.QueryRow(ctx, `SELECT email FROM public.authn_accounts WHERE id = $1::uuid AND state = 'active'`, account).Scan(&email)
	switch {
	case store.IsNoRows(err):
		return "", delivery.ErrNoAddress
	case err != nil:
		return "", fmt.Errorf("server: reading account address: %w", err)
	case email == nil || *email == "":
		return "", delivery.ErrNoAddress
	}
	return *email, nil
}

// inventoryObjectConnections serves rbac.ObjectConnections from inventory's directory_objects, in the
// caller's transaction.
//
// An object counts in whatever state its row is in: the row is what the ancestry of its descendants
// names, and a token's scope root only ever narrows, so keeping a deleted root resolvable cannot widen
// a read. What it refuses is ambiguity: a GUID in two connections resolves to nothing.
type inventoryObjectConnections struct{}

// ConnectionOf returns the connection holding object in t. ok is false when no connection has it, and
// when more than one does.
func (inventoryObjectConnections) ConnectionOf(ctx context.Context, tx store.Tx, t tenant.ID, object authz.ObjectID) (authz.ObjectID, bool, error) {
	if tx == nil || t.IsZero() {
		return authz.ObjectID{}, false, errors.New("server: object connections need a tenant transaction")
	}
	if object.IsZero() {
		return authz.ObjectID{}, false, nil
	}
	// LIMIT 2 is enough to tell one from several; the index is (tenant_id, object_guid).
	rows, err := tx.Query(ctx, `SELECT connection_id::text FROM public.directory_objects
		WHERE tenant_id = $1::uuid AND object_guid = $2::uuid LIMIT 2`, t.String(), report.GUIDString(object))
	if err != nil {
		return authz.ObjectID{}, false, fmt.Errorf("server: finding object connection: %w", err)
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return authz.ObjectID{}, false, fmt.Errorf("server: finding object connection: %w", err)
		}
		found = append(found, c)
	}
	if err := rows.Err(); err != nil {
		return authz.ObjectID{}, false, fmt.Errorf("server: finding object connection: %w", err)
	}
	if len(found) != 1 {
		return authz.ObjectID{}, false, nil
	}
	conn, err := authz.ParseObjectID(found[0])
	if err != nil {
		return authz.ObjectID{}, false, fmt.Errorf("server: finding object connection: %w", err)
	}
	return conn, true, nil
}

// buildReadScopes constructs the one producer of directory read scopes from the authorizer search and
// reports already share and the EP-6 evaluators the booted modules contributed.
func buildReadScopes(az *rbac.Authorizer, c *module.Contributions) (*rbac.ReadScopes, error) {
	if c == nil {
		return nil, errors.New("server: read scopes need the module contributions")
	}
	rs, err := rbac.NewReadScopes(az, c, accountOwnerStatus{}, inventoryObjectConnections{})
	if err != nil {
		return nil, fmt.Errorf("server: read scopes: %w", err)
	}
	return rs, nil
}
