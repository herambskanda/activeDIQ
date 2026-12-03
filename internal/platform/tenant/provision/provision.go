// Package provision is the tenant-provisioning platform path: the code that creates a tenant, which by
// definition runs before that tenant exists. It holds the first-run bootstrap of a self-hosted install
// (FirstRun) and the SaaS entry point (NewTenant), which only a process with the capability
// "tenant-provisioning" may call.
//
// It lives under internal/platform/tenant because tenant owns the tenants table (the exemption
// registry's owning package): only SQL in this tree may name public.tenants. Its entry points are
// listed in the exemption registry, which is what allows them to call store.WithPlatform and mint a
// tenant.ID (ADR-0002 rules 4 and 5).
package provision

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Initialiser prepares one tenant's own data the first time it exists, for example audit.InitTenant's
// genesis chain head and first checkpoint key (ADR-0005 rule 11). It runs inside the tenant's own
// store.WithTenant transaction, after the tenants row has committed. It must be idempotent: FirstRun
// runs every initialiser again on each start, which is how a tenant left half-initialised by a crash is
// completed.
type Initialiser func(ctx context.Context, tx store.Tx, id tenant.ID) error

// Errors.
var (
	// ErrInvalidName is returned for a blank or over-long name, invalid UTF-8 or a NUL (rule 7: PostgreSQL
	// cannot store NUL in text).
	ErrInvalidName = errors.New("provision: the tenant name must be 1 to 200 characters of valid text without NUL")
	// ErrNotSingleTenant is returned when the database already holds more than one tenant: first-run
	// bootstrap is for a single-tenant self-hosted install, and it will not guess which tenant is meant.
	ErrNotSingleTenant = errors.New("provision: more than one tenant exists: first-run bootstrap is for a single-tenant install")
)

// ErrCapabilityDisabled is returned by NewTenant when the process does not have the tenant-provisioning
// capability: a self-hosted install has exactly one tenant and no way to make another.
var ErrCapabilityDisabled = errors.New("provision: the tenant-provisioning capability is not enabled in this deployment profile")

// ErrInvalidKey is returned for a blank or over-long provisioning key, invalid UTF-8 or a NUL.
var ErrInvalidKey = errors.New("provision: the provisioning key must be 1 to 200 characters of valid text without NUL")

const maxNameLen = 200

// firstRunLockKey serialises concurrent first starts (two nodes booting together) so that exactly one
// creates the tenant. It is a transaction-level advisory lock: it ends with the transaction.
const firstRunLockKey int64 = 0x61646951_5f545031 // "adiQ_TP1"

// Result says which tenant the install has and whether this call created it.
type Result struct {
	Tenant  tenant.ID
	Created bool
}

// FirstRun makes sure a self-hosted install has exactly one tenant, then runs the initialisers for it.
//
// If the database holds no tenant, it creates one named name with a random UUID (never a constant:
// ADR-0002 rule 5). If it holds one, that is the tenant and nothing is created. More than one is
// ErrNotSingleTenant. Running it again is a no-op apart from the idempotent initialisers, so it is safe
// on every start and from several nodes at once.
//
// The tenants row commits under store.WithPlatform before any initialiser runs, and the initialisers
// run in the new tenant's first store.WithTenant transaction (ADR-0005 rule 11). If an initialiser
// fails, the tenant exists and the next FirstRun completes it.
func FirstRun(ctx context.Context, db *store.DB, name string, inits ...Initialiser) (Result, error) {
	if !validName(name) {
		return Result{}, ErrInvalidName
	}
	var res Result
	err := db.WithPlatform(ctx, "first-run bootstrap: ensure the install's single tenant exists", func(ctx context.Context, tx store.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, firstRunLockKey); err != nil {
			return fmt.Errorf("provision: lock: %w", err)
		}
		rows, err := tx.Query(ctx, `SELECT id::text FROM public.tenants ORDER BY created_at, id LIMIT 2`)
		if err != nil {
			return fmt.Errorf("provision: read tenants: %w", err)
		}
		defer rows.Close()
		var existing []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return fmt.Errorf("provision: read tenants: %w", err)
			}
			existing = append(existing, s)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("provision: read tenants: %w", err)
		}
		rows.Close()
		switch len(existing) {
		case 0:
			id := tenant.New()
			if _, err := tx.Exec(ctx, `INSERT INTO public.tenants (id, name) VALUES ($1::uuid, $2)`, id.String(), name); err != nil {
				return fmt.Errorf("provision: create tenant: %w", err)
			}
			res = Result{Tenant: id, Created: true}
		case 1:
			id, err := tenant.Parse(existing[0])
			if err != nil {
				return fmt.Errorf("provision: the stored tenant id is not a UUID: %w", err)
			}
			res = Result{Tenant: id}
		default:
			return ErrNotSingleTenant
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	if res.Created {
		slog.InfoContext(ctx, "tenant created by first-run bootstrap", "tenant_id", res.Tenant.String())
	}
	if len(inits) == 0 {
		return res, nil
	}
	err = db.WithTenant(ctx, res.Tenant, func(ctx context.Context, tx store.Tx) error {
		for _, init := range inits {
			if err := init(ctx, tx, res.Tenant); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("provision: initialise tenant %s: %w", res.Tenant, err)
	}
	return res, nil
}

func validName(s string) bool {
	return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= maxNameLen && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// NewTenant provisions one tenant for key under the tenant-provisioning capability and runs the
// initialisers for it (the tenant data key, the audit genesis head and checkpoint key: ADR-0005 rule 11).
//
// It refuses with ErrCapabilityDisabled unless caps enables capability.TenantProvisioning. key is the
// caller's idempotency key: a second call with the same key creates nothing and returns the same tenant
// (Created false) whatever name it carries, and two concurrent calls with one key create one tenant. The
// tenant ID is a fresh random UUID (ADR-0002 rule 5). The initialisers run again on every call, so a
// tenant left half-initialised by a crash is completed by repeating the call.
func NewTenant(ctx context.Context, caps capability.Set, db *store.DB, name, key string, inits ...Initialiser) (Result, error) {
	if !caps.Enabled(capability.TenantProvisioning) {
		return Result{}, ErrCapabilityDisabled
	}
	if !validName(name) {
		return Result{}, ErrInvalidName
	}
	if !validName(key) {
		return Result{}, ErrInvalidKey
	}
	var res Result
	err := db.WithPlatform(ctx, "tenant provisioning: create the tenant for one provisioning key", func(ctx context.Context, tx store.Tx) error {
		id := tenant.New()
		var got string
		err := tx.QueryRow(ctx, `INSERT INTO public.tenants (id, name, provision_key) VALUES ($1::uuid, $2, $3)
			ON CONFLICT (provision_key) WHERE provision_key IS NOT NULL DO NOTHING RETURNING id::text`, id.String(), name, key).Scan(&got)
		switch {
		case err == nil:
			res = Result{Tenant: id, Created: true}
			return nil
		case !store.IsNoRows(err):
			return fmt.Errorf("provision: create tenant: %w", err)
		}
		// The key exists: that tenant is the answer. The row is committed (the conflict waited for it).
		if err := tx.QueryRow(ctx, `SELECT id::text FROM public.tenants WHERE provision_key = $1`, key).Scan(&got); err != nil {
			return fmt.Errorf("provision: read tenant for key: %w", err)
		}
		existing, err := tenant.Parse(got)
		if err != nil {
			return fmt.Errorf("provision: the stored tenant id is not a UUID: %w", err)
		}
		res = Result{Tenant: existing}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	if res.Created {
		slog.InfoContext(ctx, "tenant provisioned", "tenant_id", res.Tenant.String())
	}
	if len(inits) == 0 {
		return res, nil
	}
	err = db.WithTenant(ctx, res.Tenant, func(ctx context.Context, tx store.Tx) error {
		for _, init := range inits {
			if err := init(ctx, tx, res.Tenant); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("provision: initialise tenant %s: %w", res.Tenant, err)
	}
	return res, nil
}

// EachTenant runs the initialisers once for every tenant the database holds, each in that tenant's own
// store.WithTenant transaction, so an upgraded install brings tenants created by an older build up to
// date (for example built-in roles added since). Tenants are initialised in creation order, one
// transaction each; the first failure stops the walk and is returned naming the tenant. The initialisers
// must be idempotent (see Initialiser). It creates no tenant.
func EachTenant(ctx context.Context, db *store.DB, inits ...Initialiser) error {
	var ids []tenant.ID
	err := db.WithPlatform(ctx, "start-up: list the tenants to initialise", func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM public.tenants ORDER BY created_at, id`)
		if err != nil {
			return fmt.Errorf("provision: read tenants: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return fmt.Errorf("provision: read tenants: %w", err)
			}
			id, err := tenant.Parse(s)
			if err != nil {
				return fmt.Errorf("provision: the stored tenant id is not a UUID: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, id := range ids {
		err := db.WithTenant(ctx, id, func(ctx context.Context, tx store.Tx) error {
			for _, init := range inits {
				if err := init(ctx, tx, id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("provision: initialise tenant %s: %w", id, err)
		}
	}
	return nil
}
