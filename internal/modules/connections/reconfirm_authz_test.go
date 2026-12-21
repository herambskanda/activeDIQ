package connections_test

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	dirclient "github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/modules/connections"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/rbac/rbactest"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ownerOnly is ownerHex holding tenant-owner as rbac.OwnerAssignments grants it: the tenant store root.
type ownerOnly struct{}

func (ownerOnly) Assignments(_ context.Context, t tenant.ID, account string, _ time.Time) ([]rbac.Assignment, error) {
	if account != ownerHex {
		return nil, nil
	}
	return []rbac.Assignment{{ID: "o", TenantOwner: true, Roots: []rbac.Root{{Kind: rbac.TenantStore, Connection: t.String(), GUID: t.String()}}}}, nil
}
func (s ownerOnly) PendingOrActive(ctx context.Context, t tenant.ID, a string, now time.Time) ([]rbac.Assignment, error) {
	return s.Assignments(ctx, t, a, now)
}
func (ownerOnly) SubjectAssignments(context.Context, tenant.ID, rbac.Subjects, time.Time, bool) ([]rbac.Assignment, error) {
	return nil, nil
}

// noObject is the connector's answer for a GUID the directory does not hold, as a correlation ID is.
type noObject struct{}

func (noObject) Object(context.Context, authority.Pins, authority.TargetRef, string, bool) (dirclient.ObjectRead, error) {
	return dirclient.ObjectRead{}, nil
}

// The re-confirmation with the authoriser and the facts reader the server runs: a tenant owner is allowed.
func Test_reconfirm_authorised_for_the_tenant_owner(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRCEnv(t, s)
		l := e.held(t, rcAD, rcEntra)
		az, err := rbac.New(ownerOnly{}, rbac.WithAccountStatus(rbactest.ActiveAccounts{}))
		if err != nil {
			t.Fatal(err)
		}
		act, err := connections.ReconfirmCorrelation(owners{ownerHex})
		if err != nil {
			t.Fatal(err)
		}
		reg, err := operation.NewRegistry(act)
		if err != nil {
			t.Fatal(err)
		}
		if e.runner, err = operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: e.db, Audit: e.rec, Registry: reg,
			Now: time.Now, Authz: az, Facts: dirclient.New(dirclient.WithFacts(dirclient.NewConnectorFacts(noObject{})))}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.run(l.ID, ownerHex, authority.Human, true); err != nil {
			t.Fatal(err)
		}
	})
}
