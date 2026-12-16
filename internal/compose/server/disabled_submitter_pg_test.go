package server

// A queued operation is authorised again when it runs. An account that was disabled or deleted after it
// submitted must be denied then, and nothing written. The authorizer is the one rbacAuthorizer builds.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

type dsPins struct{}

func (dsPins) Pin(context.Context, string, authority.NamingContextID, string) (operation.DCPin, error) {
	return operation.DCPin{Host: "dc1.example.test", DSAGUID: "11111111-2222-3333-4444-555555555555"}, nil
}

type dsCreds struct{}

func (dsCreds) CredentialOf(context.Context, tenant.ID, string) (string, error) { return bkCred, nil }

// dsScope is the synced inventory preauth reads at submit: every object lies under its connection, as rootFacts says live.
type dsScope struct{}

func (dsScope) InventoryFacts(_ context.Context, _ store.Tx, _ tenant.ID, qs []authority.FactsQuery) ([]operation.InventoryFacts, error) {
	out := make([]operation.InventoryFacts, len(qs))
	for i, q := range qs {
		out[i] = operation.InventoryFacts{Found: true, NC: "dc=example",
			Facts: authority.Facts{Exists: true, AncestorsComplete: true, Ancestors: []string{q.Target.Connection}}}
	}
	return out, nil
}

type dsIn struct{ GUID string }
type dsPayload struct{}
type dsOut struct{}

// dsAction re-checks on the step, as client.Write does, before it counts a write.
func dsAction(t *testing.T, conn string, writes *int) operation.Action {
	t.Helper()
	a, err := operation.Define(operation.Typed[dsIn, dsPayload, dsOut]{
		Descriptor: operation.Descriptor{ID: "ad.user.set", Version: 1, Permission: "objects.user.set_title", ScopeClass: authz.ScopeTenant,
			Input: "#/components/schemas/Dir", Target: operation.TargetAD, Reversibility: operation.Reversible, AuditKind: "directory.user.changed"},
		Addressed: func(in dsIn) []operation.AddressedRef {
			return []operation.AddressedRef{{Ref: authority.TargetRef{Connection: conn, GUID: in.GUID, Class: "user"}}}
		},
		Plan: func(_ context.Context, _ operation.PlanContext, in dsIn) ([]operation.TypedStep[dsPayload], error) {
			return []operation.TypedStep[dsPayload]{{Plan: operation.StepPlan{
				Target: authority.TargetRef{Connection: conn, GUID: in.GUID, Class: "user", NC: "dc=example"}, Kind: "ldap.modify",
				Reversibility: operation.Reversible, Diff: []operation.Change{{Attribute: "title", Before: []string{"old"}, After: []string{"new"}}}}}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, _ operation.TypedStep[dsPayload]) (dsOut, error) {
			facts, err := rootFacts{}.Facts(ctx, nil, s.FactsQuery())
			if err != nil {
				return dsOut{}, err
			}
			if _, err := s.Recheck(ctx, facts); err != nil {
				return dsOut{}, err
			}
			*writes++
			return dsOut{}, nil
		},
		Verify: func(context.Context, step.Step, operation.TypedStep[dsPayload], dsOut) (operation.Verdict, error) {
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[dsPayload], dsOut) (dsIn, error) { return dsIn{}, operation.ErrIrreversible },
		Observe: func(context.Context, authority.Pins, operation.TypedStep[dsPayload], time.Time) (operation.Observation, error) {
			return operation.ObservedBefore, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestQueuedOperationOfAnInactiveSubmitterIsDenied(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		for _, c := range []struct {
			name, state string // state is set after the submit; "" leaves the account active
			writes      int
			opState     string
		}{
			{"active", "", 1, "succeeded"},
			{"disabled", "disabled", 0, "failed"},
			{"deleted", "deleted", 0, "failed"},
		} {
			t.Run(c.name, func(t *testing.T) {
				ctx := context.Background()
				e := bkSetup(t, s)
				const (
					account = "b1000000-0000-4000-8000-000000000001"
					role    = "d1000000-0000-4000-8000-000000000001"
					grant   = "e1000000-0000-4000-8000-000000000001"
					target  = "f1000000-0000-4000-8000-000000000001"
				)
				ten := e.ten.String()
				e.local(t, account, "active")
				e.exec(t, `INSERT INTO public.authz_roles (tenant_id, id, role_name, tier) VALUES ($1::uuid, $2::uuid, 'title-editor', 2)`, ten, role)
				e.exec(t, `INSERT INTO public.authz_role_permissions (tenant_id, role_id, permission) VALUES ($1::uuid, $2::uuid, 'objects.user.set_title')`, ten, role)
				e.exec(t, `INSERT INTO public.authz_assignments (tenant_id, id, account_id, role_id, valid_from, granted_by, assignment_state)
					VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, now() - interval '1 hour', 'test', 'active')`, ten, grant, account, role)
				e.exec(t, `INSERT INTO public.authz_assignment_roots (tenant_id, assignment_id, ordinal, is_exclude, root_kind, connection_id, root_guid)
					VALUES ($1::uuid, $2::uuid, 0, false, 'entra_tenant', $3::uuid, $3::uuid)`, ten, grant, e.ad)

				az, err := rbacAuthorizer(e.db, rootFacts{})
				if err != nil {
					t.Fatal(err)
				}
				writes := 0
				reg, err := operation.NewRegistry(dsAction(t, e.ad, &writes))
				if err != nil {
					t.Fatal(err)
				}
				ch := audit.NewChainer(e.db)
				cp := audit.NewCheckpointer(ch, fixedKeys{}, noAnchor{})
				if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error { return cp.InitTenant(ctx, tx, e.ten) }); err != nil {
					t.Fatal(err)
				}
				jreg := jobs.NewRegistry()
				r, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: e.db, Audit: ch, Authz: az, Registry: reg,
					Facts: rootFacts{}, Scope: dsScope{}, Jobs: jreg, Keys: fixedKeys{}, Pinner: dsPins{}, Credentials: dsCreds{}})
				if err != nil {
					t.Fatal(err)
				}
				sub, err := r.SubmitDirectory(ctx, operation.Request{Tenant: e.ten, Action: "ad.user.set", Origin: operation.OriginConsole,
					Actor: authority.Chain{Requester: authority.Principal{ID: account, Kind: authority.Human}},
					Input: operation.Input(`{"GUID":"` + target + `"}`)})
				if err != nil || sub.State != operation.OpQueued || sub.Planned != 1 {
					t.Fatalf("submit = %+v, %v", sub, err)
				}

				if c.state != "" {
					e.exec(t, `UPDATE public.authn_accounts SET state = $2 WHERE id = $1::uuid`, account, c.state)
				}

				claimed, err := jobs.Claim(ctx, e.db, []jobs.KindLease{{Kind: operation.JobApply, Lease: time.Minute}}, 10)
				if err != nil || len(claimed) != 1 {
					t.Fatalf("apply jobs = %d, %v", len(claimed), err)
				}
				if _, err := jobs.NewRunner(e.db, jreg).Execute(ctx, claimed[0]); err != nil {
					t.Fatal(err)
				}
				st, err := r.StatusOf(ctx, e.ten, string(sub.Operation))
				if err != nil {
					t.Fatal(err)
				}
				if writes != c.writes || string(st.State) != c.opState {
					t.Fatalf("writes = %d, operation = %s; want %d, %s", writes, st.State, c.writes, c.opState)
				}
			})
		}
	})
}

// The production authorizer refuses an invited account and an id that is an account of another tenant,
// even where a grant in this tenant names it.
func TestComposedAuthorizerRefusesInvitedAndForeignAccounts(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewMigratedDatabase(t)
		db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		a := &bkEnv{db: db, ten: tenanttest.Seed(t, d.ExecOwner, "A")}
		b := &bkEnv{db: db, ten: tenanttest.Seed(t, d.ExecOwner, "B")}
		const (
			active  = "b2000000-0000-4000-8000-000000000001"
			invited = "b2000000-0000-4000-8000-000000000002"
			foreign = "b2000000-0000-4000-8000-000000000003"
			role    = "d2000000-0000-4000-8000-000000000001"
			conn    = "a2000000-0000-4000-8000-000000000001"
			object  = "f2000000-0000-4000-8000-000000000001"
		)
		ten := a.ten.String()
		a.local(t, active, "active")
		a.local(t, invited, "invited")
		b.local(t, foreign, "active")
		a.exec(t, `INSERT INTO public.authz_roles (tenant_id, id, role_name, tier) VALUES ($1::uuid, $2::uuid, 'title-editor', 2)`, ten, role)
		a.exec(t, `INSERT INTO public.authz_role_permissions (tenant_id, role_id, permission) VALUES ($1::uuid, $2::uuid, 'objects.user.set_title')`, ten, role)
		for i, account := range []string{active, invited, foreign} {
			grant := []string{"e2000000-0000-4000-8000-000000000001", "e2000000-0000-4000-8000-000000000002", "e2000000-0000-4000-8000-000000000003"}[i]
			a.exec(t, `INSERT INTO public.authz_assignments (tenant_id, id, account_id, role_id, valid_from, granted_by, assignment_state)
				VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, now() - interval '1 hour', 'test', 'active')`, ten, grant, account, role)
			a.exec(t, `INSERT INTO public.authz_assignment_roots (tenant_id, assignment_id, ordinal, is_exclude, root_kind, connection_id, root_guid)
				VALUES ($1::uuid, $2::uuid, 0, false, 'entra_tenant', $3::uuid, $3::uuid)`, ten, grant, conn)
		}
		az, err := rbacAuthorizer(db, rootFacts{})
		if err != nil {
			t.Fatal(err)
		}
		ctx := authority.WithTenant(context.Background(), ten)
		target := authority.TargetRef{Connection: conn, GUID: object, Class: "user", NC: "dc=example"}
		facts := authority.Facts{Exists: true, AncestorsComplete: true, Ancestors: []string{conn}}
		for _, c := range []struct {
			name, account string
			allowed       bool
		}{{"active", active, true}, {"invited", invited, false}, {"other tenant", foreign, false}} {
			err := az.Authorize(ctx, authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(c.account), Kind: authority.Human}},
				"objects.user.set_title", target, facts)
			if c.allowed && err != nil || !c.allowed && !errors.Is(err, rbac.ErrDenied) {
				t.Errorf("%s: %v", c.name, err)
			}
		}
	})
}
