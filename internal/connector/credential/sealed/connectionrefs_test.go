package sealed_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/credential/sealed"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type refsInput struct {
	Connection string `json:"connection"`
	Credential string `json:"credential"`
	Generate   bool   `json:"generate"`
	Fail       bool   `json:"fail"`
}

type refsAllow struct{}

func (refsAllow) FactsQuery(_ authority.Chain, _ authz.Permission, t authority.TargetRef) authority.FactsQuery {
	return authority.FactsQuery{Target: t}
}

func (refsAllow) Authorize(context.Context, authority.Chain, authz.Permission, authority.TargetRef, authority.Facts) error {
	return nil
}

type refsAudit struct{}

func (refsAudit) Append(context.Context, store.Tx, audit.Event) error         { return nil }
func (refsAudit) AppendPlatform(context.Context, store.Tx, audit.Event) error { return nil }

// refsRunner is a Store action shaped like createConnection (the connection row, then the binding, in
// the Step's transaction), because only the operation runner mints a Step.
func refsRunner(t *testing.T, db *store.DB) func(tid tenant.ID, op string, in refsInput) error {
	t.Helper()
	refs := sealed.NewConnectionRefs()
	act, err := operation.Define(operation.Typed[refsInput, refsInput, struct{}]{
		Descriptor: operation.Descriptor{ID: "test.connection.create", Version: 1, Permission: "connections.manage",
			ScopeClass: authz.ScopeTenant, Input: "#/components/schemas/ConnectionCreate", Target: operation.TargetStore,
			Reversibility: operation.Irreversible, AuditKind: "connection.created", StepUp: true, ControlPlane: true},
		Plan: func(ctx context.Context, pc operation.PlanContext, in refsInput) ([]operation.TypedStep[refsInput], error) {
			var tid string
			if err := pc.Tx.QueryRow(ctx, `SELECT current_setting('app.tenant_id', true)`).Scan(&tid); err != nil {
				return nil, err
			}
			return []operation.TypedStep[refsInput]{{Plan: operation.StepPlan{
				Target: authority.TargetRef{GUID: tid, Class: rbac.TargetClassTenant}, Kind: "test.connection.create",
				Diff:          []operation.Change{{Attribute: "connection_id", After: []string{in.Connection}}},
				Reversibility: operation.Irreversible, ReversibilityReason: "test"}, Payload: in}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[refsInput]) (struct{}, error) {
			in := p.Payload
			c, err := connection.Store{}.Create(ctx, s.Tx(), connection.New{ID: connection.ID(in.Connection), Kind: connection.KindADForest,
				DisplayName: "corp", CredentialID: connection.CredentialID(in.Credential), Transport: connection.TransportLDAPS})
			if err != nil {
				return struct{}{}, err
			}
			if err := refs.BindCredential(ctx, s, c.ID, c.CredentialID, in.Generate); err != nil {
				return struct{}{}, err
			}
			if in.Fail {
				return struct{}{}, errors.New("fails after both rows are written")
			}
			return struct{}{}, nil
		},
		Verify: func(context.Context, step.Step, operation.TypedStep[refsInput], struct{}) (operation.Verdict, error) {
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[refsInput], struct{}) (refsInput, error) {
			return refsInput{}, operation.ErrIrreversible
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := operation.NewRegistry(act)
	if err != nil {
		t.Fatal(err)
	}
	r, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: db, Audit: refsAudit{}, PlatformAudit: refsAudit{},
		Authz: refsAllow{}, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	return func(tid tenant.ID, op string, in refsInput) error {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		_, err = r.RunStore(context.Background(), operation.Request{Tenant: tid,
			Actor:  authority.Chain{Requester: authority.Principal{ID: "admin", Kind: authority.Human}},
			Action: "test.connection.create", Input: raw, Operation: step.OperationID(op), FreshStepUp: true})
		return err
	}
}

// M2a-F3 A1: the connector-local reference holds no secret, is bound to its connection and its tenant,
// and commits or rolls back with the connection; an unknown, foreign or bound one is unusable.
func TestConnectionRefs(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		run := refsRunner(t, e.db)
		const (
			c1, c2, c3 = "11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002", "11111111-0000-4000-8000-000000000003"
			r1, r2     = "22222222-0000-4000-8000-000000000001", "22222222-0000-4000-8000-000000000002"
		)
		rows := func(tid tenant.ID) (conns, refs int) {
			t.Helper()
			if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.connections WHERE tenant_id = $1::uuid),
					(SELECT count(*) FROM public.directory_credentials WHERE tenant_id = $1::uuid)`, tid.String()).Scan(&conns, &refs)
			}); err != nil {
				t.Fatal(err)
			}
			return conns, refs
		}

		if err := run(e.a, "rollback", refsInput{Connection: c1, Credential: r1, Generate: true, Fail: true}); err == nil {
			t.Fatal("the failing step succeeded")
		}
		if c, r := rows(e.a); c != 0 || r != 0 {
			t.Fatalf("after a rollback: %d connections, %d references", c, r)
		}

		if err := run(e.a, "create", refsInput{Connection: c1, Credential: r1, Generate: true}); err != nil {
			t.Fatal(err)
		}
		var kind, state, bound string
		var noSecret bool
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT kind, state, connection_id::text, sealed_secret IS NULL AND key_version IS NULL
				FROM public.directory_credentials WHERE tenant_id = $1::uuid AND id = $2::uuid`, e.a.String(), r1).Scan(&kind, &state, &bound, &noSecret)
		}); err != nil {
			t.Fatal(err)
		}
		if kind != "connector_local" || state != "pending" || bound != c1 || !noSecret {
			t.Fatalf("reference %s %s bound to %s, no secret %v", kind, state, bound, noSecret)
		}

		for _, c := range []struct {
			name string
			tid  tenant.ID
			in   refsInput
		}{
			{"unknown", e.a, refsInput{Connection: c2, Credential: r2}},
			{"bound to another connection", e.a, refsInput{Connection: c2, Credential: r1}},
			{"another tenant's", e.b, refsInput{Connection: c3, Credential: r1}},
		} {
			if err := run(c.tid, c.name, c.in); !errors.Is(err, connection.ErrCredentialUnusable) {
				t.Errorf("%s: %v, want ErrCredentialUnusable", c.name, err)
			}
		}
		if c, r := rows(e.a); c != 1 || r != 1 {
			t.Fatalf("tenant A: %d connections, %d references", c, r)
		}
		if c, r := rows(e.b); c != 0 || r != 0 {
			t.Fatalf("tenant B: %d connections, %d references", c, r)
		}
	})
}
