package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/opalert"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/securityalerts"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// M2b plan section 6 test 5: a critical alert stays with the owners it is about, another tenant's alert
// does not exist, and an acknowledgement is one owner's row and never a delete.
func TestSecurityAlertAcknowledge(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		const stranger = "f0000000-0000-4000-8000-000000000009"
		for _, tn := range []tenant.ID{r.a, r.b} {
			if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, tn) }); err != nil {
				t.Fatal(err)
			}
		}
		r.account(t, r.b, stranger, "active", "Other", nil)
		own := func(tn tenant.ID, acct string) {
			nmExec(t, r, tn, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by, assignment_state)
				SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'test', 'active' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3`,
				tn.String(), acct, rbac.TenantOwnerRole)
			nmExec(t, r, tn, `INSERT INTO public.authz_assignment_roots (tenant_id, assignment_id, ordinal, is_exclude, root_kind, connection_id, root_guid)
				SELECT $1::uuid, a.id, 0, false, 'tenant', $1::uuid, $1::uuid FROM public.authz_assignments a WHERE a.tenant_id = $1::uuid AND a.account_id = $2::uuid`,
				tn.String(), acct)
		}
		own(r.a, nmOwner)
		own(r.b, stranger)

		az, err := rbacAuthorizer(r.db, noFacts{})
		if err != nil {
			t.Fatal(err)
		}
		reg, err := operation.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}
		k, err := buildOperation(operation.HoldsMinter, r.db, directoryFacts(nil), az, reg, nil, nil, jobs.NewRegistry(), fixedKeys{})
		if err != nil {
			t.Fatal(err)
		}
		a, err := securityalerts.Acknowledge()
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Bind(a); err != nil {
			t.Fatal(err)
		}
		cp := audit.NewCheckpointer(k.Chainer, fixedKeys{}, noAnchor{})
		for _, tn := range []tenant.ID{r.a, r.b} {
			if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error { return cp.InitTenant(ctx, tx, tn) }); err != nil {
				t.Fatal(err)
			}
		}

		// nmOwner started the change and nmReader is the proposed assignee.
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error {
			return opalert.Writer{}.Alert(ctx, tx, r.a, operation.Alert{Key: "k1", Severity: operation.SeverityCritical, Reason: "tier0",
				Initiator: authority.Chain{Requester: authority.Principal{ID: nmOwner, Kind: authority.Human}}, Principal: nmReader})
		}); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT id::text FROM public.security_alerts WHERE dedupe_key = 'k1'`).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		n := 0
		ack := func(tn tenant.ID, who string, stepUp bool) error {
			n++
			_, err := k.Runner.RunStore(r.ctx, operation.Request{Tenant: tn,
				Actor:  authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(who), Kind: authority.Human}},
				Action: securityalerts.AcknowledgeActionID, Input: fmt.Appendf(nil, `{"alertId":%q,"stepUp":%t}`, id, stepUp),
				Operation: step.OperationID(fmt.Sprintf("ack-%d", n))})
			return err
		}
		acks := func(who string) int {
			return r.count(t, r.a, `SELECT count(*) FROM public.security_alert_acks WHERE principal_id = '`+who+`'`)
		}
		refused := func(err error, code string) {
			t.Helper()
			var pr *operation.PlanRefusal
			if !errors.As(err, &pr) || pr.Code != code {
				t.Errorf("got %v, want refusal %s", err, code)
			}
		}

		if err := ack(r.b, stranger, true); !errors.Is(err, securityalerts.ErrNotFound) {
			t.Errorf("another tenant's alert: %v", err)
		}
		refused(ack(r.a, nmReader, true), "alert_about_you")  // not an owner yet
		refused(ack(r.a, nmOwner, false), "step_up_required") // sole owner, no fresh factor
		own(r.a, nmReader)
		refused(ack(r.a, nmOwner, true), "alert_about_you")  // the initiator, with another owner
		refused(ack(r.a, nmReader, true), "alert_about_you") // the subject
		if acks(nmOwner)+acks(nmReader) != 0 {
			t.Fatal("a refused acknowledgement wrote a row")
		}
		const third = "f0000000-0000-4000-8000-000000000008"
		r.account(t, r.a, third, "active", "Third", nil)
		own(r.a, third)
		if err := ack(r.a, third, false); err != nil {
			t.Fatalf("uninvolved owner: %v", err)
		}
		if acks(third) != 1 || acks(nmOwner) != 0 {
			t.Errorf("ack rows: third %d, initiator %d", acks(third), acks(nmOwner))
		}
		if got := r.count(t, r.a, `SELECT count(*) FROM public.security_alerts`); got != 1 {
			t.Errorf("%d alerts after the acknowledgement", got)
		}
	})
}
