package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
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

const alertStranger = "f0000000-0000-4000-8000-000000000009"

// alertRig is two tenants with the built-in roles, nmOwner the only owner of A and alertStranger of B,
// and a runner with the acknowledge Action over the real authorizer. own makes an account an owner.
func alertRig(t *testing.T, s *storetest.Server) (*nmRig, *operationKernel, func(tenant.ID, string)) {
	t.Helper()
	r := nmSetup(t, s)
	for _, tn := range []tenant.ID{r.a, r.b} {
		if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, tn) }); err != nil {
			t.Fatal(err)
		}
	}
	r.account(t, r.b, alertStranger, "active", "Other", nil)
	own := func(tn tenant.ID, acct string) {
		nmExec(t, r, tn, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by, assignment_state)
				SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'test', 'active' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3`,
			tn.String(), acct, rbac.TenantOwnerRole)
		nmExec(t, r, tn, `INSERT INTO public.authz_assignment_roots (tenant_id, assignment_id, ordinal, is_exclude, root_kind, connection_id, root_guid)
				SELECT $1::uuid, a.id, 0, false, 'tenant', $1::uuid, $1::uuid FROM public.authz_assignments a WHERE a.tenant_id = $1::uuid AND a.account_id = $2::uuid`,
			tn.String(), acct)
	}
	own(r.a, nmOwner)
	own(r.b, alertStranger)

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

	return r, k, own
}

// M2b plan section 6 test 5: a critical alert stays with the owners it is about, another tenant's alert
// does not exist, and an acknowledgement is one owner's row and never a delete.
func TestSecurityAlertAcknowledge(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r, k, own := alertRig(t, s)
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

		if err := ack(r.b, alertStranger, true); !errors.Is(err, securityalerts.ErrNotFound) {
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

// alertPorts stands for the chain's ports: one principal, every route permission (the handler's own
// owner and session checks are what is under test).
type alertPorts struct{ p apihost.Principal }

func (x alertPorts) Authenticate(*http.Request) (apihost.Principal, error) { return x.p, nil }
func (alertPorts) CheckCSRF(*http.Request, apihost.Principal) error        { return nil }
func (alertPorts) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return true, nil
}
func (alertPorts) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (alertPorts) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (alertPorts) Fresh(context.Context, apihost.Principal) (bool, error) { return true, nil }
func (alertPorts) FreshSession(context.Context, tenant.ID, string) (bool, error) {
	return true, nil
}

// The list and acknowledge routes against a real database (M2b S3 review finding 2).
func TestSecurityAlertRoutes(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r, k, own := alertRig(t, s)
		const second = "f0000000-0000-4000-8000-000000000007"
		r.account(t, r.a, second, "active", "Second", nil)
		own(r.a, second)

		doc, err := apihost.LoadDocument()
		if err != nil {
			t.Fatal(err)
		}
		pol, err := apihost.LoadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		call := func(who string, kind apihost.PrincipalKind, method, path string) (int, securityAlertPage) {
			px := alertPorts{apihost.Principal{ID: who, Tenant: r.a.String(), Kind: kind, SessionID: "s"}}
			h := securityalerts.Handlers{DB: r.db, Runner: k.Runner, StepUp: px}
			srv, err := apihost.Build(doc, []apihost.TagHandlers{h.Bind()}, pol, apitest.Catalogue(doc),
				apihost.Ports{Authn: px, Authz: px, Limits: px, StepUp: px})
			if err != nil {
				t.Fatal(err)
			}
			q := httptest.NewRequest(method, "/api/v1/security/alerts"+path, nil)
			q.RemoteAddr = "203.0.113.7:4444"
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, q)
			var out securityAlertPage
			if w.Code == http.StatusOK {
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
			}
			return w.Code, out
		}
		list := func(who string) securityAlertPage {
			t.Helper()
			code, out := call(who, apihost.KindSession, "GET", "")
			if code != http.StatusOK {
				t.Fatalf("list as %s: %d", who, code)
			}
			return out
		}
		ack := func(who, id string) int {
			code, _ := call(who, apihost.KindSession, "PUT", "/"+id+"/acknowledgement")
			return code
		}

		// 101 operation alerts, the oldest last in the list; nmOwner acknowledges the 100 newer.
		nmExec(t, r, r.a, `INSERT INTO public.security_alerts
  (tenant_id, dedupe_key, reason, severity, operation_id, item_no, step_no, attempt, initiator_ids, dc, source, findings, created_at)
SELECT $1::uuid, 'op-' || n, 'platform_action', 'high', 'o', 0, 0, 0, '{}', '', '', '[]', now() - make_interval(mins => n)
FROM generate_series(1, 101) n`, r.a.String())
		nmExec(t, r, r.a, `INSERT INTO public.security_alert_acks (tenant_id, alert_id, principal_id, step_up)
SELECT tenant_id, id, $2, false FROM public.security_alerts WHERE tenant_id = $1::uuid AND dedupe_key <> 'op-101'`, r.a.String(), nmOwner)
		if got := list(nmOwner); len(got.Items) != 1 || got.HasMore {
			t.Errorf("101 rows, 100 acknowledged: %d items, more %v", len(got.Items), got.HasMore)
		}
		if got := list(second); len(got.Items) != 100 || !got.HasMore {
			t.Errorf("another owner still sees what the first acknowledged: %d, more %v", len(got.Items), got.HasMore)
		}

		// Over 100 given-up sign-in failures and a newer used break-glass account.
		nmExec(t, r, r.a, `INSERT INTO public.authn_authority_notices (tenant_id, event, failure_count, created_at, given_up_at)
SELECT $1::uuid, 'break_glass_failures', 10, now() - make_interval(hours => n + 1), now() FROM generate_series(1, 101) n`, r.a.String())
		nmExec(t, r, r.a, `INSERT INTO public.authn_authority_notices (tenant_id, event, subject_id, created_at, given_up_at)
VALUES ($1::uuid, 'break_glass_used', $2::uuid, now(), now())`, r.a.String(), nmReader)
		got := list(nmOwner)
		if len(got.Items) != 100 || !got.HasMore || got.Items[0].Reason != "break_glass_used" {
			t.Fatalf("sign-in alerts: %d items, more %v, first %q", len(got.Items), got.HasMore, got.Items[0].Reason)
		}
		used := got.Items[0].ID
		if code := ack(nmOwner, used); code != http.StatusNoContent {
			t.Fatalf("acknowledging a sign-in alert: %d", code)
		}
		if first := list(nmOwner).Items[0]; first.ID == used {
			t.Error("the acknowledged sign-in alert is still listed")
		}
		if first := list(second).Items[0]; first.ID != used {
			t.Error("one owner's acknowledgement hid the alert from another")
		}

		if code, _ := call(nmReader, apihost.KindSession, "GET", ""); code != http.StatusForbidden {
			t.Errorf("non-owner list: %d", code)
		}
		if code, _ := call(nmOwner, apihost.KindToken, "GET", ""); code != http.StatusForbidden {
			t.Errorf("token list: %d", code)
		}
		if code, _ := call(nmOwner, apihost.KindToken, "PUT", "/"+used+"/acknowledgement"); code != http.StatusForbidden {
			t.Errorf("token acknowledge: %d", code)
		}
	})
}

type securityAlertPage struct {
	Items []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	} `json:"items"`
	HasMore bool `json:"hasMore"`
}
