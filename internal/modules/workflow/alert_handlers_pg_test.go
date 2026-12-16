package workflow

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/alerts"
	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

type auditLog struct{ events []audit.Event }

func (l *auditLog) Append(_ context.Context, _ dbstore.Tx, e audit.Event) error {
	l.events = append(l.events, e)
	return nil
}

// wideFor gives a tenant-wide directory.read scope to the named account only.
type wideFor string

func (w wideFor) For(_ context.Context, _ dbstore.Tx, _ tenant.ID, c authority.Chain, perm authz.Permission) (authz.ReadScope, error) {
	return authz.ReadScope{}.Granting(perm, string(c.Requester.ID) == string(w)), nil
}

type alertRig struct {
	*rig
	log   *auditLog
	fresh bool
}

type noMail struct{}

func (noMail) EnqueueEach(context.Context, dbstore.Tx, delivery.NewDelivery, []string, authority.Chain) error {
	return nil
}

// newAlertRig is the read rig with the alert ports wired; alice may read the whole directory, and alice,
// bob and eve (no party) each have an alert on alice's Request.
func newAlertRig(t *testing.T, s *storetest.Server) *alertRig {
	t.Helper()
	r := &alertRig{rig: newRig(t, s), log: &auditLog{}}
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{DB: r.db, Authz: fakeAuthz{}, Audit: r.log, Scopes: wideFor(alice),
		AlertNotice: alerts.Notice{Mail: alerts.Mail{Deliveries: noMail{}}, Holders: rbac.Owners{}, AdminPermission: string(AdminPermission)},
		FreshStepUp: func(context.Context, tenant.ID, string) (bool, error) { return r.fresh, nil }}
	p := ports{tenant: r.a.String()}
	r.srv, err = apihost.Build(doc, []apihost.TagHandlers{api.Bind(h)}, pol, apitest.Catalogue(doc),
		apihost.Ports{Authn: p, Authz: p, Limits: p, StepUp: p})
	if err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{alice, bob, eve} {
		r.exec(r.a, `INSERT INTO public.workflow_failure_alerts
  (tenant_id, request_id, recipient_account_id, class, failed, succeeded, skipped, blocked, cancelled, total)
  VALUES ($1::uuid, $2::uuid, $3::uuid, 'item_failed', 3, 17, 0, 0, 0, 20)`, r.a.String(), r.mine, who)
	}
	return r
}

type alertBody struct {
	Class        string         `json:"class"`
	Acknowledged bool           `json:"acknowledged"`
	Counts       map[string]int `json:"counts"`
}

func (r *alertRig) alertOf(user string) *alertBody {
	r.t.Helper()
	var d struct {
		Alert *alertBody `json:"alert"`
	}
	r.decode(r.get(user, "/requests/"+r.mine), &d)
	return d.Alert
}

func (r *alertRig) attention(user, path string) int {
	r.t.Helper()
	var c struct {
		Attention int `json:"attention"`
	}
	r.decode(r.get(user, path), &c)
	return c.Attention
}

func (r *alertRig) ack(user, id string) (int, string) {
	w := send(r.srv, user, "POST", "/requests/"+id+"/alert/acknowledge", "")
	return w.Code, w.Body.String()
}

// Counts are disclosed only with tenant-wide directory.read; box, count and detail are the viewer's own.
func TestAlertReads(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newAlertRig(t, s)
		if a := r.alertOf(alice); a == nil || a.Class != "item_failed" || a.Counts["failed"] != 3 || a.Counts["total"] != 20 {
			t.Errorf("tenant-wide reader: %+v", a)
		}
		if a := r.alertOf(bob); a == nil || a.Class != "item_failed" || a.Counts != nil {
			t.Errorf("narrow reader gets the class only: %+v", a)
		}
		for _, user := range []string{carol, admin} {
			if a := r.alertOf(user); a != nil {
				t.Errorf("%s has no alert row: %+v", user, a)
			}
		}
		for user, want := range map[string][]string{alice: {r.mine}, bob: {r.mine}, carol: nil, eve: nil, admin: nil} {
			p := r.list(user, "box=attention")
			if got := idsOf(p); !slices.Equal(got, want) || p.Total != len(want) {
				t.Errorf("%s attention box: %v, want %v", user, got, want)
			}
			if n := r.attention(user, "/requests/counts"); n != len(want) {
				t.Errorf("%s attention count: %d, want %d", user, n, len(want))
			}
		}
		// The switch read counts for an admin even while workflows are off.
		r.exec(r.a, `INSERT INTO public.workflow_failure_alerts
  (tenant_id, request_id, recipient_account_id, class, failed, succeeded, skipped, blocked, cancelled, total)
  VALUES ($1::uuid, $2::uuid, $3::uuid, 'run_failed', 1, 0, 0, 0, 0, 1)`, r.a.String(), r.hidden, admin)
		r.setSwitch(r.a, false)
		if n := r.attention(admin, "/workflow/settings"); n != 1 {
			t.Errorf("admin count while off: %d", n)
		}
		for _, path := range []string{"/workflow/alert-settings", "/requests?box=attention"} {
			if w := r.get(admin, path); w.Code != 404 || !strings.Contains(w.Body.String(), "feature_disabled") {
				t.Errorf("%s while off: %d %s", path, w.Code, w.Body)
			}
		}
		if code, body := r.ack(alice, r.mine); code != 404 || !strings.Contains(body, "feature_disabled") {
			t.Errorf("acknowledge while off: %d %s", code, body)
		}
	})
}

func TestAlertAcknowledgeOwnOnly(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newAlertRig(t, s)
		missing := tenanttest.NewID(t).String()
		for _, user := range []string{eve, dave} { // eve has a row but is no party
			w := send(r.srv, user, "POST", "/requests/"+r.mine+"/alert/acknowledge", "")
			m := send(r.srv, user, "POST", "/requests/"+missing+"/alert/acknowledge", "")
			if w.Code != 404 || comparable(w, r.mine) != comparable(m, missing) {
				t.Errorf("%s: %s, a missing id answers %s", user, w.Body, m.Body)
			}
		}
		if code, body := r.ack(carol, r.mine); code != 404 {
			t.Errorf("party without an alert: %d %s", code, body)
		}
		if w := send(r.srv, alice, "POST", "/requests/"+r.mine+"/alert/acknowledge", "", "X-Test-Token", "1"); w.Code != 403 {
			t.Errorf("token principal: %d %s", w.Code, w.Body)
		}
		if len(r.log.events) != 0 {
			t.Fatalf("refusals audited: %+v", r.log.events)
		}
		for range 2 {
			if code, body := r.ack(bob, r.mine); code != 200 || !strings.Contains(body, `"acknowledged":true`) || strings.Contains(body, "counts") {
				t.Errorf("acknowledge: %d %s", code, body)
			}
		}
		if len(r.log.events) != 1 || r.log.events[0].Kind != alerts.KindAcknowledged || string(r.log.events[0].Actor.Requester.ID) != bob {
			t.Errorf("events: %+v", r.log.events)
		}
		if a := r.alertOf(alice); a == nil || a.Acknowledged {
			t.Errorf("another recipient's alert changed: %+v", a)
		}
		if n := r.attention(bob, "/requests/counts"); n != 0 {
			t.Errorf("acknowledged alert still counted: %d", n)
		}
	})
}

func TestAlertSettingsStepUpAndAudit(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newAlertRig(t, s)
		put := func(user, body string) (int, string) {
			w := send(r.srv, user, "PUT", "/workflow/alert-settings", body)
			return w.Code, w.Body.String()
		}
		const off, on = `{"alertsEnabled":false,"notifyAdmins":true,"emailEnabled":true}`, `{"alertsEnabled":true,"notifyAdmins":true,"emailEnabled":true}`
		if code, body := put(alice, off); code != 403 {
			t.Errorf("not an admin: %d %s", code, body)
		}
		if w := r.get(alice, "/workflow/alert-settings"); w.Code != 403 {
			t.Errorf("not an admin reads: %d %s", w.Code, w.Body)
		}
		for _, body := range []string{off, `{"alertsEnabled":true,"notifyAdmins":false,"emailEnabled":true}`,
			`{"alertsEnabled":true,"notifyAdmins":true,"emailEnabled":false}`} {
			if code, got := put(admin, body); code != 403 || !strings.Contains(got, "step_up_required") {
				t.Errorf("stale reduction %s: %d %s", body, code, got)
			}
		}
		if code, got := put(admin, on); code != 200 || strings.Contains(got, "lastChange") {
			t.Errorf("unchanged: %d %s", code, got)
		}
		if len(r.log.events) != 0 {
			t.Fatalf("events without a change: %+v", r.log.events)
		}
		r.fresh = true
		if code, got := put(admin, off); code != 200 || !strings.Contains(got, `"alertsEnabled":false`) || !strings.Contains(got, admin) {
			t.Errorf("fresh reduction: %d %s", code, got)
		}
		r.fresh = false
		if code, got := put(admin, on); code != 200 {
			t.Errorf("widening needs no step-up: %d %s", code, got)
		}
		if len(r.log.events) != 2 || r.log.events[0].Kind != alerts.KindSettingsChanged {
			t.Errorf("events: %+v", r.log.events)
		}
		if code, got := put(admin, `{"alertsEnabled":true,"notifyAdmins":true,"emailEnabled":true,"other":true}`); code != 400 {
			t.Errorf("unknown member: %d %s", code, got)
		}
	})
}
