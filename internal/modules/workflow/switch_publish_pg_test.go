package workflow

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// syncLog records audit events and fails the success event of kind failOn.
type syncLog struct {
	mu     sync.Mutex
	events []audit.Event
	failOn audit.Kind
}

func (l *syncLog) Append(_ context.Context, _ dbstore.Tx, e audit.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Kind == l.failOn && e.Outcome == audit.Success {
		return errors.New("audit down")
	}
	l.events = append(l.events, e)
	return nil
}

func (l *syncLog) has(kind audit.Kind, o audit.Outcome, reason string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.events, func(e audit.Event) bool {
		return e.Kind == kind && e.Outcome == o && e.Reason == reason
	})
}

// hybridPorts is a session that holds a current authority factor.
type hybridPorts struct{ ports }

func (p hybridPorts) Authenticate(r *http.Request) (apihost.Principal, error) {
	out, err := p.ports.Authenticate(r)
	out.AuthorityFactor = true
	return out, err
}

// defineAuthz grants workflow.define to admin only through the session's authority factor.
type defineAuthz struct{ fakeAuthz }

func (defineAuthz) Authorize(ctx context.Context, c authority.Chain, perm authz.Permission, _ authority.TargetRef, _ authority.Facts) error {
	if perm == rbac.WorkflowDefine && string(c.Requester.ID) == admin && authority.AuthorityFactorFrom(ctx) {
		return nil
	}
	return rbac.ErrDenied
}

type everyoneActive struct{}

func (everyoneActive) Active(context.Context, dbstore.Tx, tenant.ID, string) (bool, error) {
	return true, nil
}

type writeRig struct {
	*rig
	log   *syncLog
	fresh bool
	h     *Handlers
}

// newWriteRig is the read rig with a real runner, admin seeded as tenant-owner and the writes wired.
func newWriteRig(t *testing.T, s *storetest.Server) *writeRig {
	t.Helper()
	r := &writeRig{rig: newRig(t, s), log: &syncLog{}, fresh: true}
	r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
		if err := rbac.SeedBuiltIns(ctx, tx, r.a); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by)
  SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'seed' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3 RETURNING id::text`,
			r.a.String(), admin, rbac.TenantOwnerRole).Scan(&id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO public.authz_assignment_roots (tenant_id, assignment_id, ordinal, is_exclude, root_kind, connection_id, root_guid)
  VALUES ($1::uuid, $2::uuid, 0, false, 'tenant', $1::uuid, $1::uuid)`, r.a.String(), id)
		return err
	})
	publish, err := publishAction(everyoneActive{})
	if err != nil {
		t.Fatal(err)
	}
	drafts, err := draftActions()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := operation.NewRegistry(append(drafts, publish)...)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := operation.NewRunner(operation.Config{SecretAttr: func(string) bool { return false }, DB: r.db,
		Audit: r.log, Authz: defineAuthz{}, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{DB: r.db, Authz: fakeAuthz{}, Audit: r.log, Runner: runner,
		FreshStepUp: func(context.Context, tenant.ID, string) (bool, error) { return r.fresh, nil }}
	r.h = h
	p := hybridPorts{ports{tenant: r.a.String()}}
	r.srv, err = apihost.Build(doc, []apihost.TagHandlers{api.Bind(h)}, pol, apitest.Catalogue(doc),
		apihost.Ports{Authn: p, Authz: p, Limits: p, StepUp: p})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *writeRig) text(q string, args ...any) string {
	r.t.Helper()
	var out string
	r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error { return tx.QueryRow(ctx, q, args...).Scan(&out) })
	return out
}

func (r *writeRig) requestState(id string) string {
	return r.text(`SELECT state || ':' || coalesce(end_reason, '') FROM public.workflow_requests WHERE id = $1::uuid`, id)
}

func (r *writeRig) operationState(id string) string {
	return r.text(`SELECT o.state FROM public.operations o JOIN public.workflow_requests q
  ON q.tenant_id = o.tenant_id AND q.operation_id = o.id WHERE q.id = $1::uuid`, id)
}

func (r *writeRig) switchOn() string {
	return r.text(`SELECT workflow_enabled::text FROM public.workflow_settings WHERE tenant_id = $1::uuid`, r.a.String())
}

// bind gives the Request's Operation the request_ref the kernel matches on expiry.
func (r *writeRig) bind(ids ...string) {
	for _, id := range ids {
		r.exec(r.a, `UPDATE public.operations o SET request_ref = q.id::text FROM public.workflow_requests q
  WHERE q.tenant_id = o.tenant_id AND q.operation_id = o.id AND q.id = $1::uuid`, id)
	}
}

func (r *writeRig) switchOff() *httptest.ResponseRecorder {
	return send(r.srv, admin, "PUT", "/workflow/settings", `{"enabled":false}`)
}

// draft creates a publishable draft through the API and returns its id and If-Match value.
func (r *writeRig) draft(order int, key string) (id, revision string) {
	r.t.Helper()
	owners := []definitions.Assignee{{Kind: definitions.AssigneeRole, ID: rbac.TenantOwnerRole}}
	body, err := jsonv2.Marshal(map[string]any{"definition": definitions.Definition{Name: "owners approve", Order: order,
		Stages:             []definitions.Stage{{Kind: definitions.StageApproval, Assignees: owners, Fallback: owners, Quorum: definitions.QuorumAny}},
		ExpireAfterSeconds: int64(definitions.DefaultExpiry / time.Second)}})
	if err != nil {
		r.t.Fatal(err)
	}
	w := send(r.srv, admin, "POST", "/workflow/definitions", string(body), "Idempotency-Key", key)
	if w.Code/100 != 2 {
		r.t.Fatalf("create draft: %d %s", w.Code, w.Body)
	}
	r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
		var n int
		err := tx.QueryRow(ctx, `SELECT definition_id::text, revision FROM public.workflow_definitions
  WHERE tenant_id = $1::uuid AND version = 0 AND match_order = $2`, r.a.String(), order).Scan(&id, &n)
		revision = strconv.Quote(strconv.Itoa(n))
		return err
	})
	return id, revision
}

func (r *writeRig) publish(id, revision string) *httptest.ResponseRecorder {
	return send(r.srv, admin, "POST", "/workflow/definitions/"+id+"/publish", "", "If-Match", revision)
}

func (r *writeRig) states(id string) string {
	return r.text(`SELECT coalesce(string_agg(state, ',' ORDER BY version), '') FROM public.workflow_definitions
  WHERE definition_id = $1::uuid`, id)
}

func TestPublishDraft(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newWriteRig(t, s)
		id, revision := r.draft(10, "publish-key-1")

		r.fresh = false
		if w := r.publish(id, revision); w.Code != 403 {
			t.Fatalf("stale step-up: %d %s", w.Code, w.Body)
		}
		if !r.log.has(AuditPublished, audit.Denied, "step_up_required") || r.states(id) != "draft" {
			t.Errorf("stale step-up: not audited or written: %s", r.states(id))
		}

		r.fresh, r.log.failOn = true, AuditPublished
		if w := r.publish(id, revision); w.Code != 500 || r.states(id) != "draft" {
			t.Fatalf("failed audit must roll back: %d %s", w.Code, r.states(id))
		}

		r.log.failOn = ""
		if w := r.publish(id, revision); w.Code != 200 || r.states(id) != "published" {
			t.Fatalf("publish: %d %s %s", w.Code, w.Body, r.states(id))
		}
	})
}

func TestSwitchOffDrains(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newWriteRig(t, s)
		queued := r.request(r.a, "test.queued", "normal", alice, bob)
		r.bind(r.mine, r.hidden, queued)
		r.exec(r.a, `UPDATE public.operations o SET state = 'queued' FROM public.workflow_requests q
  WHERE q.tenant_id = o.tenant_id AND q.operation_id = o.id AND q.id = $1::uuid`, queued)

		r.fresh = false
		if w := r.switchOff(); w.Code != 403 || r.switchOn() != "true" {
			t.Fatalf("stale step-up: %d %s", w.Code, w.Body)
		}
		if !r.log.has("workflow.settings.changed", audit.Denied, "step_up_required") {
			t.Error("stale step-up is not audited")
		}

		r.fresh = true
		if w := r.switchOff(); w.Code != 200 {
			t.Fatalf("switch off: %d %s", w.Code, w.Body)
		}
		for _, id := range []string{r.mine, r.hidden} {
			if got, op := r.requestState(id), r.operationState(id); got != "rejected:feature_disabled" || op != "rejected" {
				t.Errorf("drained: request %s, operation %s", got, op)
			}
		}
		if got := r.requestState(queued); got != "in_approval:" {
			t.Errorf("queued request: %s", got)
		}
		var drained []string
		for _, e := range r.log.events {
			if e.Kind == kindDrained {
				drained = append(drained, e.Target.GUID)
			}
		}
		slices.Sort(drained)
		if want := slices.Sorted(slices.Values([]string{r.mine, r.hidden})); !slices.Equal(drained, want) {
			t.Errorf("drain events: %v, want %v", drained, want)
		}
	})
}

// A drain that fails part way leaves the switch, every Request and every Operation as they were.
func TestSwitchOffRollsBack(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newWriteRig(t, s)
		r.bind(r.mine, r.hidden)
		r.log.failOn = "workflow.settings.changed"
		if w := r.switchOff(); w.Code != 500 {
			t.Fatalf("switch off: %d %s", w.Code, w.Body)
		}
		if r.switchOn() != "true" {
			t.Error("switch changed")
		}
		for _, id := range []string{r.mine, r.hidden} {
			if got, op := r.requestState(id), r.operationState(id); got != "in_approval:" || op != "awaiting_approval" {
				t.Errorf("request %s, operation %s", got, op)
			}
		}
	})
}

// The writing transaction locks the switch: a publish or a draft write that passed Plan while a
// switch-off was uncommitted waits for it and is refused; a switch-off waits for a writer.
func TestSwitchRaces(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newWriteRig(t, s)
		id, revision := r.draft(10, "race-key-1")

		// during holds a transaction open after first ran, starts call, checks that it waits, commits.
		during := func(first string, call func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
			t.Helper()
			done := make(chan *httptest.ResponseRecorder, 1)
			r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
				if _, err := tx.Exec(ctx, first, r.a.String()); err != nil {
					return err
				}
				go func() { done <- call() }()
				select {
				case w := <-done:
					t.Errorf("did not wait: %d %s", w.Code, w.Body)
					done <- w
				case <-time.After(500 * time.Millisecond):
				}
				return nil
			})
			return <-done
		}

		const writer = `SELECT 1 FROM public.workflow_settings WHERE tenant_id = $1::uuid FOR SHARE`
		const off = `UPDATE public.workflow_settings SET workflow_enabled = false WHERE tenant_id = $1::uuid`
		if w := during(off, func() *httptest.ResponseRecorder { return r.publish(id, revision) }); w.Code != 404 || r.states(id) != "draft" {
			t.Errorf("publish against a switch-off: %d %s %s", w.Code, w.Body, r.states(id))
		}
		r.setSwitch(r.a, true)
		if w := during(off, func() *httptest.ResponseRecorder {
			return send(r.srv, admin, "DELETE", "/workflow/definitions/"+id+"/draft", "", "If-Match", revision)
		}); w.Code != 404 || r.states(id) != "draft" {
			t.Errorf("delete against a switch-off: %d %s %s", w.Code, w.Body, r.states(id))
		}
		r.setSwitch(r.a, true)
		r.bind(r.mine, r.hidden)
		if w := during(writer, r.switchOff); w.Code != 200 || r.switchOn() != "false" {
			t.Errorf("switch-off after a writer: %d %s", w.Code, w.Body)
		}
	})
}
