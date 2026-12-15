// Composition tests of the security alert mail (M2b S2): buildNotify + Jobs.Schedule over every tenant,
// as server.go calls them, over a real PostgreSQL and the loopback mail catcher.

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/dispatchjob"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/opalert"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

type recordingSink struct {
	mu  sync.Mutex
	evs []audit.Event
}

func (s *recordingSink) Append(_ context.Context, _ store.Tx, ev audit.Event) error {
	if err := ev.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evs = append(s.evs, ev)
	return nil
}

func (s *recordingSink) events() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Event(nil), s.evs...)
}

func (r *nmRig) makeOwners(t *testing.T, tn tenant.ID, accounts ...string) {
	t.Helper()
	if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, tn) }); err != nil {
		t.Fatal(err)
	}
	for _, a := range accounts {
		nmExec(t, r, tn, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by, assignment_state)
			SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'test', 'active' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3`,
			tn.String(), a, rbac.TenantOwnerRole)
	}
}

func (r *nmRig) count(t *testing.T, tn tenant.ID, q string) (n int) {
	t.Helper()
	if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, q).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// The writer's own rules, on the real table: a repeated key is not an error and hostile text is replaced.
func TestOperationAlertWriterKeepsOneCleanRow(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		a := operation.Alert{Key: "k", Severity: operation.SeverityCritical, Reason: "tier0_after_write",
			Objects: []step.Tier0Finding{{Object: "CN=\x00\xff", Bases: []string{"junk\x00"}}}}
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error {
			return errors.Join(opalert.Writer{}.Alert(ctx, tx, r.a, a), opalert.Writer{}.Alert(ctx, tx, r.a, a))
		}); err != nil {
			t.Fatal(err)
		}
		if n := r.count(t, r.a, `SELECT count(*) FROM public.security_alerts`); n != 1 {
			t.Fatalf("%d rows", n)
		}
		if n := r.count(t, r.a, `SELECT count(*) FROM public.security_alerts WHERE findings @> '[{"object":"invalid","bases":["unclassified"]}]'`); n != 1 {
			t.Fatalf("%d clean rows", n)
		}
	})
}

func TestOperationAlertReachesEveryOwner(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		r.makeOwners(t, r.a, nmOwner, nmReader)
		r.makeOwners(t, r.b, nmOwnerB)
		relB := mailtest.Start(t, mailtest.Plain)
		nmExec(t, r, r.b, `INSERT INTO public.notify_settings (tenant_id, allowed_domains, smtp_host, smtp_port, smtp_security, smtp_from, plaintext_opt_in)
			VALUES ($1::uuid, '{b.example}', $2, $3, 'none', 'noreply@b.example', true)`, r.b.String(), relB.Host(), relB.Port())
		const object = "33333333-3333-4333-8333-333333333333"
		r.account(t, r.a, "44444444-4444-4444-8444-444444444444", "active", "Canary Person", "canary@ok.example")
		for _, tn := range []tenant.ID{r.a, r.b} {
			if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error {
				return opalert.Writer{}.Alert(ctx, tx, tn, operation.Alert{Key: "k", Severity: operation.SeverityCritical, Reason: "tier0_after_write",
					Operation: "op1", DC: "dc1", Source: operation.Tier0SourceConnector, Principal: "p9",
					Initiator: authority.Chain{Requester: authority.Principal{ID: "44444444-4444-4444-8444-444444444444", Kind: authority.Human}},
					Objects:   []step.Tier0Finding{{Object: object, Bases: []string{"C2"}}, {Object: "CN=Canary Group,DC=x", Bases: []string{"Canary"}}}})
			}); err != nil {
				t.Fatal(err)
			}
		}
		sink := &recordingSink{}
		j, err := buildNotify(r.ctx, r.db, sink, r.reg, r.eg, nil, "", r.a, keys.NewStore(keystest.New("kek-1")).KeySource(), dispatchjob.Config{Every: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if err := provision.EachTenant(r.ctx, r.db, j.Schedule); err != nil {
			t.Fatal(err)
		}
		w, err := jobs.NewWorker(r.db, r.reg, jobs.WorkerConfig{Holder: "n1", PollMin: 10 * time.Millisecond, PollMax: 50 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		wctx, cancel := context.WithCancel(r.ctx)
		done := make(chan error, 1)
		go func() { done <- w.Run(wctx) }()
		t.Cleanup(func() { cancel(); <-done })
		// The fan-out's first run is immediate and dispatch's next one is a second later.
		nmWait(t, 90*time.Second, "every owner of both tenants", func() bool { return len(r.relA.Messages()) >= 2 && len(relB.Messages()) >= 1 })
		time.Sleep(2 * time.Second) // more runs: no repeat
		got := r.inbox(t)
		if len(got) != 2 || len(got["owner@ok.example"]) != 1 || len(got["reader@ok.example"]) != 1 || len(relB.Messages()) != 1 {
			t.Fatalf("recipients = %+v, %d for tenant B; want each owner once", got, len(relB.Messages()))
		}
		for _, m := range []nmMail{got["owner@ok.example"][0], got["reader@ok.example"][0], nmDecode(t, relB.Messages()[0])} {
			if !strings.Contains(m.text, object) || !strings.Contains(m.text, "tier0_after_write") || strings.Contains(m.text, "://") {
				t.Errorf("mail = %+v", m)
			}
			if strings.Contains(strings.ToLower(m.subject+m.text), "canary") {
				t.Errorf("a name or DN reached the mail: %s", m.text)
			}
		}
		for _, tn := range []tenant.ID{r.a, r.b} {
			if n := r.count(t, tn, `SELECT count(*) FROM public.security_alerts WHERE delivered_at IS NOT NULL`); n != 1 {
				t.Errorf("tenant %s: %d delivered alerts", tn, n)
			}
			if n := r.count(t, tn, `SELECT (SELECT count(*) FROM public.security_alerts a WHERE to_jsonb(a)::text ILIKE '%canary%')
				+ (SELECT count(*) FROM public.notify_deliveries d WHERE to_jsonb(d)::text ILIKE '%canary%')`); n != 0 {
				t.Errorf("tenant %s: a name or DN is stored", tn)
			}
		}
		for _, ev := range sink.events() {
			if strings.Contains(strings.ToLower(fmt.Sprintf("%+v", ev)), "canary") {
				t.Errorf("audit event carries a name: %+v", ev)
			}
		}
	})
}

// delivered_at is set only once Deliveries exist; an alert nobody can be handed stays pending and is
// audited once, after the threshold.
func TestSecurityAlertDeliveryStamps(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		sink := &recordingSink{}
		dl, err := delivery.New(sink)
		if err != nil {
			t.Fatal(err)
		}
		f := &opalert.FanOut{DB: r.db, Deliveries: dl, Owners: rbac.Owners{}, Audit: sink}
		insert := func(key, age string) {
			nmExec(t, r, r.a, `INSERT INTO public.security_alerts (tenant_id, dedupe_key, reason, severity, operation_id, item_no, step_no, attempt,
				initiator_ids, dc, source, findings, created_at)
				VALUES ($1::uuid, $2, 'gate_error', 'high', 'op1', 0, 0, 0, '{}', '', '', '[]', now() - $3::interval)`, r.a.String(), key, age)
		}
		insert("old", "16 minutes")
		insert("new", "1 minute")
		pendingEvents := func() (n int) {
			for _, ev := range sink.events() {
				if ev.Kind == opalert.KindPendingOverTime {
					n++
				}
			}
			return n
		}
		if err := f.Deliver(r.ctx, r.a); err != nil { // no owner yet
			t.Fatal(err)
		}
		if n := r.count(t, r.a, `SELECT count(*) FROM public.security_alerts WHERE delivered_at IS NULL`); n != 2 {
			t.Fatalf("%d pending alerts, want 2", n)
		}
		for i, want := range []int{1, 0} {
			if n, err := f.Watch(r.ctx, r.a); err != nil || n != want {
				t.Fatalf("watch %d = %d, %v; want %d", i, n, err, want)
			}
		}
		if n := pendingEvents(); n != 1 {
			t.Fatalf("%d pending events, want 1", n)
		}
		r.makeOwners(t, r.a, nmOwner, nmReader)
		start, errs := make(chan struct{}), make(chan error, 2)
		for range 2 { // two workers at once
			go func() {
				<-start
				errs <- f.Deliver(r.ctx, r.a)
			}()
		}
		close(start)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		if n := r.count(t, r.a, `SELECT count(*) FROM public.security_alerts WHERE delivered_at IS NOT NULL`); n != 2 {
			t.Fatalf("%d delivered alerts, want 2", n)
		}
		if n := r.count(t, r.a, `SELECT count(*) FROM public.notify_deliveries WHERE source_kind = 'security_alert'`); n != 4 {
			t.Fatalf("%d deliveries, want one per alert and owner", n)
		}
	})
}

// Queued is not delivered: at the threshold an alert whose mail has not all left is audited, whether the
// dispatcher never ran or could not reach a relay; one whose mail was sent is not.
func TestSecurityAlertWatchSeesUnsentMail(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		r.makeOwners(t, r.a, nmOwner)
		r.makeOwners(t, r.b, nmOwnerB) // no relay is set for tenant B
		sink := &recordingSink{}
		dl, err := delivery.New(sink)
		if err != nil {
			t.Fatal(err)
		}
		f := &opalert.FanOut{DB: r.db, Deliveries: dl, Owners: rbac.Owners{}, Audit: sink}
		disp := &delivery.Dispatcher{DB: r.db, Deliveries: dl, Sender: &mail.Sender{Dialer: r.eg}, Accounts: accountMail{},
			Renderers: map[string]delivery.Renderer{opalert.Purpose: opalert.Renderer{}}}
		for _, c := range []struct {
			name, key string
			tn        tenant.ID
			dispatch  bool
			audited   int
		}{
			{"queued, never dispatched", "queued", r.b, false, 1},
			{"no relay", "norelay", r.b, true, 1},
			{"sent", "sent", r.a, true, 0},
		} {
			nmExec(t, r, c.tn, `INSERT INTO public.security_alerts (tenant_id, dedupe_key, reason, severity, operation_id, item_no, step_no, attempt,
				initiator_ids, dc, source, findings, created_at)
				VALUES ($1::uuid, $2, 'gate_error', 'high', 'op1', 0, 0, 0, '{}', '', '', '[]', now() - interval '16 minutes')`, c.tn.String(), c.key)
			if err := f.Deliver(r.ctx, c.tn); err != nil {
				t.Fatal(err)
			}
			if c.dispatch {
				if _, err := disp.DispatchDue(r.ctx, c.tn, 10); err != nil {
					t.Fatal(err)
				}
			}
			for i, want := range []int{c.audited, 0} {
				if n, err := f.Watch(r.ctx, c.tn); err != nil || n != want {
					t.Fatalf("%s: watch %d = %d, %v; want %d", c.name, i, n, err, want)
				}
			}
		}
		if n := r.count(t, r.a, `SELECT count(*) FROM public.security_alerts WHERE settled_at IS NOT NULL AND pending_audited_at IS NULL`); n != 1 {
			t.Fatalf("%d settled alerts, want 1", n)
		}
	})
}

// A tenant made by the offline command has the mail cadences at once: without them its alerts are mailed
// to nobody and nothing audits that until the server restarts.
func TestTenantProvisionSchedulesAlertMail(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		res, err := provisionTenant(r.ctx, capability.NewSet(capability.TenantProvisioning), r.db, kek, "Acme", "k")
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{opalert.JobFanOut, opalert.JobWatch, dispatchjob.JobDispatch} {
			// No worker runs here, so every job of the new tenant is still queued.
			n, err := jobstest.CountForTenant(func(sql string, args ...any) ([]string, error) { return r.d.OwnerStrings(r.ctx, sql, args...) },
				kind, res.Tenant.String())
			if err != nil {
				t.Fatal(err)
			}
			if n != "1" {
				t.Errorf("%s: %s queued jobs for the new tenant, want 1", kind, n)
			}
		}
	})
}
