package server

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/dispatchjob"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

type notifySink struct{}

func (notifySink) Append(_ context.Context, _ store.Tx, ev audit.Event) error { return ev.Validate() }

type notifyRenderer struct{}

func (notifyRenderer) Render(context.Context, store.Tx, delivery.Delivery) (delivery.Content, error) {
	return delivery.Content{Subject: "Report", Text: "body"}, nil
}

// notifyRig runs the wired path (buildNotifyDispatch + Jobs.Schedule + a worker) over one
// Delivery per given purpose and returns each Delivery's final-ish state once settle says so.
func runNotifyDispatch(t *testing.T, allow bool, renderers map[string]delivery.Renderer, purposes []string,
	settle func(map[string]delivery.Delivery) bool, check func(*testing.T, map[string]delivery.Delivery, *mailtest.Server)) {
	t.Helper()
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		srv := mailtest.Start(t, mailtest.STARTTLS)
		ecfg := egress.Config{RootCAs: srv.CA()}
		if allow {
			ecfg.Allow = mailtest.Loopback()
		}
		eg, err := egress.New(ecfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		d := s.NewDatabase(t)
		d.Migrate(t)
		ten := tenanttest.Seed(t, d.ExecOwner, "t1")
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		dl, err := delivery.New(notifySink{})
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]string{}
		if err := db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO public.notify_settings (tenant_id, allowed_domains, smtp_host, smtp_port, smtp_security, smtp_from, plaintext_opt_in)
				VALUES ($1::uuid, $2, $3, $4, 'starttls', 'noreply@ok.example', false)`, ten.String(), []string{"ok.example"}, srv.Host(), srv.Port()); err != nil {
				return err
			}
			for _, p := range purposes {
				del, err := dl.Enqueue(ctx, tx, delivery.NewDelivery{DedupKey: "fire:" + p, Purpose: p, TemplateVersion: 1,
					Variables: map[string]string{}, Recipient: delivery.Recipient{Address: "alice@ok.example"},
					Source: delivery.SourceRef{Kind: "report_export", ID: "exp-1"}, MaxAttempts: 3},
					authority.Chain{Requester: authority.Principal{ID: "owner-1", Kind: authority.Human}})
				if err != nil {
					return err
				}
				ids[p] = del.ID
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		reg := jobs.NewRegistry()
		jb, err := buildNotifyDispatch(db, notifySink{}, reg, eg, renderers, nil, dispatchjob.Config{Every: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error { return jb.Schedule(ctx, tx, ten) }); err != nil {
			t.Fatal(err)
		}
		adm := func(q string, a ...any) ([]string, error) { return d.OwnerStrings(ctx, q, a...) }
		if v, err := jobstest.CountQueued(adm, dispatchjob.JobDispatch); err != nil || v != "1" {
			t.Fatalf("queued notify.dispatch = %q, %v; want the registered, seeded kind", v, err)
		}
		wctx, cancel := context.WithCancel(ctx)
		defer cancel()
		w, err := jobs.NewWorker(db, reg, jobs.WorkerConfig{Holder: "n1", PollMin: 10 * time.Millisecond, PollMax: 20 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- w.Run(wctx) }()
		read := func() map[string]delivery.Delivery {
			m := map[string]delivery.Delivery{}
			if err := db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error {
				for p, id := range ids {
					g, err := dl.Get(ctx, tx, id)
					if err != nil {
						return err
					}
					m[p] = g
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			return m
		}
		deadline := time.Now().Add(20 * time.Second)
		for !settle(read()) {
			if time.Now().After(deadline) {
				t.Fatalf("the wired notify.dispatch did not settle: %+v", read())
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
		<-done
		check(t, read(), srv)
	})
}

// AC 1, 2: an empty Renderers map registers, and a due Delivery fails closed with no_renderer.
func TestNotifyDispatchEmptyRenderersFailsClosed(t *testing.T) {
	runNotifyDispatch(t, true, notifyRenderers(nil, nil, nil), []string{"unknown.purpose"},
		func(m map[string]delivery.Delivery) bool { return m["unknown.purpose"].State == delivery.GivenUp },
		func(t *testing.T, got map[string]delivery.Delivery, srv *mailtest.Server) {
			if g := got["unknown.purpose"]; g.LastErrorCode != delivery.CodeNoRenderer || g.Attempts != 1 {
				t.Errorf("delivery = %+v, want given up once with %s", g, delivery.CodeNoRenderer)
			}
			if n := len(srv.Messages()); n != 0 {
				t.Errorf("relay got %d messages, want 0", n)
			}
		})
}

// AC 3, 4: a Delivery is sent over the egress client.
func TestNotifyDispatchSendsThroughEgress(t *testing.T) {
	r := map[string]delivery.Renderer{"test.report": notifyRenderer{}}
	runNotifyDispatch(t, true, r, []string{"test.report"},
		func(m map[string]delivery.Delivery) bool { return m["test.report"].State == delivery.Sent },
		func(t *testing.T, got map[string]delivery.Delivery, srv *mailtest.Server) {
			if g := got["test.report"]; g.Attempts != 1 || g.ProviderMessageID == "" {
				t.Errorf("delivery = %+v, want one attempt and a message id", g)
			}
			if n := len(srv.Messages()); n != 1 {
				t.Errorf("relay got %d messages, want 1", n)
			}
		})
}

// AC 3: with the relay outside the egress allow-list the same wiring cannot reach it.
func TestNotifyDispatchRefusedByEgressPolicy(t *testing.T) {
	r := map[string]delivery.Renderer{"test.report": notifyRenderer{}}
	runNotifyDispatch(t, false, r, []string{"test.report"},
		func(m map[string]delivery.Delivery) bool { return m["test.report"].Attempts >= 1 },
		func(t *testing.T, got map[string]delivery.Delivery, srv *mailtest.Server) {
			if g := got["test.report"]; g.State == delivery.Sent {
				t.Errorf("delivery = %+v, want it not sent past the egress policy", g)
			}
			if n := len(srv.Messages()); n != 0 {
				t.Errorf("relay behind a denying egress policy got %d messages, want 0", n)
			}
		})
}

func TestBuildNotifyDispatchNeedsEgress(t *testing.T) {
	if _, err := buildNotifyDispatch(nil, notifySink{}, jobs.NewRegistry(), nil, nil, nil, dispatchjob.Config{}); err == nil {
		t.Error("nil egress client accepted")
	}
}
