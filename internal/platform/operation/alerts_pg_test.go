package operation

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// rowWriter puts an alert's row into the real table with its identifying columns only. These tests cannot
// import opalert (ADR-0005 rule 13); what its Writer does with the content is tested in compose/server.
type rowWriter struct{}

func (rowWriter) Alert(ctx context.Context, tx store.Tx, t tenant.ID, a Alert) error {
	_, err := tx.Exec(ctx, `INSERT INTO public.security_alerts
  (tenant_id, dedupe_key, reason, severity, operation_id, item_no, step_no, attempt, initiator_ids, dc, source, findings)
VALUES ($1::uuid, $2, $3, $4, $5, 0, 0, 0, '{}', '', '', '[]') ON CONFLICT (tenant_id, dedupe_key) DO NOTHING`,
		t.String(), a.Key, a.Reason, a.Severity, a.Operation)
	return err
}

// brokenRows fails every insert in the database, so the transaction is really aborted.
type brokenRows struct{}

func (brokenRows) Alert(ctx context.Context, tx store.Tx, _ tenant.ID, _ Alert) error {
	_, err := tx.Exec(ctx, `INSERT INTO public.security_alerts DEFAULT VALUES`)
	return err
}

func (p *prig) alertRows(where string) int {
	p.t.Helper()
	return p.count(`SELECT count(*)::text FROM public.security_alerts ` + where)
}

// tier0Path drives one of the three paths that raise tier0_after_write and returns the operation. The
// superseded path is entered directly: a settled operation and an attempt that owns nothing. Every path
// reports finding: inline and deferred through the Action's Verify.
func (p *prig) tier0Path(path string, al Alerter, finding step.Tier0Finding) string {
	p.t.Helper()
	ctx := context.Background()
	if finding.Object != "" {
		p.dir.found = []step.Tier0Finding{finding}
	}
	if path == "inline" {
		p.r.cfg.Alerts = al
		p.dir.mode["a"] = "tier0"
	}
	if path == "deferred" {
		p.dir.mode["a"] = "defer"
	}
	sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
	if err != nil {
		p.t.Fatal(err)
	}
	p.runChunks(sub.Operation)
	p.r.cfg.Alerts = al
	switch path {
	case "deferred":
		p.dir.mode["verified"], p.dir.mode["a"] = "yes", "tier0"
		if err := p.r.Verify(ctx, p.tn, p.r.txFor(p.tn), string(sub.Operation)); err != nil {
			p.t.Fatal(err)
		}
	case "superseded":
		c := &claimed{op: opRecord{ID: string(sub.Operation), Tenant: p.tn}, key: step.Key{Operation: sub.Operation}, attempt: 7}
		rep := &tier0Report{findings: []step.Tier0Finding{finding}, source: Tier0SourceConnector, dc: "dc1"}
		if err := p.r.tier0Superseded(ctx, p.tn, p.r.txFor(p.tn), c, rep); err != nil {
			p.t.Fatal(err)
		}
	}
	return string(sub.Operation)
}

var tier0Paths = []string{"inline", "deferred", "superseded"}

func TestTier0AlertCommitsWithOutcome(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		for _, path := range tier0Paths {
			p := newPRig(t, s, rigOpt{})
			p.tier0Path(path, rowWriter{}, step.Tier0Finding{Object: "22222222-2222-4222-8222-222222222222", Bases: []string{"C2"}})
			if n := p.alertRows(`WHERE reason = 'tier0_after_write' AND severity = 'critical'`); n != 1 {
				t.Fatalf("%s: %d alert rows", path, n)
			}
		}
		// A rolled-back deciding transaction leaves no row.
		p := newPRig(t, s, rigOpt{})
		op := p.tier0Path("none", rowWriter{}, step.Tier0Finding{})
		rollback := func(ctx context.Context, fn func(context.Context, store.Tx) error) error {
			return p.db.WithTenant(ctx, p.tn, func(ctx context.Context, tx store.Tx) error {
				if err := fn(ctx, tx); err != nil {
					return err
				}
				return errors.New("rollback")
			})
		}
		c := &claimed{op: opRecord{ID: op, Tenant: p.tn}, key: step.Key{Operation: step.OperationID(op)}, attempt: 7}
		if err := p.r.tier0Superseded(context.Background(), p.tn, rollback, c, nil); err == nil {
			t.Fatal("expected the rollback")
		}
		if n := p.alertRows(""); n != 0 {
			t.Fatalf("%d rows after rollback", n)
		}
	})
}

func TestAlertConflictDoesNotBlockCancel(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.r.cfg.Alerts = rowWriter{}
		p.dir.mode["a"] = "tier0"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
		key := fmt.Sprintf("op-%s-i0-s0-tier0", sub.Operation)
		earlier := Alert{Key: key, Severity: SeverityHigh, Reason: "earlier"}
		if err := p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) error {
			return rowWriter{}.Alert(ctx, tx, p.tn, earlier)
		}); err != nil {
			t.Fatal(err)
		}
		if n := p.alertRows(""); n != 1 {
			t.Fatalf("%d rows", n)
		}
		p.runChunks(sub.Operation)
		if st := p.opState(sub.Operation); st != "cancelled" || p.alertRows("") != 1 {
			t.Fatalf("operation = %s", st)
		}
	})
}

func TestAlertHostileFindingDoesNotBlockCancel(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.tier0Path("superseded", rowWriter{}, step.Tier0Finding{Object: "CN=\x00\xff", Bases: []string{"junk\x00"}})
		if n := p.alertRows(`WHERE reason = 'tier0_after_write'`); n != 1 {
			t.Fatalf("%d rows", n)
		}
	})
}

func TestTier0RecordSurvivesAlertInsertFailure(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		for _, path := range tier0Paths {
			p := newPRig(t, s, rigOpt{})
			op := p.tier0Path(path, brokenRows{}, step.Tier0Finding{Object: "22222222-2222-4222-8222-222222222222"})
			if n := p.count(`SELECT count(*)::text FROM public.audit_event WHERE kind = 'operation.cancelled' AND event_id LIKE '%-tier0'`); n != 1 {
				t.Fatalf("%s: %d tier0 audit events", path, n)
			}
			if st := p.opState(step.OperationID(op)); path != "superseded" && st != "cancelled" {
				t.Fatalf("%s: operation = %s", path, st)
			}
		}
	})
}

func TestPlanStuckAlertSurvivesCrashAfterCommit(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.r.cfg.Alerts = rowWriter{}
		p.staleRow()
		p.sweep()
		jobstest.DiscardKind(t, p.d.ExecOwner, JobPlanExpire)
		p.sweep() // nothing runs after the commit that could raise it
		if n := p.alertRows(`WHERE reason = 'plan_expiry_stuck'`); n != 1 {
			t.Fatalf("%d rows", n)
		}
	})
}

// platformThing is the Store rig's strict set, made a platform Action.
type platformThing struct{ Action }

func (a platformThing) Describe() Descriptor {
	d := a.Action.Describe()
	d.PlatformAudit = true
	return d
}

func (s *srig) platform() Request {
	s.t.Helper()
	reg, err := NewRegistry(platformThing{s.kv.setAction(s.t, "thing.item.setstrict", Reversible, true)})
	if err != nil {
		s.t.Fatal(err)
	}
	ch := s.r.cfg.Audit.(*audit.Chainer)
	s.r.cfg.Registry, s.r.cfg.Alerts, s.r.cfg.PlatformAudit = reg, rowWriter{}, ch
	// Appending needs the chain's head only; no checkpoint is signed here, so no installation key source.
	if err := s.db.WithTenant(context.Background(), s.tn, audit.NewPlatformCheckpointer(ch, nil).InitHead); err != nil {
		s.t.Fatal(err)
	}
	return Request{Tenant: s.tn, Actor: human("alice"), Action: "thing.item.setstrict", Operation: newOpID(), FreshStepUp: true,
		Input: Input(`{"Name":"k","Value":"v","External":false}`)}
}

func TestPlatformActionAlertCommitsWithAction(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		s := newSRig(t, srv)
		rq := s.platform()
		if _, err := s.r.SubmitStore(context.Background(), rq); err != nil {
			t.Fatal(err)
		}
		if n := s.count(`SELECT count(*) FROM public.security_alerts WHERE dedupe_key = $1`, "platform:"+string(rq.Operation)); n != 1 {
			t.Fatalf("%d rows", n)
		}
	})
}

func TestPlatformActionAlert_ApprovedHeld(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		s := newSRig(t, srv)
		rq := s.platform()
		s.gate.set(holdGate{route: Route{Kind: RouteHold}})
		h, err := s.r.SubmitStore(context.Background(), rq)
		if err != nil || !h.Held {
			t.Fatalf("held: %+v %v", h, err)
		}
		if n := s.count(`SELECT count(*) FROM public.security_alerts`); n != 0 {
			t.Fatalf("%d rows before the approval", n)
		}
		s.gate.set(PermissionOnly{})
		if _, err := s.r.ApproveStore(context.Background(), s.tn, string(h.Operation), h.PlanHash, approver("dave")); err != nil {
			t.Fatal(err)
		}
		if n := s.count(`SELECT count(*) FROM public.security_alerts WHERE reason = 'platform_action'`); n != 1 {
			t.Fatalf("%d rows", n)
		}
	})
}

func TestAlertRowImmutable(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.r.cfg.Alerts = rowWriter{}
		p.r.alert(context.Background(), p.tn, Alert{Key: "k", Severity: SeverityHigh, Reason: "gate_error"})
		if n := p.alertRows(""); n != 1 {
			t.Fatalf("%d rows", n)
		}
		run := func(sql string) error {
			return p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, sql)
				return err
			})
		}
		for _, sql := range []string{
			`UPDATE public.security_alerts SET severity = 'critical'`,
			`DELETE FROM public.security_alerts`,
			`TRUNCATE public.security_alerts`,
		} {
			if run(sql) == nil {
				t.Errorf("%s succeeded", sql)
			}
		}
		if err := run(`UPDATE public.security_alerts SET delivered_at = now()`); err != nil {
			t.Fatal(err)
		}
		if run(`UPDATE public.security_alerts SET delivered_at = now() + interval '1 hour'`) == nil {
			t.Error("delivered_at moved twice")
		}
	})
}

func TestSecurityAlertsRLSAppRole(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.r.cfg.Alerts = rowWriter{}
		p.r.alert(context.Background(), p.tn, Alert{Key: "k", Severity: SeverityHigh, Reason: "gate_error"})
		if n := p.alertRows(""); n != 1 {
			t.Fatalf("%d rows", n)
		}
		var seen int
		if err := p.db.WithTenant(context.Background(), tenant.New(), func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.security_alerts`).Scan(&seen)
		}); err != nil {
			t.Fatal(err)
		}
		if seen != 0 {
			t.Fatalf("another tenant sees %d rows", seen)
		}
	})
}

func TestSecurityAlertAcksAreInsertOnlyAndTenantScoped(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		run := func(tn tenant.ID, sql string, args ...any) error {
			return p.db.WithTenant(context.Background(), tn, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, sql, args...)
				return err
			})
		}
		const insert = `INSERT INTO public.security_alert_acks (tenant_id, alert_id, principal_id, step_up)
VALUES ($1::uuid, gen_random_uuid(), 'owner', true)`
		if err := run(p.tn, insert, p.tn.String()); err != nil {
			t.Fatal(err)
		}
		for _, sql := range []string{
			`UPDATE public.security_alert_acks SET principal_id = 'other'`,
			`DELETE FROM public.security_alert_acks`,
			`TRUNCATE public.security_alert_acks`,
		} {
			if run(p.tn, sql) == nil {
				t.Errorf("%s succeeded", sql)
			}
		}
		other := tenant.New()
		if run(other, insert, p.tn.String()) == nil {
			t.Error("inserted an ack into another tenant")
		}
		var seen int
		if err := p.db.WithTenant(context.Background(), other, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.security_alert_acks`).Scan(&seen)
		}); err != nil {
			t.Fatal(err)
		}
		if seen != 0 {
			t.Fatalf("another tenant sees %d acks", seen)
		}
	})
}
