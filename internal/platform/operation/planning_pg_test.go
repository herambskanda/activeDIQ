package operation

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// insertRow runs the directory INSERT helper for a new planning row.
// insertRow inserts a planning row born with its pin, as a submit writes it (F4K P2): Plan and the
// authorisation that follows read on the row's pins only.
func (p *prig) insertRow(id, undoOf string) error {
	row := directoryOpRow{Tenant: p.tn, ID: id, Action: "ad.user.set", Version: 1, Origin: OriginConsole, Actor: alice,
		Input: p.req(itemIn{GUID: "g1", Want: "new"}).Input, UndoOf: undoOf,
		Seed: Pinned{pins: authority.Pins{"dc=example": "dc1.example.test"}, dsas: authority.DSAPins{"dc=example": "11111111-2222-3333-4444-555555555555"}}}
	return p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) error {
		_, err := p.r.insertDirectoryOp(ctx, tx, row)
		return err
	})
}

// staleRow is a planning row whose deadline has passed.
func (p *prig) staleRow() string {
	p.t.Helper()
	id := newUUID()
	if err := p.insertRow(id, ""); err != nil {
		p.t.Fatal(err)
	}
	p.exec(`UPDATE public.operations SET planning_deadline = now() - interval '1 minute' WHERE id = $1::uuid`, id)
	return id
}

func (p *prig) sweep() {
	p.t.Helper()
	if err := p.r.Sweep(context.Background(), p.tn, p.r.txFor(p.tn)); err != nil {
		p.t.Fatal(err)
	}
}

// expiries claims the queued plan expiries and runs each; it returns their errors by operation.
func (p *prig) expiries() map[string]error {
	p.t.Helper()
	out := map[string]error{}
	for _, c := range p.takeJobs(JobPlanExpire) {
		var a planExpireArgs
		if err := decodeArgs(c.Args, &a); err != nil {
			p.t.Fatal(err)
		}
		out[a.Operation] = p.r.expirePlan(context.Background(), p.tn, p.r.txFor(p.tn), a)
	}
	return out
}

// poison makes every move of operation id to plan_failed fail.
func (p *prig) poison(id string) {
	p.exec(`CREATE FUNCTION public.poison_plan() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'poisoned'; END $$`)
	p.exec(`CREATE TRIGGER poison_plan BEFORE UPDATE ON public.operations FOR EACH ROW
WHEN (NEW.state = 'plan_failed' AND NEW.id = '` + id + `'::uuid) EXECUTE FUNCTION public.poison_plan()`)
}

const blockPlanningSQL = `CREATE FUNCTION public.block_planning() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$`
const blockPlanningTrigger = `CREATE TRIGGER block_planning BEFORE UPDATE ON public.operations FOR EACH ROW
WHEN (OLD.state = 'draft') EXECUTE FUNCTION public.block_planning()`

// A failure between the INSERT and draft -> planning commits nothing: submit, the helper (undo of) and a
// Store undo.
func TestNoDirectoryRowRestsInDraft(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		t.Run("submit and helper", func(t *testing.T) {
			p := newPRig(t, srv, rigOpt{})
			p.exec(blockPlanningSQL)
			p.exec(blockPlanningTrigger)
			if _, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"})); err == nil {
				t.Fatal("submit succeeded")
			}
			if err := p.insertRow(newUUID(), ""); err == nil {
				t.Fatal("helper succeeded")
			}
			if n := p.count(`SELECT count(*)::text FROM public.operations`); n != 0 {
				t.Fatalf("%d rows committed", n)
			}
		})
		t.Run("undo", func(t *testing.T) {
			s := newSRig(t, srv)
			set, err := s.set("alice", "thing.item.set", "a", "one", false)
			if err != nil {
				t.Fatal(err)
			}
			s.exec(blockPlanningSQL)
			s.exec(blockPlanningTrigger)
			if _, err := s.undo("bob", set.Operation); err == nil {
				t.Fatal("undo succeeded")
			}
			if n := s.count(`SELECT count(*) FROM public.operations WHERE undo_of IS NOT NULL OR state = 'draft'`); n != 0 {
				t.Fatalf("%d rows committed", n)
			}
		})
	})
}

func TestUndoIndexViolationIs409Not500(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		orig := p.staleRow()
		if err := p.insertRow(newUUID(), orig); err != nil {
			t.Fatal(err)
		}
		notUndoable(t, p.insertRow(newUUID(), orig), UndoAlreadyUndone)
	})
}

// barrierGate holds both undos past their check before either inserts, so the index decides.
type barrierGate struct {
	arrived *sync.WaitGroup
}

func (barrierGate) ID() GateID { return "test-barrier" }
func (g barrierGate) Route(context.Context, PlanSummary) (Route, error) {
	g.arrived.Done()
	both := make(chan struct{})
	go func() { g.arrived.Wait(); close(both) }()
	select {
	case <-both:
		return Route{Kind: RouteHold}, nil
	case <-time.After(30 * time.Second):
		return Route{}, errors.New("the other undo never arrived")
	}
}

func TestStoreHeldUndoConcurrentSecond409(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		s := newSRig(t, srv)
		set, err := s.set("alice", "thing.item.set", "a", "one", false)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		s.gate.set(barrierGate{arrived: &wg})
		reqs := []UndoRequest{s.undoReq("alice", set.Operation), s.undoReq("bob", set.Operation)}
		results := make(chan error, 2)
		for _, ur := range reqs {
			go func() {
				_, err := s.r.UndoStore(context.Background(), ur)
				results <- err
			}()
		}
		first, second := <-results, <-results
		if first != nil {
			first, second = second, first
		}
		if first != nil {
			t.Fatalf("no undo was held: %v / %v", first, second)
		}
		notUndoable(t, second, UndoAlreadyUndone)
		if n := s.count(`SELECT count(*) FROM public.operations WHERE undo_of = $1::uuid`, string(set.Operation)); n != 1 {
			t.Fatalf("%d undo rows", n)
		}
	})
}

func TestStalePlanningOperationFailedBySweep(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		id := p.staleRow()
		fresh := newUUID()
		if err := p.insertRow(fresh, ""); err != nil {
			t.Fatal(err)
		}
		p.sweep()
		p.sweep() // the unique key keeps one live expiry
		got := p.expiries()
		if len(got) != 1 || got[id] != nil {
			t.Fatalf("expiries = %v", got)
		}
		if s := p.opState(step.OperationID(id)); s != "plan_failed" {
			t.Fatalf("stale row = %q", s)
		}
		if s := p.opState(step.OperationID(fresh)); s != "planning" {
			t.Fatalf("fresh row = %q", s)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operations WHERE id = $1::uuid AND planning_deadline IS NULL`, id); n != 1 {
			t.Fatal("deadline kept")
		}
	})
}

func TestPlanExpiryEmitsOperationCompleted(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		id := p.staleRow()
		p.sweep()
		if err := p.expiries()[id]; err != nil {
			t.Fatal(err)
		}
		e := p.completedEnvelope(step.OperationID(id))
		if e.Outcome != "failure" || e.Reason != "plan_deadline" {
			t.Fatalf("event = %s/%s", e.Outcome, e.Reason)
		}
	})
}

func TestSweepContinuesPastPoisonPlanExpiry(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		bad, good := p.staleRow(), p.staleRow()
		p.poison(bad)
		p.sweep()
		got := p.expiries()
		if got[bad] == nil || got[good] != nil {
			t.Fatalf("expiries = %v", got)
		}
		if s := p.opState(step.OperationID(good)); s != "plan_failed" {
			t.Fatalf("good row = %q", s)
		}
		if s := p.opState(step.OperationID(bad)); s != "planning" {
			t.Fatalf("poisoned row = %q", s)
		}
	})
}

func TestPoisonPlanExpiryEnqueuedOnceAndAlerted(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		bad := p.staleRow()
		p.sweep()
		jobstest.DiscardKind(t, p.d.ExecOwner, JobPlanExpire)
		p.sweep()
		p.sweep()
		query := func(sql string, args ...any) ([]string, error) {
			return p.d.OwnerStrings(context.Background(), sql, args...)
		}
		if n, err := jobstest.CountForTenant(query, JobPlanExpire, p.tn.String()); err != nil || n != "1" {
			t.Fatalf("%s expiry jobs, err %v", n, err)
		}
		if got := p.alerts.reasons(); len(got) != 1 || got[0] != reasonPlanExpiryStuck {
			t.Fatalf("alerts = %v", got)
		}
		if n := p.events(string(KindOperationPlanStuck)); n != 1 {
			t.Fatalf("%d stuck events", n)
		}
		// The cleaner deletes the discarded job: the expiry is tried again, and a second discard stays silent.
		jobstest.DeleteKind(t, p.d.ExecOwner, JobPlanExpire)
		p.sweep()
		jobstest.DiscardKind(t, p.d.ExecOwner, JobPlanExpire)
		p.sweep()
		if got := p.alerts.reasons(); len(got) != 1 {
			t.Fatalf("alerts after cleanup = %v", got)
		}
		if s := p.opState(step.OperationID(bad)); s != "planning" {
			t.Fatalf("row = %q", s)
		}
	})
}

// The stuck event of one row is refused: the sweep's shared work still commits, and only that row waits.
func TestPoisonStuckEventDoesNotRollBackSweep(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{secretIn: true, gate: holdGate{route: Route{Kind: RouteHold}}})
		// Real rows: the alert is inserted before the commit that the trigger below fails, so only the table
		// shows whether it was rolled back with the event. The in-memory fake cannot.
		p.r.cfg.Alerts = rowWriter{}
		req := p.req(itemIn{GUID: "a", Want: "n"})
		req.Secrets = map[int]secret.Secret{0: secret.FromBytes([]byte("Sup3rSecret!"))}
		if _, err := p.r.SubmitDirectory(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		bad := p.staleRow()
		p.sweep()
		jobstest.DiscardKind(t, p.d.ExecOwner, JobPlanExpire)
		good := p.staleRow()
		p.exec(`UPDATE public.operation_secrets SET expires_at = now() - interval '1 second'`)
		p.exec(`CREATE FUNCTION public.refuse_stuck() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'poisoned'; END $$`)
		p.exec(`CREATE TRIGGER refuse_stuck BEFORE INSERT ON public.audit_event FOR EACH ROW
WHEN (NEW.event_id = '` + planExpireKey(bad, 1) + `') EXECUTE FUNCTION public.refuse_stuck()`)
		if err := p.r.Sweep(context.Background(), p.tn, p.r.txFor(p.tn)); err == nil {
			t.Fatal("the refused event was swallowed")
		}
		if got := p.expiries(); len(got) != 1 || got[good] != nil {
			t.Fatalf("expiries = %v", got)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operation_secrets`); n != 0 {
			t.Fatalf("%d expired secrets left", n)
		}
		if n := p.alertRows(""); n != 0 {
			t.Fatalf("%d alerts for an unrecorded event", n)
		}
		p.exec(`DROP TRIGGER refuse_stuck ON public.audit_event`)
		p.sweep()
		if n, stuck := p.alertRows(""), p.alertRows(`WHERE reason = 'plan_expiry_stuck'`); n != 1 || stuck != 1 {
			t.Fatalf("%d alerts, %d of a stuck plan", n, stuck)
		}
	})
}

func TestSweepSkipsRowWithLiveChunkJob(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		id := p.staleRow()
		if err := p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) error {
			_, err := p.r.cfg.Jobs.Enqueue(ctx, tx, jobs.Job{Kind: JobPlan, Tenant: p.tn, Args: planArgs{Operation: id}})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		p.sweep()
		if got := p.expiries(); len(got) != 0 {
			t.Fatalf("expiries = %v", got)
		}
		// An expiry queued before the plan job appeared does nothing either.
		if err := p.r.expirePlan(context.Background(), p.tn, p.r.txFor(p.tn), planExpireArgs{Operation: id, Revision: 1}); err != nil {
			t.Fatal(err)
		}
		if s := p.opState(step.OperationID(id)); s != "planning" {
			t.Fatalf("row = %q", s)
		}
	})
}

func TestSweepSkipsChunkedPlanning(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		id := p.staleRow()
		p.exec(`UPDATE public.operations SET plan_items = 500 WHERE id = $1::uuid`, id)
		p.sweep()
		if got := p.expiries(); len(got) != 0 {
			t.Fatalf("expiries = %v", got)
		}
	})
}

// A chunked submit leaves no deadline behind, so it is never the sweeper's to fail.
func TestChunkedPlanNotSweptByDeadline(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{chunked: true})
		sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(101))
		if err != nil || sub.State != OpPlanning {
			t.Fatalf("submit: %+v %v", sub, err)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operations WHERE id = $1::uuid AND planning_deadline IS NULL`, string(sub.Operation)); n != 1 {
			t.Fatal("chunked plan kept a deadline")
		}
		p.sweep()
		if got := p.expiries(); len(got) != 0 {
			t.Fatalf("expiries = %v", got)
		}
	})
}

// hookFacts runs once on the first facts read, which authorisation makes between Plan and the persist.
type hookFacts struct {
	LiveFacts
	once *sync.Once
	hook func()
}

func (h hookFacts) Facts(ctx context.Context, pins authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	h.once.Do(h.hook)
	return h.LiveFacts.Facts(ctx, pins, q)
}

// I2: the sweeper fails a row between Plan and persist: the late plan does not land.
func TestSweepVsPersistPlanRaceOneWins(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		id := p.staleRow()
		ctx := context.Background()
		var ran bool
		var expErr error
		p.r.cfg.Facts = hookFacts{factsFake{}, &sync.Once{}, func() {
			ran = true
			expErr = p.r.expirePlan(ctx, p.tn, p.r.txFor(p.tn), planExpireArgs{Operation: id, Revision: 1})
		}}
		_, planErr := p.r.planAndRoute(ctx, ctx, p.tn, id, p.req(itemIn{GUID: "g1", Want: "new"}).Input, nil, 0)
		if !ran || expErr != nil {
			t.Fatalf("expiry ran = %v: %v", ran, expErr)
		}
		if !errors.Is(planErr, ErrConflict) {
			t.Fatalf("persist: %v", planErr)
		}
		if s := p.opState(step.OperationID(id)); s != "plan_failed" {
			t.Fatalf("state = %q", s)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operation_items WHERE operation_id = $1::uuid`, id); n != 0 {
			t.Fatalf("%d items landed", n)
		}
	})
}

func TestReplanSetsPlanningDeadline(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{gate: holdGate{route: Route{Kind: RouteHold}}})
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if err != nil || sub.State != OpAwaitingApproval {
			t.Fatalf("submit: %+v %v", sub, err)
		}
		p.exec(`CREATE TABLE public.deadline_seen (d timestamptz)`)
		p.exec(`CREATE FUNCTION public.see_deadline() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN INSERT INTO public.deadline_seen VALUES (NEW.planning_deadline); RETURN NEW; END $$`)
		p.exec(`CREATE TRIGGER see_deadline AFTER UPDATE ON public.operations FOR EACH ROW
WHEN (OLD.planning_deadline IS NULL AND NEW.planning_deadline IS NOT NULL) EXECUTE FUNCTION public.see_deadline()`)
		if _, err := p.r.Replan(context.Background(), p.tn, string(sub.Operation)); err != nil {
			t.Fatal(err)
		}
		if n := p.count(`SELECT count(*)::text FROM public.deadline_seen WHERE d > now() + interval '10 minutes'`); n != 1 {
			t.Fatalf("deadline set %d times by the re-plan", n)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operations WHERE planning_deadline IS NOT NULL`); n != 0 {
			t.Fatal("persisted plan kept its deadline")
		}
	})
}

// A chunked operation's re-plan that dies before it starts chunking is failed by the deadline sweep, and
// its old chunked plan is never re-driven.
func TestReplanOfChunkedOperationCrashedBeforeChunkingIsSwept(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{chunked: true, gate: holdGate{route: Route{Kind: RouteHold}}})
		sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(101))
		if err != nil || sub.State != OpPlanning {
			t.Fatalf("submit: %+v %v", sub, err)
		}
		for _, a := range p.planJobs() {
			p.planChunk(sub.Operation, a)
		}
		if s := p.opState(sub.Operation); s != "awaiting_approval" {
			t.Fatalf("planned = %q", s)
		}
		p.exec(`CREATE FUNCTION public.block_chunking() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$`)
		p.exec(`CREATE TRIGGER block_chunking BEFORE UPDATE ON public.operations FOR EACH ROW
WHEN (OLD.plan_items IS NULL AND NEW.plan_items IS NOT NULL) EXECUTE FUNCTION public.block_chunking()`)
		if _, err := p.r.Replan(context.Background(), p.tn, string(sub.Operation)); err == nil {
			t.Fatal("re-plan succeeded")
		}
		if n := p.count(`SELECT count(*)::text FROM public.operations WHERE state = 'planning' AND plan_items IS NULL`); n != 1 {
			t.Fatal("the old chunked plan's size survived the re-plan")
		}
		p.exec(`UPDATE public.operations SET updated_at = now() - interval '1 hour', planning_deadline = now() - interval '1 minute'`)
		p.sweep()
		if got := p.planJobs(); len(got) != 0 {
			t.Fatalf("re-driven: %v", got)
		}
		if err := p.expiries()[string(sub.Operation)]; err != nil {
			t.Fatal(err)
		}
		if s := p.opState(sub.Operation); s != "plan_failed" {
			t.Fatalf("state = %q", s)
		}
	})
}

var supportUser = authority.Chain{Requester: authority.Principal{ID: "support-sam", Kind: authority.Human}}

func TestFailStuckPlanReleasesUndoSlot(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		orig, undo := p.staleRow(), newUUID()
		if err := p.insertRow(undo, orig); err != nil {
			t.Fatal(err)
		}
		p.exec(`UPDATE public.operations SET planning_deadline = now() - interval '1 minute' WHERE id = $1::uuid`, undo)
		notUndoable(t, p.insertRow(newUUID(), orig), UndoAlreadyUndone)
		if err := p.r.FailStuckPlan(context.Background(), p.tn, supportUser, undo); err != nil {
			t.Fatal(err)
		}
		if s := p.opState(step.OperationID(undo)); s != "plan_failed" {
			t.Fatalf("state = %q", s)
		}
		p.completedEnvelope(step.OperationID(undo))
		if n := p.events(string(KindOperationPlanStuck)); n != 1 {
			t.Fatalf("%d support events", n)
		}
		if err := p.insertRow(newUUID(), orig); err != nil {
			t.Fatalf("undo slot still held: %v", err)
		}
	})
}

func TestFailStuckPlanRefusesLivePlan(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		fresh := newUUID()
		if err := p.insertRow(fresh, ""); err != nil {
			t.Fatal(err)
		}
		working, chunked := p.staleRow(), p.staleRow()
		p.exec(`UPDATE public.operations SET plan_items = 500 WHERE id = $1::uuid`, chunked)
		if err := p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) error {
			_, err := p.r.cfg.Jobs.Enqueue(ctx, tx, jobs.Job{Kind: JobPlan, Tenant: p.tn, Args: planArgs{Operation: working}})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{fresh, working, chunked} {
			if err := p.r.FailStuckPlan(context.Background(), p.tn, supportUser, id); !errors.Is(err, ErrConflict) {
				t.Fatalf("%s: %v", id, err)
			}
			if s := p.opState(step.OperationID(id)); s != "planning" {
				t.Fatalf("%s = %q", id, s)
			}
		}
		if n := p.events(string(KindOperationPlanStuck)); n != 0 {
			t.Fatalf("%d events", n)
		}
	})
}

// The caller going away during Plan still records plan_failed.
func TestCallerCancelDuringPlanIsRecorded(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p.dir.planHook = func(pctx context.Context) error {
			cancel()
			<-pctx.Done()
			return pctx.Err()
		}
		if _, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "g1", Want: "new"})); !errors.Is(err, context.Canceled) {
			t.Fatalf("submit: %v", err)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operations WHERE state = 'plan_failed' AND planning_deadline IS NULL`); n != 1 {
			t.Fatal("cancelled plan not recorded")
		}
	})
}

// A Plan body that waits on its context is cut at PlanTimeout.
func TestPlanTimeoutCutsAHungPlanBody(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		p.r.cfg.PlanTimeout = time.Second
		p.dir.planHook = func(pctx context.Context) error {
			select {
			case <-pctx.Done():
				return pctx.Err()
			case <-time.After(30 * time.Second):
				return errors.New("plan was never cut")
			}
		}
		if _, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"})); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("submit: %v", err)
		}
		if s := p.count(`SELECT count(*)::text FROM public.operations WHERE state = 'plan_failed'`); s != 1 {
			t.Fatal("hung plan not failed")
		}
	})
}

// An undo row still planning holds the undo slot for the check, not only for the index.
func TestPlanningUndoRowRefusesPreviewUndo(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		s := newSRig(t, srv)
		set, err := s.set("alice", "thing.item.set", "a", "one", false)
		if err != nil {
			t.Fatal(err)
		}
		row := directoryOpRow{Tenant: s.tn, ID: newUUID(), Action: "thing.item.set", Version: 1, Origin: OriginUndo,
			Actor: human("alice"), Input: Input(`{}`), UndoOf: string(set.Operation)}
		if err := s.r.cfg.DB.WithTenant(context.Background(), s.tn, func(ctx context.Context, tx store.Tx) error {
			_, err := s.r.insertDirectoryOp(ctx, tx, row)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		_, err = s.r.PreviewUndo(context.Background(), s.undoReq("bob", set.Operation))
		notUndoable(t, err, UndoAlreadyUndone)
	})
}

func TestCancelOfPlanningRowClearsItsDeadline(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		id := p.staleRow()
		if _, err := p.r.Cancel(context.Background(), p.tn, alice, id); err != nil {
			t.Fatal(err)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operations WHERE state = 'cancelled' AND planning_deadline IS NULL`); n != 1 {
			t.Fatal("deadline kept")
		}
	})
}

// hungFacts answers the preauth reads and hangs once the caller has a planning budget.
type hungFacts struct{ LiveFacts }

func (h hungFacts) Facts(ctx context.Context, pins authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	if _, bounded := ctx.Deadline(); bounded {
		<-ctx.Done()
		return authority.Facts{}, ctx.Err()
	}
	return h.LiveFacts.Facts(ctx, pins, q)
}

func TestPlanTimeoutCutsAHungPlan(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		p.r.cfg.PlanTimeout, p.r.cfg.Facts = time.Second, hungFacts{factsFake{}}
		_, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("submit: %v", err)
		}
		if n := p.count(`SELECT count(*)::text FROM public.operations WHERE state = 'plan_failed' AND planning_deadline IS NULL`); n != 1 {
			t.Fatal("hung plan not failed")
		}
	})
}
