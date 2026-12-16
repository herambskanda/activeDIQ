package operation

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// chunkedDir adds ChunkPlanner to the Postgres fixture's directory Action by planning a slice of the
// input's items through the Action's own Plan.
type chunkedDir struct {
	Action
	// mix, when set, overrides the reversibility of item i's steps (to build a mixed-class plan).
	mix func(item int) Reversibility
}

// The optional interfaces the runner looks for are forwarded to the wrapped Action.
func (c chunkedDir) Observe(ctx context.Context, pins authority.Pins, p StepPlan, at time.Time) (Observation, error) {
	return c.Action.(Observer).Observe(ctx, pins, p, at)
}

func (c chunkedDir) Addressed(ctx context.Context, in Input, inv InventoryReader, first, n int) ([]Addressed, error) {
	return c.Action.(Addresser).Addressed(ctx, in, inv, first, n)
}

func (c chunkedDir) PlanItems(in Input) (int, error) {
	var d dirIn
	if err := json.Unmarshal(in, &d); err != nil {
		return 0, err
	}
	return len(d.Items), nil
}

func (c chunkedDir) PlanChunk(ctx context.Context, pc PlanContext, in Input, first, n int) ([]StepPlan, error) {
	var d dirIn
	if err := json.Unmarshal(in, &d); err != nil {
		return nil, err
	}
	d.Items = d.Items[first:min(first+n, len(d.Items))]
	b, _ := json.Marshal(d)
	steps, err := c.Plan(ctx, pc, Input(b))
	if c.mix != nil {
		for i := range steps {
			steps[i].Reversibility = c.mix(first + i)
		}
	}
	return steps, err
}

func (p *prig) bulkReq(n int) Request {
	items := make([]itemIn, n)
	for i := range items {
		items[i] = itemIn{GUID: fmt.Sprintf("g%05d", i), Want: "x"}
	}
	return p.req(items...)
}

// planJobs claims every available operation.plan job and returns its args.
func (p *prig) planJobs() []planArgs {
	p.t.Helper()
	var out []planArgs
	for {
		claimed := p.takeJobs(JobPlan)
		if len(claimed) == 0 {
			return out
		}
		out = append(out, p.completePlanJobs(claimed)...)
	}
}

func (p *prig) completePlanJobs(claimed []jobs.Claimed) []planArgs {
	var out []planArgs
	for _, c := range claimed {
		var a planArgs
		if err := decodeArgs(c.Args, &a); err != nil {
			p.t.Fatal(err)
		}
		out = append(out, a)
		if err := p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) error { return jobs.Complete(ctx, tx, c.Ref) }); err != nil {
			p.t.Fatal(err)
		}
	}
	return out
}

func (p *prig) planChunk(id step.OperationID, a planArgs) {
	p.t.Helper()
	a.Operation = string(id)
	if err := p.r.PlanChunk(context.Background(), p.tn, p.r.txFor(p.tn), a); err != nil {
		p.t.Fatal(err)
	}
}

func (p *prig) count(sql string, args ...any) int {
	p.t.Helper()
	var n int
	fmt.Sscan(p.owner(sql, args...)[0], &n)
	return n
}

// AC1 + AC3: a 20k-item plan is N chunk jobs of the configured size, each committing its own rows.
func TestChunkedPlan20kItems(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{chunked: true})
		sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(20000))
		if err != nil {
			t.Fatal(err)
		}
		if sub.State != OpPlanning || sub.Items != 20000 {
			t.Fatalf("sub = %+v", sub)
		}
		if n := p.count(`SELECT count(*) FROM public.operation_items`); n != 0 {
			t.Fatalf("items before any chunk ran = %d", n)
		}
		jobsOut := p.planJobs()
		if len(jobsOut) != 200 {
			t.Fatalf("plan jobs = %d, want 200 (20000 / chunk size 100)", len(jobsOut))
		}
		rand.Shuffle(len(jobsOut), func(i, j int) { jobsOut[i], jobsOut[j] = jobsOut[j], jobsOut[i] }) // order does not matter
		for i, a := range jobsOut {
			p.planChunk(sub.Operation, a)
			// Each chunk is committed on its own: after k chunks exactly k*100 items exist and the plan is not final.
			if i == 49 {
				if n := p.count(`SELECT count(*) FROM public.operation_items`); n != 5000 {
					t.Fatalf("items after 50 chunks = %d", n)
				}
				if st := p.opState(sub.Operation); st != "planning" {
					t.Fatalf("state after 50 chunks = %s", st)
				}
			}
		}
		if n := p.count(`SELECT count(*) FROM public.operation_plan_chunks WHERE items = 100`); n != 200 {
			t.Fatalf("recorded chunks = %d", n)
		}
		if n := p.count(`SELECT count(*) FROM public.operation_steps WHERE state = 'planned'`); n != 20000 {
			t.Fatalf("planned steps = %d", n)
		}
		if st := p.opState(sub.Operation); st == "planning" {
			t.Fatal("plan not finalised after the last chunk")
		}
		if h := p.owner(`SELECT COALESCE(plan_hash, '') FROM public.operations`)[0]; len(h) != 64 {
			t.Fatalf("plan hash = %q", h)
		}
		if n := p.count(`SELECT count(*) FROM public.operation_items WHERE item_no >= 0 AND item_no < 20000`); n != 20000 {
			t.Fatalf("item numbers = %d", n)
		}
	})
}

// The plan hash does not depend on the order chunks ran in, and a plan is the same whether chunks ran once or twice.
func TestChunkedPlanHashStable(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		hash := func(order func([]planArgs)) string {
			p := newPRig(t, s, rigOpt{chunked: true})
			sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(350))
			if err != nil {
				t.Fatal(err)
			}
			js := p.planJobs()
			if len(js) != 4 {
				t.Fatalf("jobs = %d", len(js))
			}
			order(js)
			for _, a := range js {
				p.planChunk(sub.Operation, a)
				p.planChunk(sub.Operation, a) // a re-driven chunk is a no-op
			}
			return p.owner(`SELECT plan_hash FROM public.operations`)[0]
		}
		a := hash(func([]planArgs) {})
		b := hash(func(js []planArgs) { slices.Reverse(js) })
		if a != b {
			t.Fatalf("plan hash depends on chunk order: %s vs %s", a, b)
		}
	})
}

// AC2: a chunk that crashed is re-driven by the sweeper; chunks already recorded are not planned again.
func TestChunkedPlanSweeperRedrivesLostChunk(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{chunked: true})
		p.r.cfg.StallWindow = time.Minute
		sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(450))
		if err != nil {
			t.Fatal(err)
		}
		js := p.planJobs()
		if len(js) != 5 {
			t.Fatalf("jobs = %d", len(js))
		}
		for _, a := range js {
			if a.Chunk != 2 { // chunk 2's job is lost
				p.planChunk(sub.Operation, a)
			}
		}
		if st := p.opState(sub.Operation); st != "planning" {
			t.Fatalf("state = %s", st)
		}
		p.exec(`UPDATE public.operations SET updated_at = now() - interval '1 hour'`)
		if err := p.r.Sweep(context.Background(), p.tn, p.r.txFor(p.tn)); err != nil {
			t.Fatal(err)
		}
		re := p.planJobs()
		if len(re) != 1 || re[0].Chunk != 2 {
			t.Fatalf("sweeper re-drove %+v, want only chunk 2", re)
		}
		before := p.count(`SELECT count(*) FROM public.operation_items`)
		p.planChunk(sub.Operation, js[0]) // an already recorded chunk, replayed
		if p.count(`SELECT count(*) FROM public.operation_items`) != before {
			t.Fatal("a recorded chunk was planned again")
		}
		p.planChunk(sub.Operation, re[0])
		if st := p.opState(sub.Operation); st == "planning" {
			t.Fatal("not finalised")
		}
		if n := p.count(`SELECT count(*) FROM public.operation_items`); n != 450 {
			t.Fatalf("items = %d", n)
		}
	})
}

// A chunk planned for a superseded revision lands nothing.
func TestChunkedPlanStaleRevisionLandsNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{chunked: true})
		sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(250))
		if err != nil {
			t.Fatal(err)
		}
		js := p.planJobs()
		p.exec(`UPDATE public.operations SET plan_revision = plan_revision + 1`)
		for _, a := range js {
			p.planChunk(sub.Operation, a)
		}
		if n := p.count(`SELECT count(*) FROM public.operation_items`) + p.count(`SELECT count(*) FROM public.operation_plan_chunks`); n != 0 {
			t.Fatalf("a superseded chunk landed %d rows", n)
		}
	})
}

// Fewer items than one chunk plan inline, exactly as before.
func TestSmallPlanStaysInline(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{chunked: true})
		sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(100))
		if err != nil {
			t.Fatal(err)
		}
		if sub.State == OpPlanning || len(p.takeJobs(JobPlan)) != 0 {
			t.Fatalf("a one-chunk plan went through plan jobs: %+v", sub)
		}
	})
}

// AC3: planning, finalising and routing a bulk operation is bounded by the chunk size, not the row count.
// It plans 5,000 rows (BULK2's CSV bound) and 20,000, samples the live heap after every chunk (and after
// the last chunk, which finalises and routes), and requires the 20k peak to stay within a constant of the
// 5k peak. A routing step that loaded every step would add roughly the plan size per 15,000 more rows.
func TestChunkedPlanMemoryBounded(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		peakOf := func(n int) (peak uint64, perChunk time.Duration) {
			p := newPRig(t, s, rigOpt{chunked: true})
			sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(n))
			if err != nil {
				t.Fatal(err)
			}
			js := p.planJobs()
			var ms runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&ms)
			base := ms.HeapAlloc
			start := time.Now()
			for _, a := range js {
				p.planChunk(sub.Operation, a)
				runtime.GC()
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > base && ms.HeapAlloc-base > peak {
					peak = ms.HeapAlloc - base
				}
			}
			if st := p.opState(sub.Operation); st == "planning" {
				t.Fatalf("%d rows: plan not finalised", n)
			}
			return peak, time.Since(start) / time.Duration(len(js))
		}
		small, smallT := peakOf(5000)
		large, largeT := peakOf(20000)
		t.Logf("5000 rows: peak live heap +%d KiB, %v per chunk; 20000 rows: peak +%d KiB, %v per chunk",
			small>>10, smallT, large>>10, largeT)
		const slack = 4 << 20
		if large > small+slack {
			t.Fatalf("peak live heap grew with row count: 5000 rows +%d KiB, 20000 rows +%d KiB (slack %d KiB)", small>>10, large>>10, slack>>10)
		}
		if largeT > 3*smallT+50*time.Millisecond {
			t.Fatalf("per-chunk time grew with row count: %v vs %v", smallT, largeT)
		}
	})
}

// recGate records the PlanSummary routing hands the gate, and holds the operation for approval.
type recGate struct{ got *PlanSummary }

func (recGate) ID() GateID { return "rec-gate" }
func (g recGate) Route(_ context.Context, p PlanSummary) (Route, error) {
	*g.got = p
	return Route{Kind: RouteHold}, nil
}

// The bounded summary of a chunked plan drives the irreversible hold and the approver step-up, so its
// aggregate must see the worst class among 250 steps, not just the sample the gate is shown.
func TestChunkedPlanSummaryDrivesHoldAndStepUp(t *testing.T) {
	const n = 250
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		run := func(t *testing.T, mix func(int) Reversibility) (*prig, Submission, *PlanSummary) {
			got := new(PlanSummary)
			p := newPRig(t, s, rigOpt{chunked: true, gate: recGate{got: got}, irrev: true, class: Irreversible, mix: mix})
			sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(n))
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range p.planJobs() {
				p.planChunk(sub.Operation, a)
			}
			return p, sub, got
		}
		// One irreversible step far past the sample, a few lossy ones, the rest reversible.
		mixed := func(i int) Reversibility {
			switch {
			case i == 240:
				return Irreversible
			case i%50 == 7:
				return Lossy
			}
			return Reversible
		}
		t.Run("irreversible beyond the sample holds and needs step-up", func(t *testing.T) {
			p, sub, got := run(t, mixed)
			if got.Items != n || !got.Irreversible || !got.StepsTruncated || len(got.Steps) != gateSampleSteps {
				t.Fatalf("summary: items=%d irreversible=%t truncated=%t sample=%d", got.Items, got.Irreversible, got.StepsTruncated, len(got.Steps))
			}
			if got.HoldReason != HoldIrreversible {
				t.Fatalf("hold reason %q, want %q", got.HoldReason, HoldIrreversible)
			}
			if st := p.opState(sub.Operation); st != "awaiting_approval" {
				t.Fatalf("state %s, want awaiting_approval", st)
			}
			ctx := context.Background()
			plan := p.owner(`SELECT plan_hash FROM public.operations WHERE id = $1::uuid`, string(sub.Operation))[0]
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), plan, Approval{Principal: bob, Interactive: true}); !errors.Is(err, ErrStepUpRequired) {
				t.Fatalf("approve without step-up: %v, want ErrStepUpRequired", err)
			}
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), plan, Approval{Principal: bob, Interactive: true, FreshStepUp: true}); err != nil {
				t.Fatalf("approve with step-up: %v", err)
			}
		})
		t.Run("lossy only is not irreversible", func(t *testing.T) {
			p, sub, got := run(t, func(i int) Reversibility {
				if i == 240 {
					return Lossy
				}
				return Reversible
			})
			if got.Items != n || got.Irreversible || got.HoldReason == HoldIrreversible {
				t.Fatalf("summary: items=%d irreversible=%t hold=%q", got.Items, got.Irreversible, got.HoldReason)
			}
			var sum stepSummary
			if err := p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) (err error) {
				sum, err = summariseSteps(ctx, tx, p.tn, string(sub.Operation))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if sum.Worst != Lossy || sum.Items != n || len(sum.Sample) != gateSampleSteps || !sum.Truncated {
				t.Fatalf("summariseSteps: worst=%s items=%d sample=%d truncated=%t", sum.Worst, sum.Items, len(sum.Sample), sum.Truncated)
			}
		})
	})
}

// perCallPinner answers a different DC on every call, so two chunks that each choose a candidate would
// disagree: the locked claim must leave one pin per naming context.
type perCallPinner struct {
	mu sync.Mutex
	n  int
}

func (p *perCallPinner) Pin(context.Context, string, authority.NamingContextID, string) (DCPin, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.n++
	return DCPin{Host: fmt.Sprintf("dc%d.example.test", p.n), DSAGUID: fmt.Sprintf("%08d-2222-4333-8444-555555555555", p.n)}, nil
}

// Chunks plan in parallel and each may choose a candidate: one pin per naming context is stored, every step
// of the operation carries it, and the losing chunk plans on the winner's DC (ADR-0005 rule 5, P3).
func TestConcurrentChunksOnePinPerNc(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{chunked: true, pinner: &perCallPinner{}})
		sub, err := p.r.SubmitDirectory(context.Background(), p.bulkReq(250))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for _, a := range p.planJobs() {
			wg.Add(1)
			go func() {
				defer wg.Done()
				a.Operation = string(sub.Operation)
				if err := p.r.PlanChunk(context.Background(), p.tn, p.r.txFor(p.tn), a); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if n := p.count(`SELECT count(*) FROM public.operations o, jsonb_each_text(o.pins) WHERE o.id = $1::uuid`, string(sub.Operation)); n != 1 {
			t.Fatalf("pins held = %d, want one naming context", n)
		}
		if n := p.count(`SELECT count(DISTINCT dc_host) FROM public.operation_steps WHERE operation_id = $1::uuid`, string(sub.Operation)); n != 1 {
			t.Fatalf("steps planned on %d DCs, want 1", n)
		}
		if got := p.owner(`SELECT DISTINCT (s.dc_host = o.pins ->> s.naming_context)::text FROM public.operation_steps s JOIN public.operations o ON o.id = s.operation_id WHERE o.id = $1::uuid`, string(sub.Operation)); len(got) != 1 || got[0] != "true" {
			t.Fatalf("step hosts differ from the stored pin: %v", got)
		}
	})
}

// exactDownPinner has no listed DC for an exact pin, and counts every other call.
type exactDownPinner struct {
	mu    sync.Mutex
	calls int
}

func (p *exactDownPinner) Pin(context.Context, string, authority.NamingContextID, string) (DCPin, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	return DCPin{Host: "dc1.example.test", DSAGUID: "11111111-2222-4333-8444-555555555555"}, nil
}

func (p *exactDownPinner) PinExact(context.Context, string, authority.NamingContextID, string) (DCPin, error) {
	return DCPin{}, errors.New("not listed")
}

// A re-plan of a pin_exact operation whose DC is gone is a 503 and never moves to another DC; the row keeps
// its pin and its revision.
func TestReplanPinExactOperation503NoOtherDc(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		pn := &exactDownPinner{}
		p := newPRig(t, s, rigOpt{pinner: pn})
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "x"}))
		if err != nil {
			t.Fatal(err)
		}
		p.exec(`UPDATE public.operations SET pin_exact = true WHERE id = $1::uuid`, string(sub.Operation))
		before, stateBefore := pn.calls, p.opState(sub.Operation)
		if _, err := p.r.Replan(context.Background(), p.tn, string(sub.Operation)); !errors.Is(err, ErrDirectoryUnavailable) {
			t.Fatalf("replan = %v, want ErrDirectoryUnavailable", err)
		}
		if pn.calls != before {
			t.Fatal("a pin_exact re-plan called Pin: it must never choose another DC")
		}
		if got := p.owner(`SELECT pins ->> naming_context FROM public.operations o, public.operation_steps s WHERE o.id = $1::uuid AND s.operation_id = o.id LIMIT 1`, string(sub.Operation)); len(got) != 1 || got[0] != "dc1.example.test" {
			t.Fatalf("pin after a refused re-plan = %v", got)
		}
		if st := p.opState(sub.Operation); st != stateBefore {
			t.Fatalf("state after a refused re-plan = %s, was %s", st, stateBefore)
		}
	})
}
