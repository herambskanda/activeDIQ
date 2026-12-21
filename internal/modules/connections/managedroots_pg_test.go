package connections_test

// The managed roots (M2b-F11 S2b) through the real API host, operation runner, registry and service.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/rightstate"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/modules/connections"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	rootsOU1  = "11111111-aaaa-4bbb-8ccc-000000000001"
	rootsOU2  = "11111111-aaaa-4bbb-8ccc-000000000002"
	rootsHead = "11111111-aaaa-4bbb-8ccc-0000000000ff" // a Tier-0 object
	rootsGone = "11111111-aaaa-4bbb-8ccc-00000000dead"
	rootsLeaf = "11111111-aaaa-4bbb-8ccc-0000000000ee" // a user or group
)

type routesProbe struct {
	err    error
	probed []string
	during func(context.Context, tenant.ID, connection.Connection) error
}

func (p *routesProbe) ProbeRoot(ctx context.Context, tid tenant.ID, c connection.Connection, guid string) (connection.RootState, error) {
	p.probed = append(p.probed, guid)
	if p.during != nil {
		if err := p.during(ctx, tid, c); err != nil {
			return connection.RootState{}, err
		}
	}
	if p.err != nil {
		return connection.RootState{}, p.err
	}
	return connection.RootState{Exists: guid != rootsGone, Tier0: guid == rootsHead, Container: guid != rootsLeaf}, nil
}

type routesGate struct {
	hold   bool
	before func()
}

func (*routesGate) ID() operation.GateID { return "routes-test" }

func (g *routesGate) Route(context.Context, operation.PlanSummary) (operation.Route, error) {
	if g.before != nil {
		g.before()
	}
	if g.hold {
		return operation.Route{Kind: operation.RouteHold}, nil
	}
	return operation.Route{Kind: operation.RouteAllow}, nil
}

type routesProvenance struct{}

func (routesProvenance) Tied(context.Context, tenant.ID, authority.Principal, authority.Principal, time.Time) (bool, error) {
	return false, nil
}

func (routesProvenance) Unexplained(context.Context, tenant.ID, authority.Principal, time.Time) (bool, error) {
	return false, nil
}

func rootsBody(roots ...string) string {
	b, _ := json.Marshal(map[string]any{"roots": append([]string{}, roots...)})
	return string(b)
}

// verified makes a draft connection whose directory identity a run has read, so it can be probed.
func (e *routesEnv) verified(t *testing.T, n int) string {
	t.Helper()
	id := e.create(t, n)
	e.do(t, "POST", "/"+id+"/verify", routesKey(n+500), "").want(t, 200)
	return id
}

// rootsKeys numbers the Idempotency-Keys of put: each call is a new request.
var rootsKeys atomic.Int64

func (e *routesEnv) put(t *testing.T, id string, roots ...string) routesAnswer {
	t.Helper()
	return e.putKey(t, id, routesKey(10000+int(rootsKeys.Add(1))), roots...)
}

func (e *routesEnv) putKey(t *testing.T, id, key string, roots ...string) routesAnswer {
	t.Helper()
	return e.do(t, "PUT", "/"+id+"/managed-roots", key, rootsBody(roots...))
}

func (e *routesEnv) stored(t *testing.T, id string) []string {
	t.Helper()
	m, err := e.reg.ManagedRoots(context.Background(), e.a, connection.ID(id))
	if err != nil {
		t.Fatal(err)
	}
	return m.Roots
}

func (e *routesEnv) rootEvents() []audit.Event {
	e.rec.mu.Lock()
	defer e.rec.mu.Unlock()
	var out []audit.Event
	for _, ev := range e.rec.evs {
		if ev.Kind == connection.AuditManagedRootsChanged {
			out = append(out, ev)
		}
	}
	return out
}

func (e *routesEnv) lastRootEvent(t *testing.T, outcome audit.Outcome, reason string) audit.Event {
	t.Helper()
	evs := e.rootEvents()
	if len(evs) == 0 {
		t.Fatal("no managed roots event")
	}
	ev := evs[len(evs)-1]
	if ev.Outcome != outcome || ev.Reason != reason {
		t.Fatalf("event = %s %q, want %s %q", ev.Outcome, ev.Reason, outcome, reason)
	}
	return ev
}

// runRoots drives the Action as a caller other than the routes would (inline).
func (e *routesEnv) runRoots(ctx context.Context, id string, actor authority.Principal, fresh bool, op int, roots ...string) error {
	raw, err := json.Marshal(connections.ManagedRootsInput{ConnectionID: id, Roots: roots})
	if err != nil {
		return err
	}
	_, err = e.runner.RunStore(ctx, operation.Request{Tenant: e.a, Actor: authority.Chain{Requester: actor},
		Action: connections.UpdateManagedRootsActionID, Input: raw, FreshStepUp: fresh,
		Operation: step.OperationID(fmt.Sprintf("33333333-aaaa-4bbb-8ccc-%012d", op))})
	return err
}

func (e *routesEnv) probedCtx(t *testing.T, id string, roots ...string) context.Context {
	t.Helper()
	c, err := e.reg.Get(context.Background(), e.a, connection.ID(id))
	if err != nil {
		t.Fatal(err)
	}
	return connections.ProbeRoots(context.Background(), e.probe, e.a, c, roots)
}

var rootsAdmin = authority.Principal{ID: "admin", Kind: authority.Human}

func wantProblem(t *testing.T, a routesAnswer, code int, slug string) {
	t.Helper()
	if a.want(t, code); a.str("type") != "/problems/"+slug {
		t.Fatalf("type = %q, want %s: %s", a.str("type"), slug, a.raw)
	}
}

// B1
func TestManagedRootsRouteStoresAuditsAndVerifies(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		calls := e.conn.calls
		got := e.put(t, id, strings.ToUpper(rootsOU2), rootsOU1, rootsOU2).want(t, 200)
		want := []string{rootsOU1, rootsOU2}
		if !slices.Equal(e.stored(t, id), want) || got.body["verificationStarted"] != true || got.body["changedAt"] == nil || got.op == "" {
			t.Fatalf("stored %v: %s", e.stored(t, id), got.raw)
		}
		if e.conn.calls != calls+1 || !slices.Equal(e.conn.last.ManagedRoots, want) {
			t.Fatalf("verify calls %d, asked about %v", e.conn.calls-calls, e.conn.last.ManagedRoots)
		}
		second := e.put(t, id, rootsOU2).want(t, 200)
		if second.op == got.op {
			t.Fatal("two changes share an operation ID")
		}
		// Each change through the product writer advances the marker that voids older evidence.
		first, err1 := time.Parse(time.RFC3339Nano, got.str("changedAt"))
		next, err2 := time.Parse(time.RFC3339Nano, second.str("changedAt"))
		if err := errors.Join(err1, err2); err != nil || !next.After(first) {
			t.Fatalf("changedAt %v then %v (%v)", first, next, err)
		}
		var ok []audit.Event
		for _, ev := range e.rootEvents() {
			if ev.Outcome == audit.Success {
				ok = append(ok, ev)
			}
		}
		if len(ok) != 2 || ok[1].Actor.Requester.ID != "admin" {
			t.Fatalf("events = %+v", ok)
		}
		var diff []string
		for _, ch := range ok[1].Changes {
			if ch.Attribute == "managed_roots" {
				diff = append(diff, strings.Join(ch.Before, ","), strings.Join(ch.After, ","))
			}
		}
		if !slices.Equal(diff, []string{rootsOU1 + "," + rootsOU2, rootsOU2}) {
			t.Fatalf("diff = %v", diff)
		}
		// The same set again changes nothing and starts nothing.
		calls, n := e.conn.calls, len(e.rootEvents())
		same := e.put(t, id, rootsOU2).want(t, 200)
		if same.body["verificationStarted"] != false || e.conn.calls != calls || len(e.rootEvents()) != n {
			t.Fatalf("no change: %s", same.raw)
		}
		if read := e.do(t, "GET", "/"+id+"/managed-roots", "", "").want(t, 200); !strings.Contains(read.raw, rootsOU2) {
			t.Fatalf("read: %s", read.raw)
		}
	})
}

// A late repeat of an accepted PUT writes nothing: it cannot restore roots removed since.
func TestManagedRootsReplayWritesNothing(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		key := routesKey(901)
		first := e.putKey(t, id, key, rootsOU1).want(t, 200)
		e.put(t, id).want(t, 200)
		probed, events, calls := len(e.probe.probed), len(e.rootEvents()), e.conn.calls
		again := e.putKey(t, id, key, strings.ToUpper(rootsOU1)).want(t, 200)
		if again.op != first.op || again.body["verificationStarted"] != false || len(e.stored(t, id)) != 0 {
			t.Fatalf("replay: %s, stored %v", again.raw, e.stored(t, id))
		}
		wantProblem(t, e.putKey(t, id, key, rootsOU2), 422, "idempotency-key-reuse")
		if len(e.stored(t, id)) != 0 || len(e.probe.probed) != probed || len(e.rootEvents()) != events || e.conn.calls != calls {
			t.Fatalf("a replay acted: stored %v, probed %v", e.stored(t, id), e.probe.probed[probed:])
		}
		// A repeat of a held request answers with the held operation.
		e.gate.hold = true
		held := e.putKey(t, id, routesKey(902), rootsOU2).want(t, 202)
		e.gate.hold = false
		if repeat := e.putKey(t, id, routesKey(902), rootsOU2).want(t, 202); repeat.op != held.op || len(e.stored(t, id)) != 0 {
			t.Fatalf("held replay: %s", repeat.raw)
		}
	})
}

// B2
func TestManagedRootsNeedsStepUp(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		e.ports.handlerStepped = false
		wantProblem(t, e.put(t, id, rootsOU1), 401, "step-up-required")
		e.ports.handlerStepped, e.ports.steppedUp = true, false
		e.put(t, id, rootsOU1).want(t, 401)
		if len(e.stored(t, id)) != 0 || len(e.probe.probed) != 0 {
			t.Fatalf("stored %v, probed %v", e.stored(t, id), e.probe.probed)
		}
		err := e.runRoots(e.probedCtx(t, id, rootsOU1), id, rootsAdmin, false, 1, rootsOU1)
		if !errors.Is(err, operation.ErrStepUpRequired) || len(e.stored(t, id)) != 0 {
			t.Fatalf("err %v", err)
		}
		e.lastRootEvent(t, audit.Denied, "step_up_required")
	})
}

// The step-up window lapses while the roots are read: nothing is written.
func TestManagedRootsStepUpLapsesDuringProbe(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		e.probe.during = func(context.Context, tenant.ID, connection.Connection) error {
			e.ports.handlerStepped = false
			return nil
		}
		wantProblem(t, e.put(t, id, rootsOU1), 401, "step-up-required")
		if len(e.probe.probed) != 1 || len(e.stored(t, id)) != 0 {
			t.Fatalf("probed %v, stored %v", e.probe.probed, e.stored(t, id))
		}
	})
}

// B3
func TestManagedRootsDenied(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		e.ports.permitted = false
		e.put(t, id, rootsOU1).want(t, 403)
		if len(e.probe.probed) != 0 {
			t.Fatalf("read the directory without the permission: %v", e.probe.probed)
		}
		e.ports.permitted, e.ports.runnerRefuses = true, true
		if err := e.runRoots(e.probedCtx(t, id, rootsOU1), id, rootsAdmin, true, 1, rootsOU1); !errors.Is(err, operation.ErrDenied) {
			t.Fatalf("err %v", err)
		}
		e.lastRootEvent(t, audit.Denied, "denied")
		e.ports.runnerRefuses = false
		bot := authority.Principal{ID: "bot", Kind: authority.Automation}
		if err := e.runRoots(e.probedCtx(t, id, rootsOU1), id, bot, true, 2, rootsOU1); !errors.Is(err, operation.ErrDenied) {
			t.Fatalf("non-human: %v", err)
		}
		e.lastRootEvent(t, audit.Failure, "apply_failed")
		if err := e.runRoots(context.Background(), id, authority.Principal{}, true, 3, rootsOU1); !errors.Is(err, operation.ErrInvalid) {
			t.Fatalf("no actor: %v", err)
		}
		if len(e.stored(t, id)) != 0 {
			t.Fatalf("stored %v", e.stored(t, id))
		}
	})
}

// B4 and B13: one bad root refuses the whole list, audited with its code, under its own problem slug.
func TestManagedRootsRefusalsAudited(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		e.put(t, id, rootsOU1).want(t, 200)
		for _, c := range []struct {
			root, slug, reason string
			status             int
		}{
			{rootsGone, "managed-root-not-found", connection.ReasonRootNotFound, 404},
			{rootsHead, "managed-root-tier0", connection.ReasonRootTier0, 422},
			{rootsLeaf, "managed-root-not-container", connection.ReasonRootClass, 422},
		} {
			calls, n := e.conn.calls, len(e.rootEvents())
			a := e.put(t, id, rootsOU2, c.root)
			wantProblem(t, a, c.status, c.slug)
			if strings.Contains(a.raw, c.root) || !slices.Equal(e.stored(t, id), []string{rootsOU1}) || e.conn.calls != calls {
				t.Fatalf("%s: stored %v: %s", c.reason, e.stored(t, id), a.raw)
			}
			if len(e.rootEvents()) != n+1 {
				t.Fatalf("%s: %d events", c.reason, len(e.rootEvents())-n)
			}
			e.lastRootEvent(t, audit.Denied, c.reason)
		}
	})
}

// B5
func TestManagedRootsUncheckedRootRefused(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		for i, ctx := range []context.Context{
			context.Background(),         // no probe at all
			e.probedCtx(t, id, rootsOU2), // another set was probed
		} {
			var pr *operation.PlanRefusal
			if err := e.runRoots(ctx, id, rootsAdmin, true, i+1, rootsOU1); !errors.As(err, &pr) || pr.Code != "root_not_checked" {
				t.Fatalf("%d: %v", i, err)
			}
			e.lastRootEvent(t, audit.Denied, "root_not_checked")
		}
		if len(e.stored(t, id)) != 0 {
			t.Fatalf("stored %v", e.stored(t, id))
		}
	})
}

// B5 and B13: an unreadable root, and a connection never verified, answer probe unavailable.
func TestManagedRootsProbeErrorRefused(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		draft := e.create(t, 2)
		wantProblem(t, e.put(t, draft, rootsOU1), 503, "managed-roots-probe-unavailable")
		if len(e.probe.probed) != 0 {
			t.Fatalf("probed an unverified connection: %v", e.probe.probed)
		}
		id := e.verified(t, 1)
		e.probe.err = errors.New("dc unreachable")
		a := e.put(t, id, rootsOU1, rootsOU2)
		wantProblem(t, a, 503, "managed-roots-probe-unavailable")
		if strings.Contains(a.raw, "unreachable") || len(e.stored(t, id)) != 0 || len(e.probe.probed) != 1 {
			t.Fatalf("stored %v probed %v: %s", e.stored(t, id), e.probe.probed, a.raw)
		}
		e.lastRootEvent(t, audit.Failure, "plan_failed")
	})
}

// B6: the production connector source opens its own tenant transaction for the registry read, so the
// probe must run outside one. The source's own half is in directory/client (TestTunnelSource).
func TestManagedRootsProbeRunsOutsideTransaction(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		var got []error
		e.probe.during = func(ctx context.Context, tid tenant.ID, c connection.Connection) error {
			_, err := e.reg.Get(ctx, tid, c.ID)
			got = append(got, err)
			return nil
		}
		e.put(t, id, rootsOU1).want(t, 200)
		if len(got) != 1 || got[0] != nil {
			t.Fatalf("registry read during the probe = %v", got)
		}
	})
}

// B7
func TestManagedRootsStaleBefore(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		e.gate.before = func() {
			err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO public.connection_managed_roots (tenant_id, connection_id, root_guid, added_by, added_at)
					VALUES ($1::uuid, $2::uuid, $3, 'other', now())`, e.a.String(), id, rootsOU2)
				return err
			})
			if err != nil {
				t.Error(err)
			}
		}
		wantProblem(t, e.put(t, id, rootsOU1), 409, "conflict")
		if !slices.Equal(e.stored(t, id), []string{rootsOU2}) {
			t.Fatalf("overwritten: %v", e.stored(t, id))
		}
	})
}

// B9
func TestManagedRootsVerifyNotStarted(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		if _, err := e.reg.Transition(context.Background(), e.a, connection.ID(id), connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatal(err)
		}
		calls := e.conn.calls
		got := e.put(t, id, rootsOU1).want(t, 200)
		if got.body["verificationStarted"] != false || e.conn.calls != calls || !slices.Equal(e.stored(t, id), []string{rootsOU1}) {
			t.Fatalf("%s", got.raw)
		}
		// Rights health, not GET /health: that route is sync health of active and suspended connections.
		h, err := e.reg.Health(context.Background(), e.a, connection.ID(id), false, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(h.Families) == 0 || h.ReportsRead != rightstate.NotChecked {
			t.Fatalf("families %v, reports %v", h.Families, h.ReportsRead)
		}
		for _, f := range writechange.WriteFamilies() {
			if got := h.Family(f); got != rightstate.NotChecked {
				t.Errorf("family %v = %v after an unverified roots change", f, got)
			}
		}
	})
}

// B10 and B13
func TestManagedRootsInputBounds(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		many := make([]string, connection.MaxManagedRoots+1)
		for i := range many {
			many[i] = fmt.Sprintf("22222222-aaaa-4bbb-8ccc-%012d", i+1)
		}
		wantProblem(t, e.put(t, id, many...), 422, "too-many-managed-roots")
		for _, bad := range []string{"OU=x,DC=corp", "00000000-0000-0000-0000-000000000000"} {
			e.put(t, id, bad).want(t, 400)
		}
		if len(e.probe.probed) != 0 {
			t.Fatalf("probed refused input: %v", e.probe.probed)
		}
		entra, err := e.reg.Create(context.Background(), e.a, connection.New{Kind: connection.KindEntraTenant,
			DisplayName: "cloud", CredentialID: connection.CredentialID(rootsOU1)})
		if err != nil {
			t.Fatal(err)
		}
		wantProblem(t, e.put(t, string(entra.ID), rootsOU1), 409, "conflict")
		e.put(t, id, rootsOU1).want(t, 200)
		n := len(e.probe.probed)
		e.put(t, id).want(t, 200)
		if len(e.stored(t, id)) != 0 || len(e.probe.probed) != n {
			t.Fatalf("clear: %v, probed %v", e.stored(t, id), e.probe.probed[n:])
		}
	})
}

// B11
func TestManagedRootsSecondTenant(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		e.put(t, id, rootsOU1).want(t, 200)
		n := len(e.rootEvents())
		e.ports.p.Tenant = e.b.String()
		for _, a := range []routesAnswer{e.do(t, "GET", "/"+id+"/managed-roots", "", ""), e.put(t, id, rootsOU2),
			e.do(t, "POST", "/"+id+"/previews/update", "", rootsBody(rootsOU2))} {
			a.want(t, 404)
		}
		if !slices.Equal(e.stored(t, id), []string{rootsOU1}) || len(e.rootEvents()) != n {
			t.Fatalf("tenant A changed: %v", e.stored(t, id))
		}
		var rows int
		err := e.db.WithTenant(context.Background(), e.b, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.connection_managed_roots`).Scan(&rows)
		})
		if err != nil || rows != 0 {
			t.Fatalf("tenant B reads %d rows (%v)", rows, err)
		}
	})
}

// B14
func TestManagedRootsPreview(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		n := len(e.rootEvents())
		p := e.do(t, "POST", "/"+id+"/previews/update", "", rootsBody(rootsOU1)).want(t, 200)
		if !strings.Contains(p.raw, `"connectionId"`) || !strings.Contains(p.raw, `"field":"roots"`) || !strings.Contains(p.raw, rootsOU1) {
			t.Fatalf("preview: %s", p.raw)
		}
		refused := e.do(t, "POST", "/"+id+"/previews/update", "", rootsBody(rootsHead)).want(t, 200)
		if refused.str("outcome") != "refused" || !strings.Contains(refused.raw, connection.ReasonRootTier0) {
			t.Fatalf("refused: %s", refused.raw)
		}
		if len(e.stored(t, id)) != 0 || len(e.rootEvents()) != n {
			t.Fatalf("a preview wrote: %v", e.stored(t, id))
		}
	})
}

// B14
func TestManagedRootsUndoRefused(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		op := e.put(t, id, rootsOU1).want(t, 200).op
		for path, body := range map[string]string{
			"/operations/" + op + "/previews/undo": "",
			"/operations/" + op + "/undo":          `{"confirmations":[]}`,
		} {
			a := e.do(t, "POST", path, "", body)
			wantProblem(t, a, 409, "operation-not-undoable")
			if !strings.Contains(a.raw, `"irreversible"`) {
				t.Fatalf("%s: %s", path, a.raw)
			}
		}
		if !slices.Equal(e.stored(t, id), []string{rootsOU1}) {
			t.Fatalf("stored %v", e.stored(t, id))
		}
	})
}

// B16: an approval re-plans without the request's live reads, so a held change stores nothing.
func TestManagedRootsHeldApprovalFailsClosed(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.verified(t, 1)
		e.gate.hold = true
		held := e.put(t, id, rootsOU1).want(t, 202)
		var hash string
		err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT plan_hash FROM public.operations WHERE id = $1::uuid`, held.op).Scan(&hash)
		})
		if err != nil {
			t.Fatal(err)
		}
		e.gate.hold = false
		_, err = e.runner.ApproveStore(context.Background(), e.a, held.op, hash, operation.Approval{
			Principal: authority.Principal{ID: "boss", Kind: authority.Human}, Interactive: true, FreshStepUp: true})
		var pr *operation.PlanRefusal
		if !errors.As(err, &pr) || pr.Code != "root_not_checked" || len(e.stored(t, id)) != 0 {
			t.Fatalf("err %v, stored %v", err, e.stored(t, id))
		}
	})
}
