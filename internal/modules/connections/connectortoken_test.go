package connections_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/connections"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// bound reads "component state/binding state/priority" of every component of the tenant, oldest first.
func (e *routesEnv) bound(t *testing.T) []string {
	t.Helper()
	var out []string
	if err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.id::text, c.state, b.state, b.priority FROM public.components c
			JOIN public.connector_bindings b ON b.tenant_id = c.tenant_id AND b.component_id = c.id ORDER BY c.created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, cs, bs string
			var p int
			if err := rows.Scan(&id, &cs, &bs, &p); err != nil {
				return err
			}
			out = append(out, fmt.Sprintf("%s %s/%s/%d", id, cs, bs, p))
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *routesEnv) count(t *testing.T, query string, args ...any) (n int) {
	t.Helper()
	if err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, query, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIssueTokenShownOnce(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		a := e.do(t, "POST", "/"+id+"/connector-token", routesKey(2), "").want(t, 201)
		tok := a.str("token")
		if !strings.HasPrefix(tok, "enr1.") || a.str("componentId") == "" || a.str("tokenId") == "" || a.str("expiresAt") == "" {
			t.Fatalf("issued %v", a.body["componentId"])
		}
		// Only the SHA-256 is stored.
		if e.count(t, `SELECT count(*) FROM public.enrollment_tokens WHERE token_hash = sha256(convert_to($1, 'UTF8'))`, tok) != 1 {
			t.Fatal("the stored hash is not the token's")
		}
		var named bool
		for _, ev := range e.rec.evs {
			all := fmt.Sprintf("%+v", ev)
			if strings.Contains(all, tok) {
				t.Fatalf("the token is in the %s audit event", ev.Kind)
			}
			if ev.Kind == connections.AuditEnrollmentIssued {
				named = ev.Actor.Requester.ID == "admin" && strings.Contains(all, a.str("componentId")) && strings.Contains(all, a.str("tokenId"))
			}
		}
		if !named {
			t.Fatal("no audit event naming the actor, component and token")
		}
		again := e.do(t, "POST", "/"+id+"/connector-token", routesKey(2), "").want(t, 409)
		if again.str("code") != "token_already_issued" || strings.Contains(again.raw, "enr1.") {
			t.Fatalf("replay %s", again.raw)
		}
		if n := e.count(t, `SELECT count(*) FROM public.enrollment_tokens`); n != 1 {
			t.Fatalf("%d tokens after a replay", n)
		}
	})
}

func TestIssueTokenNeedsStepUpAndPermission(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		e.ports.handlerStepped = false
		e.do(t, "POST", "/"+id+"/connector-token", routesKey(2), "").want(t, 401) // step-up required
		e.ports.handlerStepped, e.ports.runnerRefuses = true, true
		e.do(t, "POST", "/"+id+"/connector-token", routesKey(3), "").want(t, 403)
		e.ports.runnerRefuses = false
		e.do(t, "POST", "/7d5f9c1e-2a4b-4c8d-9e0f-1a2b3c4d5e6f/connector-token", routesKey(4), "").want(t, 404)
		if n := e.count(t, `SELECT count(*) FROM public.components`); n != 0 {
			t.Fatalf("%d components after refusals", n)
		}
	})
}

// The component, token and binding are one transaction.
func TestIssueWritesBindingInTx(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		if err := e.d.ExecOwner(context.Background(), `REVOKE INSERT ON public.connector_bindings FROM activediq_app`); err != nil {
			t.Fatal(err)
		}
		a := e.do(t, "POST", "/"+id+"/connector-token", routesKey(2), "").want(t, 500)
		if strings.Contains(a.raw, "enr1.") {
			t.Fatalf("a failed issue answered a token: %s", a.raw)
		}
		if n := e.count(t, `SELECT (SELECT count(*) FROM public.components) + (SELECT count(*) FROM public.enrollment_tokens)`); n != 0 {
			t.Fatalf("%d rows left by a failed binding", n)
		}
	})
}

func TestReissueSupersedesBinding(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		issue := func(n int) string {
			return e.do(t, "POST", "/"+id+"/connector-token", routesKey(n), "").want(t, 201).str("componentId")
		}
		first := issue(2)
		second := issue(3)
		if got, want := e.bound(t), []string{first + " removed/removed/0", second + " pending/active/0"}; strings.Join(got, ";") != strings.Join(want, ";") {
			t.Fatalf("after a reissue %v, want %v", got, want)
		}
		// An attached component keeps its binding and stays ahead of the new, unattached one.
		if err := e.d.ExecOwner(context.Background(), `ALTER TABLE public.components NO FORCE ROW LEVEL SECURITY;
			UPDATE public.components SET state = 'enrolled' WHERE state = 'pending';
			ALTER TABLE public.components FORCE ROW LEVEL SECURITY`); err != nil {
			t.Fatal(err)
		}
		third := issue(4)
		want := []string{first + " removed/removed/0", second + " enrolled/active/0", third + " pending/active/1"}
		if got := e.bound(t); strings.Join(got, ";") != strings.Join(want, ";") {
			t.Fatalf("beside an attached connector %v, want %v", got, want)
		}
	})
}

// A retried activation answers 200, whether or not the first one recorded a run of its own.
func TestActivateRetry(t *testing.T) {
	routesRun(t, func(t *testing.T, e *routesEnv) {
		id := e.create(t, 1)
		v := e.do(t, "POST", "/"+id+"/verify", routesKey(2), "").want(t, 200).object("verification").str("id")
		e.do(t, "POST", "/"+id+"/activate", routesKey(3), "").want(t, 200)
		events := len(e.rec.evs)
		for _, n := range []int{3, 4} { // the same key, and a client that drew a new one
			a := e.do(t, "POST", "/"+id+"/activate", routesKey(n), "").want(t, 200)
			if a.object("connection").str("state") != "active" || a.object("verification").str("id") != v || e.conn.calls != 1 {
				t.Fatalf("retry (%d calls): %s", e.conn.calls, a.raw)
			}
		}
		if len(e.rec.evs) != events {
			t.Fatal("a retried activation changed something")
		}
	})
}
