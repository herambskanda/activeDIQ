package operation

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// seedStep writes one operation with one step holding plan, the operation 90 days
// old, the step stepAge days old: the window is read on the step.
func (p *prig) seedStep(n int, state string, plan StepPlan, stepAge int) string {
	p.t.Helper()
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", n+1)
	body, err := json.Marshal(plan, json.Deterministic(true))
	if err != nil {
		p.t.Fatal(err)
	}
	p.exec(`INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, via, state, created_at)
VALUES ($1::uuid, $2::uuid, 'ad.user.set', 1, 'api', 'alice', 'human', '[{"ID":"tok","Kind":"api_token"}]', 'succeeded', now() - interval '90 days')`, p.tn.String(), id)
	p.exec(`INSERT INTO public.operation_items (tenant_id, operation_id, item_no, state, target) VALUES ($1::uuid, $2::uuid, 0, 'succeeded', '{}')`, p.tn.String(), id)
	p.exec(`INSERT INTO public.operation_steps (tenant_id, operation_id, item_no, step_no, state, plan, digest, updated_at)
VALUES ($1::uuid, $2::uuid, 0, 0, $3, $4::jsonb, decode(repeat('00', 32), 'hex'), now() - make_interval(days => $5))`, p.tn.String(), id, state, string(body), stepAge)
	return id
}

func TestWriteHistory(t *testing.T) {
	const conn, user, group, made = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002",
		"aaaaaaaa-0000-4000-8000-000000000003", "aaaaaaaa-0000-4000-8000-000000000004"
	on := func(guid, kind string, diff ...Change) StepPlan {
		sp := StepPlan{Kind: kind, Diff: diff}
		sp.Target.Connection, sp.Target.GUID = conn, guid
		return sp
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.seedStep(0, "verified", on(user, "ad.user.resetPassword", Change{Attribute: "~secret", Secret: true}), 1)
		p.seedStep(1, "undone", on(user, "ad.object.update", Change{Attribute: "mail", After: []string{"x@example.test"}}), 1)
		p.seedStep(2, "verify_failed", on(group, "ad.group.addMember", Change{Attribute: "~member", After: []string{user}}), 1)
		p.seedStep(3, "verified", on(group, kindMemberRemove, Change{Attribute: "~member", After: []string{user}}), 1)
		p.seedStep(4, "verified", on(user, "ad.object.update", Change{Attribute: "mail"}), 31)
		p.seedStep(5, "planned", on(user, "ad.object.update", Change{Attribute: "mail"}), 1)
		created := p.seedStep(6, "verified", on("", "ad.object.create", Change{Attribute: "userPrincipalName"}, Change{Attribute: "~secret", Secret: true}), 1)
		p.exec(`INSERT INTO public.operation_directory_refs (tenant_id, operation_id, item_no, step_no, connection_id, naming_context, object_guid, class, kind)
VALUES ($1::uuid, $2::uuid, 0, 0, $3, 'nc', $4::uuid, 'user', 'create')`, p.tn.String(), created, conn, made)
		p.seedStep(7, "failed", on("", "ad.object.create", Change{Attribute: "userPrincipalName"}), 1)

		read := func(tn tenant.ID) []HistoryWrite {
			var out []HistoryWrite
			if err := p.db.WithTenant(context.Background(), tn, func(ctx context.Context, tx store.Tx) error {
				var err error
				out, err = WriteHistory(ctx, tx, tn, time.Now().Add(-sockPuppetWindow))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return out
		}
		var got []string
		for _, w := range read(p.tn) {
			if !w.By("alice") || !w.By("tok") || w.By("bob") {
				t.Fatalf("chain: %+v", w)
			}
			switch {
			case w.Unresolved:
				got = append(got, "unresolved")
			case slices.Contains(w.Members, user):
				got = append(got, "member "+w.Object)
			case w.Credential && w.Binding:
				got = append(got, "create "+w.Object)
			case w.Credential:
				got = append(got, "password "+w.Object)
			case w.Binding:
				got = append(got, "binding "+w.Object)
			}
		}
		slices.Sort(got)
		want := []string{"binding " + user, "create " + made, "member " + group, "password " + user, "unresolved"}
		if !slices.Equal(got, want) {
			t.Fatalf("history = %v, want %v", got, want)
		}
		other := tenanttest.Seed(t, p.d.ExecOwner, "B")
		if h := read(other); len(h) != 0 {
			t.Fatalf("another tenant sees %v", h)
		}
	})
}
