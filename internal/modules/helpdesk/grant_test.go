package helpdesk

import (
	"context"
	"encoding/json/v2"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// T-2144 acceptance 1: one verified challenge authorises the combined unlock + reset as ONE operation. It is
// bound to that operation and target, covers only the Actions named, and is spent once.
func Test_unlock_and_reset_grant_is_one_bound_operation(t *testing.T) {
	each(t, nil, func(t *testing.T, e *env) {
		c, _ := e.issue(t, tech, user, false)
		if err := e.verify(c.ID, tech, e.send.last()); err != nil {
			t.Fatal(err)
		}
		both := []string{"ad.user.resetPassword", "ad.user.unlock"}
		a := AuthoriseInput{Tenant: e.ten, Technician: tech, ChallengeID: c.ID, Target: Target{conn, user}, Actions: both, Operation: "op-1"}
		bad := a
		bad.Actions = []string{"ad.user.resetPassword", "ad.user.disable"}
		if _, err := e.v.Authorise(context.Background(), bad); !errors.Is(err, ErrRefused) {
			t.Fatalf("one foreign Action must refuse the whole grant: %v", err)
		}
		bad.Actions = nil
		if _, err := e.v.Authorise(context.Background(), bad); !errors.Is(err, ErrRefused) {
			t.Fatalf("no Actions: %v", err)
		}
		g, err := e.v.Authorise(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.v.Authorise(context.Background(), a); !errors.Is(err, ErrRefused) {
			t.Fatalf("a second spend of the challenge: %v", err)
		}
		mk := func(action, op, guid string) operation.Request {
			in, _ := json.Marshal(map[string]any{"connectionId": conn, "objectGuid": guid})
			return operation.Request{Tenant: e.ten, Action: operation.ActionID(action), Input: in, Operation: step.OperationID(op),
				Actor: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(tech), Kind: authority.Human}}}
		}
		for _, act := range both {
			if r, err := g.Bind(mk(act, "op-1", user)); err != nil || !r.FreshStepUp {
				t.Fatalf("%s in its operation: %v", act, err)
			}
		}
		for name, r := range map[string]operation.Request{
			"another operation": mk("ad.user.unlock", "op-2", user),
			"another target":    mk("ad.user.unlock", "op-1", user2),
			"another Action":    mk("ad.user.disable", "op-1", user),
		} {
			if _, err := g.Bind(r); !errors.Is(err, ErrRefused) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if ev := e.sink.kind(KindConsumed); len(ev) != 1 {
			t.Fatalf("consumed events = %d, want 1", len(ev))
		}
		if got := g.Actions(); len(got) != 2 {
			t.Fatalf("Actions = %v", got)
		}
	})
}
