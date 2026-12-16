package workflow

import (
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func awaitingKernel() *fakeKernel {
	return &fakeKernel{status: operation.Status{State: operation.OpAwaitingApproval, PlanHash: planHash}}
}

// The requester's withdrawal cancels the operation; a repeat answers 200 and changes nothing.
func TestWithdrawCancel(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := awaitingKernel()
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if w := r.get(alice, "/requests/"+id); !strings.Contains(w.Body.String(), `"canWithdraw":false`) {
			t.Errorf("read rig without a kernel offers withdraw: %s", w.Body)
		}
		if w := send(srv, alice, "GET", "/requests/"+id, ""); !strings.Contains(w.Body.String(), `"canWithdraw":true`) {
			t.Errorf("not offered: %s", w.Body)
		}
		if code, body := decide(srv, alice, id, "withdraw", `{}`); code != 200 || !strings.Contains(body, `"canWithdraw":false`) {
			t.Fatalf("withdraw: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "cancelled 0" || k.cancelled != 1 || len(k.expired) != 0 {
			t.Errorf("state %q, cancels %d, expiries %d", got, k.cancelled, len(k.expired))
		}
		if !k.log.has(kindWithdrawn, audit.Success, "") {
			t.Error("not audited")
		}
		if code, body := decide(srv, alice, id, "withdraw", `{}`); code != 200 || k.cancelled != 1 {
			t.Errorf("second: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "cancelled 0" {
			t.Errorf("after the repeat: %q", got)
		}
	})
}

// A workflow.admin's withdrawal of another's Request goes through the kernel's system path.
func TestAdminWithdrawExpireRequest(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := awaitingKernel()
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if code, body := decide(srv, admin, id, "withdraw", `{"reason":"duplicate"}`); code != 400 {
			t.Errorf("unrecordable reason: %d %s", code, body)
		}
		k.expire = operation.ErrExpireNotAwait
		if code, body := decide(srv, admin, id, "withdraw", `{}`); code != 409 {
			t.Errorf("released operation: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 0" {
			t.Errorf("after refusals: %q", got)
		}
		k.expire = nil
		if code, body := decide(srv, admin, id, "withdraw", `{}`); code != 200 {
			t.Fatalf("withdraw: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "withdrawn 0" || k.cancelled != 0 || len(k.expired) != 1 {
			t.Fatalf("state %q, cancels %d, expiries %d", got, k.cancelled, len(k.expired))
		}
		if e := k.expired[0]; e.Reason != operation.ExpireWithdrawnByAdmin || e.RequestRef != id || string(e.Admin.ID) != admin {
			t.Errorf("expiry: %+v", e)
		}
	})
}

// An assignee is refused and audited, a stranger sees no Request, and a released operation is left alone.
func TestWithdrawRefusals(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := awaitingKernel()
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if code, body := decide(srv, bob, id, "withdraw", `{}`); code != 403 || !k.log.has(kindWithdrawn, audit.Denied, "not_permitted") {
			t.Errorf("assignee: %d %s", code, body)
		}
		if code, body := decide(srv, eve, id, "withdraw", `{}`); code != 404 {
			t.Errorf("stranger: %d %s", code, body)
		}
		k.status.State = operation.OpRunning
		if code, body := decide(srv, alice, id, "withdraw", `{}`); code != 409 {
			t.Errorf("running operation: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 0" || k.cancelled != 0 || len(k.expired) != 0 {
			t.Errorf("state %q, cancels %d, expiries %d", got, k.cancelled, len(k.expired))
		}
	})
}

// An operation already cancelled with its Request still open is recorded and audited.
func TestWithdrawAlreadyCancelledOperation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := awaitingKernel()
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		k.status.State = operation.OpCancelled
		if code, body := decide(srv, alice, id, "withdraw", `{}`); code != 200 {
			t.Fatalf("withdraw: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "cancelled 0" || k.cancelled != 0 || !k.log.has(kindWithdrawn, audit.Success, "") {
			t.Errorf("state %q, cancels %d", got, k.cancelled)
		}
	})
}
