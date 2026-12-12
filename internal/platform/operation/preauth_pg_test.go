package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// failScope fails the test when the inventory is asked: a replay must not reach preauth.
type failScope struct{ t *testing.T }

func (f failScope) InventoryFacts(context.Context, store.Tx, tenant.ID, []authority.FactsQuery) ([]InventoryFacts, error) {
	f.t.Error("a replay reached the inventory")
	return nil, errors.New("asked")
}

type downPinner struct{ t *testing.T }

func (d downPinner) Pin(context.Context, string, authority.NamingContextID, string) (DCPin, error) {
	d.t.Error("a replay reached the pinner")
	return DCPin{}, errors.New("down")
}

// A retry of a keyed submit that already succeeded returns the original operation with no Addressed,
// preauth, pin or directory read: it survives a DC outage and an inventory that no longer knows the object.
func TestReplayWhileDcDownReturnsOriginal(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		first := p.req(itemIn{GUID: "g1", Want: "new"})
		first.IdempotencyKey = "k-replay"
		a, err := p.r.SubmitDirectory(context.Background(), first)
		if err != nil || a.Duplicate {
			t.Fatal(err, a)
		}
		p.r.cfg.Scope, p.r.cfg.Pinner = failScope{t}, downPinner{t}
		again, err := p.r.SubmitDirectory(context.Background(), first)
		if err != nil || !again.Duplicate || again.Operation != a.Operation {
			t.Fatalf("replay = %+v, %v", again, err)
		}
	})
}

// scopeNone knows no object.
type scopeNone struct{}

func (scopeNone) InventoryFacts(_ context.Context, _ store.Tx, _ tenant.ID, qs []authority.FactsQuery) ([]InventoryFacts, error) {
	return make([]InventoryFacts, len(qs)), nil
}

// A refused object is a uniform not-found: no operation row, no DC chosen.
func TestSubmitPreauthRefusalLeavesNoRow(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.r.cfg.Scope, p.r.cfg.Pinner = scopeNone{}, downPinner{t}
		_, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("submit = %v, want ErrNotFound", err)
		}
		if n := p.owner(`SELECT count(*)::text FROM public.operations`)[0]; n != "0" {
			t.Fatalf("operations rows = %s", n)
		}
	})
}

// A refusal leaves one denial event (reason preauth_refused, the ref as submitted) and the same uniform
// not-found as an object that does not exist. UNRUN: needs PostgreSQL.
func TestPreauthRefusalAuditedDenial(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.r.cfg.Scope, p.r.cfg.Pinner = scopeNone{}, downPinner{t}
		_, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrDenied) {
			t.Fatalf("submit = %v, want the uniform ErrNotFound", err)
		}
		if n := p.events("directory.user.changed"); n != 1 {
			t.Fatalf("denial events = %d, want 1", n)
		}
		got := p.owner(`SELECT (position('preauth_refused'::bytea in envelope) > 0)::text || (position('dc=example'::bytea in envelope) > 0)::text
FROM public.audit_event WHERE kind = 'directory.user.changed'`)[0]
		if got != "truefalse" {
			t.Fatalf("event has reason preauth_refused and no naming context = %s", got)
		}
	})
}

// The row is born with its pin, chosen before Plan by firstPin from the resolved naming context.
func TestSubmitRowBornWithPin(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.owner(`SELECT pins::text FROM public.operations WHERE id = $1::uuid`, string(sub.Operation))[0]; got != `{"dc=example": "dc1.example.test"}` {
			t.Fatalf("pins = %s", got)
		}
	})
}
