package connections_test

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"testing"
	"time"

	dirinv "github.com/skenzeriq/activediq/internal/directory/inventory"
	dirsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/modules/connections"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

type ackHolders map[authority.PrincipalID]bool

func (ackHolders) FactsQuery(_ authority.Chain, _ authz.Permission, t authority.TargetRef) authority.FactsQuery {
	return authority.FactsQuery{Target: t}
}

func (h ackHolders) Authorize(_ context.Context, c authority.Chain, p authz.Permission, _ authority.TargetRef, _ authority.Facts) error {
	if p == connections.MassDeleteAckPermission && h[c.Requester.ID] {
		return nil
	}
	return errors.New("not granted")
}

// Acceptance 1 (T-1298): a refused mass delete is acknowledged with a note; the note and the principal are
// audited; the allowance is one-shot, so a second refusal needs a new note.
func TestMassDeleteAcknowledge(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := refusedDraft(t, s) // a tenant with a connection; the Tier-0 action is not used
		act, err := connections.MassDeleteAcknowledge()
		if err != nil {
			t.Fatal(err)
		}
		reg, err := operation.NewRegistry(act)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: e.db, Audit: e.rec, Authz: ackHolders{"owner": true}, Registry: reg, Now: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		conn := dirinv.ConnectionID(e.conn.ID)
		var st dirsync.MassDeleteStore
		refuse := func() {
			t.Helper()
			if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
				return st.Refused(ctx, tx, conn, &dirinv.MassDeleteError{Gone: 300, Considered: 1198, Share: 0.2, Needed: 300.0 / 1198}, time.Now())
			}); err != nil {
				t.Fatal(err)
			}
		}
		allowance := func() (share float64, ok bool) {
			t.Helper()
			if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
				var err error
				share, _, ok, err = st.Allowance(ctx, tx, conn, time.Now())
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return
		}
		n := 0
		req := func(actor, note string, stepUp bool) operation.Request {
			n++
			in, _ := json.Marshal(connections.MassDeleteAckInput{ConnectionID: string(e.conn.ID), Note: note})
			return operation.Request{Tenant: e.tid, Actor: human(actor), Action: connections.MassDeleteAckActionID, Input: in,
				Operation: step.OperationID("op-md-" + string(rune('a'+n))), FreshStepUp: stepUp}
		}

		// Nothing refused yet: nothing to acknowledge.
		if _, err := runner.RunStore(ctx, req("owner", "decommissioned", true)); err == nil {
			t.Fatal("acknowledged a refusal that does not exist")
		}
		refuse()
		for _, c := range []struct {
			name string
			r    operation.Request
		}{{"no step-up", req("owner", "x", false)}, {"no permission", req("bob", "x", true)}, {"empty note", req("owner", "  ", true)}} {
			if _, err := runner.RunStore(ctx, c.r); err == nil {
				t.Errorf("%s: accepted", c.name)
			}
			if _, ok := allowance(); ok {
				t.Fatalf("%s: an allowance exists", c.name)
			}
		}

		if _, err := runner.RunStore(ctx, req("owner", "Branch domain decommissioned, ticket 4711", true)); err != nil {
			t.Fatal(err)
		}
		ev := e.rec.last()
		note := ""
		for _, ch := range ev.Changes {
			if ch.Attribute == "note" {
				note = ch.After[0]
			}
		}
		if ev.Kind != connections.AuditMassDeleteAcknowledged || ev.Outcome != audit.Success || ev.Actor.Requester.ID != "owner" || note != "Branch domain decommissioned, ticket 4711" {
			t.Fatalf("audit event %+v", ev)
		}
		if share, ok := allowance(); !ok || share < 0.29 || share > 0.31 { // 300/1198 + 5 %
			t.Fatalf("allowance = %v, %v", share, ok)
		}
		// A second acknowledgement of the same refusal is refused.
		if _, err := runner.RunStore(ctx, req("owner", "again", true)); err == nil {
			t.Fatal("an acknowledged refusal was acknowledged twice")
		}
		// Spending it and refusing again needs a new note.
		if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
			_, id, _, err := st.Allowance(ctx, tx, conn, time.Now())
			if err != nil {
				return err
			}
			return st.Spend(ctx, tx, id, time.Now())
		}); err != nil {
			t.Fatal(err)
		}
		if _, ok := allowance(); ok {
			t.Fatal("the allowance survived being spent")
		}
		refuse()
		if _, ok := allowance(); ok {
			t.Fatal("a new refusal inherited the old note")
		}
		if _, err := runner.RunStore(ctx, req("owner", "second, new note", true)); err != nil {
			t.Fatal(err)
		}
		if _, ok := allowance(); !ok {
			t.Fatal("no allowance after the second note")
		}
	})
}
