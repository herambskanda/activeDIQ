package operation

import (
	"context"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// fpRow is a row with a fingerprint, created age ago.
func (p *prig) fpRow(age string) string {
	p.t.Helper()
	id := newUUID()
	if err := p.insertRow(id, ""); err != nil {
		p.t.Fatal(err)
	}
	p.exec(`UPDATE public.operations SET idempotency_fp = $2, created_at = now() - $3::interval WHERE id = $1::uuid`,
		id, strings.Repeat("a", 64), age)
	return id
}

func (p *prig) hasFp(id string) bool {
	return p.count(`SELECT count(*)::text FROM public.operations WHERE id = $1::uuid AND idempotency_fp IS NOT NULL`, id) == 1
}

func TestIdemFpNulledAfter24hBySweep(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		old, fresh := p.fpRow("25 hours"), p.fpRow("23 hours")
		p.sweep()
		if p.hasFp(old) || !p.hasFp(fresh) {
			t.Fatalf("old kept = %v, fresh kept = %v", p.hasFp(old), p.hasFp(fresh))
		}
	})
}

func TestIdemFpPurgeSkipsLockedRows(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		locked, free := p.fpRow("25 hours"), p.fpRow("25 hours")
		ctx := context.Background()
		c, err := p.d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		if _, err := c.Exec(ctx, "BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(ctx, "SELECT 1 FROM public.operations WHERE id = $1::uuid FOR UPDATE", locked); err != nil {
			t.Fatal(err)
		}
		if err := purgeIdemFp(ctx, p.tn, p.r.txFor(p.tn), 1); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(ctx, "ROLLBACK"); err != nil {
			t.Fatal(err)
		}
		if !p.hasFp(locked) || p.hasFp(free) {
			t.Fatalf("locked kept = %v, free kept = %v", p.hasFp(locked), p.hasFp(free))
		}
	})
}

func TestIdemFpPurgeErrorDoesNotFailSubmit(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		old := p.fpRow("25 hours")
		p.exec(`CREATE FUNCTION public.block_purge() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$`)
		p.exec(`CREATE TRIGGER block_purge BEFORE UPDATE OF idempotency_fp ON public.operations FOR EACH ROW EXECUTE FUNCTION public.block_purge()`)
		req := p.req(itemIn{GUID: "g1", Want: "new"})
		req.IdempotencyKey = "k"
		if _, err := p.r.SubmitDirectory(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if !p.hasFp(old) {
			t.Fatal("the purge did not fail: the test proves nothing")
		}
	})
}
