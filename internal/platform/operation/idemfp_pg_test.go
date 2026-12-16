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

// With no sweep running, a keyed submit purges old fingerprints and an unkeyed one does not.
func TestKeyedSubmitPurgesOldFingerprints(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		old := p.fpRow("25 hours")
		req := p.req(itemIn{GUID: "g1", Want: "new"})
		if _, err := p.r.SubmitDirectory(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if !p.hasFp(old) {
			t.Fatal("an unkeyed submit purged")
		}
		req.IdempotencyKey = "k"
		if _, err := p.r.SubmitDirectory(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if p.hasFp(old) {
			t.Fatal("a keyed submit did not purge")
		}
	})
}

func TestIdemFpPurgeErrorDoesNotFailSubmit(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		p := newPRig(t, srv, rigOpt{})
		old := p.fpRow("25 hours")
		// A sequence survives the rollback: it proves the purge was attempted.
		p.exec(`CREATE SEQUENCE public.purge_tried`)
		p.exec(`CREATE FUNCTION public.block_purge() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN PERFORM nextval('public.purge_tried'); RAISE EXCEPTION 'injected'; END $$`)
		p.exec(`CREATE TRIGGER block_purge BEFORE UPDATE OF idempotency_fp ON public.operations FOR EACH ROW EXECUTE FUNCTION public.block_purge()`)
		req := p.req(itemIn{GUID: "g1", Want: "new"})
		req.IdempotencyKey = "k"
		if _, err := p.r.SubmitDirectory(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if tried := p.owner(`SELECT is_called::text FROM public.purge_tried`)[0]; tried != "true" || !p.hasFp(old) {
			t.Fatalf("purge attempted = %s, fingerprint kept = %v: the test proves nothing", tried, p.hasFp(old))
		}
	})
}
