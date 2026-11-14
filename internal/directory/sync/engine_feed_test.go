package sync_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"google.golang.org/protobuf/proto"
)

// feedCookie is a cookie of the shape the connector issues, distinguished by its state bytes.
func feedCookie(state string) *connectorv1.FeedCookie {
	u := uint64(1)
	return &connectorv1.FeedCookie{ProviderState: []byte(state), ProviderKind: connectorv1.ProviderKind_PROVIDER_KIND_AD, FormatVersion: 1,
		Issuer: &connectorv1.DcIdentity{DsaGuid: gid(0xd5a), InvocationId: gid(0x1d)}, HighestCommittedUsnBefore: &u}
}

// feedStep is what one fake feed call does: the batches it yields, then err.
type feedStep struct {
	batches []*connectorv1.ChangeBatch
	err     error
}

// fakeFeed plays one step per Read call and records every request. onBatch runs before each batch is handed over.
type fakeFeed struct {
	steps   []feedStep
	reqs    []client.FeedRequest
	onBatch func(i int)
}

func (f *fakeFeed) Read(ctx context.Context, _ tenant.ID, req client.FeedRequest, fn func(context.Context, *connectorv1.ChangeBatch) error) (client.FeedResult, error) {
	f.reqs = append(f.reqs, req)
	st := f.steps[0]
	f.steps = f.steps[1:]
	var res client.FeedResult
	for i, b := range st.batches {
		if f.onBatch != nil {
			f.onBatch(i)
		}
		if err := fn(ctx, b); err != nil {
			return res, errors.Join(client.ErrFeedHandler, err)
		}
		res.Batches++
		res.Cookie = b.GetCookieAfter()
	}
	return res, st.err
}

func batch(seq uint64, state string, complete bool, cs ...*connectorv1.ObjectChange) *connectorv1.ChangeBatch {
	return &connectorv1.ChangeBatch{Sequence: seq, Changes: cs, CookieAfter: feedCookie(state), CycleComplete: complete,
		Observed: &connectorv1.Observation{Dc: &connectorv1.DcIdentity{DsaGuid: gid(0xd5a)}}}
}

// guidReader serves ScopedSearch by objectGUID from a map and everything else from the fake connector. check
// runs when a by-GUID search arrives.
type guidReader struct {
	inner   *fakeConnector
	objects map[string]*connectorv1.DirectoryEntry
	err     error
	check   func()
	byGUID  int
	pins    []string
}

func (g *guidReader) Describe(ctx context.Context, in *connectorv1.DescribeRequest, o ...grpc.CallOption) (*connectorv1.DescribeResponse, error) {
	return g.inner.Describe(ctx, in, o...)
}

func (g *guidReader) ScopedSearch(ctx context.Context, in *connectorv1.ScopedSearchRequest, o ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.ScopedSearchResponse], error) {
	or := in.GetFilter().GetOr()
	if or == nil {
		return g.inner.ScopedSearch(ctx, in, o...)
	}
	g.byGUID++
	g.pins = append(g.pins, textOfWire(in.GetDc().GetPinnedDsaGuid()))
	if g.check != nil {
		g.check()
	}
	if g.err != nil {
		return nil, g.err
	}
	var es []*connectorv1.DirectoryEntry
	for _, k := range or.GetChildren() {
		if en := g.objects[textOfWire(k.GetEqual().GetValue().GetGuid())]; en != nil {
			es = append(es, en)
		}
	}
	nc := in.GetRoots()[0].GetGuid()
	return &listStream{resp: []*connectorv1.ScopedSearchResponse{
		{Event: &connectorv1.ScopedSearchResponse_Batch{Batch: &connectorv1.SearchBatch{Entries: es}}},
		{Event: &connectorv1.ScopedSearchResponse_RootCompleted{RootCompleted: &connectorv1.RootCompleted{Root: nc}}},
		{Event: &connectorv1.ScopedSearchResponse_Completed{Completed: &connectorv1.SearchCompleted{}}},
	}}, nil
}

type listStream struct {
	grpc.ClientStream
	resp []*connectorv1.ScopedSearchResponse
}

func (s *listStream) Recv() (*connectorv1.ScopedSearchResponse, error) {
	if len(s.resp) == 0 {
		return nil, io.EOF
	}
	r := s.resp[0]
	s.resp = s.resp[1:]
	return r, nil
}

func (s *listStream) CloseSend() error { return nil }

// feedRig is a rig whose domain has been read in full, so its cursor is incremental with no cookie.
func feedRig(t *testing.T, e *env, feed *fakeFeed, objs map[string]*connectorv1.DirectoryEntry) (*rig, *guidReader) {
	t.Helper()
	fo := newForest()
	fo.build(ncA, 1, 60, 10)
	r := e.rig(t, newFake(fo.doms...), ncA)
	gr := &guidReader{inner: r.fake, objects: objs}
	r.src.cc = gr
	if _, err := r.run(context.Background()); err != nil {
		t.Fatalf("FullCycle: %v", err)
	}
	r.eng.Feed, r.eng.FeedCursors, r.eng.Patches = feed, dsync.Store{}, dsync.NewIngester()
	return r, gr
}

func (r *rig) feed(ctx context.Context) (dsync.FeedReport, error) {
	return r.eng.FeedCycle(ctx, r.e.a, connection.ID(r.e.conn), r.leases)
}

// storedCookie is the DirSync cookie the cursor holds, decoded.
func (e *env) storedCookie(t *testing.T) string {
	t.Helper()
	var raw []byte
	err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT cookie FROM public.sync_cursors WHERE connection_id = $1::uuid`, string(e.conn)).Scan(&raw)
	})
	if err != nil {
		t.Fatalf("read cookie: %v", err)
	}
	if raw == nil {
		return ""
	}
	fc := &connectorv1.FeedCookie{}
	if err := proto.Unmarshal(raw, fc); err != nil {
		t.Fatalf("stored cookie: %v", err)
	}
	return string(fc.GetProviderState())
}

func (e *env) hasObject(t *testing.T, n uint64) bool {
	t.Helper()
	return e.count(t, `SELECT count(*) FROM public.directory_objects WHERE connection_id = $1::uuid AND object_guid = $2::uuid`, string(e.conn), gtext(n)) == 1
}

func newbie(n uint64) *connectorv1.DirectoryEntry {
	return entry(n, "CN=new,OU=x,DC=d1,DC=test", gid(ncA), attrs{}.classes("top", "person", "organizationalPerson", "user").
		with("sAMAccountName", txt("newbie")).with("objectSid", sidv(domSID(5000))).with("userAccountControl", i32(512)).with("primaryGroupID", i32(domUsers)))
}

// TestFeedCycleReadsAnUnseenObjectBeforeTheCursorAdvances is acceptance 1: a change for an object inventory
// has never seen, without a creation set, is read by GUID and ingested in the same cycle, and the cursor holds
// its old position while the read runs and moves only after the object is stored.
func TestFeedCycleReadsAnUnseenObjectBeforeTheCursorAdvances(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		const obj = ncA + 5000
		partial := live(obj, "CN=new,OU=x,DC=d1,DC=test", ncA, cset("sAMAccountName", txt("newbie")))
		feed := &fakeFeed{steps: []feedStep{
			{batches: []*connectorv1.ChangeBatch{batch(1, "c0", true)}},
			{batches: []*connectorv1.ChangeBatch{batch(1, "c1", true, partial)}},
			{batches: []*connectorv1.ChangeBatch{batch(1, "c2", true)}},
		}}
		r, gr := feedRig(t, e, feed, map[string]*connectorv1.DirectoryEntry{gtext(obj): newbie(obj)})
		ctx := context.Background()

		rep, err := r.feed(ctx)
		if err != nil || rep.Domains[0].Mode != dsync.FeedPrime || !rep.Domains[0].Completed {
			t.Fatalf("prime: %+v, %v", rep, err)
		}
		if got := e.storedCookie(t); got != "c0" {
			t.Fatalf("cookie after prime = %q", got)
		}
		if feed.reqs[0].Resume != nil {
			t.Fatal("the first call must prime, not resume")
		}

		var during string
		var existedDuring bool
		gr.check = func() { during, existedDuring = e.storedCookie(t), e.hasObject(t, obj) }
		rep, err = r.feed(ctx)
		if err != nil {
			t.Fatalf("resume: %v", err)
		}
		d := rep.Domains[0]
		if d.Mode != dsync.FeedResume || !d.Completed || d.NeedsRead != 1 || d.Read != 1 || d.ReadMissing != 0 {
			t.Fatalf("report = %+v", d)
		}
		if got := string(feed.reqs[1].Resume.GetProviderState()); got != "c0" {
			t.Fatalf("resumed from %q, want c0", got)
		}
		if during != "c0" {
			t.Fatalf("cookie while the object was being read = %q, want c0 (the cursor must not lead the data)", during)
		}
		if existedDuring {
			t.Fatal("a partial change must not store a row before the read")
		}
		if gr.byGUID != 1 || gr.pins[0] != gtext(0xd5a) {
			t.Fatalf("by-GUID searches = %d, pins %v: want one, pinned to the batch's DC", gr.byGUID, gr.pins)
		}
		if !e.hasObject(t, obj) {
			t.Fatal("the object was not ingested in the cycle")
		}
		if got := e.storedCookie(t); got != "c1" {
			t.Fatalf("cookie after the cycle = %q, want c1", got)
		}

		// The next cycle resumes from the cookie the read cycle ended at, and a quiet batch advances it.
		if _, err := r.feed(ctx); err != nil {
			t.Fatal(err)
		}
		if got := string(feed.reqs[2].Resume.GetProviderState()); got != "c1" || e.storedCookie(t) != "c2" {
			t.Fatalf("resume %q, stored %q", got, e.storedCookie(t))
		}
		if bytes.Contains(r.logs.Bytes(), []byte("c1")) && bytes.Contains(r.logs.Bytes(), []byte("provider_state")) {
			t.Fatal("log holds a cookie")
		}
	})
}

// TestFeedCycleKeepsTheCursorWhenTheReadFails: the apply is committed (a stored group would already grant
// nothing) but the cookie stays, so the same batch is delivered again and the object is read then.
func TestFeedCycleKeepsTheCursorWhenTheReadFails(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		const obj = ncA + 5000
		partial := live(obj, "CN=new,OU=x,DC=d1,DC=test", ncA, cset("sAMAccountName", txt("newbie")))
		feed := &fakeFeed{steps: []feedStep{
			{batches: []*connectorv1.ChangeBatch{batch(1, "c0", true)}},
			{batches: []*connectorv1.ChangeBatch{batch(1, "c1", true, partial)}},
			{batches: []*connectorv1.ChangeBatch{batch(1, "c1", true, partial)}},
		}}
		r, gr := feedRig(t, e, feed, map[string]*connectorv1.DirectoryEntry{gtext(obj): newbie(obj)})
		ctx := context.Background()
		if _, err := r.feed(ctx); err != nil {
			t.Fatal(err)
		}
		gr.err = status.Error(codes.Unavailable, "dc down: "+leakSentinel)
		_, err := r.feed(ctx)
		if err == nil {
			t.Fatal("a failed read must fail the cycle")
		}
		if bytes.Contains([]byte(err.Error()), []byte(leakSentinel)) {
			t.Fatalf("error carries directory text: %v", err)
		}
		if got := e.storedCookie(t); got != "c0" || e.hasObject(t, obj) {
			t.Fatalf("cookie %q, object stored %v: the cursor must stay put", got, e.hasObject(t, obj))
		}
		gr.err = nil
		if _, err := r.feed(ctx); err != nil {
			t.Fatalf("retry: %v", err)
		}
		if got := e.storedCookie(t); got != "c1" || !e.hasObject(t, obj) {
			t.Fatalf("after retry: cookie %q, stored %v", got, e.hasObject(t, obj))
		}
	})
}

// TestFeedCycleResyncsOnAStaleCookie: STALE_COOKIE moves the cursor to resync_required, drops the cookie and
// reports it; the next FeedCycle leaves the domain to FullCycle.
func TestFeedCycleResyncsOnAStaleCookie(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		stale := &client.StaleCookieError{Reason: connectorv1.ResyncReason_RESYNC_REASON_COOKIE_TOO_OLD}
		feed := &fakeFeed{steps: []feedStep{
			{batches: []*connectorv1.ChangeBatch{batch(1, "c0", true)}},
			{err: stale},
		}}
		r, _ := feedRig(t, e, feed, nil)
		ctx := context.Background()
		if _, err := r.feed(ctx); err != nil {
			t.Fatal(err)
		}
		rep, err := r.feed(ctx)
		if err != nil {
			t.Fatalf("a stale cookie is a resync, not an error: %v", err)
		}
		d := rep.Domains[0]
		if !d.Resync || d.Completed || d.ResyncReason != connectorv1.ResyncReason_RESYNC_REASON_COOKIE_TOO_OLD.String() {
			t.Fatalf("report = %+v", d)
		}
		cur, err := e.cursor(t)
		if err != nil || cur.State != dsync.StateResyncRequired || cur.HasCookie {
			t.Fatalf("cursor = %v, %v", cur, err)
		}
		rep, err = r.feed(ctx)
		if err != nil || rep.Domains[0].Mode != dsync.FeedFullNeeded || len(feed.reqs) != 2 {
			t.Fatalf("after resync: %+v, %v, %d feed calls", rep, err, len(feed.reqs))
		}
	})
}

func (e *env) cursor(t *testing.T) (dsync.Cursor, error) {
	t.Helper()
	var c dsync.Cursor
	err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
		cs, err := e.store.List(ctx, tx, e.conn)
		if err != nil || len(cs) != 1 {
			return errors.Join(err, errors.New("want one cursor"))
		}
		c = cs[0]
		return nil
	})
	return c, err
}

// TestFeedCycleStopsOnAnUnreachableIssuer: the cookie is kept (DM-19.I4) and the error says why.
func TestFeedCycleStopsOnAnUnreachableIssuer(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		feed := &fakeFeed{steps: []feedStep{
			{batches: []*connectorv1.ChangeBatch{batch(1, "c0", true)}},
			{err: &client.UnreachableDCError{}},
		}}
		r, _ := feedRig(t, e, feed, nil)
		ctx := context.Background()
		if _, err := r.feed(ctx); err != nil {
			t.Fatal(err)
		}
		_, err := r.feed(ctx)
		if !errors.Is(err, client.ErrUnreachableDC) {
			t.Fatalf("err = %v", err)
		}
		if cur, _ := e.cursor(t); cur.State != dsync.StateIncremental || e.storedCookie(t) != "c0" {
			t.Fatalf("cursor %v cookie %q", cur, e.storedCookie(t))
		}
	})
}
