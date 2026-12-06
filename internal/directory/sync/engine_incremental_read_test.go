package sync_test

import (
	"bytes"
	"context"
	"io"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/skenzeriq/activediq/internal/platform/store"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Acceptance 1 of T-1319: the incremental cycle reads, by objectGUID, the objects a batch's apply could not
// complete, and the cursor moves only after they are stored. The directory is the fake connector; what a real DC
// answers to the by-GUID filter is proved on Samba (lab) and Windows (T-1282).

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

func (g *guidReader) DescribeSchema(ctx context.Context, in *connectorv1.DescribeSchemaRequest, o ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.DescribeSchemaResponse], error) {
	return g.inner.DescribeSchema(ctx, in, o...)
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

// readRig is an incRig whose connector also answers the by-GUID search from objs.
func (e *env) readRig(t *testing.T, objs map[string]*connectorv1.DirectoryEntry) (*incRig, *guidReader) {
	t.Helper()
	r := e.incRig(t, 40)
	gr := &guidReader{inner: r.fake, objects: objs}
	r.src.cc = gr
	return r, gr
}

func partialNew(obj uint64) *connectorv1.ObjectChange {
	return live(obj, "CN=new,OU=x,DC=d1,DC=test", ncA, cset("sAMAccountName", txt("newbie")))
}

// TestIncrementalReadsAnUnseenObjectBeforeTheCursorAdvances is acceptance 1: a change for an object inventory
// has never seen, without a creation set, is read by GUID and ingested in the same cycle, and the cursor holds
// its old position while the read runs and moves only after the object is stored.
func TestIncrementalReadsAnUnseenObjectBeforeTheCursorAdvances(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		const obj = ncA + 5000
		r, gr := e.readRig(t, map[string]*connectorv1.DirectoryEntry{gtext(obj): newbie(obj)})
		r.feed.script = []feedCall{prime("p"), delivers("c", []*connectorv1.ObjectChange{partialNew(obj)})}
		var during string
		var existedDuring bool
		gr.check = func() { during, existedDuring = e.storedCookie(t), e.hasObject(t, obj) }

		rep := r.mustCycle(t)
		if !rep.Completed || rep.NeedsRead != 1 || rep.Read != 1 || rep.ReadMissing != 0 || len(rep.Resyncs) != 0 {
			t.Fatalf("report = %+v", rep)
		}
		if during != "p.1" {
			t.Fatalf("cookie while the object was being read = %q, want p.1 (the cursor must not lead the data)", during)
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
		if got := e.storedCookie(t); got != "c.1" {
			t.Fatalf("cookie after the cycle = %q, want c.1", got)
		}
		if bytes.Contains(r.logs.Bytes(), []byte("provider_state")) {
			t.Fatal("log holds a cookie")
		}
	})
}

// TestIncrementalKeepsTheCursorWhenTheReadFails: the apply is committed (a stored group would already grant
// nothing) but the cookie stays, so the same batch is delivered again and the object is read then.
func TestIncrementalKeepsTheCursorWhenTheReadFails(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		const obj = ncA + 5000
		r, gr := e.readRig(t, map[string]*connectorv1.DirectoryEntry{gtext(obj): newbie(obj)})
		ch := []*connectorv1.ObjectChange{partialNew(obj)}
		r.feed.script = []feedCall{prime("p"), delivers("c", ch), delivers("c", ch)}
		gr.err = status.Error(codes.Unavailable, "dc down: "+leakSentinel)
		_, err := r.cycle(t)
		if err == nil {
			t.Fatal("a failed read must fail the cycle")
		}
		if bytes.Contains([]byte(err.Error()), []byte(leakSentinel)) {
			t.Fatalf("error carries directory text: %v", err)
		}
		if got := e.storedCookie(t); got != "p.1" || e.hasObject(t, obj) {
			t.Fatalf("cookie %q, object stored %v: the cursor must stay put", got, e.hasObject(t, obj))
		}
		gr.err = nil
		r.mustCycle(t)
		if got := e.storedCookie(t); got != "c.1" || !e.hasObject(t, obj) {
			t.Fatalf("after retry: cookie %q, stored %v", got, e.hasObject(t, obj))
		}
	})
}

// TestIncrementalAnObjectGoneBeforeTheReadIsCountedMissing: the search returns nothing for it (deleted since;
// its deletion follows on the feed), nothing is invented and the cursor advances.
func TestIncrementalAnObjectGoneBeforeTheReadIsCountedMissing(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		const obj = ncA + 5000
		r, _ := e.readRig(t, nil)
		r.feed.script = []feedCall{prime("p"), delivers("c", []*connectorv1.ObjectChange{partialNew(obj)})}
		rep := r.mustCycle(t)
		if rep.NeedsRead != 1 || rep.Read != 0 || rep.ReadMissing != 1 || e.hasObject(t, obj) || e.storedCookie(t) != "c.1" {
			t.Fatalf("report = %+v, stored %v, cookie %q", rep, e.hasObject(t, obj), e.storedCookie(t))
		}
	})
}

func (g *guidReader) Read(ctx context.Context, in *connectorv1.ReadRequest, o ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.ReadResponse], error) {
	return g.inner.Read(ctx, in, o...)
}
