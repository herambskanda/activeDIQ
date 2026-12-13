package service

// M1-F3: the Redialer replaces a dead directory session before the next call, never replays a call, and
// never hammers a DC that is down or that refused the credential.

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/skenzeriq/activediq/internal/connector/refusal"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// fakeSession is one opened backend: it records the calls it served and how often it was closed.
type fakeSession struct {
	connectorv1.UnimplementedConnectorServer
	dead   atomic.Bool
	closes atomic.Int32
	during func() error // runs inside every call; its error is the call's
	mu     sync.Mutex
	calls  []string
}

func (f *fakeSession) call(name string) error {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.mu.Unlock()
	if f.during != nil {
		return f.during()
	}
	return nil
}

func (f *fakeSession) served() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeSession) Describe(context.Context, *connectorv1.DescribeRequest) (*connectorv1.DescribeResponse, error) {
	return &connectorv1.DescribeResponse{}, f.call("Describe")
}
func (f *fakeSession) Plan(context.Context, *connectorv1.PlanRequest) (*connectorv1.PlanResponse, error) {
	return &connectorv1.PlanResponse{}, f.call("Plan")
}
func (f *fakeSession) Apply(context.Context, *connectorv1.ApplyRequest) (*connectorv1.ApplyResponse, error) {
	return &connectorv1.ApplyResponse{}, f.call("Apply")
}
func (f *fakeSession) Read(*connectorv1.ReadRequest, grpc.ServerStreamingServer[connectorv1.ReadResponse]) error {
	return f.call("Read")
}
func (f *fakeSession) ScopedSearch(*connectorv1.ScopedSearchRequest, grpc.ServerStreamingServer[connectorv1.ScopedSearchResponse]) error {
	return f.call("ScopedSearch")
}
func (f *fakeSession) ReadPerDC(*connectorv1.ReadPerDCRequest, grpc.ServerStreamingServer[connectorv1.ReadPerDCResponse]) error {
	return f.call("ReadPerDC")
}
func (f *fakeSession) ChangeFeed(*connectorv1.ChangeFeedRequest, grpc.ServerStreamingServer[connectorv1.ChangeFeedResponse]) error {
	return f.call("ChangeFeed")
}
func (f *fakeSession) DescribeSchema(*connectorv1.DescribeSchemaRequest, grpc.ServerStreamingServer[connectorv1.DescribeSchemaResponse]) error {
	return f.call("DescribeSchema")
}
func (f *fakeSession) VerifyConnection(*connectorv1.VerifyConnectionRequest, grpc.ServerStreamingServer[connectorv1.VerifyConnectionResponse]) error {
	return f.call("VerifyConnection")
}

type ctxStream[T any] struct {
	grpc.ServerStream
	ctx context.Context
}

func (s ctxStream[T]) Context() context.Context { return s.ctx }
func (s ctxStream[T]) Send(*T) error            { return nil }

// everyCall invokes each RPC the connector service serves.
var everyCall = map[string]func(context.Context, *Redialer) error{
	"Describe": func(ctx context.Context, r *Redialer) error {
		_, err := r.Describe(ctx, &connectorv1.DescribeRequest{})
		return err
	},
	"Plan": func(ctx context.Context, r *Redialer) error {
		_, err := r.Plan(ctx, &connectorv1.PlanRequest{})
		return err
	},
	"Apply": func(ctx context.Context, r *Redialer) error {
		_, err := r.Apply(ctx, &connectorv1.ApplyRequest{})
		return err
	},
	"Read": func(ctx context.Context, r *Redialer) error {
		return r.Read(&connectorv1.ReadRequest{}, ctxStream[connectorv1.ReadResponse]{ctx: ctx})
	},
	"ScopedSearch": func(ctx context.Context, r *Redialer) error {
		return r.ScopedSearch(&connectorv1.ScopedSearchRequest{}, ctxStream[connectorv1.ScopedSearchResponse]{ctx: ctx})
	},
	"ReadPerDC": func(ctx context.Context, r *Redialer) error {
		return r.ReadPerDC(&connectorv1.ReadPerDCRequest{}, ctxStream[connectorv1.ReadPerDCResponse]{ctx: ctx})
	},
	"ChangeFeed": func(ctx context.Context, r *Redialer) error {
		return r.ChangeFeed(&connectorv1.ChangeFeedRequest{}, ctxStream[connectorv1.ChangeFeedResponse]{ctx: ctx})
	},
	"DescribeSchema": func(ctx context.Context, r *Redialer) error {
		return r.DescribeSchema(&connectorv1.DescribeSchemaRequest{}, ctxStream[connectorv1.DescribeSchemaResponse]{ctx: ctx})
	},
	"VerifyConnection": func(ctx context.Context, r *Redialer) error {
		return r.VerifyConnection(&connectorv1.VerifyConnectionRequest{}, ctxStream[connectorv1.VerifyConnectionResponse]{ctx: ctx})
	},
}

func forest(b byte) *connectorv1.DirectoryIdentity {
	return &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: &connectorv1.Guid{Value: []byte{b}}}}}
}

func account(t *testing.T, b byte) dn.ObjectRef {
	t.Helper()
	g, err := guid.FromBytes([]byte{b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	return dn.GUIDRef(g)
}

// fixture scripts the opener and the clock.
type fixture struct {
	t        *testing.T
	r        *Redialer
	opens    atomic.Int32
	now      atomic.Int64 // nanoseconds past the epoch
	mu       sync.Mutex
	sessions []*fakeSession
	fail     error
	block    chan struct{} // when set, an open waits for it (or for its context)
	identity *connectorv1.DirectoryIdentity
	self     dn.ObjectRef
	deadline time.Duration // time left on the last open's context
}

func (f *fixture) open(ctx context.Context) (Backend, error) {
	f.opens.Add(1)
	f.mu.Lock()
	block, fail, identity, self := f.block, f.fail, f.identity, f.self
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return Backend{}, ctx.Err()
		}
	}
	if fail != nil {
		return Backend{}, fail
	}
	s := &fakeSession{}
	f.mu.Lock()
	f.sessions = append(f.sessions, s)
	f.mu.Unlock()
	return Backend{Server: s, Dead: s.dead.Load, Close: func() { s.closes.Add(1) }, Identity: identity, Self: self}, nil
}

func (f *fixture) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fixture) session(i int) *fakeSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessions[i]
}

func (f *fixture) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

func (f *fixture) advance(d time.Duration) { f.now.Add(int64(d)) }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, identity: forest(1), self: account(t, 1)}
	r, err := NewRedialer(context.Background(), f.open)
	if err != nil {
		t.Fatal(err)
	}
	epoch := time.Unix(1_700_000_000, 0)
	r.now = func() time.Time { return epoch.Add(time.Duration(f.now.Load())) }
	f.r = r
	t.Cleanup(r.Close)
	return f
}

func (f *fixture) read(ctx context.Context) error { return everyCall["Read"](ctx, f.r) }

func wantUnreachable(t *testing.T, err error) {
	t.Helper()
	var rf *refusal.Refusal
	if !errors.As(err, &rf) || rf.Code() != connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC ||
		rf.Err.GetRetry() != connectorv1.RetryAdvice_RETRY_ADVICE_SAME_DC_AFTER_BACKOFF {
		t.Fatalf("err = %v, want UNREACHABLE_DC, retry after backoff", err)
	}
}

func TestRedialFirstOpenIsEager(t *testing.T) {
	down := errors.New("open directory session: code DC_UNREACHABLE")
	if _, err := NewRedialer(context.Background(), func(context.Context) (Backend, error) { return Backend{}, down }); !errors.Is(err, down) {
		t.Fatalf("err = %v, want the opener's own error: a DC that is down at boot fails the boot", err)
	}
}

func TestRedialDeadSessionIsReplacedBeforeTheCall(t *testing.T) {
	f := newFixture(t)
	for name, call := range everyCall {
		old := f.session(f.count() - 1)
		old.dead.Store(true)
		if err := call(context.Background(), f.r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		fresh := f.session(f.count() - 1)
		if fresh == old || len(old.served()) > 1 || old.closes.Load() != 1 {
			t.Fatalf("%s: old served %v and closed %d times", name, old.served(), old.closes.Load())
		}
		if got := fresh.served(); len(got) != 1 || got[0] != name {
			t.Fatalf("%s: the new session served %v", name, got)
		}
	}
	if f.opens.Load() != int32(len(everyCall)+1) {
		t.Fatalf("opens = %d", f.opens.Load())
	}
}

func TestRedialNeverReplaysACall(t *testing.T) {
	for _, name := range []string{"Apply", "Read"} {
		f := newFixture(t)
		first := f.session(0)
		broke := errors.New("the connection broke mid-call")
		first.during = func() error { first.dead.Store(true); return broke }
		if err := everyCall[name](context.Background(), f.r); err != broke {
			t.Fatalf("%s: err = %v, want the error unchanged", name, err)
		}
		if len(first.served()) != 1 || f.count() != 1 {
			t.Fatalf("%s: ran %v on %d sessions, want exactly once", name, first.served(), f.count())
		}
		if err := f.read(context.Background()); err != nil || f.count() != 2 {
			t.Fatalf("%s: next call: %v, sessions %d", name, err, f.count())
		}
	}
}

func TestRedialHealthySessionIsKept(t *testing.T) {
	f := newFixture(t)
	nf := refusal.New(connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "t", "pin mismatch")
	f.session(0).during = func() error { return nf }
	for range 3 {
		if err := f.read(context.Background()); err != nf {
			t.Fatalf("err = %v, want the refusal unchanged", err)
		}
	}
	if f.opens.Load() != 1 || f.session(0).closes.Load() != 0 {
		t.Fatalf("opens = %d closes = %d, want the same session", f.opens.Load(), f.session(0).closes.Load())
	}
}

func TestRedialOpenIsSingleFlightAndBackedOff(t *testing.T) {
	f := newFixture(t)
	block := make(chan struct{})
	f.set(func() { f.block, f.fail = block, errors.New("code DC_UNREACHABLE") })
	f.session(0).dead.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { first <- f.read(ctx) }()
	waitFor(t, func() bool { return f.opens.Load() == 2 })
	// A cancelled caller returns at once, even the one whose request started the open.
	cancel()
	select {
	case err := <-first:
		var rf *refusal.Refusal
		if !errors.As(err, &rf) || rf.Code() != connectorv1.ErrorCode_ERROR_CODE_CANCELLED {
			t.Fatalf("cancelled caller: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled waiter did not return")
	}
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- f.read(context.Background()) }()
	}
	time.Sleep(20 * time.Millisecond) // let them queue; the count below holds either way
	close(block)
	wg.Wait()
	close(errs)
	for err := range errs {
		wantUnreachable(t, err)
	}
	if f.opens.Load() != 2 {
		t.Fatalf("opens = %d, want one open for all of them (the open outlives the caller that started it)", f.opens.Load())
	}
	if d := f.deadline; d <= 0 || d > 10*time.Second {
		t.Fatalf("open deadline = %v, want a bound of 10 s", d)
	}

	f.set(func() { f.block = nil })
	for _, wait := range []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second} {
		before := f.opens.Load()
		f.advance(wait - time.Millisecond)
		wantUnreachable(t, f.read(context.Background()))
		if f.opens.Load() != before {
			t.Fatalf("an open started inside the %v backoff", wait)
		}
		f.advance(time.Millisecond)
		wantUnreachable(t, f.read(context.Background()))
		if f.opens.Load() != before+1 {
			t.Fatalf("no open after the %v backoff", wait)
		}
	}
	// The DC comes back, and a later failure starts again from 2 s.
	f.set(func() { f.fail = nil })
	f.advance(10 * time.Second)
	if err := f.read(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.set(func() { f.fail = errors.New("down again") })
	f.session(f.count() - 1).dead.Store(true)
	wantUnreachable(t, f.read(context.Background()))
	before := f.opens.Load()
	f.advance(2 * time.Second)
	wantUnreachable(t, f.read(context.Background()))
	if f.opens.Load() != before+1 {
		t.Fatal("the backoff did not reset to 2 s after a good session")
	}
}

func TestRedialRefusedCredentialDoesNotHammerTheDC(t *testing.T) {
	f := newFixture(t)
	f.set(func() { f.fail = fmt.Errorf("code BIND_FAILED: %w", ErrCredentialRefused) })
	f.session(0).dead.Store(true)
	wantUnreachable(t, f.read(context.Background()))
	for range 29 { // steady traffic
		f.advance(10 * time.Second)
		wantUnreachable(t, f.read(context.Background()))
	}
	if f.opens.Load() != 2 {
		t.Fatalf("binds = %d, want none after the refusal", f.opens.Load()-1)
	}
	// A wait would only slow a lockout: the counter resets after the reset window since the last
	// failed bind, so a bind every wait never lets it reset. A refusal stands until restart.
	for range 3 {
		f.advance(24 * time.Hour)
		wantUnreachable(t, f.read(context.Background()))
	}
	if f.opens.Load() != 2 {
		t.Fatalf("opens = %d, want no bind after a refusal, however long the wait", f.opens.Load())
	}
	// The CC-DESC-05 cache is for unreachable DCs only: a latched credential refuses Describe too.
	wantUnreachable(t, everyCall["Describe"](context.Background(), f.r))
}

// CC-DESC-05: with no DC reachable, Describe is answered by the dead session's cache.
func TestRedialDescribeAnswersFromTheDeadSessionWhenUnreachable(t *testing.T) {
	f := newFixture(t)
	f.set(func() { f.fail = errors.New("no DC reachable") })
	f.session(0).dead.Store(true)
	wantUnreachable(t, f.read(context.Background()))
	if err := everyCall["Describe"](context.Background(), f.r); err != nil {
		t.Fatalf("Describe = %v, want the cached answer", err)
	}
}

func TestRedialRefusesAnotherDirectory(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"another forest":  func(f *fixture) { f.identity = forest(2) },
		"another account": func(f *fixture) { f.self = account(f.t, 2) },
		"no self ref":     func(f *fixture) { f.self = dn.ObjectRef{} },
	} {
		f := newFixture(t)
		f.set(func() { change(f) })
		f.session(0).dead.Store(true)
		wantUnreachable(t, f.read(context.Background()))
		other := f.session(1)
		if other.closes.Load() != 1 || len(other.served()) != 0 {
			t.Fatalf("%s: closed %d, served %v", name, other.closes.Load(), other.served())
		}
		// And the comparison stays against the first session, not the refused one.
		f.advance(2 * time.Second)
		wantUnreachable(t, f.read(context.Background()))
		f.set(func() { f.identity, f.self = forest(1), account(f.t, 1) })
		f.advance(4 * time.Second)
		if err := f.read(context.Background()); err != nil {
			t.Fatalf("%s: back on the same directory: %v", name, err)
		}
	}
}

func TestRedialCloseRefusesAndLeaksNothing(t *testing.T) {
	f := newFixture(t)
	f.r.Close()
	f.r.Close()
	wantUnreachable(t, f.read(context.Background()))
	if f.opens.Load() != 1 || f.session(0).closes.Load() != 1 {
		t.Fatalf("opens = %d closes = %d", f.opens.Load(), f.session(0).closes.Load())
	}

	// Close while an open is in flight, with an opener that ignores its context and still succeeds.
	var opens, closes atomic.Int32
	release := make(chan struct{})
	var dead atomic.Bool
	r, err := NewRedialer(context.Background(), func(context.Context) (Backend, error) {
		if opens.Add(1) > 1 {
			<-release
		}
		return Backend{Server: &fakeSession{}, Dead: dead.Load, Close: func() { closes.Add(1) }, Identity: forest(1), Self: account(t, 1)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	dead.Store(true)
	waiter := make(chan error, 1)
	go func() { waiter <- everyCall["Read"](context.Background(), r) }()
	waitFor(t, func() bool { return opens.Load() == 2 })
	closed := make(chan struct{})
	go func() { r.Close(); close(closed) }()
	waitFor(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.closed })
	close(release)
	<-closed
	wantUnreachable(t, <-waiter)
	if closes.Load() != 2 {
		t.Fatalf("closes = %d, want both sessions closed when Close returns", closes.Load())
	}
}

func TestRedialForwardsEveryServedMethod(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "service.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var served, listed []string
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv == nil {
			continue
		}
		if st, ok := fd.Recv.List[0].Type.(*ast.StarExpr); ok {
			if id, ok := st.X.(*ast.Ident); ok && id.Name == "server" {
				served = append(served, fd.Name.Name)
			}
		}
	}
	for name := range everyCall {
		listed = append(listed, name)
	}
	sort.Strings(served)
	sort.Strings(listed)
	if len(served) == 0 || strings.Join(served, ",") != strings.Join(listed, ",") {
		t.Fatalf("service.go serves %v, the Redialer is tested for %v: forward the new method and add it to everyCall", served, listed)
	}
	f := newFixture(t)
	for name, call := range everyCall {
		if err := call(context.Background(), f.r); err != nil {
			t.Errorf("%s is not forwarded: %v", name, err)
		}
	}
	if got := len(f.session(0).served()); got != len(everyCall) {
		t.Errorf("the session served %d of %d calls", got, len(everyCall))
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

// fakeGuard is a service.Guard scripted by the test. It counts Record calls: the Redialer must make none.
type fakeGuard struct {
	mu      sync.Mutex
	latched bool
	reads   int
	records int
}

func (g *fakeGuard) Latched() (bool, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reads++
	return g.latched, "credential refused"
}

func (g *fakeGuard) Record(FailureClass, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.records++
}

func (g *fakeGuard) set(latched bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.latched = latched
}

func (g *fakeGuard) recorded() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.records
}

func newGuardedFixture(t *testing.T, g Guard) *fixture {
	t.Helper()
	f := &fixture{t: t, identity: forest(1), self: account(t, 1)}
	r, err := NewRedialer(context.Background(), f.open, WithGuard(g))
	if err != nil {
		t.Fatal(err)
	}
	epoch := time.Unix(1_700_000_000, 0)
	r.now = func() time.Time { return epoch.Add(time.Duration(f.now.Load())) }
	f.r = r
	t.Cleanup(r.Close)
	return f
}

// While the guard is latched the Redialer makes no open call, however long the wait; when it clears
// (the guard saw a changed keytab) exactly one open follows; and the Redialer never records.
func TestRedialLatchHoldsAndClearsOnTheGuard(t *testing.T) {
	g := &fakeGuard{latched: true}
	f := newGuardedFixture(t, g)
	f.session(0).dead.Store(true)
	for range 5 {
		wantUnreachable(t, f.read(context.Background()))
		f.advance(24 * time.Hour)
	}
	if f.opens.Load() != 1 {
		t.Fatalf("opens = %d, want none while latched", f.opens.Load()-1)
	}
	g.set(false)
	if err := f.read(context.Background()); err != nil {
		t.Fatalf("after the clear: %v", err)
	}
	if f.opens.Load() != 2 {
		t.Fatalf("opens = %d, want exactly one after the clear", f.opens.Load())
	}
	if g.recorded() != 0 {
		t.Fatalf("the Redialer recorded %d times, want 0", g.recorded())
	}
}

// After the clear, concurrent callers share one open (single flight is kept) and nothing is replayed.
func TestRedialSingleFlightAfterLatchClear(t *testing.T) {
	g := &fakeGuard{latched: true}
	f := newGuardedFixture(t, g)
	f.session(0).dead.Store(true)
	wantUnreachable(t, f.read(context.Background()))
	g.set(false)
	block := make(chan struct{})
	f.set(func() { f.block = block })
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- f.read(context.Background()) }()
	}
	waitFor(t, func() bool { return f.opens.Load() == 2 })
	time.Sleep(20 * time.Millisecond)
	close(block)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if f.opens.Load() != 2 {
		t.Fatalf("opens = %d, want one shared open", f.opens.Load())
	}
	if got := f.session(f.count() - 1).served(); len(got) != 10 {
		t.Fatalf("calls served = %d, want 10, each once (no replay)", len(got))
	}
}

// With a guard, a failed open is only backed off by the Redialer, whatever the opener returned: the
// latch is the guard's, set by the opener's Record. The Redialer never records or latches itself.
func TestRedialWithGuardNeverLatchesOrRecordsItself(t *testing.T) {
	g := &fakeGuard{}
	f := newGuardedFixture(t, g)
	f.set(func() { f.fail = fmt.Errorf("code BIND_FAILED: %w", ErrCredentialRefused) })
	f.session(0).dead.Store(true)
	wantUnreachable(t, f.read(context.Background()))
	f.advance(2 * time.Second)
	wantUnreachable(t, f.read(context.Background()))
	if f.opens.Load() != 3 {
		t.Fatalf("opens = %d, want a retry after the backoff (the guard, not the Redialer, latches)", f.opens.Load())
	}
	if g.recorded() != 0 {
		t.Fatalf("the Redialer recorded %d times, want 0", g.recorded())
	}
}
