package service

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/skenzeriq/activediq/internal/connector/refusal"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// ErrCredentialRefused is what an opener wraps when the DC refused the connector's credential. With no
// Guard the Redialer latches it and never binds again until the process restarts, so it cannot lock the
// account out. With a Guard the latch is the Guard's: it holds until the credential files change (or the
// process restarts), and the Redialer only reads it.
var ErrCredentialRefused = errors.New("service: the directory refused the connector's credential")

var errOtherDirectory = errors.New("service: the new session is for another forest or account")

const (
	openTimeout  = 10 * time.Second
	firstBackoff = 2 * time.Second
	maxBackoff   = 10 * time.Second
)

// FailureClass is how the opener tells a Guard that an open failed (or worked).
type FailureClass int

const (
	// OpenOK: the open worked; the Guard resets its count of consecutive unlisted failures.
	OpenOK FailureClass = iota
	// CredentialRefused: the DC refused the credential; binding again counts towards lockout.
	CredentialRefused
	// CredentialUnclassified: a KDC error outside the table; the Guard latches after repeats.
	CredentialUnclassified
)

// Guard is the one latch of "the credential is refused" shared by every open of the connector, the
// Redialer's and the per-DC reads'. It is declared here because internal/compose/connector imports this
// package, so the concrete Guard lives there and is injected. The opener, the only caller of Record,
// passes the fingerprint of the credential files taken BEFORE the open. The Redialer only calls
// Latched, so nothing is counted twice.
type Guard interface {
	// Latched reports whether binds are held off, and why (text without values). It clears itself when
	// the credential files have changed since the refusal.
	Latched() (bool, string)
	Record(class FailureClass, fingerprint string)
}

// RedialOption configures a Redialer.
type RedialOption func(*Redialer)

// WithGuard makes the Redialer hold off every open while g is latched. A nil g is no guard.
func WithGuard(g Guard) RedialOption { return func(r *Redialer) { r.guard = g } }

// Backend is one directory session and the connector served over it.
type Backend struct {
	Server connectorv1.ConnectorServer
	// Dead reports that the session's connection is gone. It must not block on a request in flight.
	Dead  func() bool
	Close func()
	// Identity and Self are the forest and the account of the session: a later session must match
	// the first one.
	Identity *connectorv1.DirectoryIdentity
	Self     dn.ObjectRef
}

// Redialer is a ConnectorServer that opens a new directory session when the current one has died: a
// DC restart, an idle disconnect, a cancelled request. A call that finds the session dead is served on
// a new one. No call is ever retried, read or write. Only a request starts an open: one at a time,
// with a backoff after a failure, and none at all while the Guard is latched (after a refused credential
// it stays latched until the credential files change). With no Guard, a refused credential latches until
// the process restarts.
type Redialer struct {
	connectorv1.UnimplementedConnectorServer // ReadReplicationStatus, which Service does not serve either

	open   func(context.Context) (Backend, error)
	now    func() time.Time
	base   context.Context // the opens run under it, not under a caller's context
	cancel context.CancelFunc

	identity *connectorv1.DirectoryIdentity
	self     string

	mu      sync.Mutex
	cur     *Backend
	stale   *Backend // the last session that died, already closed: only its Server's Describe cache is used
	opening *attempt
	retryAt time.Time
	guard   Guard // nil: the Redialer latches an ErrCredentialRefused itself, until restart
	refused bool  // with no Guard only: the DC refused the credential
	backoff time.Duration
	closed  bool
}

// attempt is one open in flight. srv is set before done is closed, and stays nil on failure.
type attempt struct {
	done chan struct{}
	srv  connectorv1.ConnectorServer
}

// NewRedialer opens the first session now, so a DC that is down at start still fails the start. The
// opener's errors are logged: they must carry no values. The first open is not behind the Guard: the
// opener checks it.
func NewRedialer(ctx context.Context, open func(context.Context) (Backend, error), opts ...RedialOption) (*Redialer, error) {
	b, err := open(ctx)
	if err != nil {
		return nil, err
	}
	self, err := b.Self.ForRequest()
	if err != nil {
		b.Close()
		return nil, errors.New("service: the session has no self reference")
	}
	base, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r := &Redialer{open: open, now: time.Now, base: base, cancel: cancel, identity: b.Identity, self: self, cur: &b}
	for _, o := range opts {
		o(r)
	}
	return r, nil
}

// Server is the ConnectorServer to mount: the Redialer itself.
func (r *Redialer) Server() connectorv1.ConnectorServer { return r }

// Close closes the session and any session still being opened. Later calls are refused.
func (r *Redialer) Close() {
	r.mu.Lock()
	cur, opening := r.cur, r.opening
	r.cur, r.stale, r.closed = nil, nil, true
	r.mu.Unlock()
	r.cancel()
	if cur != nil {
		cur.Close()
	}
	if opening != nil {
		<-opening.done
	}
}

func unreachable() error {
	return refusal.New(connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC,
		connectorv1.RetryAdvice_RETRY_ADVICE_SAME_DC_AFTER_BACKOFF, "redial", "domain controller unreachable")
}

// session returns the server of a live session, opening one if the current one has died.
func (r *Redialer) session(ctx context.Context) (connectorv1.ConnectorServer, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, unreachable()
	}
	if r.cur != nil && !r.cur.Dead() {
		srv := r.cur.Server
		r.mu.Unlock()
		return srv, nil
	}
	dead := r.cur
	r.cur = nil
	if dead != nil {
		r.stale = dead
	}
	a := r.opening
	if a == nil && !r.latched() && !r.now().Before(r.retryAt) {
		a = &attempt{done: make(chan struct{})}
		r.opening = a
		go r.reopen(a)
	}
	r.mu.Unlock()
	if dead != nil {
		dead.Close()
	}
	if a == nil { // inside the backoff: refuse at once
		return nil, unreachable()
	}
	select {
	case <-a.done:
	case <-ctx.Done():
		return nil, refusal.New(connectorv1.ErrorCode_ERROR_CODE_CANCELLED,
			connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "redial", "call cancelled")
	}
	if a.srv == nil {
		return nil, unreachable()
	}
	return a.srv, nil
}

// latched reports whether no open may start. It is called with r.mu held: the Guard answers from memory
// and re-reads its files at most once a second.
func (r *Redialer) latched() bool {
	if r.guard == nil {
		return r.refused
	}
	latched, _ := r.guard.Latched()
	return latched
}

func (r *Redialer) reopen(a *attempt) {
	ctx, cancel := context.WithTimeout(r.base, openTimeout)
	defer cancel()
	b, err := r.open(ctx)
	if err == nil {
		if self, serr := b.Self.ForRequest(); serr != nil || self != r.self || !proto.Equal(b.Identity, r.identity) {
			b.Close()
			err = errOtherDirectory
		}
	}

	r.mu.Lock()
	closed := r.closed
	switch {
	case closed:
	case err != nil:
		if r.guard == nil && errors.Is(err, ErrCredentialRefused) {
			r.refused = true
		} else {
			r.backoff = min(max(2*r.backoff, firstBackoff), maxBackoff)
			r.retryAt = r.now().Add(r.backoff)
		}
	default:
		r.cur, a.srv = &b, b.Server
		r.backoff, r.retryAt = 0, time.Time{}
	}
	r.opening = nil
	r.mu.Unlock()

	switch {
	case closed:
		if err == nil {
			b.Close()
		}
	case err != nil:
		slog.Warn("connector: directory session not reopened", "err", err)
	default:
		slog.Info("connector: directory session reopened")
	}
	close(a.done)
}

// The nine methods Service serves, each on a live session.

func (r *Redialer) VerifyConnection(req *connectorv1.VerifyConnectionRequest, st grpc.ServerStreamingServer[connectorv1.VerifyConnectionResponse]) error {
	srv, err := r.session(st.Context())
	if err != nil {
		return err
	}
	return srv.VerifyConnection(req, st)
}

func (r *Redialer) Read(req *connectorv1.ReadRequest, st grpc.ServerStreamingServer[connectorv1.ReadResponse]) error {
	srv, err := r.session(st.Context())
	if err != nil {
		return err
	}
	return srv.Read(req, st)
}

func (r *Redialer) ScopedSearch(req *connectorv1.ScopedSearchRequest, st grpc.ServerStreamingServer[connectorv1.ScopedSearchResponse]) error {
	srv, err := r.session(st.Context())
	if err != nil {
		return err
	}
	return srv.ScopedSearch(req, st)
}

func (r *Redialer) ReadPerDC(req *connectorv1.ReadPerDCRequest, st grpc.ServerStreamingServer[connectorv1.ReadPerDCResponse]) error {
	srv, err := r.session(st.Context())
	if err != nil {
		return err
	}
	return srv.ReadPerDC(req, st)
}

func (r *Redialer) ChangeFeed(req *connectorv1.ChangeFeedRequest, st grpc.ServerStreamingServer[connectorv1.ChangeFeedResponse]) error {
	srv, err := r.session(st.Context())
	if err != nil {
		return err
	}
	return srv.ChangeFeed(req, st)
}

func (r *Redialer) Describe(ctx context.Context, req *connectorv1.DescribeRequest) (*connectorv1.DescribeResponse, error) {
	srv, err := r.session(ctx)
	if err != nil {
		// CC-DESC-05: with no DC reachable, a connector that has described before answers from its cache
		// (health UNAVAILABLE, the per-DC errors); the dead session's service holds that cache.
		// A latched credential is not an unreachable DC: it is refused like every other call.
		r.mu.Lock()
		stale, latched := r.stale, r.latched()
		r.mu.Unlock()
		if stale == nil || latched || ctx.Err() != nil {
			return nil, err
		}
		return stale.Server.Describe(ctx, req)
	}
	return srv.Describe(ctx, req)
}

func (r *Redialer) DescribeSchema(req *connectorv1.DescribeSchemaRequest, st grpc.ServerStreamingServer[connectorv1.DescribeSchemaResponse]) error {
	srv, err := r.session(st.Context())
	if err != nil {
		return err
	}
	return srv.DescribeSchema(req, st)
}

func (r *Redialer) Plan(ctx context.Context, req *connectorv1.PlanRequest) (*connectorv1.PlanResponse, error) {
	srv, err := r.session(ctx)
	if err != nil {
		return nil, err
	}
	return srv.Plan(ctx, req)
}

func (r *Redialer) Apply(ctx context.Context, req *connectorv1.ApplyRequest) (*connectorv1.ApplyResponse, error) {
	srv, err := r.session(ctx)
	if err != nil {
		return nil, err
	}
	return srv.Apply(ctx, req)
}
