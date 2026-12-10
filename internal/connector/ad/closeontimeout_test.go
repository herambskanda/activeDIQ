package ad

// M2a-F1 S3: a link that goes silent is detected. Keepalive covers the idle cut; CloseOnTimeout covers
// the cut with a request in flight (go-ldap fails only that request and leaves the socket open).

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/secret"
)

func silentSession(t *testing.T, closeOnTimeout bool, d ContextDialer) (*Session, *fakeUpstream) {
	t.Helper()
	up := startFakeUpstream(t, 0)
	p, pool := startFaultProxy(t, up.dial, injectPlan{skip: 1 << 30})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := Open(ctx, Config{
		Servers: []string{p.Addr()}, RootCAs: pool, Timeout: 300 * time.Millisecond,
		CloseOnTimeout: closeOnTimeout, Dialer: d,
		Credential: Credential{BindName: "svc@lab.test", Password: secret.FromBytes([]byte("pw"))},
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, up
}

func TestCloseOnTimeoutMakesTheSessionDead(t *testing.T) {
	s, up := silentSession(t, true, nil)
	up.silent.Store(true)
	start := time.Now()
	if _, err := s.RootDSE(context.Background()); err == nil {
		t.Fatal("a request the DC never answered succeeded")
	}
	waitDead(t, s)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Dead() took %v after a 300 ms request timeout", d)
	}
}

// Control, and the recorded go-ldap v3.4.13 behaviour: without the option a request timeout fails the
// request and leaves the connection open, so Dead() stays false. Nothing changes for any caller.
func TestRequestTimeoutAloneLeavesTheSessionAlive(t *testing.T) {
	s, up := silentSession(t, false, nil)
	up.silent.Store(true)
	if _, err := s.RootDSE(context.Background()); err == nil {
		t.Fatal("a request the DC never answered succeeded")
	}
	time.Sleep(600 * time.Millisecond) // twice the timeout: a closing option would have fired by now
	if s.Dead() {
		t.Fatal("the session closed itself with CloseOnTimeout off")
	}
}

// An answered request does not close the connection, however many follow.
func TestCloseOnTimeoutLeavesAnAnsweredSessionAlone(t *testing.T) {
	s, _ := silentSession(t, true, nil)
	for i := 0; i < 3; i++ {
		if _, err := s.RootDSE(context.Background()); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		time.Sleep(400 * time.Millisecond) // longer than the timeout between calls
	}
	if s.Dead() {
		t.Fatal("an idle, healthy session was closed")
	}
}

func TestDeadlineConnClosesWhenAWriteIsNeverAnswered(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newDeadlineConn(a, 100*time.Millisecond)
	go func() { buf := make([]byte, 8); b.Read(buf) }() // the peer takes the bytes and goes silent
	if _, err := c.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 8)); readDone <- err }()
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("read succeeded on a silent peer")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the connection was not closed after the timeout")
	}
}

func TestDeadlineConnStaysOpenWhenAnswered(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newDeadlineConn(a, 100*time.Millisecond)
	defer c.Close()
	go func() {
		buf := make([]byte, 8)
		for {
			if _, err := b.Read(buf); err != nil {
				return
			}
			b.Write([]byte("ok"))
		}
	}()
	for i := 0; i < 3; i++ {
		if _, err := c.Write([]byte("req")); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 8)); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// go-ldap must see the TLS connection itself: without its state there is no channel binding and every
// Kerberos bind fails. An idle connection must also outlive Timeout after the handshake.
func TestCloseOnTimeoutKeepsTheTLSState(t *testing.T) {
	s, _ := silentSession(t, true, nil)
	time.Sleep(600 * time.Millisecond) // twice the session's Timeout, with nothing in flight
	if s.Dead() {
		t.Fatal("an idle session was closed")
	}
	if _, ok := s.conn.TLSConnectionState(); !ok {
		t.Fatal("no TLS state under CloseOnTimeout")
	}
}

// answeredConn delivers the reply to a Write, to a reader that sees it, before that Write returns.
type answeredConn struct {
	net.Conn
	reply, read chan struct{}
	closed      atomic.Bool
}

func (c *answeredConn) Write(p []byte) (int, error) {
	c.reply <- struct{}{}
	<-c.read
	return len(p), nil
}

func (c *answeredConn) Read(p []byte) (int, error) {
	<-c.reply
	return copy(p, "ok"), nil
}

func (c *answeredConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestDeadlineConnReplyReadBeforeWriteReturns(t *testing.T) {
	inner := &answeredConn{reply: make(chan struct{}), read: make(chan struct{})}
	c := newDeadlineConn(inner, 100*time.Millisecond)
	go func() {
		_, _ = c.Read(make([]byte, 8))
		close(inner.read)
	}()
	if _, err := c.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // three times the timeout: the answered request owes nothing
	if inner.closed.Load() {
		t.Fatal("a stale timer closed an answered connection")
	}
}
