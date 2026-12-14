//go:build linux

package ad

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/secret"
)

func sockopt(t *testing.T, c *net.TCPConn, opt int) int {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	if err := rc.Control(func(fd uintptr) { v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, opt) }); err != nil || gerr != nil {
		t.Fatalf("getsockopt: %v %v", err, gerr)
	}
	return v
}

func loopbackTCP(t *testing.T) *net.TCPConn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*net.TCPConn)
}

func TestTuneKeepAliveSetsIdleIntervalCount(t *testing.T) {
	c := loopbackTCP(t)
	if !tuneKeepAlive(c) {
		t.Fatal("a TCP conn was not tuned")
	}
	if got := sockopt(t, c, syscall.TCP_KEEPIDLE); got != 10 {
		t.Fatalf("idle %d, want 10", got)
	}
	if got := sockopt(t, c, syscall.TCP_KEEPINTVL); got != 5 {
		t.Fatalf("interval %d, want 5", got)
	}
	if got := sockopt(t, c, syscall.TCP_KEEPCNT); got != 3 {
		t.Fatalf("count %d, want 3", got)
	}
}

func TestTuneKeepAliveLeavesANonTCPConnAlone(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if tuneKeepAlive(a) {
		t.Fatal("a net.Pipe conn was reported as tuned")
	}
}

// A caller-supplied Dialer gets the tightened keepalive too.
type recordingDialer struct{ got *net.TCPConn }

func (r *recordingDialer) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, n, a)
	if tc, ok := c.(*net.TCPConn); ok {
		r.got = tc
	}
	return c, err
}

func TestDialTightensKeepAliveOnAnInjectedDialer(t *testing.T) {
	rd := &recordingDialer{}
	up := startFakeUpstream(t, 0)
	p, pool := startFaultProxy(t, up.dial, injectPlan{skip: 1 << 30})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := Open(ctx, Config{
		Servers: []string{p.Addr()}, RootCAs: pool, Timeout: 5 * time.Second, Dialer: rd,
		Credential: Credential{BindName: "svc@lab.test", Password: secret.FromBytes([]byte("pw"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if rd.got == nil {
		t.Fatal("the injected dialer was not used")
	}
	if got := sockopt(t, rd.got, syscall.TCP_KEEPIDLE); got != 10 {
		t.Fatalf("idle %d, want 10", got)
	}
}
