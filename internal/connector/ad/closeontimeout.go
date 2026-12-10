package ad

import (
	"net"
	"sync"
	"time"
)

// Detecting a silent cut (M2a-F1 S3).
//
// go-ldap v3.4.13, verified from the module source (conn.go, the MessageTimeout case of processMessages
// and Close): when the request timeout set with Conn.SetTimeout fires, go-ldap fails only that one
// message with ErrorNetwork "ldap: connection timed out" and drops its context. It does not close the
// connection, so Conn.IsClosing stays false and Session.Dead() stays false for a link that went
// silent with a request in flight. TCP keepalive does not help here: it does not probe while
// unacknowledged data is in flight (https://man7.org/linux/man-pages/man7/tcp.7.html). A request
// with no answer therefore needs a close from our side. deadlineConn does it at the transport, so
// every request path is covered without a change at each call site.
//
// Limit: it bounds a request that gets no byte back at all. Once any byte of a reply has arrived the
// request counts as answered; a link that dies halfway through a reply is not bounded here.

// Keepalive for the idle case: a cut with nothing in flight is seen after idle + interval*count =
// 10 s + 5 s * 3 = 25 s (https://pkg.go.dev/net#KeepAliveConfig).
const (
	keepAliveIdle     = 10 * time.Second
	keepAliveInterval = 5 * time.Second
	keepAliveCount    = 3
)

// tuneKeepAlive applies the keepalive above when c is a *net.TCPConn. A conn from an injected dialer
// that is not TCP (a pipe, a proxy wrapper) is left alone and the result is false.
func tuneKeepAlive(c net.Conn) bool {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	return tc.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable: true, Idle: keepAliveIdle, Interval: keepAliveInterval, Count: keepAliveCount,
	}) == nil
}

// deadlineConn closes the connection when a write is not followed by any read within timeout. Only
// the first unanswered write arms the timer; any bytes read disarm it.
type deadlineConn struct {
	net.Conn
	timeout time.Duration
	mu      sync.Mutex
	timer   *time.Timer
}

func newDeadlineConn(c net.Conn, timeout time.Duration) *deadlineConn {
	return &deadlineConn{Conn: c, timeout: timeout}
}

// Write arms the timer BEFORE the bytes leave: the reply can be read before Write returns, and a timer
// armed after that read would be disarmed by nothing and close a healthy connection.
func (d *deadlineConn) Write(p []byte) (int, error) {
	d.mu.Lock()
	armed := d.timer == nil
	if armed {
		d.timer = time.AfterFunc(d.timeout, func() { d.Conn.Close() })
	}
	d.mu.Unlock()
	n, err := d.Conn.Write(p)
	if armed && n == 0 && err != nil {
		d.disarm() // nothing was sent, so no reply is owed
	}
	return n, err
}

func (d *deadlineConn) Read(p []byte) (int, error) {
	n, err := d.Conn.Read(p)
	if n > 0 {
		d.disarm()
	}
	return n, err
}

func (d *deadlineConn) disarm() {
	d.mu.Lock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.mu.Unlock()
}

func (d *deadlineConn) Close() error {
	d.disarm()
	return d.Conn.Close()
}
