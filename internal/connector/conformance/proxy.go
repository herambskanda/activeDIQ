package conformance

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// The proxy relays bytes and speaks no directory protocol, so it lives apart from the lab's LDAP view:
// TestNoWriteCallOutsideTheGuard reads every Add or Modify call in a file that imports go-ldap as a
// possible directory write, and the byte counter's Add is not one.

// Proxy is a TCP relay in front of the lab DC that a case can cut: the listener closes and every
// relayed connection drops, so the DC is genuinely unreachable at that address (a closed port).
type Proxy struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
	bytes atomic.Int64
}

// NewProxy relays 127.0.0.1:<new port> to the lab DC's LDAPS port.
func (l *Lab) NewProxy(tb testing.TB) *Proxy {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	p := &Proxy{ln: ln}
	target := "127.0.0.1:" + l.Env.Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go p.pipe(c, u)
			go p.pipe(u, c)
		}
	}()
	tb.Cleanup(p.Cut)
	return p
}

func (p *Proxy) pipe(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			p.bytes.Add(int64(n))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = dst.Close()
	_ = src.Close()
}

// Bytes is how much has crossed the proxy in both directions: a quiet proxy means the connector
// issued no request to the DC.
func (p *Proxy) Bytes() int64 { return p.bytes.Load() }

// Addr is the proxy's host:port.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Cut closes the listener and drops every relayed connection. It is idempotent.
func (p *Proxy) Cut() {
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}
