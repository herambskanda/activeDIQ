package hostcheck

import (
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// dialSink is a TCP listener the harness owns, on a non-loopback address of this machine. The remote-DSN
// cases point the server at it: the server runs with --network host, so a dial to this address lands here,
// and a refusal that happens before any dial leaves both counters at zero. "Contacted" is what the sink
// saw (T-1415), never how long the boot took: a slow container start under load is not a dial, and a dial
// that is quick is still a dial.
type dialSink struct {
	ln    net.Listener
	conns atomic.Int64
	bytes atomic.Int64
	host  string
	port  int
}

// newDialSink listens on a non-loopback IPv4 address of this host. The address must not be loopback:
// the product exempts loopback from its TLS rule, so a loopback sink would make every case a compliant one.
func newDialSink() (*dialSink, error) {
	ip, err := nonLoopbackIPv4()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %v", ip, err)
	}
	s := &dialSink{ln: ln, host: ip, port: ln.Addr().(*net.TCPAddr).Port}
	go s.serve()
	return s, nil
}

func (s *dialSink) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.conns.Add(1)
		go func() {
			defer c.Close()
			buf := make([]byte, 512)
			for {
				n, err := c.Read(buf)
				s.bytes.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
}

// Addr is host:port, for a DSN.
func (s *dialSink) Addr() string { return net.JoinHostPort(s.host, fmt.Sprint(s.port)) }

// Seen reports what reached the sink: accepted TCP connections and bytes received.
func (s *dialSink) Seen() (conns, bytes int64) { return s.conns.Load(), s.bytes.Load() }

// Contacted is true if anything connected to the sink.
func (s *dialSink) Contacted() bool {
	c, b := s.Seen()
	return c > 0 || b > 0
}

func (s *dialSink) Close() { _ = s.ln.Close() }

// nonLoopbackIPv4 returns an address of this machine that is not loopback or link-local, so that the
// product treats it as a remote host while a --network host container still reaches it locally.
func nonLoopbackIPv4() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := n.IP.To4()
		if ip != nil && ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 address on this host: the remote-DSN cases need one to own the listener the server would dial")
}

// dsnProbe turns what one boot did into the observation the evaluator judges. refused is the server's own
// refusal (non-zero exit with the refusal text); contacted is what the sink saw.
func dsnProbe(mode string, refused bool, sink *dialSink) DSNProbe {
	return DSNProbe{Mode: mode, Remote: true, Accepted: !refused, Contacted: sink.Contacted()}
}

// sinkSelfTest dials the sink once and checks it was counted, then restores the counters to zero.
func sinkSelfTest(s *dialSink) error {
	c, err := net.Dial("tcp4", s.Addr())
	if err != nil {
		return fmt.Errorf("dial sink %s: %v", s.Addr(), err)
	}
	_, _ = c.Write([]byte("x"))
	_ = c.Close()
	for i := 0; i < 200 && !(s.conns.Load() > 0 && s.bytes.Load() > 0); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !s.Contacted() {
		return fmt.Errorf("the dial sink at %s did not count a connection made to it: the contact probe is blind", s.Addr())
	}
	s.conns.Store(0)
	s.bytes.Store(0)
	return nil
}
