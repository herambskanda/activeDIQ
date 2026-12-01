// Package egress is the witness of the P6 check (ADR-0002 P6): it reads the frames a server container sends
// and reports every destination outside an allow list. The container sits on a Docker `internal` network
// (no route out) with a phantom default gateway that nobody answers, so an outside dial leaves the
// container's interface once, is seen here, and goes nowhere. The parser is pure so a test can prove it
// without a container.
package egress

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"sync"
)

// Attempt is one outbound destination the server tried to reach.
type Attempt struct {
	Proto string // tcp, udp, icmp or ip<N>
	Addr  netip.Addr
	Port  uint16 // 0 for protocols without ports
	// Replies is true for a TCP segment that answers a peer (it carries ACK, or is not a SYN): the server
	// talking back on a connection somebody else opened, such as the harness probing its listener. Only
	// a connection the server starts (SYN without ACK), or any other protocol, is an attempt.
	Replies bool
}

func (a Attempt) String() string {
	if a.Port == 0 {
		return fmt.Sprintf("%s %s", a.Proto, a.Addr)
	}
	return fmt.Sprintf("%s %s", a.Proto, netip.AddrPortFrom(a.Addr, a.Port))
}

const etherIPv4, etherIPv6 = 0x0800, 0x86dd

// ParseFrame reads an Ethernet frame and returns the IP destination it carries. ok is false for frames that
// are not IP (ARP and the like) or are truncated.
func ParseFrame(f []byte) (Attempt, bool) {
	if len(f) < 14 {
		return Attempt{}, false
	}
	p := f[14:]
	switch binary.BigEndian.Uint16(f[12:14]) {
	case etherIPv4:
		if len(p) < 20 || p[0]>>4 != 4 {
			return Attempt{}, false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return Attempt{}, false
		}
		dst, _ := netip.AddrFromSlice(p[16:20])
		return transport(p[9], dst, p[ihl:]), true
	case etherIPv6:
		if len(p) < 40 || p[0]>>4 != 6 {
			return Attempt{}, false
		}
		dst, _ := netip.AddrFromSlice(p[24:40])
		return transport(p[6], dst, p[40:]), true
	}
	return Attempt{}, false
}

func transport(proto byte, dst netip.Addr, l4 []byte) Attempt {
	a := Attempt{Addr: dst}
	switch proto {
	case 6:
		a.Proto = "tcp"
	case 17:
		a.Proto = "udp"
	case 1, 58:
		a.Proto = "icmp"
	default:
		a.Proto = fmt.Sprintf("ip%d", proto)
	}
	if (proto == 6 || proto == 17) && len(l4) >= 4 {
		a.Port = binary.BigEndian.Uint16(l4[2:4])
	}
	if proto == 6 {
		a.Replies = len(l4) < 14 || l4[13]&0x12 != 0x02 // SYN set, ACK clear: the server opens the connection
	}
	return a
}

// Log collects the distinct attempts at destinations that are not allowed.
type Log struct {
	allow map[netip.Addr]bool
	mu    sync.Mutex
	seen  map[Attempt]bool
}

// NewLog allows exactly the given addresses (the lab DC and PostgreSQL).
func NewLog(allow []netip.Addr) *Log {
	l := &Log{allow: map[netip.Addr]bool{}, seen: map[Attempt]bool{}}
	for _, a := range allow {
		l.allow[a] = true
	}
	return l
}

// Observe records the frame's destination unless it is allowed or the frame is not IP. It returns the attempt
// and true when this is the first time it is seen.
func (l *Log) Observe(frame []byte) (Attempt, bool) {
	a, ok := ParseFrame(frame)
	if !ok || a.Replies || l.allow[a.Addr] || a.Addr.IsMulticast() && a.Addr.Is6() {
		return a, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[a] {
		return a, false
	}
	l.seen[a] = true
	return a, true
}

// Attempts returns what was recorded, sorted.
func (l *Log) Attempts() []Attempt {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Attempt, 0, len(l.seen))
	for a := range l.seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}
