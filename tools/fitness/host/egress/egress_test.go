package egress

import (
	"net/netip"
	"testing"
)

// tcpSYN builds an Ethernet+IPv4+TCP frame to dst:port.
func tcpSYN(dst [4]byte, port uint16) []byte {
	f := make([]byte, 14+20+20)
	f[12], f[13] = 0x08, 0x00
	ip := f[14:]
	ip[0], ip[9] = 0x45, 6
	copy(ip[16:20], dst[:])
	ip[20+2], ip[20+3] = byte(port>>8), byte(port)
	ip[20+13] = 0x02 // SYN
	return f
}

func TestParseFrameReadsTCPDestination(t *testing.T) {
	a, ok := ParseFrame(tcpSYN([4]byte{203, 0, 113, 9}, 443))
	if !ok || a.String() != "tcp 203.0.113.9:443" {
		t.Fatalf("ParseFrame = %v %v", a, ok)
	}
}

func TestParseFrameIgnoresARPAndRunts(t *testing.T) {
	arp := make([]byte, 42)
	arp[12], arp[13] = 0x08, 0x06
	for name, f := range map[string][]byte{"arp": arp, "runt": {1, 2, 3}, "ip header cut": append(tcpSYN([4]byte{1, 1, 1, 1}, 1)[:14], 0x45)} {
		if _, ok := ParseFrame(f); ok {
			t.Errorf("%s: parsed as IP", name)
		}
	}
}

// The allow list is exact, a repeat is reported once, and everything else is recorded.
func TestLogRecordsOnlyDisallowedOnce(t *testing.T) {
	dc, pg := netip.MustParseAddr("172.20.0.2"), netip.MustParseAddr("172.20.0.3")
	l := NewLog([]netip.Addr{dc, pg})
	if _, first := l.Observe(tcpSYN([4]byte{172, 20, 0, 2}, 636)); first {
		t.Error("the lab DC was reported")
	}
	if _, first := l.Observe(tcpSYN([4]byte{172, 20, 0, 3}, 5432)); first {
		t.Error("PostgreSQL was reported")
	}
	if _, first := l.Observe(tcpSYN([4]byte{172, 20, 0, 9}, 80)); !first {
		t.Error("a same-subnet host that is not allowed must be reported")
	}
	if _, first := l.Observe(tcpSYN([4]byte{203, 0, 113, 9}, 443)); !first {
		t.Error("an outside address must be reported")
	}
	if _, first := l.Observe(tcpSYN([4]byte{203, 0, 113, 9}, 443)); first {
		t.Error("a repeat must not be reported twice")
	}
	if got := l.Attempts(); len(got) != 2 {
		t.Fatalf("attempts = %v", got)
	}
}

// The server answering a connection somebody else opened (SYN-ACK, data) is not an attempt; a bare SYN is.
func TestLogIgnoresRepliesToInboundConnections(t *testing.T) {
	l := NewLog(nil)
	reply := tcpSYN([4]byte{192, 168, 128, 1}, 46584)
	reply[14+20+13] = 0x12 // SYN+ACK
	if _, first := l.Observe(reply); first {
		t.Error("a SYN-ACK answering the harness was reported as an attempt")
	}
	if _, first := l.Observe(tcpSYN([4]byte{192, 168, 128, 1}, 46584)); !first {
		t.Error("a SYN to the same address must be reported")
	}
}
