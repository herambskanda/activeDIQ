package hostcheck

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func newSinkOrSkip(t *testing.T) *dialSink {
	t.Helper()
	s, err := newDialSink()
	if err != nil {
		t.Skipf("no non-loopback IPv4 on this host: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestSinkAddressIsRemoteToTheProduct(t *testing.T) {
	s := newSinkOrSkip(t)
	a, err := netip.ParseAddr(s.host)
	if err != nil || a.IsLoopback() {
		t.Fatalf("sink host %q must be a non-loopback address, or the product exempts it from the TLS rule", s.host)
	}
}

// A silent, slow boot is not a dial: nothing reaches the sink, whatever the elapsed time.
func TestNoDialIsNotContacted(t *testing.T) {
	s := newSinkOrSkip(t)
	time.Sleep(50 * time.Millisecond)
	if p := dsnProbe("require", true, s); p.Contacted {
		t.Fatalf("nothing connected, yet the probe says contacted: %+v", p)
	}
}

// Negative test (T-1415 acceptance 2): a server that dials the DSN host before refusing is caught, even if
// it refuses at once, and Evaluate fails the case.
func TestDialBeforeRefusingFailsTheCase(t *testing.T) {
	for _, withBytes := range []bool{false, true} {
		s := newSinkOrSkip(t)
		c, err := net.Dial("tcp4", s.Addr())
		if err != nil {
			t.Fatal(err)
		}
		if withBytes {
			_, _ = c.Write([]byte("\x00\x00\x00\x08\x04\xd2\x16\x2f")) // a PostgreSQL SSLRequest
		}
		_ = c.Close()
		deadline := time.Now().Add(2 * time.Second)
		for !s.Contacted() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		o := clean("linux-oci")
		o.DSN[0] = dsnProbe("require", true, s) // refused, and quickly: only the sink can tell
		if !o.DSN[0].Contacted {
			t.Fatalf("a connection to the sink was not seen (bytes=%v)", withBytes)
		}
		f := failures(t, o, CaseDSN)
		if !strings.Contains(strings.Join(f, "\n"), "connected to a remote host") {
			t.Fatalf("case did not fail on a dial (bytes=%v): %v", withBytes, f)
		}
	}
}

func TestSinkSelfTestRestoresCounters(t *testing.T) {
	s := newSinkOrSkip(t)
	if err := sinkSelfTest(s); err != nil {
		t.Fatal(err)
	}
	if s.Contacted() {
		t.Fatal("self-test left counts behind")
	}
}
