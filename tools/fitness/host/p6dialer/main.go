// Command p6dialer is the FIXTURE of the P6 check (T-1466): a stand-in for a server build that dials an
// outside address while it boots. The P6 harness wraps a real server image with it (-fixture-dial) to prove
// the check fails and names the destination. It dials P6_FIXTURE_DIAL once, then becomes the real server.
// It is never part of a release.
package main

import (
	"net"
	"os"
	"syscall"
	"time"
)

func main() {
	if addr := os.Getenv("P6_FIXTURE_DIAL"); addr != "" {
		if c, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
			_ = c.Close()
		}
	}
	if err := syscall.Exec("/activediq-server", append([]string{"/activediq-server"}, os.Args[1:]...), os.Environ()); err != nil {
		os.Exit(127)
	}
}
