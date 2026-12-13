package testlab

import (
	"crypto/tls"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// DockerDC runs `docker <verb> <container>` (stop, start) on the lab DC; the test fails, never skips,
// if docker cannot.
func DockerDC(tb testing.TB, verb, container string) {
	tb.Helper()
	if out, err := exec.Command("docker", verb, container).CombinedOutput(); err != nil {
		tb.Fatalf("docker %s %s: %v: %s", verb, container, err, out)
	}
}

// WaitDCHealthy waits until the container's own health check passes and LDAPS answers a verified
// handshake on the published port.
func (e *Env) WaitDCHealthy(tb testing.TB, within time.Duration) {
	tb.Helper()
	deadline := time.Now().Add(within)
	for {
		out, err := exec.Command("docker", "inspect", "-f", "{{.State.Health.Status}}", e.Container).Output()
		if err == nil && strings.TrimSpace(string(out)) == "healthy" {
			d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second},
				Config: &tls.Config{RootCAs: e.Pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
			if c, derr := d.Dial("tcp", "localhost:"+e.Port); derr == nil {
				_ = c.Close()
				return
			}
		}
		if time.Now().After(deadline) {
			tb.Fatalf("lab DC not healthy within %s", within)
		}
		time.Sleep(time.Second)
	}
}
