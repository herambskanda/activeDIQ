package mail

import (
	"errors"
	"net/smtp"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/secret"
)

// The authenticator's own guard. SendAuth never reaches it without TLS or for another host, so it is
// called directly.
func TestPlainAuthStartRefusesAnUnprotectedOrWrongServer(t *testing.T) {
	pw := secret.FromBytes([]byte("relay-pw"))
	defer pw.Destroy()
	a := plainAuth{user: "relay-user", pw: pw, host: "smtp.ok.example"}
	for _, c := range []struct {
		name   string
		server smtp.ServerInfo
		refuse bool
	}{
		{"no tls", smtp.ServerInfo{Name: "smtp.ok.example", TLS: false, Auth: []string{"PLAIN"}}, true},
		{"wrong server name", smtp.ServerInfo{Name: "evil-relay.example", TLS: true, Auth: []string{"PLAIN"}}, true},
		{"localhost without tls", smtp.ServerInfo{Name: "localhost", TLS: false, Auth: []string{"PLAIN"}}, true},
		{"tls and the dialled relay", smtp.ServerInfo{Name: "smtp.ok.example", TLS: true, Auth: []string{"PLAIN"}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			mech, resp, err := a.Start(&c.server)
			if c.refuse {
				if !errors.Is(err, errAuthInClear) || mech != "" || resp != nil {
					t.Fatalf("Start = %q, %d bytes, %v; want errAuthInClear and nothing to send", mech, len(resp), err)
				}
				return
			}
			if err != nil || mech != "PLAIN" || string(resp) != "\x00relay-user\x00relay-pw" {
				t.Fatalf("Start = %q, %q, %v", mech, resp, err)
			}
		})
	}
}
