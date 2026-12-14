package mail_test

import (
	"context"
	"errors"
	"testing"

	nm "github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/secret"
)

const (
	authUser = "relay-user"
	authPass = "p4ss-w0rd-unique-7f3a"
)

func creds(pw string) nm.Auth {
	return nm.Auth{Username: authUser, Password: secret.FromBytes([]byte(pw))}
}

func wantCode(t *testing.T, err error, code string, permanent bool) {
	t.Helper()
	var me *nm.Error
	if !errors.As(err, &me) || me.Code != code || me.Permanent != permanent {
		t.Fatalf("err = %v, want %s (permanent=%v)", err, code, permanent)
	}
}

func TestAuthAfterTLS(t *testing.T) {
	for _, c := range []struct {
		name string
		mode mailtest.Mode
		sec  settings.Security
	}{
		{"starttls", mailtest.STARTTLS, settings.StartTLS},
		{"starttls, relay also offers AUTH before the upgrade", mailtest.AuthBeforeSTARTTLS, settings.StartTLS},
		{"implicit tls", mailtest.Implicit, settings.ImplicitTLS},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := mailtest.Start(t, c.mode)
			srv.RequireAuth(authUser, authPass)
			if _, err := sender(t, srv).SendAuth(context.Background(), relay(srv, c.sec), creds(authPass), msg(t, "bob@ok.example")); err != nil {
				t.Fatal(err)
			}
			got := srv.Messages()
			if len(got) != 1 || !got[0].TLS || got[0].AuthUser != authUser {
				t.Fatalf("messages = %+v", got)
			}
			for _, a := range srv.AuthAttempts() {
				if !a.Secure {
					t.Fatal("AUTH was sent before TLS was established")
				}
			}
			if srv.SawInClear(authPass) || srv.SawInClear(authUser) {
				t.Fatal("credentials crossed the wire in clear")
			}
		})
	}
}

// AC2: a relay that offers AUTH only without TLS (STARTTLS stripped) never sees the credentials.
func TestStrippedSTARTTLSNeverSeesCredentials(t *testing.T) {
	srv := mailtest.Start(t, mailtest.StrippedSTARTTLS)
	srv.RequireAuth(authUser, authPass)
	_, err := sender(t, srv).SendAuth(context.Background(), relay(srv, settings.StartTLS), creds(authPass), msg(t, "bob@ok.example"))
	wantCode(t, err, nm.CodeNoSTARTTLS, false)
	if n := len(srv.AuthAttempts()); n != 0 {
		t.Fatalf("%d AUTH attempts reached a relay with no TLS", n)
	}
	if srv.SawInClear(authPass) || srv.SawInClear(authUser) || len(srv.Messages()) != 0 {
		t.Fatal("credentials or mail crossed the wire in clear")
	}
}

func TestAuthRefusedWithPlaintextRelayBeforeDialling(t *testing.T) {
	srv := mailtest.Start(t, mailtest.Plain)
	srv.RequireAuth(authUser, authPass)
	_, err := sender(t, srv).SendAuth(context.Background(), relay(srv, settings.Plaintext), creds(authPass), msg(t, "bob@ok.example"))
	wantCode(t, err, nm.CodeBadRelay, true)
	if srv.Connections() != 0 {
		t.Fatal("a plaintext relay with credentials must not be dialled")
	}
}

func TestHalfCredentialsAreRefused(t *testing.T) {
	srv := mailtest.Start(t, mailtest.STARTTLS)
	for _, a := range []nm.Auth{{Username: authUser}, {Password: secret.FromBytes([]byte(authPass))}} {
		_, err := sender(t, srv).SendAuth(context.Background(), relay(srv, settings.StartTLS), a, msg(t, "bob@ok.example"))
		wantCode(t, err, nm.CodeBadRelay, true)
	}
}

func TestWrongPasswordIsPermanentAndEchoesNothing(t *testing.T) {
	srv := mailtest.Start(t, mailtest.STARTTLS)
	srv.RequireAuth(authUser, authPass)
	_, err := sender(t, srv).SendAuth(context.Background(), relay(srv, settings.StartTLS), creds("wrong"), msg(t, "bob@ok.example"))
	wantCode(t, err, nm.CodeAuthFailed, true)
	if s := err.Error(); s != "mail: auth_failed" {
		t.Fatalf("error text %q", s)
	}
	if len(srv.Messages()) != 0 {
		t.Fatal("mail accepted after failed AUTH")
	}
}

func TestRelayWithoutAuthExtensionIsPermanent(t *testing.T) {
	srv := mailtest.Start(t, mailtest.STARTTLS) // no RequireAuth: AUTH is not advertised
	_, err := sender(t, srv).SendAuth(context.Background(), relay(srv, settings.StartTLS), creds(authPass), msg(t, "bob@ok.example"))
	wantCode(t, err, nm.CodeAuthUnavailable, true)
	if len(srv.Messages()) != 0 {
		t.Fatal("mail was sent without the configured AUTH")
	}
}

func TestRelayRequiringAuthRefusesUnauthenticatedSend(t *testing.T) {
	srv := mailtest.Start(t, mailtest.STARTTLS)
	srv.RequireAuth(authUser, authPass)
	if _, err := sender(t, srv).Send(context.Background(), relay(srv, settings.StartTLS), msg(t, "bob@ok.example")); err == nil {
		t.Fatal("expected the relay to refuse MAIL without AUTH")
	}
}
