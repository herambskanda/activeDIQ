package server

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailaddr"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
)

// mailSender is a mail.Sender whose egress client is built from the operator's settings the way the server builds
// it (egressConfig), so these tests judge what ACTIVEDIQ_EGRESS_ALLOW and ACTIVEDIQ_EGRESS_CA_FILE do to the relay.
func mailSender(t *testing.T, allow []netip.Prefix, roots *x509.CertPool) *mail.Sender {
	t.Helper()
	eg, err := egress.New(egressConfig(config.Config{EgressAllow: allow, EgressRootCAs: roots}))
	if err != nil {
		t.Fatal(err)
	}
	return &mail.Sender{Dialer: eg}
}

func sinkRelay(srv *mailtest.Server) settings.Relay {
	return settings.Relay{Host: srv.Host(), Port: srv.Port(), Security: settings.StartTLS, From: "noreply@ok.example"}
}

func sinkMessage(t *testing.T) mail.Message {
	t.Helper()
	a, err := mailaddr.Parse("noreply@ok.example")
	if err != nil {
		t.Fatal(err)
	}
	b, err := mailaddr.Parse("bob@ok.example")
	if err != nil {
		t.Fatal(err)
	}
	return mail.Message{From: a, To: b, Subject: "Weekly report", Text: "Hello"}
}

func codeOf(t *testing.T, err error) string {
	t.Helper()
	var me *mail.Error
	if !errors.As(err, &me) {
		t.Fatalf("err = %v, want a *mail.Error", err)
	}
	return me.Code
}

// The relay is on loopback, so it is reachable only when the operator's allow-list covers it.
func TestEgressAllowList(t *testing.T) {
	srv := mailtest.Start(t, mailtest.STARTTLS)
	ctx := context.Background()
	if _, err := mailSender(t, mailtest.Loopback(), srv.CA()).Send(ctx, sinkRelay(srv), sinkMessage(t)); err != nil {
		t.Fatalf("allow-listed loopback relay: %v", err)
	}
	if n := len(srv.Messages()); n != 1 {
		t.Fatalf("relay got %d messages, want 1", n)
	}
	for name, allow := range map[string][]netip.Prefix{
		"unset":                nil,
		"another range":        {netip.MustParsePrefix("10.0.0.0/8")},
		"another loopback /32": {netip.MustParsePrefix("127.9.9.9/32")},
	} {
		before := srv.Connections()
		_, err := mailSender(t, allow, srv.CA()).Send(ctx, sinkRelay(srv), sinkMessage(t))
		if c := codeOf(t, err); c != mail.CodeDestinationDenied {
			t.Errorf("%s: code = %s, want %s", name, c, mail.CodeDestinationDenied)
		}
		if srv.Connections() != before {
			t.Errorf("%s: the denied relay saw a connection", name)
		}
	}
}

// The lab sink requires STARTTLS and presents a certificate from a CA the system does not know (the lab CA), so
// delivery needs the CA from ACTIVEDIQ_EGRESS_CA_FILE and never downgrades to plain text.
func TestRelay_StartTLSRequired_Sink(t *testing.T) {
	ctx := context.Background()
	srv := mailtest.Start(t, mailtest.STARTTLS)
	if _, err := mailSender(t, mailtest.Loopback(), srv.CA()).Send(ctx, sinkRelay(srv), sinkMessage(t)); err != nil {
		t.Fatalf("with the sink's CA: %v", err)
	}
	if n := len(srv.Messages()); n != 1 {
		t.Fatalf("relay got %d messages, want 1", n)
	}
	// No extra CA: the certificate is not trusted, nothing is sent.
	other := mailtest.Start(t, mailtest.STARTTLS)
	_, err := mailSender(t, mailtest.Loopback(), nil).Send(ctx, sinkRelay(other), sinkMessage(t))
	if c := codeOf(t, err); c != mail.CodeTLS {
		t.Errorf("without the CA: code = %s, want %s", c, mail.CodeTLS)
	}
	if len(other.Messages()) != 0 || len(other.RcptAttempts()) != 0 {
		t.Error("nothing may be sent over an unverified connection")
	}
	// A relay that does not offer STARTTLS is refused, not used in plain text.
	plain := mailtest.Start(t, mailtest.StrippedSTARTTLS)
	_, err = mailSender(t, mailtest.Loopback(), plain.CA()).Send(ctx, sinkRelay(plain), sinkMessage(t))
	if c := codeOf(t, err); c != mail.CodeNoSTARTTLS {
		t.Errorf("stripped: code = %s, want %s", c, mail.CodeNoSTARTTLS)
	}
	if len(plain.Messages()) != 0 || len(plain.RcptAttempts()) != 0 {
		t.Error("nothing may be sent over a downgraded connection")
	}
}

// The operator's allow-list is validated by the client at server start (config no longer links it, so the
// agent cannot reach the outbound client): the cloud metadata address and the whole internet are refused.
func TestEgressAllowList_RefusesDangerousRanges(t *testing.T) {
	for _, bad := range []string{"169.254.169.254/32", "0.0.0.0/0"} {
		if _, err := egress.New(egressConfig(config.Config{EgressAllow: []netip.Prefix{netip.MustParsePrefix(bad)}})); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
