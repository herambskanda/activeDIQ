package helpdesk

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailaddr"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// RelaySource reads the tenant's configured relay (notify settings) and its login, the zero Auth when it
// has none. An unconfigured relay or an unopenable password is an error. The caller destroys the password.
type RelaySource interface {
	Relay(ctx context.Context, t tenant.ID) (settings.Relay, mail.Auth, error)
}

type mailTransport struct {
	relays RelaySource
	out    *mail.Sender
}

// NewMailTransport returns the mail Transport: the tenant's relay, over TLS only. A code is never sent in
// plaintext, whatever opt-in the relay carries, and certificate validation is mail.Sender's, always on.
func NewMailTransport(relays RelaySource, out *mail.Sender) (Transport, error) {
	if relays == nil || out == nil || out.Dialer == nil {
		return nil, errors.New("helpdesk: mail transport needs a relay source and a sender")
	}
	return mailTransport{relays, out}, nil
}

func (m mailTransport) Deliver(ctx context.Context, t tenant.ID, to, subject, body string) error {
	relay, auth, err := m.relays.Relay(ctx, t)
	defer auth.Password.Destroy()
	if err != nil {
		return errors.New("helpdesk: no relay")
	}
	if relay.Security != settings.StartTLS && relay.Security != settings.ImplicitTLS {
		return errors.New("helpdesk: relay is not protected by TLS")
	}
	rcpt, err := mailaddr.Parse(to)
	if err != nil {
		return errors.New("helpdesk: bad address")
	}
	from, err := mailaddr.Parse(relay.From)
	if err != nil {
		return errors.New("helpdesk: bad sender address")
	}
	if _, err := m.out.SendAuth(ctx, relay, auth, mail.Message{From: from, To: rcpt, Subject: subject, Text: body}); err != nil {
		return errors.New("helpdesk: relay rejected the message") // the cause may quote the recipient; keep none
	}
	return nil
}
