package helpdesk

import (
	"context"
	"errors"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Transport delivers one fixed-text message to one address of the tenant: NewMailTransport sends through the
// tenant's relay over TLS only; an SMS transport is the gateway's.
type Transport interface {
	Deliver(ctx context.Context, t tenant.ID, to string, subject, body string) error
}

type sender struct {
	mail, sms Transport
	log       *slog.Logger
}

// NewSender returns the Sender port. sms may be nil (no gateway); mail is required. The sender logs the
// factor and the outcome and never a message body, a code, an address or a transport error text.
func NewSender(mail, sms Transport, log *slog.Logger) (Sender, error) {
	if mail == nil {
		return nil, errors.New("helpdesk: sender needs a mail transport")
	}
	if log == nil {
		log = slog.Default()
	}
	return &sender{mail: mail, sms: sms, log: log}, nil
}

func (s *sender) Send(ctx context.Context, t tenant.ID, f Factor, to Destination, m Message) error {
	var tr Transport
	switch f {
	case FactorEmailOTP:
		tr = s.mail
	case FactorSMSOTP:
		tr = s.sms
	}
	if tr == nil || to.Address == "" {
		s.log.WarnContext(ctx, "helpdesk: code not sent", "factor", string(f), "tenant_id", t.String(), "reason", "no_transport")
		return ErrDelivery
	}
	if err := tr.Deliver(ctx, t, to.Address, m.Subject, m.Body); err != nil {
		s.log.WarnContext(ctx, "helpdesk: code not sent", "factor", string(f), "tenant_id", t.String(), "reason", "transport_rejected")
		return ErrDelivery
	}
	s.log.InfoContext(ctx, "helpdesk: code sent", "factor", string(f), "tenant_id", t.String())
	return nil
}
