package helpdesk

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ContactChangeWindow is how long after a change to a contact attribute the account cannot be verified by
// code (4.13): an attacker who just rewrote the mobile number must not receive the code.
const ContactChangeWindow = 24 * time.Hour

// Account is one live read of the caller's account, taken from the directory (or the HR source) at the
// moment of the request. Nothing in it is supplied by a technician. An implementation that cannot read the
// account returns an error, never a zero Account.
type Account struct {
	Exists  bool
	Enabled bool // userAccountControl ACCOUNTDISABLE clear
	// InScope is the help desk's scope for this tenant: the object is inside a configured OU and class.
	InScope bool
	// Protected is adminCount = 1, or Tier-0 by the connector's verdict: never verified by code.
	Protected bool
	Mail      string // the held address, "" when none
	Mobile    string // the held mobile number, "" when none
	// ContactChanged is the latest change time of any contact attribute (mail, mobile and the
	// attributes they are read from), from replication metadata. ContactChangeKnown is false when the
	// source cannot say, and an unknown change time denies.
	ContactChanged     time.Time
	ContactChangeKnown bool
}

// AccountSource reads an account live. It is the one place the directory is touched.
type AccountSource interface {
	Account(ctx context.Context, t tenant.ID, target Target) (Account, error)
}

type destinations struct {
	src AccountSource
	sms bool
	now func() time.Time
}

// DestinationOption configures NewDestinations.
type DestinationOption func(*destinations)

// WithSMS offers the SMS factor; set only when a gateway is configured (4.12).
func WithSMS() DestinationOption { return func(d *destinations) { d.sms = true } }

// WithClock replaces time.Now, for tests.
func WithClock(now func() time.Time) DestinationOption { return func(d *destinations) { d.now = now } }

// NewDestinations returns the Destinations port over a live account source. Every refusal, and every read
// failure, is the one ErrNoDestination (4.18).
func NewDestinations(src AccountSource, opts ...DestinationOption) (Destinations, error) {
	if src == nil {
		return nil, errors.New("helpdesk: destinations need an account source")
	}
	d := &destinations{src: src, now: time.Now}
	for _, o := range opts {
		o(d)
	}
	return d, nil
}

// eligible reads the account and applies the gates; the account is returned only when every one passes.
func (d *destinations) eligible(ctx context.Context, t tenant.ID, target Target) (Account, error) {
	a, err := d.src.Account(ctx, t, target)
	if err != nil || !a.Exists || !a.Enabled || !a.InScope || a.Protected || !a.ContactChangeKnown {
		return Account{}, ErrNoDestination
	}
	if age := d.now().Sub(a.ContactChanged); age < ContactChangeWindow { // also a change dated in the future
		return Account{}, ErrNoDestination
	}
	return a, nil
}

func (d *destinations) Resolve(ctx context.Context, t tenant.ID, target Target, f Factor) (Destination, error) {
	a, err := d.eligible(ctx, t, target)
	if err != nil {
		return Destination{}, err
	}
	switch {
	case f == FactorEmailOTP && a.Mail != "":
		if m := maskMail(a.Mail); m != "" {
			return Destination{Address: a.Mail, Masked: m}, nil
		}
	case f == FactorSMSOTP && d.sms && a.Mobile != "":
		if m := maskPhone(a.Mobile); m != "" {
			return Destination{Address: a.Mobile, Masked: m}, nil
		}
	}
	return Destination{}, ErrNoDestination
}

func (d *destinations) Offered(ctx context.Context, t tenant.ID, target Target) ([]Factor, error) {
	a, err := d.eligible(ctx, t, target)
	if err != nil {
		return nil, err
	}
	var out []Factor
	if maskMail(a.Mail) != "" {
		out = append(out, FactorEmailOTP)
	}
	if d.sms && maskPhone(a.Mobile) != "" {
		out = append(out, FactorSMSOTP)
	}
	if len(out) == 0 {
		return nil, ErrNoDestination
	}
	return out, nil
}

// maskMail shows the first rune of the local part and the domain: "j•••@example.com". "" if not an address.
func maskMail(s string) string {
	at := strings.LastIndexByte(s, '@')
	if at < 1 || at == len(s)-1 {
		return ""
	}
	first := []rune(s[:at])[0]
	return string(first) + "•••" + s[at:]
}

// maskPhone shows the last two digits: "•••• •• 42". "" if fewer than 7 digits.
func maskPhone(s string) string {
	var digits []byte
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits = append(digits, s[i])
		}
	}
	if len(digits) < 7 {
		return ""
	}
	return "•••• •• " + string(digits[len(digits)-2:])
}
