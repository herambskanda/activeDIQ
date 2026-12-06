package helpdesk

import (
	"errors"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// Config is everything the Verifier is built from. NewVerifier refuses a Config with any part missing, so
// the composition root cannot start with a Verifier that runs degraded (ENH-09 4.10, 4.13, 4.15).
type Config struct {
	DB           *store.DB
	Audit        audit.Sink
	Destinations Destinations
	Authorizer   Authorizer
	Sender       Sender
	Keys         MACKey
	Clock        func() time.Time
}

// ErrNotWired is returned by NewVerifier when a port is nil. It names the port, never a value.
var ErrNotWired = errors.New("helpdesk: caller verification is not fully wired")

// NewVerifier builds the Verifier, failing closed: a nil DB, Audit, Destinations, Authorizer, Sender or Keys
// is an error and no Verifier is returned. A typed-nil interface value counts as nil only if it is the
// untyped nil; the ports' own constructors never return a typed nil.
func NewVerifier(c Config) (*Verifier, error) {
	for _, p := range []struct {
		name string
		nil_ bool
	}{
		{"DB", c.DB == nil}, {"Audit", c.Audit == nil}, {"Destinations", c.Destinations == nil},
		{"Authorizer", c.Authorizer == nil}, {"Sender", c.Sender == nil}, {"Keys", c.Keys == nil},
	} {
		if p.nil_ {
			return nil, errors.Join(ErrNotWired, errors.New("missing "+p.name))
		}
	}
	return &Verifier{DB: c.DB, Audit: c.Audit, Destinations: c.Destinations, Authorizer: c.Authorizer, Sender: c.Sender, Keys: c.Keys, Clock: c.Clock}, nil
}
