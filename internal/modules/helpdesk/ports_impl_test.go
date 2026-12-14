package helpdesk

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var pTarget = Target{ConnectionID: "11111111-1111-4111-8111-111111111111", ObjectGUID: "22222222-2222-4222-8222-222222222222"}

type acctSrc struct {
	a   Account
	err error
}

func (s acctSrc) Account(context.Context, tenant.ID, Target) (Account, error) { return s.a, s.err }

func goodAccount(now time.Time) Account {
	return Account{Exists: true, Enabled: true, InScope: true, Mail: "jane.doe@example.com", Mobile: "+1 555 010 4242",
		ContactChanged: now.Add(-48 * time.Hour), ContactChangeKnown: true}
}

func TestDestinationsDenyUniformly(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	mut := map[string]func(*Account){
		"missing":   func(a *Account) { a.Exists = false },
		"disabled":  func(a *Account) { a.Enabled = false },
		"scope":     func(a *Account) { a.InScope = false },
		"protected": func(a *Account) { a.Protected = true },
		"changed":   func(a *Account) { a.ContactChanged = now.Add(-23 * time.Hour) },
		"future":    func(a *Account) { a.ContactChanged = now.Add(time.Hour) },
		"unknown":   func(a *Account) { a.ContactChangeKnown = false },
		"nomail":    func(a *Account) { a.Mail = "" },
	}
	for name, m := range mut {
		a := goodAccount(now)
		m(&a)
		d, _ := NewDestinations(acctSrc{a: a}, WithClock(func() time.Time { return now }), WithSMS())
		_, err := d.Resolve(context.Background(), tenant.New(), pTarget, FactorEmailOTP)
		if err != ErrNoDestination {
			t.Errorf("%s: Resolve = %v", name, err)
		}
		if name != "nomail" {
			if _, err := d.Offered(context.Background(), tenant.New(), pTarget); err != ErrNoDestination {
				t.Errorf("%s: Offered = %v", name, err)
			}
		}
	}
	d, _ := NewDestinations(acctSrc{err: errors.New("ldap: timeout")}, WithClock(func() time.Time { return now }))
	if _, err := d.Resolve(context.Background(), tenant.New(), pTarget, FactorEmailOTP); err != ErrNoDestination {
		t.Fatalf("read error = %v", err)
	}
}

func TestDestinationsResolveAndMask(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	clk := WithClock(func() time.Time { return now })
	d, _ := NewDestinations(acctSrc{a: goodAccount(now)}, clk)
	got, err := d.Resolve(context.Background(), tenant.New(), pTarget, FactorEmailOTP)
	if err != nil || got.Address != "jane.doe@example.com" || got.Masked != "j•••@example.com" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := d.Resolve(context.Background(), tenant.New(), pTarget, FactorSMSOTP); err != ErrNoDestination {
		t.Fatalf("sms without gateway: %v", err)
	}
	if f, _ := d.Offered(context.Background(), tenant.New(), pTarget); len(f) != 1 || f[0] != FactorEmailOTP {
		t.Fatalf("offered %v", f)
	}
	d, _ = NewDestinations(acctSrc{a: goodAccount(now)}, clk, WithSMS())
	got, err = d.Resolve(context.Background(), tenant.New(), pTarget, FactorSMSOTP)
	if err != nil || got.Masked != "•••• •• 42" || strings.Contains(got.Masked, "4242") {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := NewDestinations(nil); err == nil {
		t.Fatal("nil source accepted")
	}
}

type scopeFake struct {
	ok  bool
	err error
	got string
}

func (s *scopeFake) Holds(_ context.Context, _ tenant.ID, _ string, p string, _ Target) (bool, error) {
	s.got = p
	return s.ok, s.err
}

type idFake struct {
	self *Target
	err  error
}

func (i idFake) DirectoryObject(context.Context, tenant.ID, string) (*Target, error) {
	return i.self, i.err
}

func TestAuthorizer(t *testing.T) {
	ctx, tid := context.Background(), tenant.New()
	other := Target{ConnectionID: pTarget.ConnectionID, ObjectGUID: "33333333-3333-4333-8333-333333333333"}
	sc := &scopeFake{ok: true}
	a, _ := NewAuthorizer(sc, idFake{self: &other})
	if self, err := a.MayVerify(ctx, tid, "tech", pTarget); err != nil || *self != other || sc.got != "objects.user.reset_password" {
		t.Fatalf("allowed path: %v %v %q", self, err, sc.got)
	}
	upper := Target{ConnectionID: strings.ToUpper(pTarget.ConnectionID), ObjectGUID: strings.ToUpper(pTarget.ObjectGUID)}
	a, _ = NewAuthorizer(sc, idFake{self: &upper})
	if _, err := a.MayVerify(ctx, tid, "tech", pTarget); err != ErrNotAuthorised {
		t.Fatalf("self-verification: %v", err)
	}
	for name, tc := range map[string]struct {
		s  *scopeFake
		id idFake
	}{
		"out of OU":     {&scopeFake{ok: false}, idFake{}},
		"scope error":   {&scopeFake{err: errors.New("x")}, idFake{}},
		"identity fail": {&scopeFake{ok: true}, idFake{err: errors.New("x")}},
	} {
		a, _ := NewAuthorizer(tc.s, tc.id)
		if _, err := a.MayVerify(ctx, tid, "tech", pTarget); err != ErrNotAuthorised {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := a.MayVerify(ctx, tid, "", pTarget); err != ErrNotAuthorised {
		t.Fatal("empty technician")
	}
	if _, err := NewAuthorizer(nil, idFake{}); err == nil {
		t.Fatal("nil scope accepted")
	}
}

type trFake struct {
	err error
	n   int
}

func (f *trFake) Deliver(context.Context, tenant.ID, string, string, string) error {
	f.n++
	return f.err
}

func TestSenderNeverLogsBodyOrAddress(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	for _, tr := range []*trFake{{}, {err: errors.New("550 jane.doe@example.com code 123456 refused")}} {
		s, _ := NewSender(tr, nil, log)
		err := s.Send(context.Background(), tenant.New(), FactorEmailOTP, Destination{Address: "jane.doe@example.com", Masked: "j•••@example.com"}, CodeMessage("123456"))
		if (tr.err == nil) != (err == nil) || (err != nil && !errors.Is(err, ErrDelivery)) {
			t.Fatalf("err %v", err)
		}
	}
	if err := func() error {
		s, _ := NewSender(&trFake{}, nil, log)
		return s.Send(context.Background(), tenant.New(), FactorSMSOTP, Destination{Address: "+15550104242"}, CodeMessage("123456"))
	}(); !errors.Is(err, ErrDelivery) {
		t.Fatalf("sms without gateway: %v", err)
	}
	for _, leak := range []string{"123456", "jane.doe", "verification code is", "Your code", "550"} {
		if strings.Contains(buf.String(), leak) {
			t.Fatalf("log leaks %q:\n%s", leak, buf.String())
		}
	}
	if _, err := NewSender(nil, nil, nil); err == nil {
		t.Fatal("nil mail transport accepted")
	}
}

type relayFake struct {
	r  settings.Relay
	pw string
}

func (r relayFake) Relay(context.Context, tenant.ID) (settings.Relay, mail.Auth, error) {
	if r.pw == "" {
		return r.r, mail.Auth{}, nil
	}
	return r.r, mail.Auth{Username: r.r.Username, Password: secret.FromBytes([]byte(r.pw))}, nil
}

func TestMailTransportRefusesPlaintext(t *testing.T) {
	m, err := NewMailTransport(relayFake{r: settings.Relay{Host: "smtp.example.com", Security: settings.Plaintext, PlaintextOptIn: true, From: "noreply@example.com"}}, &mail.Sender{Dialer: panicDialer{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Deliver(context.Background(), tenant.New(), "jane@example.com", "s", "b"); err == nil {
		t.Fatal("plaintext relay used")
	}
	if _, err := NewMailTransport(nil, &mail.Sender{}); err == nil {
		t.Fatal("nil relay source accepted")
	}
}

type panicDialer struct{ mail.Dialer }

type dekFake struct {
	d   keys.DEK
	err error
}

func (f dekFake) ActiveDEK(context.Context, tenant.ID) (keys.DEK, error) { return f.d, f.err }

func TestMACKeyDerivedPerTenantAndLongEnough(t *testing.T) {
	raw := bytes.Repeat([]byte{9}, keys.DEKSize)
	dek, _ := keys.DEKFromBytes(1, bytes.Clone(raw))
	k, err := NewMACKey(dekFake{d: dek})
	if err != nil {
		t.Fatal(err)
	}
	a, b := tenant.New(), tenant.New()
	ka, err := k.Key(context.Background(), a)
	if err != nil || len(ka) < MinKeyBytes || bytes.Equal(ka, raw) {
		t.Fatalf("key %d %v", len(ka), err)
	}
	kb, _ := k.Key(context.Background(), b)
	if bytes.Equal(ka, kb) {
		t.Fatal("two tenants share a MAC key")
	}
	if _, err := k.Key(context.Background(), tenant.ID{}); err == nil {
		t.Fatal("zero tenant keyed")
	}
	bad, _ := NewMACKey(dekFake{err: errors.New("provider down")})
	if _, err := bad.Key(context.Background(), a); err == nil {
		t.Fatal("key without DEK")
	}
	if _, err := NewMACKey(nil); err == nil {
		t.Fatal("nil source accepted")
	}
}

func TestNewVerifierFailsClosedOnAnyNilPort(t *testing.T) {
	full := fullConfig(t)
	if _, err := NewVerifier(full); err != nil {
		t.Fatalf("full config: %v", err)
	}
	for name, mut := range map[string]func(*Config){
		"DB": func(c *Config) { c.DB = nil }, "Audit": func(c *Config) { c.Audit = nil },
		"Destinations": func(c *Config) { c.Destinations = nil }, "Authorizer": func(c *Config) { c.Authorizer = nil },
		"Sender": func(c *Config) { c.Sender = nil }, "Keys": func(c *Config) { c.Keys = nil },
	} {
		c := full
		mut(&c)
		v, err := NewVerifier(c)
		if v != nil || !errors.Is(err, ErrNotWired) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v %v", name, v, err)
		}
	}
}

func fullConfig(t *testing.T) Config {
	t.Helper()
	return Config{DB: new(store.DB), Audit: &recSink{}, Destinations: fakeDirs{}, Authorizer: fakeAuth{}, Sender: &fakeSender{}, Keys: fakeKey{}}
}

func TestNewTenantMACKeyNeedsItsSources(t *testing.T) {
	if _, err := NewTenantMACKey(nil, nil); err == nil {
		t.Fatal("built without sources")
	}
}

// A relay with a login: the code mail authenticates after TLS with the configured password.
func TestMailTransportAuthenticates(t *testing.T) {
	srv := mailtest.Start(t, mailtest.STARTTLS)
	srv.RequireAuth("relay-user", "relay-pw-helpdesk")
	eg, err := egress.New(egress.Config{Allow: mailtest.Loopback(), RootCAs: srv.CA()})
	if err != nil {
		t.Fatal(err)
	}
	relay := settings.Relay{Host: srv.Host(), Port: srv.Port(), Security: settings.StartTLS, From: "noreply@ok.example", Username: "relay-user", PasswordSet: true}
	tr, err := NewMailTransport(relayFake{r: relay, pw: "relay-pw-helpdesk"}, &mail.Sender{Dialer: eg})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Deliver(context.Background(), tenant.ID{}, "user@ok.example", "Code", "123456"); err != nil {
		t.Fatal(err)
	}
	if m := srv.Messages(); len(m) != 1 || !m[0].TLS || m[0].AuthUser != "relay-user" {
		t.Fatalf("messages %+v", m)
	}
}
