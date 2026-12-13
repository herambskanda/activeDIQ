// Package settings holds the tenant's mail settings: the SMTP relay (DM-82, channel kind smtp) and
// the allowed recipient domains (modules/reports.md §8, spec Q3, TM-D30 SX-7).
//
// The allowed-domains list decides one thing: whether an address is internal or external. An empty
// list makes every address external, so a new install is closed until the administrator names the
// organisation's domains. Matching is exact on the canonical domain (mailaddr: IDNA ToASCII, lower
// case); "ok.example" does not admit "sub.ok.example" or "ok.example.evil.example", and there is no
// wildcard. The address that is classified is the canonical address that the SMTP layer sends to.
//
// The settings are written by one door only, the notify.settings.update Action (internal/modules/
// notify), through Store.Set, which takes the Action's step token. Reading is open to any server
// code that holds a transaction in the tenant's context.
//
// SMTP AUTH credentials (DM-82.I1): the user name is a plain attribute; the password is sealed under
// the tenant DEK and write-only. It is set by one door, Store.SetCredentials, from the Secret input of
// the notify.settings.credentials.set Action. Get returns only whether a password is set. The sender
// unseals it through Store.ForSend, for one send. The credentials belong to one endpoint: Set
// clears them when the relay's host, port or security changes or the relay is removed, so a stored
// password is never presented to a relay the administrator did not enter it for. They are refused for
// a relay without TLS, so AUTH is never offered in clear.
package settings

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailaddr"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.notify_settings", Entity: "DM-82", Kind: tablekind.Tenant, Sealed: []string{"sealed_smtp_password"}})

const (
	settingsTable  = "public.notify_settings"
	passwordColumn = "sealed_smtp_password"
	// MaxUsername and MaxPassword bound the AUTH credentials (SMTP AUTH PLAIN has no fixed limit; these
	// are far above any real relay's).
	MaxUsername = 255
	MaxPassword = 1024
)

// DEKSource returns the tenant data key; version 0 asks for the current one (keys.KeySource).
type DEKSource interface {
	DEK(ctx context.Context, tx store.Tx, id tenant.ID, version uint32) (keys.DEK, error)
}

// MaxAllowedDomains bounds the list (the table CHECK holds the same number).
const MaxAllowedDomains = 200

// Errors. None carries a submitted value.
var (
	// ErrInvalid: the update is not acceptable. The wrapped message says which field.
	ErrInvalid = errors.New("notify settings: invalid")
	// ErrNoTenant: the transaction has no tenant context.
	ErrNoTenant = errors.New("notify settings: no tenant context")
	// ErrStale: the settings changed since the plan read them.
	ErrStale = errors.New("notify settings: changed since the plan")
	// ErrNoKeys: the store has no key source, so it can neither seal nor open a password.
	ErrNoKeys = errors.New("notify settings: no key source for the relay password")
	// ErrCredentials: a relay password is stored but cannot be opened.
	ErrCredentials = errors.New("notify settings: relay password unavailable")
	// ErrNoRelay: credentials need a configured relay.
	ErrNoRelay = errors.New("notify settings: no relay configured")
)

// Security is how the relay connection is protected. The zero value is not valid.
type Security string

const (
	// StartTLS upgrades a plain connection with STARTTLS before anything is sent; if the relay does
	// not offer it the connection is refused. Certificates are always verified.
	StartTLS Security = "starttls"
	// ImplicitTLS is TLS from the first byte (SMTPS, usually port 465).
	ImplicitTLS Security = "tls"
	// Plaintext is no TLS at all. It needs the explicit opt-in on the Relay.
	Plaintext Security = "none"
)

// Relay is the SMTP relay of the tenant. Host is a DNS name or an IP literal; reaching an internal
// address additionally needs an installation-operator egress allow-list entry (TM-F-EGRESS).
type Relay struct {
	Host     string
	Port     int // 0 takes the default for Security: 587, 465, 25
	Security Security
	// From is the envelope and header sender, a canonical address.
	From string
	// PlaintextOptIn must be true exactly when Security is Plaintext.
	PlaintextOptIn bool
	// Username is the SMTP AUTH identity ("" when the relay takes no AUTH). It is not a secret. It is
	// read back, never written through Update (SetCredentials is the writer).
	Username string
	// PasswordSet says a sealed AUTH password is stored. The password itself is never returned.
	PasswordSet bool
}

// Class says whether an address is inside the organisation. The zero value is External, so a
// missing answer is never "internal".
type Class int

const (
	External Class = iota
	Internal
)

func (c Class) String() string {
	if c == Internal {
		return "internal"
	}
	return "external"
}

// Settings is a tenant's mail settings. The zero value is the install default: no relay and no
// allowed domain, so every address is external.
type Settings struct {
	// AllowedDomains are canonical, sorted, unique.
	AllowedDomains []string
	// Relay is nil until configured.
	Relay *Relay
	// Version is 0 before the first write and rises by one per write.
	Version int
}

// Classify says whether a is inside the allowed domains. The zero Address is External.
func (s Settings) Classify(a mailaddr.Address) Class {
	if a.IsZero() {
		return External
	}
	if _, found := slices.BinarySearch(s.AllowedDomains, a.Domain()); found {
		return Internal
	}
	return External
}

// ClassifyString parses raw strictly and classifies the canonical address. The returned Address is
// the string to put on RCPT TO; there is no second parse.
func (s Settings) ClassifyString(raw string) (mailaddr.Address, Class, error) {
	a, err := mailaddr.Parse(raw)
	if err != nil {
		return mailaddr.Address{}, External, err
	}
	return a, s.Classify(a), nil
}

// Update is the full replacement of the writable settings. It is applied whole: a domain absent from
// AllowedDomains is removed.
type Update struct {
	AllowedDomains []string
	Relay          *Relay
	// ClearCredentials removes the stored AUTH user name and password. They are also removed when the
	// relay's endpoint changes or the relay is removed.
	ClearCredentials bool
}

// Normalize validates u and returns it in stored form: domains canonical, sorted and unique, the
// relay defaulted. Callers store the returned value.
func (u Update) Normalize() (Update, error) {
	if len(u.AllowedDomains) > MaxAllowedDomains {
		return Update{}, fmt.Errorf("%w: at most %d allowed domains", ErrInvalid, MaxAllowedDomains)
	}
	out := Update{AllowedDomains: make([]string, 0, len(u.AllowedDomains)), ClearCredentials: u.ClearCredentials}
	for _, d := range u.AllowedDomains {
		c, err := mailaddr.NormalizeDomain(d)
		if err != nil {
			return Update{}, fmt.Errorf("%w: an allowed domain is not a plain domain name (no wildcard, no leading dot, no address)", ErrInvalid)
		}
		out.AllowedDomains = append(out.AllowedDomains, c)
	}
	slices.Sort(out.AllowedDomains)
	out.AllowedDomains = slices.Compact(out.AllowedDomains)
	if u.Relay != nil {
		r, err := u.Relay.normalize()
		if err != nil {
			return Update{}, err
		}
		out.Relay = &r
	}
	return out, nil
}

func (r Relay) normalize() (Relay, error) {
	if !validHost(r.Host) {
		return Relay{}, fmt.Errorf("%w: relay host must be a plain host name or IP address", ErrInvalid)
	}
	r.Host = strings.ToLower(r.Host)
	r.Username, r.PasswordSet = "", false // credentials have their own writer
	switch r.Security {
	case StartTLS, ImplicitTLS, Plaintext:
	default:
		return Relay{}, fmt.Errorf("%w: relay security must be starttls, tls or none", ErrInvalid)
	}
	switch {
	case r.Security == Plaintext && !r.PlaintextOptIn:
		return Relay{}, fmt.Errorf("%w: plaintext SMTP needs the explicit opt-in", ErrInvalid)
	case r.Security != Plaintext && r.PlaintextOptIn:
		return Relay{}, fmt.Errorf("%w: plaintext opt-in given with TLS", ErrInvalid)
	}
	if r.Port == 0 {
		r.Port = map[Security]int{StartTLS: 587, ImplicitTLS: 465, Plaintext: 25}[r.Security]
	}
	if r.Port < 1 || r.Port > 65535 {
		return Relay{}, fmt.Errorf("%w: relay port out of range", ErrInvalid)
	}
	from, err := mailaddr.Parse(r.From)
	if err != nil {
		return Relay{}, fmt.Errorf("%w: relay sender is not a plain e-mail address", ErrInvalid)
	}
	r.From = from.String()
	return r, nil
}

// validHost accepts an IP literal or an ASCII DNS name. Anything else, including a port, a path, a
// bracket or an internationalised name, is refused: the operator enters the punycode form.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return !strings.Contains(h, "%") // no zone
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Store reads and writes notify_settings. It holds no state; every method runs in the caller's
// transaction, and the tenant is the transaction's (app.tenant_id), enforced again by row-level
// security. Keys is needed only by SetCredentials and ForSend.
type Store struct{ Keys DEKSource }

const cols = `allowed_domains, smtp_host, smtp_port, smtp_security, smtp_from, plaintext_opt_in, version, smtp_username, sealed_smtp_password IS NOT NULL`

func scanSettings(row interface{ Scan(dest ...any) error }, more ...any) (Settings, error) {
	var (
		s                  Settings
		host, security, fr *string
		user               *string
		port               *int32
		optIn, hasPw       bool
		ver                int32
	)
	if err := row.Scan(append([]any{&s.AllowedDomains, &host, &port, &security, &fr, &optIn, &ver, &user, &hasPw}, more...)...); err != nil {
		return Settings{}, err
	}
	s.Version = int(ver)
	if s.AllowedDomains == nil {
		s.AllowedDomains = []string{}
	}
	if host != nil && port != nil && security != nil && fr != nil {
		s.Relay = &Relay{Host: *host, Port: int(*port), Security: Security(*security), From: *fr, PlaintextOptIn: optIn, PasswordSet: hasPw}
		if user != nil {
			s.Relay.Username = *user
		}
	}
	return s, nil
}

func requireTenant(ctx context.Context, tx store.Tx) error {
	var tid string
	if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil {
		return fmt.Errorf("notify settings: tenant context: %w", err)
	}
	if tid == "" {
		return ErrNoTenant
	}
	return nil
}

// Get returns the tenant's settings, or the install default (Version 0) when none were written.
func (Store) Get(ctx context.Context, tx store.Tx) (Settings, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return Settings{}, err
	}
	s, err := scanSettings(tx.QueryRow(ctx, `SELECT `+cols+` FROM public.notify_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`))
	if store.IsNoRows(err) {
		return Settings{AllowedDomains: []string{}}, nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("notify settings: read: %w", err)
	}
	return s, nil
}

// Set replaces the writable settings and returns what was stored. It takes the Action's step token:
// the settings have no other writer. fromVersion is the Version the plan read; if the row has moved
// since, Set returns ErrStale and writes nothing.
func (st Store) Set(ctx context.Context, s step.Step, u Update, fromVersion int) (Settings, error) {
	if err := s.Valid(); err != nil {
		return Settings{}, err
	}
	return st.set(ctx, s.Tx(), u, fromVersion)
}

func (Store) set(ctx context.Context, tx store.Tx, u Update, fromVersion int) (Settings, error) {
	n, err := u.Normalize()
	if err != nil {
		return Settings{}, err
	}
	if err := requireTenant(ctx, tx); err != nil {
		return Settings{}, err
	}
	var host, security, from *string
	var port *int32
	optIn := false
	if r := n.Relay; r != nil {
		p, sec := int32(r.Port), string(r.Security)
		host, port, security, from, optIn = &r.Host, &p, &sec, &r.From, r.PlaintextOptIn
	}
	// Lock the row (or its absence) so the version check and the write are one step.
	var cur int32
	var curHost, curSec *string
	var curPort *int32
	err = tx.QueryRow(ctx, `SELECT version, smtp_host, smtp_port, smtp_security FROM public.notify_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid FOR UPDATE`).Scan(&cur, &curHost, &curPort, &curSec)
	switch {
	case store.IsNoRows(err):
		if fromVersion != 0 {
			return Settings{}, ErrStale
		}
		row := tx.QueryRow(ctx, `INSERT INTO public.notify_settings
			(tenant_id, allowed_domains, smtp_host, smtp_port, smtp_security, smtp_from, plaintext_opt_in, version, updated_at)
			VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1, $2, $3, $4, $5, $6, 1, now())
			RETURNING `+cols, n.AllowedDomains, host, port, security, from, optIn)
		return scanStored(row)
	case err != nil:
		return Settings{}, fmt.Errorf("notify settings: lock: %w", err)
	}
	if int(cur) != fromVersion {
		return Settings{}, ErrStale
	}
	// Credentials stay only for the endpoint they were entered for, and only when the update does not
	// ask to clear them (and only if the new security still protects the connection: the table CHECK).
	keep := !n.ClearCredentials && n.Relay != nil && curHost != nil && curPort != nil && curSec != nil &&
		*curHost == n.Relay.Host && int(*curPort) == n.Relay.Port && *curSec == string(n.Relay.Security)
	row := tx.QueryRow(ctx, `UPDATE public.notify_settings
		SET allowed_domains = $1, smtp_host = $2, smtp_port = $3, smtp_security = $4, smtp_from = $5,
		    plaintext_opt_in = $6, version = version + 1, updated_at = now(),
		    smtp_username = CASE WHEN $7 THEN smtp_username END,
		    sealed_smtp_password = CASE WHEN $7 THEN sealed_smtp_password END,
		    smtp_password_key_version = CASE WHEN $7 THEN smtp_password_key_version END
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
		RETURNING `+cols, n.AllowedDomains, host, port, security, from, optIn, keep)
	return scanStored(row)
}

func scanStored(row interface{ Scan(dest ...any) error }) (Settings, error) {
	s, err := scanSettings(row)
	if err != nil {
		return Settings{}, fmt.Errorf("notify settings: write: %w", err)
	}
	return s, nil
}

func passwordContext(t tenant.ID, version uint32) keys.Context {
	return keys.Context{Tenant: t, Table: settingsTable, Row: t.String(), Column: passwordColumn, Version: version}
}

// ValidateUsername says whether u is an acceptable AUTH identity: 1 to MaxUsername bytes of valid UTF-8
// without control characters. The message names no value.
func ValidateUsername(u string) error {
	if u == "" || len(u) > MaxUsername || !utf8.ValidString(u) || strings.ContainsFunc(u, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("%w: relay user name must be 1 to %d characters without control characters", ErrInvalid, MaxUsername)
	}
	return nil
}

// SetCredentials stores the relay's AUTH user name and password (sealed under the tenant DEK) and
// returns the settings as Get would. It takes the Action's step token. The relay must exist and protect
// the connection (starttls or tls). fromVersion is the Version the plan read; a moved row is ErrStale.
// t is the tenant of the step's transaction (the plan's, never read from input). The password Secret is read here and nowhere else; it is not retained.
func (st Store) SetCredentials(ctx context.Context, t tenant.ID, s step.Step, username string, password secret.Secret, fromVersion int) (Settings, error) {
	if err := s.Valid(); err != nil {
		return Settings{}, err
	}
	tx := s.Tx()
	if err := ValidateUsername(username); err != nil {
		return Settings{}, err
	}
	n := 0
	password.Expose(func(b []byte) { n = len(b) })
	if n == 0 || n > MaxPassword {
		return Settings{}, fmt.Errorf("%w: relay password must be 1 to %d bytes", ErrInvalid, MaxPassword)
	}
	if st.Keys == nil {
		return Settings{}, ErrNoKeys
	}
	if t.IsZero() {
		return Settings{}, ErrNoTenant
	}
	var cur int32
	var sec *string
	err := tx.QueryRow(ctx, `SELECT version, smtp_security FROM public.notify_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid FOR UPDATE`).Scan(&cur, &sec)
	switch {
	case store.IsNoRows(err):
		return Settings{}, ErrNoRelay
	case err != nil:
		return Settings{}, fmt.Errorf("notify settings: lock: %w", err)
	case int(cur) != fromVersion:
		return Settings{}, ErrStale
	case sec == nil:
		return Settings{}, ErrNoRelay
	case Security(*sec) == Plaintext:
		return Settings{}, fmt.Errorf("%w: relay credentials need starttls or tls, never plaintext", ErrInvalid)
	}
	dek, err := st.Keys.DEK(ctx, tx, t, 0)
	if err != nil {
		return Settings{}, fmt.Errorf("notify settings: tenant data key: %w", err)
	}
	defer dek.Destroy()
	var blob []byte
	var sealErr error
	password.Expose(func(b []byte) { blob, sealErr = keys.Seal(dek, passwordContext(t, dek.Version), b) })
	if sealErr != nil {
		return Settings{}, fmt.Errorf("notify settings: sealing the relay password: %w", sealErr)
	}
	row := tx.QueryRow(ctx, `UPDATE public.notify_settings
		SET smtp_username = $1, sealed_smtp_password = $2, smtp_password_key_version = $3,
		    version = version + 1, updated_at = now()
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
		RETURNING `+cols, username, blob, int32(dek.Version))
	return scanStored(row)
}

// ForSend reads the settings and, when a relay password is stored, unseals it, both from one read of the
// row, so a password is never paired with a relay it was not entered for. The caller destroys the Secret
// (empty when none is stored) as soon as the send is done. A password that cannot be opened is
// ErrCredentials, and the settings are still returned.
func (st Store) ForSend(ctx context.Context, t tenant.ID, tx store.Tx) (Settings, secret.Secret, error) {
	var none secret.Secret
	if t.IsZero() {
		return Settings{}, none, ErrNoTenant
	}
	var blob []byte
	var ver *int32
	s, err := scanSettings(tx.QueryRow(ctx, `SELECT `+cols+`, sealed_smtp_password, smtp_password_key_version FROM public.notify_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`), &blob, &ver)
	if store.IsNoRows(err) {
		return Settings{AllowedDomains: []string{}}, none, nil
	}
	if err != nil {
		return Settings{}, none, fmt.Errorf("notify settings: read: %w", err)
	}
	if s.Relay == nil || !s.Relay.PasswordSet {
		return s, none, nil
	}
	if st.Keys == nil || ver == nil {
		return s, none, fmt.Errorf("%w: %w", ErrCredentials, ErrNoKeys)
	}
	dek, err := st.Keys.DEK(ctx, tx, t, uint32(*ver))
	if err != nil {
		return s, none, fmt.Errorf("%w: tenant data key: %w", ErrCredentials, err)
	}
	defer dek.Destroy()
	plain, err := keys.Open(dek, passwordContext(t, uint32(*ver)), blob)
	if err != nil {
		return s, none, fmt.Errorf("%w: unsealing: %w", ErrCredentials, err)
	}
	defer clear(plain)
	return s, secret.FromBytes(plain), nil
}
