package helpdesk

import (
	"context"
	"errors"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Factor is how a caller is verified (DM-38). email_otp and sms_otp send a code; totp sends nothing and
// is checked against the caller's own enrolled authenticator (ENH-09 §5), available only when the Verifier
// has its TOTP and Notices ports.
type Factor string

// Factors.
const (
	FactorEmailOTP Factor = "email_otp"
	FactorSMSOTP   Factor = "sms_otp"
	FactorTOTP     Factor = "totp"
)

func (f Factor) valid() bool { return f == FactorEmailOTP || f == FactorSMSOTP || f == FactorTOTP }

// TOTPFactor is the caller's enrolled authenticator, read and checked inside the Verifier's own tenant
// transaction. Status refuses a factor that is cooling off, whose notice was not accepted, or that does not
// exist, before any code is looked at (DM-37.I7, I9); Check charges and evaluates one code. Errors are the
// package's sentinels: ErrCoolingOff and ErrNoDestination from Status, ErrRefused from Check for every
// reason a code does not verify; anything else is an infrastructure fault and fails the call closed.
type TOTPFactor interface {
	Status(ctx context.Context, tx store.Tx, t tenant.ID, target Target) (TOTPStatus, error)
	Check(ctx context.Context, tx store.Tx, t tenant.ID, target Target, code string) error
}

// TOTPStatus is what the technician's badge and the audit trail need about a usable factor (§3 item 3).
type TOTPStatus struct {
	EnrolledAt time.Time
}

// Notice is raised when a technician tries a factor that DM-37 forbids for caller verification: someone
// who may have just enrolled a factor of their own is being used to verify a caller.
type Notice struct {
	Kind       NoticeKind
	Technician string
	Target     Target
	At         time.Time
}

// NoticeKind names what a Notice reports.
type NoticeKind string

// NoticeCoolingOff: a TOTP was tried for caller verification inside its cooling-off.
const NoticeCoolingOff NoticeKind = "totp_cooling_off_attempt"

// Notices raises a Notice in the same transaction as the refusal's audit event, so neither exists without
// the other. The channel (alert to tenant owners and holders of authenticator.reset, EP-9) is the adapter's.
type Notices interface {
	Raise(ctx context.Context, tx store.Tx, t tenant.ID, n Notice) error
}

// Target names the caller being verified: a directory object by connection and objectGUID, never a DN.
type Target struct {
	ConnectionID string // canonical lower-case UUID
	ObjectGUID   string // canonical lower-case UUID
}

// Destination is where a code goes. Address is read live from AD or HR by the Destinations port and is
// never supplied by a technician (DM-38.I1). Masked is the only form the technician sees (4.14).
type Destination struct {
	Address string
	Masked  string
}

// Destinations resolves the held destination for a factor. A target that is unknown, disabled, out of scope,
// a protected account, without a destination, or whose attribute changed in the last 24 hours (4.13) is
// ErrNoDestination: the caller cannot tell which, so enumeration learns nothing (4.18).
type Destinations interface {
	Resolve(ctx context.Context, t tenant.ID, target Target, f Factor) (Destination, error)
	// Offered lists the factors available for the target, SMS only when a gateway is configured (4.12).
	Offered(ctx context.Context, t tenant.ID, target Target) ([]Factor, error)
}

// Authorizer decides whether a technician may verify callers on the target (reset permission scoped by
// OU, P8) and reports the technician's own directory object, if any, so a technician cannot verify
// themselves (4.15). A deny is ErrNotAuthorised.
type Authorizer interface {
	MayVerify(ctx context.Context, t tenant.ID, technician string, target Target) (self *Target, err error)
}

// Sender delivers a message. The text is fixed by this package (C6); an error is a transport rejection (4.17).
type Sender interface {
	Send(ctx context.Context, t tenant.ID, f Factor, to Destination, m Message) error
}

// MACKey gives the tenant-derived key that keys the code MAC (DM-38.I2, 4.10).
type MACKey interface {
	Key(ctx context.Context, t tenant.ID) ([]byte, error)
}

// Errors. Verify and Authorise answer every failure with ErrRefused, whatever the cause, so a caller
// learns neither that the cap nor the code was wrong (acceptance 3).
var (
	ErrInvalid       = errors.New("helpdesk: invalid request")
	ErrRefused       = errors.New("helpdesk: caller verification refused")
	ErrNoDestination = errors.New("helpdesk: cannot verify this caller")
	ErrNotAuthorised = errors.New("helpdesk: technician is not authorised for this target")
	ErrQuota         = errors.New("helpdesk: verification limit reached for this target")
	ErrPaused        = errors.New("helpdesk: technician's verification is paused")
	ErrDelivery      = errors.New("helpdesk: the code could not be delivered")
	// ErrCoolingOff: the caller's TOTP was enrolled too recently (or its notice has not been accepted) to
	// verify a caller; email or SMS stay available (ENH-09 §5, DM-37.I7). Shown to a technician whose scope
	// already includes the target, after the authorisation check (4.18).
	ErrCoolingOff = errors.New("helpdesk: the caller's authenticator was enrolled too recently to verify them")
)
