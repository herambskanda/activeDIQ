package sync

import (
	"context"
	"errors"
	"fmt"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Ports of the Engine. Each is satisfied structurally by the production type named with it, so the engine
// is testable with a fake connector and a real database.
type (
	// Tenants runs fn in one transaction of the tenant (*store.DB).
	Tenants interface {
		WithTenant(ctx context.Context, id tenant.ID, fn func(ctx context.Context, tx store.Tx) error) error
	}
	// Connections reads a connection (*connection.Registry).
	Connections interface {
		Get(ctx context.Context, tid tenant.ID, id connection.ID) (connection.Connection, error)
	}
	// ConnectorSource resolves a connection to its read-only connector port (client.NewReaderSource over
	// client.TunnelSource). The engine reads; it is never handed the generated client, so Plan and Apply are
	// out of its reach.
	ConnectorSource interface {
		Reader(ctx context.Context, connectionID string) (client.Reader, error)
	}
	// Ingest is the inventory ingester's write side (inventory.Ingester).
	Ingest interface {
		Ingest(ctx context.Context, tx store.Tx, c inventory.Cycle) (inventory.Ingested, error)
	}
	// Cursors is the lease-fenced cursor store (Store).
	Cursors interface {
		Claim(ctx context.Context, tx store.Tx, k Key, l jobs.Lease) (Cursor, error)
		CompleteScan(ctx context.Context, tx store.Tx, k Key, l jobs.Lease, at time.Time, dsa string) (Cursor, error)
	}
	// PolicyStore stores a domain's password and lockout policy (inventory.PolicyWriter).
	PolicyStore interface {
		SetDomainPolicy(ctx context.Context, tx store.Tx, connection inventory.ConnectionID, nc inventory.GUID, p inventory.DomainPolicy, observed time.Time) error
		SetPSO(ctx context.Context, tx store.Tx, connection inventory.ConnectionID, pso, nc inventory.GUID, p inventory.PSO, observed time.Time) error
		SetPSOApplies(ctx context.Context, tx store.Tx, connection inventory.ConnectionID, pso, target inventory.GUID, observed time.Time) error
		RemovePSOApplies(ctx context.Context, tx store.Tx, connection inventory.ConnectionID, pso, target inventory.GUID, observed time.Time) error
		SetPSOAppliesRead(ctx context.Context, tx store.Tx, connection inventory.ConnectionID, pso inventory.GUID, values int) error
	}
	// CycleWriter records a cycle (DM-26) in the caller's transaction (Cycles).
	CycleWriter interface {
		Record(ctx context.Context, tx store.Tx, rec CycleRecord) (Recorded, error)
	}
	// DomainControllers stores a connection's DCs as a cycle saw them (*connection.Registry).
	DomainControllers interface {
		RecordDomainControllers(ctx context.Context, tid tenant.ID, id connection.ID, obs []connection.DCObservation, at time.Time) error
	}
	// Domains lists the domain naming contexts the admin manages on a connection (DM-14.I1, FR-24). The
	// engine reads exactly these and nothing else; it re-checks that each is a domain NC.
	Domains interface {
		ManagedDomains(ctx context.Context, tid tenant.ID, id connection.ID) ([]Domain, error)
	}
)

// LeaseFunc returns the platform lease that guards the cursor of the partition with this lease name
// (LeaseName), acquired or renewed by the caller (jobs.AcquireLease). One lease per partition keeps the
// "one reader per partition" rule (DM-19.I2); the engine never acquires a lease itself.
type LeaseFunc func(ctx context.Context, name string) (jobs.Lease, error)

// NCKind is the kind of a naming context (DM-14).
type NCKind string

// The kinds. Only a domain NC is ever read.
const (
	NCDomain        NCKind = "domain"
	NCConfiguration NCKind = "configuration"
	NCSchema        NCKind = "schema"
	NCApplication   NCKind = "application"
)

// Domain is one naming context a connection manages.
type Domain struct {
	// NC is the naming context head's objectGUID, canonical lower-case text.
	NC   inventory.GUID
	Kind NCKind
}

// Typed errors. None carries a directory value, a DN or a connector message.
var (
	// ErrNotConfigured: a port of the Engine is missing.
	ErrNotConfigured = errors.New("sync: engine is not configured")
	// ErrRefused: the connection may not be read. The detail is *Refusal.
	ErrRefused = errors.New("sync: the connection may not be read")
	// ErrNoManagedDomains: the connection manages no domain NC, so there is nothing to read.
	ErrNoManagedDomains = errors.New("sync: the connection manages no domain naming context")
	// ErrNotDomainNC: a naming context that is not a domain NC (configuration, schema, application, or one
	// the connector does not report as a domain) was offered. Nothing was read.
	ErrNotDomainNC = errors.New("sync: only domain naming contexts are read")
	// ErrPaused: the partition's cursor is paused; it resumes through ResumeConnection and a resync.
	ErrPaused = errors.New("sync: the partition is paused")
	// ErrSource: a port (the connection registry or the managed-domain list) failed.
	ErrSource = errors.New("sync: a source of the cycle failed")
	// ErrIncomplete: the connector's search ended without its completion marker, so what it delivered is
	// not the whole naming context.
	ErrIncomplete = errors.New("sync: the search ended without a completion marker")
	// ErrProtocol: the connector's stream broke the ScopedSearch contract.
	ErrProtocol = errors.New("sync: the search stream violates the contract")
	// ErrDomainTooLarge: a domain has more objects than the engine will index in memory for one full read
	// (Engine.MaxPrescanObjects). The read stopped during the pre-scan; nothing was ingested for the domain.
	ErrDomainTooLarge = errors.New("sync: the domain is larger than the full read's pre-scan ceiling")
	// ErrPinUnverified: the reconcile listing cannot be tied to the DC the full read used, because no full
	// read recorded one or the connector answered from another DC. Nothing is deleted.
	ErrPinUnverified = errors.New("sync: the listing is not from the DC the full read used")
	// ErrConnector: the connector refused or failed the call. The detail is *ConnectorError.
	ErrConnector = errors.New("sync: the connector failed the call")
)

// Refusal says why FullCycle refused a connection without reading anything.
type Refusal struct{ Reason RefusalReason }

// RefusalReason is a fixed vocabulary.
type RefusalReason string

// The reasons.
const (
	RefusedNotAD      RefusalReason = "not_ad_forest"
	RefusedNotActive  RefusalReason = "not_active"
	RefusedRetired    RefusalReason = "retired"
	RefusedNoIdentity RefusalReason = "directory_identity_unknown"
)

func (r *Refusal) Error() string { return "sync: the connection may not be read: " + string(r.Reason) }

// Is makes errors.Is(err, ErrRefused) true.
func (r *Refusal) Is(target error) bool { return target == ErrRefused }

// ConnectorError is a failed connector call: the gRPC status code and the contract's ErrorCode when the
// status carries one (both closed enums), never the message (which may carry a directory value).
type ConnectorError struct {
	Code codes.Code
	// Reason is the connector contract's ErrorCode from the status details; unspecified when it sent none.
	Reason connectorv1.ErrorCode
	// DC is the DSA GUID (canonical text) of the DC the connector named in the failure, empty when it named
	// none or a malformed one. It is what makes UNREACHABLE_DC attributable to one DC.
	DC string
}

// connectorFailure is the typed form of a failed connector call.
func connectorFailure(err error) *ConnectorError {
	st := status.Convert(err)
	ce := &ConnectorError{Code: st.Code()}
	for _, d := range st.Details() {
		if d, ok := d.(*connectorv1.ConnectorError); ok {
			ce.Reason = d.GetCode()
			if g := d.GetDc().GetDsaGuid().GetValue(); len(g) == 16 {
				ce.DC = textOf(g)
			}
			break
		}
	}
	return ce
}

func (e *ConnectorError) Error() string {
	return "sync: the connector failed the call: " + e.Code.String()
}

// Is makes errors.Is(err, ErrConnector) true.
func (e *ConnectorError) Is(target error) bool { return target == ErrConnector }

// DomainError is a failure of one domain's read. The domain before it, and the rows this domain had
// already committed, are kept; the domain's pass and cursor did not move.
type DomainError struct {
	NC    inventory.GUID
	Phase string // "prescan", "read" or "store"
	Err   error
}

func (e *DomainError) Error() string {
	return fmt.Sprintf("sync: domain %s: %s: %v", e.NC, e.Phase, e.Err)
}

// Unwrap returns the cause.
func (e *DomainError) Unwrap() error { return e.Err }

// RefusalKey identifies a kind of refused entry: an attribute name of this package's own and a code from
// the fixed vocabulary (see Error), never directory text.
type RefusalKey struct {
	Attr string
	Code Code
}

// MaxRefusedEntries bounds DomainReport.RefusedEntries.
const MaxRefusedEntries = 1000

// RefusedEntry is one entry refused as malformed: who and why, never what.
type RefusedEntry struct {
	Object inventory.GUID
	RefusalKey
}

// DomainReport is what the engine did for one managed domain.
type DomainReport struct {
	NC inventory.GUID
	// Skipped says the domain was not read: its cursor is already incremental.
	Skipped bool
	// Completed says the whole domain was read and its pass and cursor recorded.
	Completed bool
	// Entries is how many entries the connector delivered; Mapped how many became observations;
	// Refused how many were refused as malformed and skipped (RefusedBy has the breakdown).
	Entries, Mapped, Refused int
	RefusedBy                map[RefusalKey]int
	// RefusedEntries identifies the refused entries by objectGUID and reason (no value), so an object that
	// does not reach the inventory is named, not only counted. It holds at most MaxRefusedEntries; the rest
	// are in RefusedOmitted. Object is empty when the entry's own GUID was the malformed part.
	RefusedEntries []RefusedEntry
	RefusedOmitted int
	// Batches is how many ingest transactions committed.
	Batches                  int
	Inserted, Updated, Stale int
	Members, PrimaryGroups   int
	// AncestryUnresolved counts observations whose parent chain could not be completed from the domain's own
	// objects (a parent the search did not deliver, a cycle, a chain past the store's bound): the store keeps
	// them with ancestry_complete false, which is out of every delegated scope.
	AncestryUnresolved int
	// GroupsPartial counts groups whose member list was not complete (a ranged value the Read follow-up could
	// not finish: truncated, out of order or no terminal range) and MembersUnresolved the member values that named no object GUID. Their edges are
	// added but no edge is removed on their account.
	GroupsPartial, MembersUnresolved int
	// FailureCause is the registered cause of the failed DM-26 row recorded for this domain's failed cycle;
	// FailureUnrecorded says a failed cycle has no such row (no registered cause fits, or the write failed).
	FailureCause      Cause
	FailureUnrecorded bool
	// GroupsCompleted counts groups whose ranged member list the engine finished with Read after the search
	// delivered only its first range; they are complete and not counted in GroupsPartial.
	GroupsCompleted int
	// PrimaryGroupUnresolved counts principals whose primaryGroupID named no group of the domain.
	PrimaryGroupUnresolved int
	// PasswordChange counts, per outcome, the users whose Cannot Change Password state was read: the
	// state name (sd.PasswordChange.String()) or "not_confirmed.<cause>" with a fixed cause. Every user
	// of the domain is in exactly one bucket (T-1551).
	PasswordChange map[string]int
	// AncestryOverBudget counts moved containers whose descendants the store left fail-closed because rewriting
	// them would pass the ancestry budget (TM-D32). The cycle committed; the engine raises the health event.
	AncestryOverBudget int
}

// Report is the outcome of FullCycle: one entry per managed domain, in the order they were offered.
type Report struct {
	Connection inventory.ConnectionID
	Domains    []DomainReport
}

// Engine runs the sync cycles of one AD connection's managed domains into the inventory.
type Engine struct {
	Tenants  Tenants
	Conns    Connections
	Domains  Domains
	Source   ConnectorSource
	Ingester Ingest
	Cursors  Cursors
	// MaxPrescanObjects is the most objects of one domain the pre-scan will index (about 84 bytes of heap
	// each, so ~170 MiB at the default). A larger domain fails typed with ErrDomainTooLarge before it can
	// exhaust memory. Zero is DefaultMaxPrescanObjects.
	MaxPrescanObjects int
	// Policies receives the policy read off each domain head in the domain's last batch, in the same
	// transaction as the pass. Nil stores none (every account's lockout state then reads Unknown).
	Policies PolicyStore
	// Cycles records the DM-26 row of every cycle: the complete row in the transaction of the last batch,
	// a failed row in a transaction of its own.
	Cycles CycleWriter
	// Reconciler is the write side of Reconcile; Reconcile needs it, FullCycle does not.
	Reconciler Reconciler
	// MassDelete records mass-delete refusals and applies an operator's acknowledgement of one; nil keeps
	// the fixed limit.
	MassDelete MassDeleteGate
	// Feed, Applier, FeedCursors and Passes are what IncrementalCycle needs on top of the above; FullCycle
	// and Reconcile do not.
	Feed        Feed
	Applier     *Applier
	FeedCursors FeedCursors
	Passes      PassMarker
	// DCs records the DCs each cycle's Describe listed (*connection.Registry); nil records nothing.
	DCs DomainControllers
	// Clock is the time source; nil is time.Now.
	Clock func() time.Time
	// Log receives one summary line per domain: counts and fixed codes, never a directory value. Nil
	// discards.
	Log *slog.Logger
}

// DefaultMaxPrescanObjects is the pre-scan ceiling per domain when Engine.MaxPrescanObjects is zero. Measured
// at about 84 bytes per object (T-1256): 2,000,000 objects is roughly 170 MiB for one read.
const DefaultMaxPrescanObjects = 2_000_000

func (e *Engine) maxPrescan() int {
	if e.MaxPrescanObjects > 0 {
		return e.MaxPrescanObjects
	}
	return DefaultMaxPrescanObjects
}

func (e *Engine) ready() error {
	if e == nil || e.Tenants == nil || e.Conns == nil || e.Domains == nil || e.Source == nil || e.Ingester == nil || e.Cursors == nil || e.Cycles == nil {
		return ErrNotConfigured
	}
	return nil
}

func (e *Engine) now() time.Time {
	if e.Clock != nil {
		return e.Clock()
	}
	return time.Now()
}

func (e *Engine) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.New(slog.DiscardHandler)
}

// RefusingClassifier is the PairClassifier of an ingester that must form no pair. It declares itself
// unavailable (inventory.UnavailableClassifier), so a hybrid-linked cycle correlates nothing instead of
// failing; Classify still refuses (inventory.ErrNotConfigured) rather than store a guess. The production
// classifier is not built yet.
func RefusingClassifier() inventory.PairClassifier { return refusingClassifier{} }

type refusingClassifier struct{}

func (refusingClassifier) Unavailable() bool { return true }

func (refusingClassifier) Classify(context.Context, store.Tx, inventory.Ref, inventory.Ref) (inventory.PairFacts, error) {
	return inventory.PairFacts{}, fmt.Errorf("%w: the AD sync has no pair classifier", inventory.ErrNotConfigured)
}

// NewIngester returns the inventory ingester the AD sync uses: it forms no pair (RefusingClassifier).
func NewIngester() inventory.Ingester {
	return inventory.Ingester{Classifier: RefusingClassifier()}
}
