package store

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The two neutral mechanisms a package above store can use to do work at commit without store knowing
// its types (ADR-0005 rule 11): a per-transaction Slot, and one BeforeCommit hook per DB. store imports
// no audit code and no SQL here names an audit table; platform/audit builds the chain on these.

// Errors of the slot and hook mechanisms.
var (
	// ErrNoHook is returned by Slot.Update on a transaction whose DB was opened with no BeforeCommit
	// hook: whatever was buffered would never be handled, so it fails closed.
	ErrNoHook = errors.New("store: this store has no BeforeCommit hook: nothing would handle the buffered work")
	// ErrSlotSealed is returned by Slot.Update once the commit hook has started.
	ErrSlotSealed = errors.New("store: the transaction is committing: nothing more can be buffered")
	// ErrNotStoreTx is returned by the slot functions for a Tx that did not come from this package.
	ErrNotStoreTx = errors.New("store: not a store transaction")
	// ErrUndrained is returned (and the transaction rolled back) when the hook returned without taking
	// everything buffered in the slots.
	ErrUndrained = errors.New("store: the commit hook left buffered work unhandled")
	// ErrTxControl is returned for COMMIT, ROLLBACK, SAVEPOINT and friends inside a transaction body,
	// which could commit around the hook.
	ErrTxControl = errors.New("store: transaction-control SQL is not allowed inside a store transaction")
	// ErrQueryRewriter is returned by Tx.Exec, Query and QueryRow when the leading arguments
	// (the ones pgx treats as options) include a pgx.QueryRewriter other than a single pgx.NamedArgs or
	// pgx.StrictNamedArgs: pgx would pass it the raw connection. No SQL has been sent.
	ErrQueryRewriter = errors.New("store: a custom pgx.QueryRewriter is not allowed as a statement argument: only pgx.NamedArgs and pgx.StrictNamedArgs")
	// ErrClientEncoding is returned (wrapping ErrTxControl) for any statement sent while the session's
	// client_encoding is not UTF8: the guard's scanner reads UTF-8 text and cannot tell where a quote
	// ends once a multibyte client encoding (SJIS, BIG5, GBK, ...) is in force.
	ErrClientEncoding = fmt.Errorf("%w: the session client_encoding is not UTF8", ErrTxControl)

	// ErrQueryOption is returned by Tx.Exec, Query and QueryRow when the leading arguments include a pgx
	// per-call option that changes how parameters are sent or results are encoded: QueryExecModeSimpleProtocol
	// (client-side interpolation, SQL-20), QueryResultFormats or QueryResultFormatsByOID. No SQL has been sent.
	ErrQueryOption = errors.New("store: this pgx per-call option is not allowed as a statement argument")
)

// BeforeCommitFunc runs after the body of a transaction and before COMMIT, in the same transaction,
// when at least one slot holds something. tid is the transaction's tenant (the zero ID for a platform
// transaction). It must take (Slot.Take) everything it handles.
type BeforeCommitFunc func(ctx context.Context, tx Tx, tid tenant.ID) error

// hookLockTimeout is the lock_timeout, in milliseconds, for the statements of the commit hook.
const hookLockTimeout = "5000"

type hookHolder struct {
	mu sync.Mutex
	f  BeforeCommitFunc
}

func (h *hookHolder) get() BeforeCommitFunc {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.f
}

// SetBeforeCommit installs the one commit hook. It is set once when the process opens the store;
// a second call, or a nil function, panics: a swapped hook would unchain the audit trail.
func (d *DB) SetBeforeCommit(f BeforeCommitFunc) {
	if f == nil {
		panic("store: SetBeforeCommit(nil)")
	}
	d.hook.mu.Lock()
	defer d.hook.mu.Unlock()
	if d.hook.f != nil {
		panic("store: the BeforeCommit hook is already set")
	}
	d.hook.f = f
}

// txState is shared by the body's Tx and the hook's Tx of one transaction.
type txState struct {
	hooked bool
	sealed bool
	slots  map[any]any
}

// Slot holds one value of type T per transaction, keyed by the Slot itself: only a package that holds
// the *Slot can reach its value.
type Slot[T any] struct{ _ byte }

// NewSlot makes a slot. Declare it once, in the package that owns the work.
func NewSlot[T any]() *Slot[T] { return new(Slot[T]) }

func stateOf(x Tx) (*txState, error) {
	t, ok := x.(tx)
	if !ok || t.st == nil {
		return nil, ErrNotStoreTx
	}
	return t.st, nil
}

// Update runs fn on the transaction's value (the zero T the first time).
func (s *Slot[T]) Update(tx Tx, fn func(*T) error) error {
	st, err := stateOf(tx)
	if err != nil {
		return err
	}
	if !st.hooked {
		return ErrNoHook
	}
	if st.sealed {
		return ErrSlotSealed
	}
	v, _ := st.slots[s].(*T)
	fresh := v == nil
	if fresh {
		v = new(T)
	}
	if err := fn(v); err != nil {
		return err
	}
	if fresh {
		if st.slots == nil {
			st.slots = map[any]any{}
		}
		st.slots[s] = v
	}
	return nil
}

// Take removes and returns the transaction's value; ok is false when nothing was buffered.
func (s *Slot[T]) Take(tx Tx) (v *T, ok bool) {
	st, err := stateOf(tx)
	if err != nil {
		return nil, false
	}
	v, ok = st.slots[s].(*T)
	delete(st.slots, s)
	return v, ok
}

// HasHook reports whether tx belongs to a store with a BeforeCommit hook.
func HasHook(tx Tx) bool {
	st, err := stateOf(tx)
	return err == nil && st.hooked
}

type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

var _ pgx.Row = errRow{}

// ownedRows is what tx.Query returns: the pgx rows with Conn() answering nil. pgx.Rows.Conn() would hand the
// body the raw *pgx.Conn and with it everything Tx withholds (transaction control, the guard). The wrapped
// value is an unexported field with explicit methods, so nothing is promoted and the connection cannot be
// reached by a type assertion either. pgx's own helpers (CollectRows, ForEachRow, ScanRow) do not call Conn.
type ownedRows struct{ r pgx.Rows }

func (o ownedRows) Close()                                       { o.r.Close() }
func (o ownedRows) Err() error                                   { return o.r.Err() }
func (o ownedRows) CommandTag() pgconn.CommandTag                { return o.r.CommandTag() }
func (o ownedRows) FieldDescriptions() []pgconn.FieldDescription { return o.r.FieldDescriptions() }
func (o ownedRows) Next() bool                                   { return o.r.Next() }
func (o ownedRows) Scan(dest ...any) error                       { return o.r.Scan(dest...) }
func (o ownedRows) Values() ([]any, error)                       { return o.r.Values() }
func (o ownedRows) RawValues() [][]byte                          { return o.r.RawValues() }
func (o ownedRows) Conn() *pgx.Conn                              { return nil }

var _ pgx.Rows = ownedRows{}

// ownedRow is what tx.QueryRow returns: Scan and nothing else, so no conversion reaches the connection.
type ownedRow struct{ r pgx.Row }

func (o ownedRow) Scan(dest ...any) error { return o.r.Scan(dest...) }

var _ pgx.Row = ownedRow{}
