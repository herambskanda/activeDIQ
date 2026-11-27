package rights

// The shrink ratchet's local evidence (contract §8.3a, TM-D23 rule 8). A completed run compares its
// designated and correlated tier0 inputs with the set the previous epoch reported, as sets, and
// writes one tier0_set_shrink record on the connector host for every dropped entry. The reported set
// is persisted (atomically, flushed) so a smaller run right after a restart still leaves its record.
//
// Every write here is required. A failure ends the run with LOCAL_RECORD_FAILED and starts no epoch
// (the caller closes the write gate); the in-memory reported set is never shrunk by a failed run.
// Records and the baseline hold identifiers only (CC-WRITE-13).

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"sync"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/ownerfile"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Source of a reported entry.
const (
	SourceRunInput       = "run_input"
	SourceRequestContext = "request_context"
)

// ReportedEntry is one designated or correlated tier0 object the connector has reported.
type ReportedEntry struct {
	GUID   string        `json:"guid"`  // canonical dashed
	Basis  v1.Tier0Basis `json:"basis"` // CUSTOMER_DESIGNATED, C16 or E5
	Source string        `json:"source"`
	// Revision is the tier0_revision of the first request context that marked it (request_context only).
	Revision string `json:"revision,omitempty"`
}

type entryKey struct {
	guid  string
	basis v1.Tier0Basis
}

func (e ReportedEntry) key() entryKey { return entryKey{e.GUID, e.Basis} }

// Baseline is the persisted reported set of the current epoch.
type Baseline struct {
	VerificationID string          `json:"verification_id"`
	Entries        []ReportedEntry `json:"entries"`
}

// BaselineStore persists the Baseline. Save must be atomic and durable; Load returns
// fs.ErrNotExist when none was ever saved.
type BaselineStore interface {
	Load() (*Baseline, error)
	Save(*Baseline) error
}

// ErrBaselineUnsafe is returned by the file store and sink when the file is not restricted to the
// service identity (Windows: trusted owner and a protected DACL of the service identity and SYSTEM
// only; Unix: owned by the euid, mode 0600) or is a link, or when the state directory or its parent
// is not trusted (ownerfile.ErrDirUnsafe, ErrParentUnsafe). Its content was not read.
var ErrBaselineUnsafe = errors.New("rights: baseline file is not restricted to the service identity")

// FileBaselineStore keeps the baseline in one file, readable and writable by the connector's service
// identity only, in the state directory Dir (T-1339). Every operation opens the directory with
// ownerfile.OpenDir, which verifies the directory's parent as well as the directory, and then does
// handle-relative I/O only: a squatted or swapped parent (ProgramData) cannot substitute a directory
// of its own. Nothing is created here: the connector creates the directory at start (ownerfile.CreateDir).
type FileBaselineStore struct{ Dir, Name string }

func (s FileBaselineStore) Load() (*Baseline, error) {
	d, err := ownerfile.OpenDir(s.Dir)
	if err != nil {
		return nil, classify(err)
	}
	defer d.Close()
	// Dir.ReadFile opens without following links, checks owner and access on the open handle, then
	// reads from that handle: no check-then-read race (T-0577). A file another principal could have
	// written is ErrBaselineUnsafe, never a silent adoption of a forged baseline.
	raw, err := d.ReadFile(s.Name)
	if err != nil {
		return nil, classify(err)
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("baseline unreadable: %w", err)
	}
	return &b, nil
}

// classify makes every ownerfile trust refusal an ErrBaselineUnsafe (reported as unsafe_acl).
func classify(err error) error {
	if errors.Is(err, ownerfile.ErrUnsafe) || errors.Is(err, ownerfile.ErrDirUnsafe) || errors.Is(err, ownerfile.ErrParentUnsafe) {
		return fmt.Errorf("%w: %w", ErrBaselineUnsafe, err)
	}
	return err
}

func (s FileBaselineStore) Save(b *Baseline) error {
	raw, err := json.Marshal(b, json.Deterministic(true))
	if err != nil {
		return err
	}
	d, err := ownerfile.OpenDir(s.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Owner-only temporary file, synced, renamed over the name, in the held directory (T-0242, T-1315).
	return d.WriteFile(s.Name, raw)
}

// ShrinkRecord is the tier0_set_shrink record.
type ShrinkRecord struct {
	Event                string          `json:"event"` // "tier0_set_shrink"
	Time                 time.Time       `json:"time"`
	PreviousVerification string          `json:"previous_verification_id"`
	NewVerification      string          `json:"verification_id"`
	Dropped              []ReportedEntry `json:"dropped"`
	CountsByBasis        map[string]int  `json:"counts_by_basis"`
}

// RecordSink writes the connector's local records. Each method must return only after the record is
// durable, or an error. A sink for the Windows event log (Application log, the connector's own
// source) implements the same interface (windows-engineer) and is combined with MultiSink.
type RecordSink interface {
	WriteShrink(ctx context.Context, r ShrinkRecord) error
	// WriteBaselineMissing records tier0_baseline_missing: the comparison was skipped (or, after
	// no restart, done from memory) because the persisted baseline is missing or unreadable.
	WriteBaselineMissing(ctx context.Context, verificationID string, cause error) error
}

// FileRecordSink keeps JSON lines in a local log file in the state directory Dir, restricted to the
// service identity (ownerfile.Dir, parent verified as for the baseline). Each record is made durable
// by rewriting the file atomically (owner-only temporary file, synced, renamed): the log holds one
// short line per shrink event, so the whole file is small. A file another principal could have
// written is refused (ErrBaselineUnsafe); it is never corrected in place, so the run ends with
// LOCAL_RECORD_FAILED.
type FileRecordSink struct{ Dir, Name string }

func (s FileRecordSink) append(v any) error {
	raw, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return err
	}
	d, err := ownerfile.OpenDir(s.Dir)
	if err != nil {
		return classify(err)
	}
	defer d.Close()
	prev, err := d.ReadFile(s.Name)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		prev = nil
	default:
		return classify(err)
	}
	return d.WriteFile(s.Name, append(append(prev[:len(prev):len(prev)], raw...), '\n'))
}

func (s FileRecordSink) WriteShrink(_ context.Context, r ShrinkRecord) error { return s.append(r) }

func (s FileRecordSink) WriteBaselineMissing(_ context.Context, id string, cause error) error {
	// The cause is classified, never echoed: it can carry a path.
	reason := "unreadable"
	switch {
	case errors.Is(cause, fs.ErrNotExist):
		reason = "not_found"
	case errors.Is(cause, ErrBaselineUnsafe):
		reason = "unsafe_acl"
	}
	return s.append(map[string]any{"event": "tier0_baseline_missing", "time": time.Now().UTC(), "verification_id": id, "reason": reason})
}

// MultiSink writes to every sink; it fails if any fails, after trying all.
type MultiSink []RecordSink

func (m MultiSink) WriteShrink(ctx context.Context, r ShrinkRecord) error {
	var errs []error
	for _, s := range m {
		errs = append(errs, s.WriteShrink(ctx, r))
	}
	return errors.Join(errs...)
}

func (m MultiSink) WriteBaselineMissing(ctx context.Context, id string, cause error) error {
	var errs []error
	for _, s := range m {
		errs = append(errs, s.WriteBaselineMissing(ctx, id, cause))
	}
	return errors.Join(errs...)
}

// ErrLocalRecordFailed ends a VerifyConnection stream in place of `completed`
// (ERROR_CODE_LOCAL_RECORD_FAILED). The caller closes the write gate with
// WRITE_GATE_STATE_LOCAL_RECORD_FAILED and starts no epoch.
var ErrLocalRecordFailed = errors.New("rights: a local tier0 record could not be made durable")

// EpochState is the reported set of the current verification epoch, in memory and persisted.
type EpochState struct {
	store BaselineStore
	sink  RecordSink
	now   func() time.Time

	mu       sync.Mutex
	known    bool // an epoch completed (or an entry was appended) since this process started
	verifyID string
	reported map[entryKey]ReportedEntry
	// tokens is the TokenSet of the newest clean check of the current epoch (T-1741); nil when the
	// epoch's run was not clean, no run completed since the process started, or the last Complete failed.
	tokens *TokenSet
}

// NewEpochState returns the state for one connection and credential. now may be nil.
func NewEpochState(store BaselineStore, sink RecordSink, now func() time.Time) *EpochState {
	if now == nil {
		now = time.Now
	}
	return &EpochState{store: store, sink: sink, now: now, reported: map[entryKey]ReportedEntry{}}
}

// Append adds a ratchet entry (an accepted request context marked an object, contract §8.3a) and
// makes it durable before returning. An error means the caller must refuse the call and close the gate.
func (s *EpochState) Append(e ReportedEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.reported[e.key()]; ok {
		return nil
	}
	if !s.known {
		// After a restart the persisted baseline is the epoch's reported set: append to it, never over it.
		if b, err := s.store.Load(); err == nil {
			s.adopt(b)
		}
	}
	s.reported[e.key()] = e
	if err := s.store.Save(s.snapshot()); err != nil {
		delete(s.reported, e.key())
		return ErrLocalRecordFailed
	}
	s.known = true
	return nil
}

func (s *EpochState) adopt(b *Baseline) {
	s.verifyID = b.VerificationID
	s.reported = map[entryKey]ReportedEntry{}
	for _, e := range b.Entries {
		s.reported[e.key()] = e
	}
	s.known = true
}

func (s *EpochState) snapshot() *Baseline {
	b := &Baseline{VerificationID: s.verifyID}
	for _, e := range s.reported {
		b.Entries = append(b.Entries, e)
	}
	sort.Slice(b.Entries, func(i, j int) bool {
		if b.Entries[i].GUID != b.Entries[j].GUID {
			return b.Entries[i].GUID < b.Entries[j].GUID
		}
		return b.Entries[i].Basis < b.Entries[j].Basis
	})
	return b
}

// Complete is called when a run reached its end, before `completed` is sent. It compares the run's
// inputs with the reported set, writes the shrink record, persists the new baseline and starts the
// new epoch. It returns the number of dropped entries. Any failed write returns ErrLocalRecordFailed
// and leaves the reported set as it was.
func (s *EpochState) Complete(ctx context.Context, verificationID string, inputs []ReportedEntry) (int, error) {
	return s.CompleteWithTokens(ctx, verificationID, inputs, nil)
}

// TokenSet returns the access-token SID set of the newest clean rights check of the current
// verification epoch (contract §5.9.4). ok is false when the epoch's run did not pass, when no run
// has completed since this process started (the set is held in memory only, like the gate), or when
// the last attempt to start an epoch failed. The returned set is a copy.
func (s *EpochState) TokenSet() (TokenSet, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The epoch is the verification_id of the run; a set recorded for any other id is stale.
	if s.tokens == nil || s.tokens.Epoch != s.verifyID || !s.known {
		return TokenSet{}, false
	}
	return s.tokens.Clone(), true
}

// CompleteWithTokens is Complete that also records the run's token set when the run was clean. A nil
// tokens (a run that did not pass) starts the epoch with no set, so the accessor answers ok=false until
// the next clean run. The old set is dropped before anything is written, so a failed Complete never
// leaves the previous epoch's set readable.
func (s *EpochState) CompleteWithTokens(ctx context.Context, verificationID string, inputs []ReportedEntry, tokens *TokenSet) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = nil

	prev := s.reported
	prevID := s.verifyID
	compare := s.known
	missing := false
	var missingCause error
	b, lerr := s.store.Load()
	switch {
	case lerr == nil && !s.known:
		prev = map[entryKey]ReportedEntry{}
		for _, e := range b.Entries {
			prev[e.key()] = e
		}
		prevID, compare = b.VerificationID, true
	case lerr != nil:
		missing, missingCause = true, lerr
	}
	if missing {
		if err := s.sink.WriteBaselineMissing(ctx, verificationID, missingCause); err != nil {
			return 0, ErrLocalRecordFailed
		}
	}

	next := map[entryKey]ReportedEntry{}
	for _, e := range inputs {
		e.Source = SourceRunInput
		e.Revision = ""
		next[e.key()] = e
	}
	var dropped []ReportedEntry
	if compare {
		for k, e := range prev {
			if _, ok := next[k]; !ok {
				dropped = append(dropped, e)
			}
		}
	}
	if len(dropped) > 0 {
		sort.Slice(dropped, func(i, j int) bool {
			if dropped[i].GUID != dropped[j].GUID {
				return dropped[i].GUID < dropped[j].GUID
			}
			return dropped[i].Basis < dropped[j].Basis
		})
		counts := map[string]int{}
		for _, e := range dropped {
			counts[e.Basis.String()]++
		}
		rec := ShrinkRecord{Event: "tier0_set_shrink", Time: s.now().UTC(), PreviousVerification: prevID,
			NewVerification: verificationID, Dropped: dropped, CountsByBasis: counts}
		if err := s.sink.WriteShrink(ctx, rec); err != nil {
			return 0, ErrLocalRecordFailed
		}
	}
	nb := &Baseline{VerificationID: verificationID}
	for _, e := range next {
		nb.Entries = append(nb.Entries, e)
	}
	sort.Slice(nb.Entries, func(i, j int) bool {
		if nb.Entries[i].GUID != nb.Entries[j].GUID {
			return nb.Entries[i].GUID < nb.Entries[j].GUID
		}
		return nb.Entries[i].Basis < nb.Entries[j].Basis
	})
	if err := s.store.Save(nb); err != nil {
		return 0, ErrLocalRecordFailed
	}
	s.reported, s.verifyID, s.known = next, verificationID, true
	if tokens != nil {
		t := tokens.Clone()
		t.Epoch = verificationID
		s.tokens = &t
	}
	return len(dropped), nil
}
