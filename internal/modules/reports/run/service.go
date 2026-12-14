package run

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/blob"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Errors the handlers map to Problems. None carries a request value.
var (
	ErrRunNotFound       = errors.New("run: no such run")                          // 404 run_not_found
	ErrRunExpired        = errors.New("run: the result has expired")               // 410 report-result-expired
	ErrScopeChanged      = errors.New("run: read scope changed since the run")     // 409 scope_changed_rerun
	ErrRunNotReady       = errors.New("run: the run has not finished")             // 409 run_not_ready
	ErrRunInProgress     = errors.New("run: the run is queued or running")         // 409 run_in_progress
	ErrTooManyJobs       = errors.New("run: too many report jobs")                 // 429 too_many_report_jobs
	ErrDefinitionUnknown = errors.New("run: unknown report definition")            // 404
	ErrNotCancellable    = errors.New("run: the run is already finished")          // 409
	ErrScopesUnavailable = errors.New("run: no read-scope producer is configured") // 503 not-ready
	ErrOwnerDead         = authz.ErrOwnerDead
	ErrTokenRefused      = authz.ErrTokenRefused
)

// FailedError is a page read of a failed or cancelled run (409 run_failed with the reason).
type FailedError struct {
	State  State
	Reason FailureReason
}

func (e *FailedError) Error() string { return "run: the run " + string(e.State) }

// Audit kinds of the run path (reports.md §10).
const (
	KindCompleted  audit.Kind = "reports.run.completed"
	KindFailed     audit.Kind = "reports.run.failed"
	KindReadDenied audit.Kind = "reports.run.read_denied"

	// KindExportExpired is appended by the retention sweep (system actor) when an export file passes its
	// expiry. The other export kinds belong to package export.
	KindExportExpired audit.Kind = "reports.export.expired"
)

// Operation names the run operation a refusal belongs to; read_denied carries it (reports.md §10, FR-22).
type Operation string

// The operations that read a run. Export download is an export read, not a run read (B9, §7.2).
const (
	OpGet          Operation = "get"
	OpPage         Operation = "page"
	OpRowDetail    Operation = "row_detail"
	OpCancel       Operation = "cancel"
	OpRetry        Operation = "retry"
	OpExportCreate Operation = "export_create"
	// OpExportDownload is the creator's download re-checking the run gate (B9, §7.1); the download refusal itself
	// is audited by package export as download_denied.
	OpExportDownload Operation = "download"
)

// Component is the audit component of every event here.
const Component = "reports"

// Limits (spec §8.1, §8.3; [PROPOSED] values to confirm on the scale tier).
const (
	ReuseWindow     = 60 * time.Second
	OpenRunLimit    = 4
	DefaultRowCap   = 1_000_000
	RecordRetention = 30 * 24 * time.Hour
	BatchSize       = 2000
	JobTimeout      = 30 * time.Minute
	JobKind         = "reports.run"
	RetentionKind   = "reports.retention"
	MaxPageSize     = 500
	DefaultPageSize = 100
)

// Perm is the permission a run reads under.
const Perm authz.Permission = "reports.run"

// ReadScopes produces the caller's read scope; *rbac.ReadScopes implements it.
type ReadScopes interface {
	For(ctx context.Context, tx store.Tx, t tenant.ID, chain authority.Chain, perm authz.Permission) (authz.ReadScope, error)
}

// Definition is a catalogue entry: the definition, the SHA-256 of the shipped file, and the dataset in
// both forms (the AST that Resolve checks, and the registered SQL form that Compile renders).
type Definition struct {
	Def     report.Definition
	SHA256  [32]byte
	Dataset report.Dataset
	SQL     reportsql.Dataset
}

// Catalog finds definitions. Version 0 means the newest. The library (B5) implements it.
type Catalog interface {
	Definition(id string, version int) (Definition, bool)
}

// ParamsCodec turns the stored request parameters (API shape) into typed run parameters. The module
// supplies it, so this package never imports the API package.
type ParamsCodec interface {
	Decode(raw jsontext.Value, def report.Definition) (report.RunParams, error)
}

// ServiceAccountPatterns loads the tenant's logon-name patterns for the probable-service-account
// signal, inside the run's tenant transaction (RLS is the tenant boundary).
type ServiceAccountPatterns interface {
	Load(ctx context.Context, tx store.Tx) ([]store.LikePattern, error)
}

// FreshnessSource reads the sync watermarks of the connections a result covers (§6.4). It runs its own
// short transaction, which is why it is read before the result cursor opens.
type FreshnessSource interface {
	Freshness(ctx context.Context, tid tenant.ID, connections []authz.ObjectID, now time.Time) (FreshnessRead, error)
}

// FreshnessRead is what a FreshnessSource answers: the label, the threshold it was judged against, and
// the display name of each covered connection (canonical GUID text), so a stale record can name the
// directory behind it. A connection missing from Names is recorded under its id.
type FreshnessRead struct {
	Label     report.Freshness
	Threshold time.Duration
	Names     map[string]string
}

// Service is the run path. Every field is required except Now and RowCap.
type Service struct {
	DB      *store.DB
	Jobs    *jobs.Registry
	Scopes  ReadScopes
	Audit   audit.Sink
	Catalog Catalog
	Codec   ParamsCodec
	Fresh   FreshnessSource
	// Patterns supplies the tenant's service-account name patterns (reportsql.Inputs); nil means none.
	Patterns ServiceAccountPatterns
	Now      func() time.Time
	RowCap   int
	// PerDC reads the DCs for USR-04 and PWD-03 and PerDCDCs counts them before the first read (reports.md
	// §6.5); both are needed to run a per-DC report, and without them such a run fails connection_unavailable.
	PerDC    report.PerDCReader
	PerDCDCs report.DCCounter
	// PerDCReadCap is the most per-object-per-DC reads one run may make (0: report.DefaultPerDCReadCap).
	PerDCReadCap int
	// Log receives the loss of a read_denied event (slog.Default when nil).
	Log *slog.Logger
	// Blobs is the export file store whose expired files the retention job removes (blob.Sweep).
	// Nil when no blob store is configured.
	Blobs BlobSweeper
}

// BlobSweeper removes expired and unwanted blobs; blob.Store satisfies it.
type BlobSweeper interface {
	Sweep(ctx context.Context) (blob.SweepResult, error)
	Delete(ctx context.Context, tid tenant.ID, key string) error
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) rowCap() int {
	if s.RowCap > 0 {
		return s.RowCap
	}
	return DefaultRowCap
}

// CreateInput is one request to run a report.
type CreateInput struct {
	Tenant       tenant.ID
	Chain        authority.Chain
	DefinitionID string
	Version      int // 0: the newest
	Preset       string
	Params       jsontext.Value // API-shape parameters; nil is "none"
	RerunOf      *ID
	// ScheduleID is the schedule a fire runs for (DM-73). A scheduled run is never a reuse of an earlier one:
	// a fire reads the data as of now.
	ScheduleID *string
	// Zone is the runner's IANA time zone for PDF and HTML exports; empty is UTC.
	Zone string
}

// Create starts a run, or returns the identical one created in the last ReuseWindow (§6.1).
func (s *Service) Create(ctx context.Context, in CreateInput) (run Run, reused bool, err error) {
	def, ok := s.Catalog.Definition(in.DefinitionID, in.Version)
	if !ok {
		return Run{}, false, ErrDefinitionUnknown
	}
	preset := in.Preset
	if preset == "" {
		preset = def.Def.Presets[0].ID
	}
	raw := in.Params
	if len(raw) == 0 {
		raw = jsontext.Value(`{}`)
	}
	var zone *string
	if in.Zone != "" {
		if !ValidZone(in.Zone) {
			return Run{}, false, ErrBadTimeZone
		}
		zone = &in.Zone
	}
	rp, err := s.Codec.Decode(raw, def.Def)
	if err != nil {
		return Run{}, false, err
	}
	q, err := report.Resolve(def.Def, preset, rp, def.Dataset)
	if err != nil {
		return Run{}, false, err
	}
	chainJSON, err := encodeChain(in.Chain)
	if err != nil {
		return Run{}, false, err
	}
	cols, _ := jsonv2.Marshal(columnIDs(q.Columns))
	qh := q.Hash()
	err = s.DB.WithTenant(ctx, in.Tenant, func(ctx context.Context, tx store.Tx) error {
		scope, err := s.Scopes.For(ctx, tx, in.Tenant, in.Chain, Perm)
		if err != nil {
			return err
		}
		fp := scope.Fingerprint()
		// One create at a time per tenant: the reuse lookup and the cap are only true under this lock.
		if _, err := tx.Exec(ctx, lockTenantJobs); err != nil {
			return err
		}
		var existing string
		var source *string // a retry never reuses the run it retries
		var rerun *string
		if in.RerunOf != nil {
			x := in.RerunOf.String()
			source, rerun = &x, &x
		}
		reuseWindow := ReuseWindow.Seconds()
		if in.ScheduleID != nil {
			reuseWindow = 0
		}
		switch err := tx.QueryRow(ctx, findReusable, string(in.Chain.Requester.ID), qh[:], fp[:], reuseWindow, zone, source).Scan(&existing); {
		case err == nil:
			id, err := ParseID(existing)
			if err != nil {
				return err
			}
			if run, err = load(ctx, tx, id, false); err != nil {
				return err
			}
			reused = true
			return nil
		case !isNoRows(err):
			return err
		}
		if err := s.CheckJobLimit(ctx, tx); err != nil {
			return err
		}
		id := NewID()
		if _, err := tx.Exec(ctx, insertRun, id.String(), in.DefinitionID, def.Def.Version, def.SHA256[:], preset, string(raw),
			qh[:], fp[:], string(in.Chain.Requester.ID), string(chainJSON), rerun, string(cols), zone, in.ScheduleID); err != nil {
			return err
		}
		if _, err := s.Jobs.Enqueue(ctx, tx, jobs.Job{Kind: JobKind, Tenant: in.Tenant, Args: jobArgs{RunID: id.String()}, UniqueKey: id.String()}); err != nil {
			return err
		}
		run, err = load(ctx, tx, id, false)
		return err
	})
	return run, reused, err
}

// LockJobs takes the tenant's job lock for the transaction: the open-job count and the insert that follows
// it are only true while it is held. Runs and exports take the same lock.
func (s *Service) LockJobs(ctx context.Context, tx store.Tx) error {
	_, err := tx.Exec(ctx, lockTenantJobs)
	return err
}

// CheckJobLimit returns ErrTooManyJobs when the tenant already has OpenRunLimit runs and exports not yet
// finished. Call it under LockJobs.
func (s *Service) CheckJobLimit(ctx context.Context, tx store.Tx) error {
	return s.CheckJobRoom(ctx, tx, 1)
}

// CheckJobRoom returns ErrTooManyJobs unless n more jobs fit under OpenRunLimit. Call it under LockJobs.
func (s *Service) CheckJobRoom(ctx context.Context, tx store.Tx, n int) error {
	var open int
	if err := tx.QueryRow(ctx, countOpen).Scan(&open); err != nil {
		return err
	}
	if open+n > OpenRunLimit {
		return ErrTooManyJobs
	}
	return nil
}

// Peek loads a run without any gate. It is for the export job, which serialises the run its export row was
// created for after the request passed the gate; it is never reachable from a request.
func (s *Service) Peek(ctx context.Context, tx store.Tx, id ID) (Run, error) {
	return load(ctx, tx, id, false)
}

type jobArgs struct {
	RunID string `json:"run_id"`
}

func columnIDs(cs []report.ColumnID) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = string(c)
	}
	return out
}

// Get returns a run for its runner without any read-scope check: checks 1–2 of §6.6 (retry, cancel).
func (s *Service) get(ctx context.Context, tx store.Tx, id ID, chain authority.Chain) (Run, error) {
	r, err := load(ctx, tx, id, false)
	if err != nil {
		return Run{}, err
	}
	if r.Runner != string(chain.Requester.ID) {
		return Run{}, ErrRunNotFound
	}
	return r, nil
}

// Check is a subset of the checks of §6.6 after the existence check, which always runs.
type Check uint8

// The checks. Check 1 (the permission) is the route's.
const (
	CheckNotExpired Check = 1 << iota // 3: pages only
	CheckScope                        // 4
	CheckSucceeded                    // 5: pages, export create
)

// Named sets: run GET runs 1, 2 and 4; pages run all.
const (
	ForGet  = CheckScope
	ForPage = CheckNotExpired | CheckScope | CheckSucceeded
)

// denial is a refusal of ReadAccess that the caller must record. ReadAccess runs inside the caller's
// transaction, where the audit event cannot be appended in a transaction of its own (nested tenant
// transactions are refused), so Read records it after that transaction ends.
type denial struct {
	err   error
	check string
}

func (d *denial) Error() string { return d.err.Error() }
func (d *denial) Unwrap() error { return d.err }

// ReadAccess is the one gate every run read goes through (§6.6). It is pure: it reads the record and the
// caller's scope in tx and returns the refusal. A refusal at check 2, 3 or 4 is a *denial; use Read, which
// appends reports.run.read_denied once the transaction has ended, so the refusal is recorded even though
// the caller's transaction rolls back or only reads. Callers outside this package go through Read.
func (s *Service) ReadAccess(ctx context.Context, tx store.Tx, tid tenant.ID, id ID, chain authority.Chain, checks Check) (Run, error) {
	r, err := s.get(ctx, tx, id, chain)
	if errors.Is(err, ErrRunNotFound) {
		return Run{}, &denial{ErrRunNotFound, "exists"}
	}
	if err != nil {
		return Run{}, err
	}
	if checks&CheckNotExpired != 0 && (r.State == StateExpired || (r.State == StateSucceeded && r.ExpiresAt != nil && !r.ExpiresAt.After(s.now()))) {
		return r, &denial{ErrRunExpired, "expired"}
	}
	if checks&CheckScope != 0 {
		scope, err := s.Scopes.For(ctx, tx, tid, chain, Perm)
		if err != nil {
			return Run{}, err
		}
		if fp := scope.Fingerprint(); fp != r.ScopeFingerprint {
			return Run{}, &denial{ErrScopeChanged, "scope"}
		}
	}
	if checks&CheckSucceeded != 0 {
		switch r.State {
		case StateSucceeded:
		case StateFailed, StateCancelled:
			return r, &FailedError{State: r.State, Reason: r.Failure}
		case StateExpired:
			return r, ErrRunExpired
		default:
			return r, ErrRunNotReady
		}
	}
	return r, nil
}

// Read opens the tenant transaction, passes the §6.6 gate and runs fn on the run in the same
// transaction (so the rows read are the rows the gate cleared). A refusal is audited as read_denied
// after the transaction ends and returned as its sentinel error.
func (s *Service) Read(ctx context.Context, tid tenant.ID, op Operation, id ID, chain authority.Chain, checks Check, fn func(ctx context.Context, tx store.Tx, r Run) error) error {
	err := s.DB.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		r, err := s.ReadAccess(ctx, tx, tid, id, chain, checks)
		if err != nil {
			return err
		}
		if fn == nil {
			return nil
		}
		return fn(ctx, tx, r)
	})
	var den *denial
	if errors.As(err, &den) {
		s.denied(ctx, tid, chain, op, id, den.check)
		return den.err
	}
	return err
}

// denied appends reports.run.read_denied. The refusal is answered whether or not the append succeeds; a lost
// event is logged at error level with the run, the check and the class of the failure, never a request value.
func (s *Service) denied(ctx context.Context, tid tenant.ID, c authority.Chain, op Operation, id ID, check string) {
	if c.Validate() != nil {
		return
	}
	err := s.DB.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		return s.Audit.Append(ctx, tx, audit.Event{
			ID: "run:" + id.String() + ":read_denied:" + randomSuffix(), Kind: KindReadDenied, At: s.now(), Actor: c,
			Target: authority.TargetRef{GUID: id.String(), Class: "report_run"}, Component: Component, Outcome: audit.Denied,
			Reason: check, Details: []chain.Detail{{Key: "check", Value: check}, {Key: "operation", Value: string(op)},
				{Key: "run_id", Value: id.String()}},
		})
	})
	if err != nil {
		s.log().ErrorContext(ctx, "reports: read_denied audit event lost", "kind", string(KindReadDenied),
			"run_id", id.String(), "operation", string(op), "check", check, "error_class", errClass(err))
	}
}

// errClass is the Go type of the innermost error: enough to tell a sink failure from a database failure
// without carrying a message that may hold a value.
func errClass(err error) string {
	for {
		u := errors.Unwrap(err)
		if u == nil {
			return fmt.Sprintf("%T", err)
		}
		err = u
	}
}

// Retry takes the §6.1 create path again from a finished run, under the caller's current scope. It runs
// checks 1 and 2 only; a queued or running source is ErrRunInProgress.
func (s *Service) Retry(ctx context.Context, tid tenant.ID, chain authority.Chain, id ID) (Run, bool, error) {
	var src Run
	err := s.DB.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) (err error) {
		src, err = s.get(ctx, tx, id, chain)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrRunNotFound) {
			s.denied(ctx, tid, chain, OpRetry, id, "exists")
		}
		return Run{}, false, err
	}
	if src.State == StateQueued || src.State == StateRunning {
		return Run{}, false, ErrRunInProgress
	}
	return s.Create(ctx, CreateInput{Tenant: tid, Chain: chain, DefinitionID: src.DefinitionID, Version: src.DefinitionVer,
		Preset: src.Preset, Params: src.Params, RerunOf: &src.ID, Zone: src.Zone})
}

// Cancel stops a queued or running run of the caller's: the record goes to cancelled and any rows are
// deleted, in this order (the row trigger refuses a delete while the run is live).
func (s *Service) Cancel(ctx context.Context, tid tenant.ID, chain authority.Chain, id ID) (Run, error) {
	var out Run
	err := s.DB.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		if _, err := s.get(ctx, tx, id, chain); err != nil {
			return err
		}
		r, err := load(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if !r.State.CanMoveTo(StateCancelled) {
			out = r
			return ErrNotCancellable
		}
		if err := s.finish(ctx, tx, r, StateCancelled, "", nil); err != nil {
			return err
		}
		out, err = load(ctx, tx, id, false)
		return err
	})
	if errors.Is(err, ErrRunNotFound) {
		s.denied(ctx, tid, chain, OpCancel, id, "exists")
	}
	return out, err
}

const finishRun = `UPDATE public.report_runs SET state = $2, failure_reason = $3, finished_at = $4, expires_at = $5,
  scope_applied = COALESCE($6::jsonb, scope_applied)
WHERE id = $1::uuid AND state = $7`

const deleteRows = `DELETE FROM public.report_run_rows WHERE run_id = $1::uuid`

// finish moves a live run (queued or running, locked by the caller) to failed or cancelled, deletes its
// rows and appends the failed event. The state is set first: the row trigger allows a delete only then.
func (s *Service) finish(ctx context.Context, tx store.Tx, r Run, to State, reason FailureReason, detail map[string]int64) error {
	now := s.now()
	var fr *string
	if reason != "" {
		x := string(reason)
		fr = &x
	}
	var doc *string
	if len(detail) > 0 {
		sa := r.ScopeApplied
		sa.Detail = detail
		b, _ := jsonv2.Marshal(sa)
		x := string(b)
		doc = &x
	}
	keep, err := RetentionIn(ctx, tx)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, finishRun, r.ID.String(), string(to), fr, now, now.Add(keep), doc, string(r.State))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotCancellable
	}
	if _, err := tx.Exec(ctx, deleteRows, r.ID.String()); err != nil {
		return err
	}
	why := string(reason)
	if to == StateCancelled {
		why = "cancelled"
	}
	det := []chain.Detail{{Key: "definition", Value: r.DefinitionID + "@" + strconv.Itoa(r.DefinitionVer)}, {Key: "preset", Value: r.Preset},
		{Key: "run_id", Value: r.ID.String()}}
	for _, k := range sortedKeys(detail) {
		det = append(det, chain.Detail{Key: "x_" + k, Value: strconv.FormatInt(detail[k], 10)})
	}
	return s.Audit.Append(ctx, tx, audit.Event{ID: "run:" + r.ID.String() + ":failed", Kind: KindFailed, At: now, Actor: r.Chain,
		Target: authority.TargetRef{GUID: r.ID.String(), Class: "report_run"}, Component: Component, Outcome: audit.Failure,
		Reason: why, Details: sortDetails(det)})
}

// HiddenGroup is one set of rows a run counted and did not store, named by its definition's group.
type HiddenGroup struct {
	ID     string
	Label  string
	Count  int64
	Locked bool
	Listed bool
}

// HiddenGroups lists the groups a run hid, largest first and then by ID, with the label and lock of the
// preset that ran. Only groups with at least one hidden row appear. A definition the catalogue no longer
// holds leaves the label as the group ID: the count is still true.
func (s *Service) HiddenGroups(r Run) []HiddenGroup {
	if len(r.HiddenCounts) == 0 {
		return nil
	}
	label, locked, listed := map[string]string{}, map[string]bool{}, map[string]bool{}
	if def, ok := s.Catalog.Definition(r.DefinitionID, r.DefinitionVer); ok {
		for _, p := range def.Def.Presets {
			if p.ID != r.Preset {
				continue
			}
			for _, h := range p.Hidden {
				label[h.ID], locked[h.ID], listed[h.ID] = h.Label, h.Locked, h.Listed
			}
		}
	}
	out := make([]HiddenGroup, 0, len(r.HiddenCounts))
	for id, n := range r.HiddenCounts {
		if n < 1 {
			continue
		}
		l := label[id]
		if l == "" {
			l = id
		}
		out = append(out, HiddenGroup{ID: id, Label: l, Count: n, Locked: locked[id], Listed: listed[id]})
	}
	slices.SortFunc(out, func(a, b HiddenGroup) int {
		if a.Count != b.Count {
			return cmp.Compare(b.Count, a.Count)
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}
