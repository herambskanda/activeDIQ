package sync

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Ports of FeedCycle.
type (
	// FeedSource is the connector's change feed as the server sees it (*client.ChangeFeedReader).
	FeedSource interface {
		Read(ctx context.Context, tid tenant.ID, req client.FeedRequest, fn func(context.Context, *connectorv1.ChangeBatch) error) (client.FeedResult, error)
	}
	// FeedCursors is the part of the cursor store the feed needs (Store).
	FeedCursors interface {
		Claim(ctx context.Context, tx store.Tx, k Key, l jobs.Lease) (Cursor, error)
		Position(ctx context.Context, tx store.Tx, k Key, l jobs.Lease) (Cursor, Cookie, error)
		Advance(ctx context.Context, tx store.Tx, k Key, l jobs.Lease, m Move) (Cursor, error)
		RequireResync(ctx context.Context, tx store.Tx, k Key, l jobs.Lease) (Cursor, error)
	}
)

// FeedMode says what FeedCycle did for one domain.
type FeedMode string

// The modes.
const (
	// FeedResume applied the changes since the stored cookie.
	FeedResume FeedMode = "resume"
	// FeedPrime established the first cookie of a cursor that had none (no object data).
	FeedPrime FeedMode = "prime"
	// FeedFullNeeded: the cursor is not incremental (initial_sync or resync_required), so FullCycle runs first.
	FeedFullNeeded FeedMode = "full_needed"
)

// ResyncBadCookie is FeedDomainReport.ResyncReason when the stored cookie could not be decoded.
const ResyncBadCookie = "BAD_STORED_COOKIE"

// FeedDomainReport is what one domain's feed cycle did: counts and fixed codes, never a directory value.
type FeedDomainReport struct {
	NC   inventory.GUID
	Mode FeedMode
	// Batches and Changes are what the feed delivered and the engine committed.
	Batches, Changes int
	// Created, Updated, Stale, Refused, EdgesRemoved and MembersUnresolved add up the ApplyReports.
	Created, Updated, Stale, Refused, EdgesRemoved, MembersUnresolved int
	// NeedsRead is how many objects the apply asked to have read by GUID; Read how many were ingested;
	// ReadMissing how many were not returned (deleted since: their deletion follows on the feed); ReadRefused
	// how many arrived malformed (the object stays as the apply left it, fail-closed for a group).
	NeedsRead, Read, ReadMissing, ReadRefused int
	// Resync is true when the cursor was moved to resync_required (ResyncReason says why); FullCycle runs next.
	Resync       bool
	ResyncReason string
	// Completed is true when the feed ended on a cycle_complete batch and every batch was committed.
	Completed bool
}

// FeedReport is the outcome of FeedCycle.
type FeedReport struct {
	Connection inventory.ConnectionID
	Domains    []FeedDomainReport
}

func (e *Engine) feedReady() error {
	if err := e.ready(); err != nil {
		return err
	}
	if e.Feed == nil || e.FeedCursors == nil || e.Patches == nil {
		return fmt.Errorf("%w: feed, feed cursors or patch writer", ErrNotConfigured)
	}
	return nil
}

// FeedCycle polls the change feed of every managed domain of one active AD connection, and applies it
// (contract §6, blueprint §14 flow 2). Per domain, under its lease:
//
//   - a cursor that is not incremental is left alone (FeedFullNeeded): the full read comes first;
//   - an incremental cursor with no cookie primes the feed and stores the cookie (FeedPrime);
//   - otherwise the feed resumes from the stored cookie, and each batch is applied in one tenant transaction
//     with the cookie it ends at (DM-19.I1), so a crash replays at most one batch and apply is idempotent.
//     A batch whose apply names objects to read (ApplyReport.NeedsRead) is committed without its cookie, the
//     objects are read by GUID with a ScopedSearch pinned to the DC that served the batch and ingested, and the
//     cookie advances in the transaction that ingests them: the cursor is never ahead of the data;
//   - a stale cookie (invalid, expired, issued by a DC that is gone) moves the cursor to resync_required
//     (DM-19.I3) and the cycle ends for that domain with Resync set; an unreachable issuer DC is an error and
//     keeps the cookie (DM-19.I4); a throttled feed is an error carrying client.ThrottledError.RetryAfter.
//
// The connection is re-checked and the cursor claimed (a stale lease is ErrFenced, a paused partition
// ErrPaused) before every batch. A failed domain does not stop the others, as in FullCycle.
func (e *Engine) FeedCycle(ctx context.Context, tid tenant.ID, id connection.ID, lease LeaseFunc) (FeedReport, error) {
	rep := FeedReport{Connection: inventory.ConnectionID(id)}
	if err := e.feedReady(); err != nil {
		return rep, err
	}
	if lease == nil || tid.IsZero() {
		return rep, fmt.Errorf("%w: lease or tenant", ErrNotConfigured)
	}
	conn, err := e.Conns.Get(ctx, tid, id)
	if err != nil {
		return rep, fmt.Errorf("%w: connection: %w", ErrSource, err)
	}
	ref, err := e.refuse(conn, id)
	if err != nil {
		return rep, err
	}
	managed, err := e.Domains.ManagedDomains(ctx, tid, id)
	if err != nil {
		return rep, fmt.Errorf("%w: managed domains: %w", ErrSource, err)
	}
	domains, err := checkDomains(managed)
	if err != nil {
		return rep, err
	}
	claims, err := e.claimAll(ctx, tid, id, domains, lease)
	if err != nil {
		return rep, err
	}
	cc, pageSize, err := e.connect(ctx, id, ref, domains)
	if err != nil {
		return rep, err
	}
	rep.Domains = make([]FeedDomainReport, len(claims))
	var failed []error
	for i, c := range claims {
		rep.Domains[i].NC = c.d.NC
		j := &feedJob{rj: &readJob{e: e, tid: tid, conn: id, ref: ref, cc: cc, key: c.key, lease: c.lease, nc: c.d.NC, pageSize: pageSize, rep: &DomainReport{NC: c.d.NC}}, rep: &rep.Domains[i]}
		err := j.run(ctx)
		e.logFeed(*j.rep, err)
		if err == nil {
			continue
		}
		var de *DomainError
		if errors.As(err, &de) && !errors.Is(err, ErrFenced) && ctx.Err() == nil {
			failed = append(failed, err)
			continue
		}
		return rep, err
	}
	return rep, errors.Join(failed...)
}

func (e *Engine) logFeed(r FeedDomainReport, err error) {
	args := []any{"nc", string(r.NC), "mode", string(r.Mode), "batches", r.Batches, "changes", r.Changes,
		"created", r.Created, "updated", r.Updated, "needs_read", r.NeedsRead, "read", r.Read, "read_missing", r.ReadMissing,
		"members_unresolved", r.MembersUnresolved, "resync", r.Resync, "completed", r.Completed}
	if err != nil {
		phase, class := errClass(err)
		e.log().Warn("sync feed domain failed", append(args, "phase", phase, "class", class)...)
		return
	}
	e.log().Info("sync feed domain", args...)
}

// feedJob is the feed cycle of one domain.
type feedJob struct {
	rj  *readJob
	rep *FeedDomainReport
	ap  *Applier
	mp  *Mapper
}

func (j *feedJob) run(ctx context.Context) error {
	e, r := j.rj.e, j.rj
	cm, err := NewChangeMapper(Config{NC: r.nc})
	if err != nil {
		return err
	}
	j.ap = &Applier{Mapper: cm, Writer: e.Patches}
	if j.mp, err = NewMapper(Config{NC: r.nc}); err != nil {
		return err
	}
	var (
		cur    Cursor
		cookie Cookie
	)
	if err := e.Tenants.WithTenant(ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
		var err error
		cur, cookie, err = e.FeedCursors.Position(ctx, tx, r.key, r.lease)
		return err
	}); err != nil {
		return r.wrap(err, "position")
	}
	switch {
	case cur.State == StatePaused:
		return ErrPaused
	case cur.State != StateIncremental:
		j.rep.Mode = FeedFullNeeded
		return nil
	}
	req := client.FeedRequest{Connection: r.conn, NC: string(r.nc), Attributes: j.mp.Attributes()}
	fn := j.onBatch
	if cookie.IsZero() {
		j.rep.Mode = FeedPrime
		fn = j.onPrime
	} else {
		j.rep.Mode = FeedResume
		fc := &connectorv1.FeedCookie{}
		if proto.Unmarshal(cookie.Bytes(), fc) != nil || len(fc.GetProviderState()) == 0 || fc.GetProviderKind() != connectorv1.ProviderKind_PROVIDER_KIND_AD {
			return j.resync(ctx, ResyncBadCookie)
		}
		req.Resume = fc
	}
	_, err = e.Feed.Read(ctx, r.tid, req, fn)
	switch {
	case err == nil:
		j.rep.Completed = true
		return nil
	case client.ResyncRequired(err):
		reason := "STALE_COOKIE"
		var sc *client.StaleCookieError
		if errors.As(err, &sc) {
			reason = sc.Reason.String()
		}
		return j.resync(ctx, reason)
	}
	return r.wrap(err, "feed")
}

// resync moves the cursor to resync_required (the cookie is dropped) and ends this domain's cycle.
func (j *feedJob) resync(ctx context.Context, reason string) error {
	r := j.rj
	if err := r.e.Tenants.WithTenant(ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
		_, err := r.e.FeedCursors.RequireResync(ctx, tx, r.key, r.lease)
		return err
	}); err != nil {
		return r.wrap(err, "resync")
	}
	j.rep.Resync, j.rep.ResyncReason = true, reason
	return nil
}

// allowed is the gate before every batch: an active AD connection, whatever the cursor says.
func (j *feedJob) allowed(ctx context.Context) error {
	r := j.rj
	conn, err := r.e.Conns.Get(ctx, r.tid, r.conn)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: connection: %w", ErrSource, err)
	}
	_, err = r.e.refuse(conn, r.conn)
	return err
}

// claim fences a deposed holder and refuses a paused partition, inside the batch's transaction.
func (j *feedJob) claim(ctx context.Context, tx store.Tx) error {
	cur, err := j.rj.e.FeedCursors.Claim(ctx, tx, j.rj.key, j.rj.lease)
	if err != nil {
		return err
	}
	if cur.State == StatePaused {
		return ErrPaused
	}
	return nil
}

// move is the cursor step a batch ends at: its cookie, the DC that issued it.
func moveOf(b *connectorv1.ChangeBatch) (Move, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(b.GetCookieAfter())
	if err != nil {
		return Move{}, fmt.Errorf("%w: cookie", ErrProtocol)
	}
	c, err := NewCookie(raw)
	if err != nil {
		return Move{}, err
	}
	m := Move{Cookie: c}
	if v := b.GetCookieAfter().GetIssuer().GetDsaGuid().GetValue(); len(v) == 16 {
		m.IssuingDSA = textOf(v)
	}
	return m, nil
}

// onPrime stores the cookie a prime established. A prime carries no object data, so nothing is applied.
func (j *feedJob) onPrime(ctx context.Context, b *connectorv1.ChangeBatch) error {
	j.rep.Batches++
	if len(b.GetChanges()) != 0 {
		return ErrProtocol
	}
	if err := j.allowed(ctx); err != nil {
		return err
	}
	mv, err := moveOf(b)
	if err != nil {
		return err
	}
	return j.rj.e.Tenants.WithTenant(ctx, j.rj.tid, func(ctx context.Context, tx store.Tx) error {
		if err := j.claim(ctx, tx); err != nil {
			return err
		}
		_, err := j.rj.e.FeedCursors.Advance(ctx, tx, j.rj.key, j.rj.lease, mv)
		return err
	})
}

// onBatch applies one feed batch and advances the cursor, reading the objects the apply needs first.
func (j *feedJob) onBatch(ctx context.Context, b *connectorv1.ChangeBatch) error {
	e, r := j.rj.e, j.rj
	if err := j.allowed(ctx); err != nil {
		return err
	}
	mv, err := moveOf(b)
	if err != nil {
		return err
	}
	observed := e.utc()
	dsa := ""
	if v := b.GetObserved().GetDc().GetDsaGuid().GetValue(); len(v) == 16 {
		dsa = textOf(v)
	}
	if len(b.GetChanges()) > 0 {
		mv.LastChange = observed
	}
	var passes []inventory.GUID
	if b.GetCycleComplete() {
		passes = []inventory.GUID{r.nc}
	}
	opts := ApplyOptions{Connection: inventory.ConnectionID(r.conn), Observed: observed, Now: observed, ObservedDSA: dsa}

	var needs []inventory.GUID
	err = e.Tenants.WithTenant(ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
		if err := j.claim(ctx, tx); err != nil {
			return err
		}
		o := opts
		o.MoreBatches = true // the pass and the gate run once the batch is whole
		rep, err := j.ap.Apply(ctx, tx, b, o)
		j.add(rep)
		if err != nil {
			return err
		}
		if len(rep.NeedsRead) > 0 {
			needs = rep.NeedsRead // committed as it is (a stored group grants nothing now); the cookie waits
			return nil
		}
		o.MoreBatches, o.PassNCs = !b.GetCycleComplete(), passes
		if _, err := j.ap.Apply(ctx, tx, &connectorv1.ChangeBatch{}, o); err != nil {
			return err
		}
		_, err = e.FeedCursors.Advance(ctx, tx, r.key, r.lease, mv)
		return err
	})
	if err != nil {
		return err
	}
	j.rep.Batches++
	j.rep.Changes += len(b.GetChanges())
	if len(needs) == 0 {
		return nil
	}
	j.rep.NeedsRead += len(needs)
	// The read can take a while: stop if the connection was suspended or the lease taken over since.
	if err := j.allowed(ctx); err != nil {
		return err
	}
	readAt := e.utc()
	obs, err := j.readObjects(ctx, needs, b.GetObserved().GetDc().GetDsaGuid(), dsa)
	if err != nil {
		return err
	}
	return e.Tenants.WithTenant(ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
		if err := j.claim(ctx, tx); err != nil {
			return err
		}
		if _, err := e.Ingester.Ingest(ctx, tx, inventory.Cycle{Connection: inventory.ConnectionID(r.conn), Observed: readAt,
			Observations: obs, Now: e.utc(), MoreBatches: !b.GetCycleComplete(), PassNCs: passes}); err != nil {
			return err
		}
		_, err := e.FeedCursors.Advance(ctx, tx, r.key, r.lease, mv)
		return err
	})
}

func (j *feedJob) add(rep ApplyReport) {
	j.rep.Created += rep.Created
	j.rep.Updated += rep.Updated
	j.rep.Stale += rep.Stale
	j.rep.Refused += rep.Refused
	j.rep.EdgesRemoved += rep.EdgesRemoved
	j.rep.MembersUnresolved += rep.MembersUnresolved
}

// readByGUIDChunk bounds the GUIDs of one search filter.
const readByGUIDChunk = 50

// readObjects reads the objects by GUID: one subtree search of the naming context per chunk, filtered on
// objectGUID (an indexed attribute), pinned to the DC that served the batch so the read is no older than the
// change. An object the search does not return is counted missing; a malformed one is counted refused.
func (j *feedJob) readObjects(ctx context.Context, need []inventory.GUID, pin *connectorv1.Guid, dsa string) ([]inventory.Observation, error) {
	r := j.rj
	if len(pin.GetValue()) != 16 {
		pin = nil
	}
	want := make(map[string]bool, len(need))
	for _, g := range need {
		want[string(g)] = true
	}
	var out []inventory.Observation
	for len(need) > 0 {
		chunk := need[:min(len(need), readByGUIDChunk)]
		need = need[len(chunk):]
		var kids []*connectorv1.Filter
		for _, g := range chunk {
			w, err := wireOf(string(g))
			if err != nil {
				return nil, err
			}
			kids = append(kids, &connectorv1.Filter{Node: &connectorv1.Filter_Equal{Equal: &connectorv1.Comparison{
				Attribute: "objectGUID", Value: &connectorv1.FilterValue{Value: &connectorv1.FilterValue_Guid{Guid: w}}}}})
		}
		spec := searchSpec{attrs: j.mp.Attributes(), pageSize: r.pageSize, pin: pin,
			filter: &connectorv1.Filter{Node: &connectorv1.Filter_Or{Or: &connectorv1.FilterList{Children: kids}}}}
		_, err := r.stream(ctx, spec, func(en *connectorv1.DirectoryEntry) error {
			id := textOf(en.GetObjectGuid().GetValue())
			if !want[id] {
				return nil // not asked for: ignored
			}
			delete(want, id)
			m, err := j.mp.Map(en)
			if err != nil {
				var me *Error
				if !errors.As(err, &me) {
					return err
				}
				j.rep.ReadRefused++
				return nil
			}
			o := m.Observation
			o.ObservedDSA = dsa
			if o.Kind == inventory.KindGroup && o.State == inventory.ObjLive && !hasAttr(en, "member") {
				o.MembersComplete = true // the connector omits an attribute with no values
			}
			j.rep.MembersUnresolved += m.MembersUnresolved
			out = append(out, o)
			j.rep.Read++
			return nil
		})
		if err != nil {
			return nil, r.wrap(err, "read")
		}
	}
	j.rep.ReadMissing += len(want)
	return out, nil
}
