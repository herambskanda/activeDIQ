package client

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Statement freshness. The connector's maximum statement age is a build-time constant of 15 minutes
// (contract §8.3 F3); the server stops short of it so a statement is not refused for clock skew or for
// the seconds between building and receipt. A statement resting on older facts is re-read live or the
// call is not sent.
const (
	connectorMaxStatementAge = 15 * time.Minute
	statementAgeBudget       = connectorMaxStatementAge - time.Minute
)

// Tier0ContextError is why a Tier0Context could not be built. The write is refused; nothing is sent.
// It carries a reason code only: no object identifier, so it can be logged and audited (DM-24.I5).
type Tier0ContextError struct {
	Reason Tier0Reason
	Cause  error
}

// Tier0Reason is the closed set of reasons a context is not built.
type Tier0Reason string

// Reasons.
const (
	ReasonSourceUnavailable Tier0Reason = "source_unavailable" // a read of inventory, registry or override store failed
	ReasonStaleFacts        Tier0Reason = "stale_facts"        // the facts are older than the connector accepts and no live re-read fixed it
	ReasonInconsistent      Tier0Reason = "inconsistent"       // stored data is outside its domain; fail closed
	ReasonBadRef            Tier0Reason = "bad_reference"      // the operation names no valid object
)

func (e *Tier0ContextError) Error() string {
	return "client: tier0 context not built: " + string(e.Reason)
}
func (e *Tier0ContextError) Unwrap() error { return e.Cause }

func ctxErr(r Tier0Reason, cause error) error { return &Tier0ContextError{Reason: r, Cause: cause} }

// Tier0Sources are the inputs of the standard Tier0Builder. All but Refresh are required.
type Tier0Sources struct {
	Tenant       tenant.ID
	Connections  ConnectionSource
	Correlations CorrelationSource
	Designations Designations
	HybridLinks  HybridLinks
	Overrides    OverrideSource
	Revision     RevisionSource
	Parents      ParentSource
	// Refresh is optional (see LiveRefresher).
	Refresh LiveRefresher
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

var errTier0Sources = errors.New("client: Tier0 builder needs a tenant and every source except the live refresher")

// CheckTier0Sources applies NewTier0Builder's source check without a tenant, so a caller that builds one
// builder per tenant can validate its sources at startup without minting a tenant ID. NewTier0Builder
// calls it, so the two cannot drift.
func CheckTier0Sources(s Tier0Sources) error {
	switch {
	case s.Connections == nil, s.Correlations == nil, s.Designations == nil,
		s.HybridLinks == nil, s.Overrides == nil, s.Revision == nil, s.Parents == nil:
		return errTier0Sources
	}
	return nil
}

// NewTier0Builder returns the Tier0Builder of the write path: one per tenant, reading inventory (DM-20),
// the designations (DM-16.I8), the hybrid links (DM-21), the override store (DM-25) and the revision.
func NewTier0Builder(s Tier0Sources) (Tier0Builder, error) {
	if s.Tenant.IsZero() {
		return nil, errTier0Sources
	}
	if err := CheckTier0Sources(s); err != nil {
		return nil, err
	}
	if s.Now == nil {
		s.Now = time.Now
	}
	return &tier0Builder{s}, nil
}

type tier0Builder struct{ Tier0Sources }

// Build builds the context for the operation's target. The connector derives the touched set from the
// typed change; the server states the target (for a create, its
// planned parent) and, for a move or restore, the new parent; a kind that touches more extends touched(). The
// context is built from scratch at every stage: Apply does not reuse Plan's.
func (b *tier0Builder) Build(ctx context.Context, _ Stage, op WriteOp) (Tier0, error) {
	conn, objs, err := touched(op)
	if err != nil {
		return Tier0{}, err
	}
	if op.DigestKind == DigestObjectMove {
		// The connector's TouchedLive adds the target's current parent to a move (step 6), so it needs its
		// own statement. Inventory knows it; a target inventory cannot place is refused, not guessed.
		old, found, err := b.Parents.ParentOf(ctx, b.Tenant, inventory.Ref{Connection: conn, Object: objs[0]})
		if err != nil {
			return Tier0{}, ctxErr(ReasonSourceUnavailable, err)
		}
		oref := inventory.Ref{Connection: conn, Object: old}
		if !found || !oref.Valid() {
			return Tier0{}, ctxErr(ReasonInconsistent, nil)
		}
		if !slices.Contains(objs, old) {
			objs = append(objs, old)
		}
	}
	own, err := b.Connections.Get(ctx, b.Tenant, connection.ID(conn))
	if err != nil {
		return Tier0{}, ctxErr(ReasonSourceUnavailable, err)
	}
	_, peerKind, err := kinds(own.Kind)
	if err != nil {
		return Tier0{}, err
	}

	t0 := &connectorv1.Tier0Context{}
	for _, o := range objs {
		st, err := b.statement(ctx, inventory.Ref{Connection: conn, Object: o}, peerKind)
		if err != nil {
			return Tier0{}, err
		}
		t0.Statements = append(t0.Statements, st)
	}
	des, err := b.Designations.DesignationsFor(ctx, b.Tenant, conn, objs)
	if err != nil {
		return Tier0{}, ctxErr(ReasonSourceUnavailable, err)
	}
	for _, d := range des {
		id, err := parseUUID(string(d))
		if err != nil {
			return Tier0{}, ctxErr(ReasonInconsistent, nil)
		}
		t0.Designated = append(t0.Designated, &connectorv1.Guid{Value: id})
	}
	if t0.Tier0Revision, err = b.Revision.Tier0Revision(ctx, b.Tenant); err != nil {
		return Tier0{}, ctxErr(ReasonSourceUnavailable, err)
	}
	ov, err := b.override(ctx, own.ID)
	if err != nil {
		return Tier0{}, err
	}
	return Tier0{Context: t0, Override: ov}, nil
}

// touched names the connection and the objects whose correlations the connector will ask about.
func touched(op WriteOp) (inventory.ConnectionID, []inventory.GUID, error) {
	obj := op.Target.GUID
	if obj == "" {
		obj = op.Target.Parent // an object a create makes has no GUID yet: the parent stands for it (§8.3 F1)
	}
	conn, obj := strings.ToLower(op.Target.Connection), strings.ToLower(obj)
	ref := inventory.Ref{Connection: inventory.ConnectionID(conn), Object: inventory.GUID(obj)}
	if !ref.Valid() {
		return "", nil, ctxErr(ReasonBadRef, nil)
	}
	objs := []inventory.GUID{ref.Object}
	if op.DigestKind == DigestObjectRestore {
		// The connector's touched set for a restore is the deleted target and the new parent (§8.10.3
		// kind 6, "the new parent is a touched object, live"); each needs its own statement (steps 3 and 6).
		// The target's statement is built like any other: the connector classifies a deleted target from
		// its fixed read set and never compares its evidence with anchors (a deleted object has none to
		// re-read), so the peers and evidence stay in the statement and a tier0 peer still refuses.
		ch, err := op.restoreChange()
		if err != nil {
			return "", nil, ctxErr(ReasonBadRef, err)
		}
		np := strings.ToLower(formatUUID(ch.GetObjectRestore().GetNewParent().GetObject().GetValue()))
		pref := inventory.Ref{Connection: ref.Connection, Object: inventory.GUID(np)}
		if !pref.Valid() {
			return "", nil, ctxErr(ReasonBadRef, nil)
		}
		if pref.Object != ref.Object {
			objs = append(objs, pref.Object)
		}
	}
	if op.DigestKind == DigestObjectMove {
		// A move also touches the new parent (connector Touched, step 6): it needs its own statement (T-1830).
		v, err := op.objectAttrs(AttrNewParent, AttrNewParentNC)
		if err != nil {
			return "", nil, ctxErr(ReasonBadRef, err)
		}
		np := inventory.Ref{Connection: ref.Connection, Object: inventory.GUID(v[AttrNewParent])}
		if !np.Valid() {
			return "", nil, ctxErr(ReasonBadRef, nil)
		}
		if np.Object != ref.Object {
			objs = append(objs, np.Object)
		}
	}
	if op.DigestKind == writechange.KeyGroupMemberAdd || op.DigestKind == writechange.KeyGroupMemberRemove {
		// Kinds 11 and 12 touch the group (the target) and the member: each needs its own correlation
		// statement and Tier-0 verdict (contract §8.10.3). The member's GUID is a digested attribute.
		var member string
		for _, a := range op.Attrs {
			if a.Name == writechange.AttrMember && len(a.Values) == 1 {
				member = strings.ToLower(a.Values[0])
			}
		}
		mref := inventory.Ref{Connection: ref.Connection, Object: inventory.GUID(member)}
		if !mref.Valid() {
			return "", nil, ctxErr(ReasonBadRef, nil)
		}
		objs = append(objs, mref.Object)
	}
	return ref.Connection, objs, nil
}

func kinds(k connection.Kind) (own, peer connectorv1.ProviderKind, err error) {
	switch k {
	case connection.KindADForest:
		return connectorv1.ProviderKind_PROVIDER_KIND_AD, connectorv1.ProviderKind_PROVIDER_KIND_ENTRA, nil
	case connection.KindEntraTenant:
		return connectorv1.ProviderKind_PROVIDER_KIND_ENTRA, connectorv1.ProviderKind_PROVIDER_KIND_AD, nil
	}
	return 0, 0, ctxErr(ReasonInconsistent, nil)
}

// statement builds the CorrelationStatement of one touched object.
func (b *tier0Builder) statement(ctx context.Context, ref inventory.Ref, peerKind connectorv1.ProviderKind) (*connectorv1.CorrelationStatement, error) {
	obj, err := parseUUID(string(ref.Object))
	if err != nil {
		return nil, ctxErr(ReasonBadRef, nil)
	}
	st := &connectorv1.CorrelationStatement{Object: &connectorv1.Guid{Value: obj}}
	cs, err := b.Correlations.CorrelationsFor(ctx, b.Tenant, ref)
	if err != nil {
		return nil, ctxErr(ReasonSourceUnavailable, err)
	}
	if len(cs.Links) == 0 {
		if err := b.requireUnlinked(ctx, ref.Connection, peerKind); err != nil {
			return nil, err
		}
		// no_hybrid_link only when the connection has no HybridLink at all (DM-21). This is read live
		// now, so it is the one empty answer that may be stamped with the time of the read (§8.3 F3).
		if peerKind == connectorv1.ProviderKind_PROVIDER_KIND_ENTRA {
			st.Correlation = &connectorv1.CorrelationStatement_NoHybridLink{NoHybridLink: &connectorv1.NoHybridLink{}}
			st.ComputedAt = timestamppb.New(b.Now())
			return st, nil
		}
	}
	ls, asOf, err := b.fresh(ctx, ref, cs)
	if err != nil {
		return nil, err
	}
	if len(ls) == 0 && len(cs.Links) > 0 { // the live re-read emptied the set
		if err := b.requireUnlinked(ctx, ref.Connection, peerKind); err != nil {
			return nil, err
		}
	}
	peers := &connectorv1.CorrelatedPeers{}
	for _, l := range ls {
		p, err := b.peer(ctx, l, peerKind)
		if err != nil {
			return nil, err
		}
		peers.Peers = append(peers.Peers, p)
	}
	st.Correlation = &connectorv1.CorrelationStatement_Peers{Peers: peers}
	st.ComputedAt = timestamppb.New(asOf)
	return st, nil
}

// requireUnlinked refuses (stale facts) an empty link set on a hybrid-linked connection. No pair
// classifier is bound, so nothing establishes that such an object has no peer: not an evaluation,
// which may predate the peer side's objects, and not a one-object live read, which cannot find peers.
// Binding a classifier replaces this with a check of an evaluation that covers both sides.
func (b *tier0Builder) requireUnlinked(ctx context.Context, conn inventory.ConnectionID, peerKind connectorv1.ProviderKind) error {
	has := b.HybridLinks.HasHybridLink
	if peerKind == connectorv1.ProviderKind_PROVIDER_KIND_AD {
		has = b.HybridLinks.EntraHasHybridLink
	}
	linked, err := has(ctx, b.Tenant, connection.ID(conn))
	if err != nil {
		return ctxErr(ReasonSourceUnavailable, err)
	}
	if linked {
		return ctxErr(ReasonStaleFacts, nil)
	}
	return nil
}

// fresh returns the links with the as-of time of the oldest fact they rest on. An empty answer is
// itself a fact, true as of the correlation evaluation that covers ref (Correlations.EvaluatedAt); a
// zero EvaluatedAt, or a link whose tier0 status or evaluation has no as-of, is just as unknown:
// neither may be stamped with the time of assembly. Unknown or older than the connector accepts
// means one live re-read; if that does not settle it the write is refused.
func (b *tier0Builder) fresh(ctx context.Context, ref inventory.Ref, cs inventory.Correlations) ([]inventory.Link, time.Time, error) {
	if asOf, known := oldestFact(cs); known && b.Now().Sub(asOf) <= statementAgeBudget {
		return cs.Links, asOf, nil
	}
	if b.Refresh == nil {
		return nil, time.Time{}, ctxErr(ReasonStaleFacts, nil)
	}
	read, err := b.Refresh.RefreshCorrelations(ctx, b.Tenant, ref, authority.PinsFrom(ctx))
	if err != nil {
		return nil, time.Time{}, ctxErr(ReasonSourceUnavailable, err)
	}
	if cs, err = b.Correlations.CorrelationsFor(ctx, b.Tenant, ref); err != nil {
		return nil, time.Time{}, ctxErr(ReasonSourceUnavailable, err)
	}
	if len(cs.Links) == 0 { // the live read found none: the fact is as of that read
		if read.IsZero() || b.Now().Sub(read) > statementAgeBudget {
			return nil, time.Time{}, ctxErr(ReasonStaleFacts, nil)
		}
		return cs.Links, read, nil
	}
	asOf, known := oldestFact(cs)
	if !known || b.Now().Sub(asOf) > statementAgeBudget {
		return nil, time.Time{}, ctxErr(ReasonStaleFacts, nil)
	}
	return cs.Links, asOf, nil
}

// oldestFact is the minimum of the evaluation's as-of, the links' last evaluation and the inventory
// as-of of their tier0 facts (§8.3 F3). An empty set is as of EvaluatedAt alone. A zero EvaluatedAt,
// or a link missing either time, means no known as-of.
func oldestFact(cs inventory.Correlations) (oldest time.Time, known bool) {
	if cs.EvaluatedAt.IsZero() {
		return time.Time{}, false
	}
	oldest = cs.EvaluatedAt
	for _, l := range cs.Links {
		if l.GateCheckedAt.IsZero() || l.FactsAsOf.IsZero() {
			return time.Time{}, false
		}
		for _, t := range []time.Time{l.GateCheckedAt, l.FactsAsOf} {
			if t.Before(oldest) {
				oldest = t
			}
		}
	}
	return oldest, true
}

var stateWire = map[inventory.State]connectorv1.CorrelationState{
	inventory.StateCandidate: connectorv1.CorrelationState_CORRELATION_STATE_CANDIDATE,
	inventory.StateMatched:   connectorv1.CorrelationState_CORRELATION_STATE_MATCHED,
	inventory.StateBroken:    connectorv1.CorrelationState_CORRELATION_STATE_BROKEN,
}

// basisWire maps an inventory basis code ("C16", "E1", "designated") to the wire enum, from the
// generated names so a new basis in the contract needs no edit here.
var basisWire = func() map[inventory.Basis]connectorv1.Tier0Basis {
	m := map[inventory.Basis]connectorv1.Tier0Basis{}
	for v, name := range connectorv1.Tier0Basis_name {
		rest := strings.TrimPrefix(name, "TIER0_BASIS_")
		code, _, _ := strings.Cut(rest, "_")
		if rest == "CUSTOMER_DESIGNATED" {
			code = string(inventory.BasisDesignated)
		}
		if v != 0 {
			m[inventory.Basis(code)] = connectorv1.Tier0Basis(v)
		}
	}
	return m
}()

// peer maps one correlation, whatever its state, to a CorrelatedPeer. Anything the wire cannot state
// faithfully (an unknown state or basis, missing evidence, a tier0 peer with no basis) refuses the
// write: a peer must never be dropped or weakened to make the statement easier to send.
func (b *tier0Builder) peer(ctx context.Context, l inventory.Link, kind connectorv1.ProviderKind) (*connectorv1.CorrelatedPeer, error) {
	state, ok := stateWire[l.State]
	if !ok || !l.Peer.Valid() {
		return nil, ctxErr(ReasonInconsistent, nil)
	}
	po, err := parseUUID(string(l.Peer.Object))
	if err != nil {
		return nil, ctxErr(ReasonInconsistent, nil)
	}
	p := &connectorv1.CorrelatedPeer{PeerKind: kind, PeerObject: &connectorv1.Guid{Value: po}, State: state}
	switch l.Match {
	case inventory.MatchAnchor:
		if len(l.AnchorValue) == 0 {
			return nil, ctxErr(ReasonInconsistent, nil)
		}
		p.Evidence = &connectorv1.CorrelationEvidence{Evidence: &connectorv1.CorrelationEvidence_SourceAnchor{SourceAnchor: l.AnchorValue}}
	case inventory.MatchSID:
		if len(l.ADSID) == 0 {
			return nil, ctxErr(ReasonInconsistent, nil)
		}
		p.Evidence = &connectorv1.CorrelationEvidence{Evidence: &connectorv1.CorrelationEvidence_SecurityIdentifier{SecurityIdentifier: &connectorv1.Sid{Value: l.ADSID}}}
	default:
		return nil, ctxErr(ReasonInconsistent, nil)
	}
	// Bases present mean tier0, whatever the flag says: the statement may only widen protection.
	p.PeerTier0 = l.PeerTier0 || len(l.PeerBases) > 0
	for _, bs := range l.PeerBases {
		w, ok := basisWire[bs]
		if !ok {
			return nil, ctxErr(ReasonInconsistent, nil)
		}
		p.PeerTier0Basis = append(p.PeerTier0Basis, w)
	}
	if p.PeerTier0 && len(p.PeerTier0Basis) == 0 {
		return nil, ctxErr(ReasonInconsistent, nil)
	}
	peerConn, err := b.Connections.Get(ctx, b.Tenant, connection.ID(l.Peer.Connection))
	if err != nil {
		return nil, ctxErr(ReasonSourceUnavailable, err)
	}
	if pc, _, err := kinds(peerConn.Kind); err != nil || pc != kind { // the peer connection must be of the peer kind
		return nil, ctxErr(ReasonInconsistent, nil)
	}
	p.PeerDirectory = directoryOf(peerConn)
	return p, nil
}

// directoryOf describes the peer's directory when its identity is known; an unverified connection has
// none and the peer is still listed.
func directoryOf(c connection.Connection) *connectorv1.DirectoryIdentity {
	if c.DirectoryIdentity == "" {
		return nil
	}
	switch c.Kind {
	case connection.KindEntraTenant:
		return &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_EntraTenantId{EntraTenantId: string(c.DirectoryIdentity)}}
	case connection.KindADForest:
		g, err := parseUUID(string(c.DirectoryIdentity))
		if err != nil {
			return nil
		}
		return &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{ForestRootNcGuid: &connectorv1.Guid{Value: g}}}}
	}
	return nil
}

// override is the DM-25 override in force for the connection's credential, from the override store.
func (b *tier0Builder) override(ctx context.Context, id connection.ID) (*connectorv1.WriteGateOverride, error) {
	o, err := b.Overrides.Tier0OverrideInForce(ctx, b.Tenant, id)
	if err != nil {
		return nil, ctxErr(ReasonSourceUnavailable, err)
	}
	if o == nil {
		return nil, nil
	}
	if o.ConnectionID != id { // defence in depth against a provider returning another connection's override
		return nil, ctxErr(ReasonInconsistent, nil)
	}
	oid, err := parseUUID(string(o.ID))
	if err != nil {
		return nil, ctxErr(ReasonInconsistent, nil)
	}
	w := &connectorv1.WriteGateOverride{OverrideId: &connectorv1.Guid{Value: oid}}
	for _, f := range o.AcknowledgedFingerprints {
		raw, err := hex.DecodeString(f)
		if err != nil || len(raw) == 0 {
			return nil, ctxErr(ReasonInconsistent, nil)
		}
		w.AcknowledgedFingerprints = append(w.AcknowledgedFingerprints, raw)
	}
	return w, nil
}
