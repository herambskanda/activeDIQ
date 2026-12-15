package inventory

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.directory_objects", Entity: "DM-16", Kind: tablekind.Directory})
var _ = tablekind.Declare(tablekind.Table{Name: "public.directory_object_changes", Entity: "DM-18", Kind: tablekind.Directory, AppendOnly: true})
var _ = tablekind.Declare(tablekind.Table{Name: "public.directory_object_member_changes", Entity: "DM-18", Kind: tablekind.Directory, AppendOnly: true})
var _ = tablekind.Declare(tablekind.Table{Name: "public.inventory_operation_effects", Entity: "DM-18", Kind: tablekind.Directory, AppendOnly: true})

// Kind is DM-16 `kind`.
type Kind string

// The kinds a row can have.
const (
	KindUser          Kind = "user"
	KindInetOrgPerson Kind = "inetorgperson"
	KindGroup         Kind = "group"
	KindComputer      Kind = "computer"
	KindContact       Kind = "contact"
	KindOU            Kind = "ou"
	KindContainer     Kind = "container"
	KindGMSA          Kind = "gmsa"
	KindFSP           Kind = "fsp"
	// KindPrintQueue is a published printer (printQueue), a child of its server's computer object (T-1719, D13).
	KindPrintQueue Kind = "printqueue"
	KindOther      Kind = "other"
)

var validKinds = map[Kind]bool{KindUser: true, KindInetOrgPerson: true, KindGroup: true, KindComputer: true, KindContact: true,
	KindOU: true, KindContainer: true, KindGMSA: true, KindFSP: true, KindPrintQueue: true, KindOther: true}

// ObjectState is the DM-16 lifecycle state. AD: live, deleted, recycled, purged, out_of_scope.
// Entra: active, soft_deleted, purged.
type ObjectState string

// The states.
const (
	ObjLive        ObjectState = "live"
	ObjDeleted     ObjectState = "deleted"
	ObjRecycled    ObjectState = "recycled"
	ObjPurged      ObjectState = "purged"
	ObjOutOfScope  ObjectState = "out_of_scope"
	ObjActive      ObjectState = "active"
	ObjSoftDeleted ObjectState = "soft_deleted"
)

const (
	maxObjects          = 5000
	maxMembersEach      = 100000
	maxAttributesSz     = 64 * 1024
	maxAncestryHops     = 128
	connKindADForest    = "ad_forest"
	connKindEntraTenant = "entra_tenant"
	clockSkewAllowance  = 5 * time.Minute
)

var adStates = map[ObjectState]bool{ObjLive: true, ObjDeleted: true, ObjRecycled: true, ObjPurged: true, ObjOutOfScope: true}
var entraStates = map[ObjectState]bool{ObjActive: true, ObjSoftDeleted: true, ObjPurged: true}

// secretNames is the refusal set (DM-16.I3, X4, safe-primitives LF-38): the one static list in
// secretattr, lower-cased once, plus Entra and trust names that list does not carry. Matching is
// on the lower-cased name with any ";option" suffix removed.
var secretNames = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range secretattr.Static() {
		m[strings.ToLower(n)] = true
	}
	for _, n := range []string{"currentValue", "priorValue", "initialAuthIncomingPwd", "initialAuthOutgoingPwd",
		"msDS-KeyCredentialLink", "passwordProfile", "pwdHistory", "trustAuthIncoming", "trustAuthOutgoing"} {
		m[strings.ToLower(n)] = true
	}
	return m
}()

// secretKey reports whether an attribute key must be refused: a secret name (options stripped), or
// anything that is not ldapDisplayName syntax (numeric OIDs, empty, NUL), since this package cannot map
// an OID to a name. Producers must also drop the session's schema-flagged SecretAttrs (searchFlags
// 0x80/0x200/0x1000) before building an Observation; the connector-side producer is T-0326's input.
func secretKey(k string) bool {
	if i := strings.IndexByte(k, ';'); i >= 0 {
		k = k[:i]
	}
	if k == "" || !(k[0] >= 'A' && k[0] <= 'Z' || k[0] >= 'a' && k[0] <= 'z') {
		return true
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return true
		}
	}
	return secretNames[strings.ToLower(k)]
}

// hasSecret walks a decoded JSON value and reports a secret key at any depth.
func hasSecret(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if secretKey(k) || hasSecret(e) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if hasSecret(e) {
				return true
			}
		}
	}
	return false
}

// Observation is what one sync cycle saw of one object. The connector (LDAP, DirSync, Graph delta)
// builds it; this package decides nothing about the directory beyond what DM-16 states.
type Observation struct {
	Object GUID
	// NC is the naming context's GUID (AD only; empty for Entra).
	NC       GUID
	Kind     Kind
	Class    string
	Parent   GUID
	Ancestry []GUID
	DN, RDN  string
	// SID is the binary objectSid (security principals; AD).
	SID             []byte
	SAMAccountName  string
	UPN             string
	DisplayName     string
	Enabled         *bool
	LockoutTime     time.Time
	PwdLastSet      time.Time
	AccountExpires  time.Time
	ConsistencyGUID []byte
	// Attributes is the generic attribute bag. It never carries a judge key (judgeKeys): those enter
	// only through Facts, so a fact cannot be stored without its computed-at.
	Attributes map[string]any
	// Facts are the typed group facts the eligibility judge reads (DM-36.I2, TM-D18).
	Facts       GroupFacts
	WhenCreated time.Time
	WhenChanged time.Time
	ObservedDSA string
	State       ObjectState
	// Entra only, users and groups: onPremisesSyncEnabled (nil = absent) and
	// onPremisesSyncBehavior.isCloudManaged. They decide cloud_seen_at (DM-16.I9).
	OnPremisesSyncEnabled *bool
	CloudManaged          bool
	// OnPremisesSyncEnabledRead says the sync read onPremisesSyncEnabled on this Entra group. With it set,
	// a nil OnPremisesSyncEnabled is Graph's JSON null (never synced); without it the key is stored
	// absent, which the judge treats as unknown. OnPremisesSyncEnabled set requires it.
	OnPremisesSyncEnabledRead bool
	// Entra only, users and groups: the other inputs of the DM-20.I4 gate, kept so that a later AD-side
	// cycle can run the gate again. OnPremisesSecurityIdentifier is onPremisesSecurityIdentifier (binary),
	// OnPremisesDomainName is onPremisesDomainName ("" when not populated) and OnPremisesImmutableID is
	// the decoded onPremisesImmutableId (the anchor, 16 bytes for a GUID anchor).
	OnPremisesSecurityIdentifier []byte
	OnPremisesDomainName         string
	OnPremisesImmutableID        []byte

	// The D7 inputs of the derived states (reports spec §6.4, T-0958). A nil pointer or a zero time is
	// "absent"; InputsRead says which of the four time inputs the sync read, so absent-and-read
	// ("not locked", "must change", "never") is told from not read ("unknown"). A zero LockoutTime
	// with ReadLockoutTime set is lockoutTime 0; a zero AccountExpires with ReadAccountExpires set is
	// "never" (0 or 0x7FFFFFFFFFFFFFFF; the filetime codec decides).
	UserAccountControl *int64
	PrimaryGroupID     *int64
	LastLogonTimestamp time.Time
	// HasSPN says whether servicePrincipalName has a value (nil: not read). The values themselves are
	// not stored.
	HasSPN *bool
	// ClusterSPN says a servicePrincipalName value has a failover-cluster class (nil: not read); set it
	// with IsClusterSPN. It feeds the CMP-02 exclusion of cluster objects (T-1477).
	ClusterSPN *bool
	InputsRead InputsRead
	// RODCKrbtgt says msDS-SecondaryKrbTgtNumber has a value, which makes this the krbtgt_nnnnn account of
	// an RODC (nil: not read, treated as not a marker; the RID and the krbtgt_ name still exclude it). The
	// value is not stored. Such an account never resolves a PSO (LAB-PS-10).
	RODCKrbtgt *bool

	// PasswordChange is the Cannot Change Password state the sync classified from the DACL read path
	// (sd.ClassifyPasswordChange, never a hand-parsed descriptor), and PasswordChangeAt is when that
	// read happened. A zero PasswordChangeAt means no read was attempted: the state must then be the
	// zero value (NotConfirmed). A failed read is recorded as NotConfirmed WITH a time. Users only.
	PasswordChange   sd.PasswordChange
	PasswordChangeAt time.Time

	// PrimaryGroup is a user's primaryGroupID resolved to the group (DM-17.I2). Zero: none observed.
	PrimaryGroup GUID
	// Members are the group's member values resolved to GUIDs. They are written through
	// Writer.SetMember. MembersComplete says Members is the whole current set (a full read, or the
	// last range of a ranged read): edges the cycle did not see are then marked removed. A delta
	// leaves it false and only adds.
	Members         []GUID
	MembersComplete bool
	// RemovedMembers are explicit removals (a DirSync delta).
	RemovedMembers []GUID
}

// InputsRead is the bitmask of time inputs a sync read for an object (directory_objects.inputs_read).
type InputsRead uint8

// The inputs.
const (
	ReadLockoutTime InputsRead = 1 << iota
	ReadPwdLastSet
	ReadAccountExpires
	ReadLastLogonTimestamp
	readAll = ReadLockoutTime | ReadPwdLastSet | ReadAccountExpires | ReadLastLogonTimestamp
)

func (r InputsRead) valid() bool { return r&^readAll == 0 }

// checkInputs refuses a time that was set without its read bit and out-of-range values.
func (o *Observation) checkInputs() error {
	if !o.InputsRead.valid() {
		return fmt.Errorf("unknown InputsRead bits")
	}
	for _, c := range []struct {
		t   time.Time
		bit InputsRead
		n   string
	}{{o.LockoutTime, ReadLockoutTime, "LockoutTime"}, {o.PwdLastSet, ReadPwdLastSet, "PwdLastSet"},
		{o.AccountExpires, ReadAccountExpires, "AccountExpires"}, {o.LastLogonTimestamp, ReadLastLogonTimestamp, "LastLogonTimestamp"}} {
		if !c.t.IsZero() && o.InputsRead&c.bit == 0 {
			return fmt.Errorf("%s set without its InputsRead bit", c.n)
		}
	}
	for _, v := range []*int64{o.UserAccountControl, o.PrimaryGroupID} {
		if v != nil && (*v < 0 || *v > 1<<32-1) {
			return fmt.Errorf("account control or primary group out of range")
		}
	}
	return nil
}

// GroupFacts are the judge's inputs, typed so the producer cannot store one without the others it
// depends on. A nil pointer or nil slice is "not read", which the judge treats as unknown. AD groups
// use GroupType, BroadMembershipWrite(+At) and WrittenBack; Entra groups use SecurityEnabled,
// Visibility and GroupTypes (and Observation.OnPremisesSyncEnabledRead).
type GroupFacts struct {
	GroupType *int32 // AD groupType
	// BroadMembershipWrite is the computed fact (TM-D18); BroadMembershipWriteAt is when it was
	// computed and is required with it: a fact without an age cannot grant.
	BroadMembershipWrite   *bool
	BroadMembershipWriteAt time.Time
	WrittenBack            *bool
	SecurityEnabled        *bool
	Visibility             string   // "" is not read / none
	GroupTypes             []string // nil is not read; empty non-nil is read and has no entries
}

func (f GroupFacts) ad() bool {
	return f.GroupType != nil || f.BroadMembershipWrite != nil || !f.BroadMembershipWriteAt.IsZero() || f.WrittenBack != nil
}

func (f GroupFacts) entra() bool {
	return f.SecurityEnabled != nil || f.Visibility != "" || f.GroupTypes != nil
}

// judgeKeys are the attribute keys the judge reads. They are produced only from typed fields.
var judgeKeys = []string{AttrGroupType, AttrSecurityEnabled, AttrVisibility, AttrGroupTypes,
	AttrBroadMembershipWrite, AttrWrittenBack, AttrBroadMembershipWriteAt, AttrOnPremisesSyncEnabled}

// merged returns the attributes to store: the generic bag plus the typed facts. A judge key in the
// bag is refused, whatever its case.
func (o *Observation) merged(entra bool) (map[string]any, error) {
	for k := range o.Attributes {
		for _, j := range judgeKeys {
			if strings.EqualFold(k, j) {
				return nil, fmt.Errorf("judge key %q in attributes; use the typed fields", k)
			}
		}
	}
	f := o.Facts
	if o.Kind != KindGroup {
		if f.ad() || f.entra() || o.OnPremisesSyncEnabledRead {
			return nil, fmt.Errorf("group facts on a non-group")
		}
		return o.Attributes, nil
	}
	if entra && f.ad() || !entra && (f.entra() || o.OnPremisesSyncEnabledRead) {
		return nil, fmt.Errorf("group facts of the other plane")
	}
	if (f.BroadMembershipWrite == nil) != f.BroadMembershipWriteAt.IsZero() {
		return nil, fmt.Errorf("broadMembershipWrite and its computed-at come together")
	}
	if entra && o.OnPremisesSyncEnabled != nil && !o.OnPremisesSyncEnabledRead {
		return nil, fmt.Errorf("onPremisesSyncEnabled set without OnPremisesSyncEnabledRead")
	}
	out := make(map[string]any, len(o.Attributes)+8)
	for k, v := range o.Attributes {
		out[k] = v
	}
	if f.GroupType != nil {
		out[AttrGroupType] = *f.GroupType
	}
	if f.BroadMembershipWrite != nil {
		out[AttrBroadMembershipWrite] = *f.BroadMembershipWrite
		out[AttrBroadMembershipWriteAt] = f.BroadMembershipWriteAt.UTC().Format(time.RFC3339)
	}
	if f.WrittenBack != nil {
		out[AttrWrittenBack] = *f.WrittenBack
	}
	if f.SecurityEnabled != nil {
		out[AttrSecurityEnabled] = *f.SecurityEnabled
	}
	if f.Visibility != "" {
		out[AttrVisibility] = f.Visibility
	}
	if f.GroupTypes != nil {
		out[AttrGroupTypes] = f.GroupTypes
	}
	if o.OnPremisesSyncEnabledRead {
		if o.OnPremisesSyncEnabled != nil {
			out[AttrOnPremisesSyncEnabled] = *o.OnPremisesSyncEnabled
		} else {
			out[AttrOnPremisesSyncEnabled] = nil
		}
	}
	return out, nil
}

// Populated is the outcome of Populate.
type Populated struct {
	Inserted, Updated int
	// Stale counts observations older than the stored row; they are ignored, not errors.
	Stale int
	// CloudSeen counts Entra rows whose cloud_seen_at moved in this call.
	CloudSeen              int
	Members, PrimaryGroups int
	// AncestryOverBudget counts moved containers whose descendants were left to the fail-closed state
	// (ancestry_complete = false, out of scope, Unknown) because rewriting them would pass the ancestry
	// budget (TM-D32). The cycle still commits; a full pass repairs the rows. The caller raises the health
	// event naming the connection.
	AncestryOverBudget int
}

// Populator writes DM-16 rows and the DM-17 member and primary-group edges for one connection from a
// sync cycle's observations. Like Writer it runs in the caller's tenant transaction and decides
// nothing about who may call it.
type Populator struct{ Writer }

func nullGUID(g GUID) any {
	if g == "" {
		return nil
	}
	return string(g)
}

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

func validGUID(g GUID) bool { c, ok := canon(string(g)); return ok && c == string(g) }

// lockConnection makes the writers of one (tenant, connection) take turns, until the transaction ends
// (DM-16.I10). ancestry_complete is checked against the parent row and rewriteDescendants and
// repairCompleteness see committed rows only, so two overlapping writers (a delta and a full pass, or
// two batches) could store a child under a parent's old chain as complete while a move commits beside
// it, which widens an OU-delegated read scope. Under the lock the second writer waits for the first to
// commit and then reads its result. READ COMMITTED is required: a snapshot taken before the lock would
// still show the pre-move rows, so any other level is refused before anything is read.
func lockConnection(ctx context.Context, tx store.Tx, connection ConnectionID) error {
	var iso string
	if err := tx.QueryRow(ctx, `SELECT current_setting('transaction_isolation')`).Scan(&iso); err != nil {
		return fmt.Errorf("inventory: read isolation: %w", err)
	}
	if iso != "read committed" {
		return ErrIsolation
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('inventory.populate:' || current_setting('app.tenant_id', true) || '|' || $1::text, 0))`, string(connection)); err != nil {
		return fmt.Errorf("inventory: lock connection: %w", err)
	}
	return nil
}

// Populate upserts the observations of connection observed at the given time (the cycle's as-of) and
// writes their edges. All or nothing: any invalid observation fails the call before the first write, so a
// caller's transaction never holds half a batch. An observation older than the stored row is counted
// Stale and ignored (a late delta must not overwrite newer state).
func (p Populator) Populate(ctx context.Context, tx store.Tx, connection ConnectionID, observed time.Time, obs []Observation) (Populated, error) {
	var out Populated
	if _, ok := canon(string(connection)); !ok || string(connection) != lower(string(connection)) || observed.IsZero() {
		return out, ErrInvalid
	}
	if len(obs) > maxObjects {
		return out, ErrTooMany
	}
	if err := requireTenant(ctx, tx); err != nil {
		return out, err
	}
	if err := lockConnection(ctx, tx, connection); err != nil {
		return out, err
	}
	var ck string
	if err := tx.QueryRow(ctx, `SELECT kind FROM public.connections
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND id = $1::uuid`, string(connection)).Scan(&ck); err != nil {
		if store.IsNoRows(err) {
			return out, ErrUnknownConnection
		}
		return out, fmt.Errorf("inventory: connection kind: %w", err)
	}
	var future bool
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz > now() + $2::interval`, observed.UTC(), fmt.Sprintf("%d seconds", int(clockSkewAllowance.Seconds()))).Scan(&future); err != nil {
		return out, writeErr("observed as-of", err)
	}
	if future {
		return out, fmt.Errorf("%w: observation as-of is in the future", ErrInvalid)
	}
	entra := ck == connKindEntraTenant
	if !entra && ck != connKindADForest {
		return out, ErrCorrupt
	}
	attrs := make([][]byte, len(obs))
	for i := range obs {
		b, err := validateObservation(&obs[i], entra)
		if err != nil {
			return out, err
		}
		attrs[i] = b
	}

	// History is recorded for AD only.
	var record bool
	newKeys := []string{}
	if !entra {
		var err error
		if record, newKeys, err = historyGate(ctx, tx, connection); err != nil {
			return out, err
		}
	}

	// The search keys of the objects this call wrote, replaced in this transaction after the loop.
	keyed := map[GUID][]searchKeyRow{}
	var keyOrder []GUID
	rewriteLeft := ancestryBudget.cycle
	for i := range obs {
		o := &obs[i]
		var cloud any
		if entra && (o.Kind == KindUser || o.Kind == KindGroup) &&
			((o.OnPremisesSyncEnabled == nil || !*o.OnPremisesSyncEnabled) || o.CloudManaged) {
			cloud = observed.UTC()
		}
		// The gate inputs are stored for Entra users and groups only; for anything else they stay NULL.
		var syncEnabledVal, cloudManagedVal any
		if entra && (o.Kind == KindUser || o.Kind == KindGroup) {
			if o.OnPremisesSyncEnabled != nil {
				syncEnabledVal = *o.OnPremisesSyncEnabled
			}
			cloudManagedVal = o.CloudManaged
		}
		anc := make([]string, len(o.Ancestry))
		for j, a := range o.Ancestry {
			anc[j] = string(a)
		}
		var sid, cg []byte
		if len(o.SID) > 0 {
			sid = o.SID
		}
		if len(o.ConsistencyGUID) > 0 {
			cg = o.ConsistencyGUID
		}
		var pwState any
		if !o.PasswordChangeAt.IsZero() {
			pwState = o.PasswordChange.String()
		}
		var w written
		err := tx.QueryRow(ctx, upsertObjectSQL,
			string(connection), string(o.Object), nullGUID(o.NC), string(o.Kind), o.Class,
			nullGUID(o.Parent), anc, o.DN, o.RDN, sid, o.SAMAccountName, o.UPN, o.DisplayName, o.Enabled,
			nullTime(o.LockoutTime), nullTime(o.PwdLastSet), nullTime(o.AccountExpires),
			cg, string(attrs[i]), nullTime(o.WhenCreated), nullTime(o.WhenChanged), observed.UTC(), o.ObservedDSA, cloud, string(o.State),
			syncEnabledVal, cloudManagedVal, nilIfEmpty(o.OnPremisesSecurityIdentifier), o.OnPremisesDomainName, nilIfEmpty(o.OnPremisesImmutableID),
			o.UserAccountControl, o.PrimaryGroupID, nullTime(o.LastLogonTimestamp), o.HasSPN, int16(o.InputsRead),
			pwState, nullTime(o.PasswordChangeAt), record, noiseAttributes, o.RODCKrbtgt, o.ClusterSPN, newKeys, credentialAttributes, permissionAttributes).
			Scan(&w.inserted, &w.moved, &w.completeChanged, &w.closureChanged)
		if store.IsNoRows(err) {
			out.Stale++
			continue
		}
		if err != nil {
			return out, writeErr("upsert object", err)
		}
		if w.inserted {
			out.Inserted++
		} else {
			out.Updated++
		}
		if _, ok := keyed[o.Object]; !ok {
			keyOrder = append(keyOrder, o.Object)
		}
		keyed[o.Object] = searchKeys(sourceOf(o))
		// The row moved (its parent or chain changed) or its completeness changed, or it is new and
		// descendants may be waiting for it: bring the rows below it up to date in this transaction.
		overBudget := false
		if w.moved {
			var err error
			if overBudget, err = rewriteDescendants(ctx, tx, connection, o.Object, o.DN, &rewriteLeft); err != nil {
				return out, err
			}
			if overBudget {
				out.AncestryOverBudget++
			}
		}
		// An over-budget subtree stays incomplete: repairing it would walk and rewrite what the budget refused.
		if !overBudget && (w.inserted || w.moved || w.completeChanged) {
			if err := repairCompleteness(ctx, tx, connection, o.Object); err != nil {
				return out, err
			}
		}
		if cloud != nil {
			out.CloudSeen++
		}

		if o.Kind == KindGroup && w.closureChanged {
			// A group row that arrived or changed (state, kind, sid) is a closure root to recompute, with
			// the groups that contain it.
			if _, err := tx.Exec(ctx, `INSERT INTO public.inventory_group_closure_dirty (tenant_id, connection_id, group_guid)
				VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid) ON CONFLICT DO NOTHING`,
				string(connection), string(o.Object)); err != nil {
				return out, writeErr("mark group dirty", err)
			}
		}
		if o.Kind == KindGroup {
			for _, m := range o.Members {
				if err := p.SetMember(ctx, tx, connection, o.Object, m, observed); err != nil {
					return out, err
				}
				out.Members++
			}
			for _, m := range o.RemovedMembers {
				if err := p.RemoveMember(ctx, tx, connection, o.Object, m, observed); err != nil {
					return out, err
				}
			}
			if o.MembersComplete {
				if err := p.removeUnseen(ctx, tx, "member", connection, o.Object, observed); err != nil {
					return out, err
				}
			}
		}
		if o.PrimaryGroup != "" {
			if err := p.SetPrimaryGroup(ctx, tx, connection, o.PrimaryGroup, o.Object, observed); err != nil {
				return out, err
			}
			out.PrimaryGroups++
			if err := p.removeOtherPrimaryGroups(ctx, tx, connection, o.PrimaryGroup, o.Object, observed); err != nil {
				return out, err
			}
		}
	}
	// The search index follows the objects in the same transaction (ADR-0011 rule 5): a rollback leaves both.
	var keyRows []searchKeyRow
	for _, g := range keyOrder {
		keyRows = append(keyRows, keyed[g]...)
	}
	if _, err := writeSearchKeys(ctx, tx, connection, keyOrder, keyRows); err != nil {
		return out, err
	}
	// The membership closure the group datasets read follows the links of this batch in the same transaction.
	if _, err := p.RefreshClosure(ctx, tx, connection); err != nil {
		return out, err
	}
	return out, nil
}

// historyGate says whether changes to an AD connection's objects are recorded now: only once the connection has
// a completed pass, so the first full pass is the baseline, not a flood of "created" rows. newKeys are the bag
// keys introduced by a sync set newer than the one the connection last completed a pass with: their first
// appearance in an object's bag is the sync set growing, not an edit (T-2018). Every writer that records
// history (Populate and the feed patch) asks it.
func historyGate(ctx context.Context, tx store.Tx, connection ConnectionID) (record bool, newKeys []string, err error) {
	newKeys = []string{}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.nc_sync_passes
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND last_pass_at IS NOT NULL)`,
		string(connection)).Scan(&record); err != nil {
		return false, nil, writeErr("history baseline", err)
	}
	if !record {
		return false, newKeys, nil
	}
	var prev int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(min(sync_set_version), $2::integer) FROM public.nc_sync_passes
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND last_pass_at IS NOT NULL`,
		string(connection), syncSetVersion).Scan(&prev); err != nil {
		return false, nil, writeErr("sync set version", err)
	}
	for k, v := range keysIntroduced {
		if v > prev {
			newKeys = append(newKeys, k)
		}
	}
	sort.Strings(newKeys)
	return true, newKeys, nil
}

// noiseAttributes is the automatic-update set of reports-2-second-slice §4.1 rule 2: logon and
// bad-password state, lockout and housekeeping, computer-driven updates. A change is automatic only
// when every attribute it touched is listed (names are those of the stored attributes bag and typed
// columns). Credential events (pwdLastSet) and security descriptors are deliberately not here.
var noiseAttributes = []string{"lastLogonTimestamp", "lastLogon", "logonCount", "badPwdCount", "badPasswordTime",
	"lockoutTime", "adminCount", "dSCorePropagationData", "operatingSystem", "operatingSystemVersion",
	"operatingSystemServicePack", "operatingSystemHotfix", "dNSHostName", "servicePrincipalName",
	"msDS-SupportedEncryptionTypes", "msDS-KeyVersionNumber"}

// credentialAttributes and permissionAttributes classify a changed attribute name for the change history
// (T-2591): a change touching one is a credential or permissions row, never an ordinary edit. Names are those
// of the stored attributes bag and typed columns; a secret attribute is never stored, so its change is seen
// through the attribute that moves with it (pwdLastSet). The security descriptor is not stored today (no
// descriptor read), so permissions rows start when the sync stores a descriptor digest under this name.
var (
	credentialAttributes = []string{"pwdLastSet", "msDS-KeyCredentialLink", "userCertificate", "unixUserPassword"}
	permissionAttributes = []string{"nTSecurityDescriptor"}
)

// syncSetVersion is the version of the sync set this build requests. Raise it, and list in keysIntroduced
// every bag key the new attributes add, whenever the sync set grows: the change history then does not
// record those keys' first appearance as an edit.
var syncSetVersion = 1

// keysIntroduced maps a bag key to the sync set version that first requested it. A key not listed
// belongs to version 1.
var keysIntroduced = map[string]int{}

// written is what one upsert reports about the row it wrote.
type written struct {
	inserted bool
	// moved: the row existed and its parent or ancestry changed.
	moved bool
	// completeChanged: the row existed and ancestry_complete changed.
	completeChanged bool
	// closureChanged: the row is new, or what the membership closure reads of it (kind, state, sid) changed.
	closureChanged bool
}

// The change history (directory_object_changes) is written inside the statement that writes the object, so both
// writers of an object's content, upsertObjectSQL and patchSQL, are built from the three constants below. A
// statement that uses them takes the connection as $1 and the object as $2, starts with historyOldRow, names its
// write ins and returns historyNewRow from it, defines h (record, noise, new_keys, cred, perm) and then appends
// historyChanges, which diffs the stored row before the write against the row as written.

// historyOldRow is the row before the write, read in the same statement. It is read without FOR UPDATE, which
// would skip the row the same statement then updates.
const historyOldRow = `old AS (
		SELECT true AS present, parent_guid, ancestry, ancestry_complete, state, rdn, dn, sam_account_name, upn, display_name, enabled,
			user_account_control, primary_group_id, lockout_time, pwd_last_set, account_expires, last_logon_timestamp, spn_present, attributes,
			inputs_read, observed_at, kind, sid
		FROM public.directory_objects
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND object_guid = $2::uuid)`

// historyNewRow is what the write returns (its table aliased d): the columns historyChanges and the caller read.
const historyNewRow = `d.connection_id, d.object_guid, d.kind, d.state, d.parent_guid, d.ancestry, d.ancestry_complete, d.rdn, d.dn,
			d.sam_account_name, d.upn, d.display_name, d.user_account_control, d.primary_group_id, d.lockout_time, d.pwd_last_set,
			d.account_expires, d.last_logon_timestamp, d.spn_present, d.attributes, d.inputs_read, d.observed_at`

// historyChanges appends the change rows of one write. It takes no placeholder of its own.
const historyChanges = `	chg AS (
		INSERT INTO public.directory_object_changes (tenant_id, connection_id, object_guid, change_kind, object_kind, attributes_changed,
			automatic_only, name, sam_account_name, dn, observed_at, operation_id, operation_principal)
		SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, ins.connection_id, ins.object_guid, rw.kind, ins.kind, rw.attrs,
			rw.kind = 'edited' AND cardinality(rw.attrs) > 0 AND rw.attrs <@ h.noise,
			COALESCE(NULLIF(c.sam, ''), NULLIF(c.disp, ''), c.rdn, ''), COALESCE(c.sam, ''), COALESCE(c.dn, ''), ins.observed_at,
			op.operation_id, op.principal
		FROM ins
		CROSS JOIN h
		LEFT JOIN old ON true
		CROSS JOIN LATERAL (SELECT COALESCE(old.present, false) AS had, ins.state IN ('deleted', 'recycled', 'purged') AS gone,
			COALESCE(old.state, '') IN ('deleted', 'recycled', 'purged') AS was_gone) st
		CROSS JOIN LATERAL (SELECT ARRAY(SELECT DISTINCT k FROM unnest(
				ARRAY(SELECT k FROM (SELECT jsonb_object_keys(old.attributes) AS k UNION SELECT jsonb_object_keys(ins.attributes)) s
					WHERE (old.attributes -> k) IS DISTINCT FROM (ins.attributes -> k)
						AND NOT (old.present AND (old.attributes -> k) IS NULL AND k = ANY(h.new_keys))
						-- The read marker describes the last full read, which a feed patch does not rewrite: it is not an edit.
						AND k <> 'attrRead')
				|| array_remove(ARRAY[
					CASE WHEN old.sam_account_name IS DISTINCT FROM ins.sam_account_name THEN 'sAMAccountName' END,
					CASE WHEN old.upn IS DISTINCT FROM ins.upn THEN 'userPrincipalName' END,
					CASE WHEN old.display_name IS DISTINCT FROM ins.display_name THEN 'displayName' END,
					CASE WHEN old.user_account_control IS DISTINCT FROM ins.user_account_control THEN 'userAccountControl' END,
					CASE WHEN old.primary_group_id IS DISTINCT FROM ins.primary_group_id THEN 'primaryGroupID' END,
					CASE WHEN old.lockout_time IS DISTINCT FROM ins.lockout_time THEN 'lockoutTime' END,
					CASE WHEN old.pwd_last_set IS DISTINCT FROM ins.pwd_last_set THEN 'pwdLastSet' END,
					CASE WHEN old.account_expires IS DISTINCT FROM ins.account_expires THEN 'accountExpires' END,
					CASE WHEN old.last_logon_timestamp IS DISTINCT FROM ins.last_logon_timestamp THEN 'lastLogonTimestamp' END,
					CASE WHEN old.spn_present IS DISTINCT FROM ins.spn_present THEN 'servicePrincipalName' END
				], NULL)) AS k ORDER BY k) AS attrs) d
		CROSS JOIN LATERAL (SELECT COALESCE(old.present AND (old.inputs_read & 2) = 0, false) OR (ins.inputs_read & 2) = 0 AS pwd_unread) unr
		CROSS JOIN LATERAL (SELECT
				ARRAY(SELECT a FROM unnest(d.attrs) a WHERE a = ANY(h.cred) AND NOT (a = 'pwdLastSet' AND unr.pwd_unread)) AS cred,
				ARRAY(SELECT a FROM unnest(d.attrs) a WHERE a = ANY(h.perm)) AS perm,
				ARRAY(SELECT a FROM unnest(d.attrs) a WHERE a = 'pwdLastSet' AND unr.pwd_unread) AS unk,
				ARRAY(SELECT a FROM unnest(d.attrs) a WHERE a <> ALL(h.cred) AND a <> ALL(h.perm)) AS ord) cl
		CROSS JOIN LATERAL (SELECT CASE
				WHEN NOT st.had THEN CASE WHEN NOT st.gone THEN 'created' END
				WHEN st.gone THEN CASE WHEN NOT st.was_gone THEN 'deleted' END
				WHEN st.was_gone THEN NULL
				WHEN old.parent_guid IS DISTINCT FROM ins.parent_guid THEN 'moved'
				WHEN old.rdn IS DISTINCT FROM ins.rdn THEN 'renamed'
				WHEN cardinality(d.attrs) > 0 THEN 'edited' END AS kind) k0
		CROSS JOIN LATERAL (SELECT k0.kind,
				CASE WHEN k0.kind = 'deleted' THEN '{}'::text[] WHEN k0.kind = 'created' THEN '{}'::text[] ELSE cl.ord END AS attrs,
				CASE WHEN k0.kind = 'deleted' THEN old.sam_account_name ELSE ins.sam_account_name END AS sam,
				CASE WHEN k0.kind = 'deleted' THEN old.display_name ELSE ins.display_name END AS disp,
				CASE WHEN k0.kind = 'deleted' THEN old.rdn ELSE ins.rdn END AS rdn,
				CASE WHEN k0.kind = 'deleted' THEN old.dn ELSE ins.dn END AS dn) c
		-- One row per class of change: the ordinary row (kind of the change, ordinary attributes) and, for a
		-- change of an existing live object, a credential, a permissions and an unknown row when it touched
		-- such an attribute. A change no row of which can be classified is never guessed (unknown).
		CROSS JOIN LATERAL (SELECT r.kind, r.attrs FROM (VALUES (c.kind, c.attrs), ('credential', cl.cred), ('permissions', cl.perm), ('unknown', cl.unk)) AS r(kind, attrs)
			WHERE (r.kind = c.kind AND (c.kind <> 'edited' OR cardinality(r.attrs) > 0))
				OR (r.kind IN ('credential', 'permissions', 'unknown') AND c.kind IN ('edited', 'moved', 'renamed') AND cardinality(r.attrs) > 0)) rw
		LEFT JOIN LATERAL public.inventory_operation_link(ins.connection_id, ins.object_guid, COALESCE(old.observed_at, '-infinity'::timestamptz), ins.observed_at, rw.kind, rw.attrs,
			(SELECT COALESCE(jsonb_object_agg(lower(j.key), j.value), '{}'::jsonb) FROM jsonb_each(ins.attributes) j)
				|| jsonb_build_object('samaccountname', to_jsonb(ins.sam_account_name), 'userprincipalname', to_jsonb(ins.upn), 'displayname', to_jsonb(ins.display_name),
					'useraccountcontrol', to_jsonb(ins.user_account_control::text), 'primarygroupid', to_jsonb(ins.primary_group_id::text)),
			ins.pwd_last_set) op ON true
		WHERE h.record AND c.kind IS NOT NULL)`

// upsertObjectSQL writes one row and reports what changed against the stored one (read in the same
// statement, historyOldRow). ancestry_complete is derived here from the database,
// never taken from the observation (reports.md §4.5): true only when
//   - the row is the NC head itself (no parent, nc_guid = object_guid, empty chain), or
//   - its parent is its NC head (parent = nc_guid) and the chain is exactly [parent], or
//   - the parent row exists, is complete, and the chain is the parent plus the parent's chain.
//
// A row with no parent and no NC (Entra) has no chain to be complete about, and is false. A stale
// observation matches no row and returns no rows.
const upsertObjectSQL = `WITH ` + historyOldRow + `,
	ins AS (
		INSERT INTO public.directory_objects AS d (tenant_id, connection_id, object_guid, nc_guid, kind, object_class,
			parent_guid, ancestry, dn, rdn, sid, sam_account_name, upn, display_name, enabled, lockout_time, pwd_last_set, account_expires,
			consistency_guid, attributes, when_created, when_changed, observed_at, observed_dsa, cloud_seen_at, state,
			on_prem_sync_enabled, on_prem_cloud_managed, on_prem_sid, on_prem_domain_name, on_prem_immutable_id, ancestry_complete,
			user_account_control, primary_group_id, last_logon_timestamp, spn_present, inputs_read,
			password_change_state, password_change_at, rodc_krbtgt, cluster_spn)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid, $3::uuid, $4, $5,
			$6::uuid, $7::uuid[], $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19::jsonb, $20, $21, $22, $23, $24, $25,
			$26, $27, $28, $29, $30,
			CASE
				WHEN $6::uuid IS NULL THEN $3::uuid IS NOT NULL AND $3::uuid = $2::uuid AND cardinality($7::uuid[]) = 0
				WHEN $3::uuid IS NOT NULL AND $6::uuid = $3::uuid THEN $7::uuid[] = ARRAY[$6::uuid]
				ELSE COALESCE((SELECT p.ancestry_complete AND $7::uuid[] = ARRAY[p.object_guid] || p.ancestry
					FROM public.directory_objects p
					WHERE p.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND p.connection_id = $1::uuid
					AND p.object_guid = $6::uuid), false)
			END,
			$31::bigint, $32::bigint, $33::timestamptz, $34::boolean, $35::smallint,
			$36::text, $37::timestamptz, $40::boolean, $41::boolean)
		ON CONFLICT (tenant_id, connection_id, object_guid) DO UPDATE SET
			nc_guid = EXCLUDED.nc_guid, kind = EXCLUDED.kind, object_class = EXCLUDED.object_class, parent_guid = EXCLUDED.parent_guid,
			ancestry = EXCLUDED.ancestry, ancestry_complete = EXCLUDED.ancestry_complete, dn = EXCLUDED.dn, rdn = EXCLUDED.rdn, sid = EXCLUDED.sid,
			sam_account_name = EXCLUDED.sam_account_name, upn = EXCLUDED.upn, display_name = EXCLUDED.display_name,
			enabled = EXCLUDED.enabled, lockout_time = EXCLUDED.lockout_time, pwd_last_set = EXCLUDED.pwd_last_set,
			account_expires = EXCLUDED.account_expires, consistency_guid = EXCLUDED.consistency_guid, attributes = EXCLUDED.attributes,
			when_created = EXCLUDED.when_created, when_changed = EXCLUDED.when_changed, observed_at = EXCLUDED.observed_at,
			observed_dsa = EXCLUDED.observed_dsa, state = EXCLUDED.state,
			on_prem_sync_enabled = EXCLUDED.on_prem_sync_enabled, on_prem_cloud_managed = EXCLUDED.on_prem_cloud_managed,
			on_prem_sid = EXCLUDED.on_prem_sid, on_prem_domain_name = EXCLUDED.on_prem_domain_name,
			on_prem_immutable_id = EXCLUDED.on_prem_immutable_id,
			user_account_control = EXCLUDED.user_account_control, primary_group_id = EXCLUDED.primary_group_id,
			last_logon_timestamp = EXCLUDED.last_logon_timestamp, spn_present = EXCLUDED.spn_present, inputs_read = EXCLUDED.inputs_read,
			password_change_state = EXCLUDED.password_change_state, password_change_at = EXCLUDED.password_change_at, rodc_krbtgt = EXCLUDED.rodc_krbtgt,
			cluster_spn = EXCLUDED.cluster_spn,
			cloud_seen_at = GREATEST(d.cloud_seen_at, EXCLUDED.cloud_seen_at)
		WHERE d.observed_at <= EXCLUDED.observed_at
		RETURNING (xmax = 0) AS inserted, ` + historyNewRow + `),
	h AS (SELECT $38::boolean AS record, $39::text[] AS noise, $42::text[] AS new_keys, $43::text[] AS cred, $44::text[] AS perm),
` + historyChanges + `
	SELECT ins.inserted,
		COALESCE((SELECT o.parent_guid IS DISTINCT FROM ins.parent_guid OR o.ancestry <> ins.ancestry FROM old o), false),
		COALESCE((SELECT o.ancestry_complete <> ins.ancestry_complete FROM old o), false),
		COALESCE((SELECT o.kind <> $4::text OR o.state <> $25::text OR o.sid IS DISTINCT FROM $10::bytea FROM old o), true)
	FROM ins`

// nc_guid moves only on a live change (see applyPatches): a cross-domain move leaves a tombstone in the old
// domain whose feed can be read after the new domain's, and observation time is no evidence of ownership.
//
// patchSQL: every column is written only under its own flag, so a patch that names displayName leaves the
// rest of the row as it is. A recycled object never goes back to deleted or live (past the deleted-object
// lifetime it is not restorable), whichever order two reports of it arrive in. The unqualified NC head and the
// chain are not touched here: settleChain derives them from the stored parent. The change history is written by
// the same statement (historyChanges), as for upsertObjectSQL: a feed change is history like any other. It
// returns one row when the object was written.
const patchSQL = `WITH ` + historyOldRow + `,
	ins AS (
	UPDATE public.directory_objects d SET
		nc_guid = $3::uuid,
		kind = CASE WHEN $4::boolean THEN $5 ELSE d.kind END,
		object_class = CASE WHEN $4::boolean THEN $6 ELSE d.object_class END,
		state = CASE WHEN $7::boolean AND NOT (d.state = 'recycled' AND $8::text <> 'recycled') THEN $8::text ELSE d.state END,
		dn = CASE WHEN $9::boolean THEN $10::text ELSE d.dn END,
		rdn = CASE WHEN $9::boolean THEN $11::text ELSE d.rdn END,
		parent_guid = CASE WHEN $12::boolean THEN $13::uuid ELSE d.parent_guid END,
		sam_account_name = CASE WHEN $14::boolean THEN $15::text ELSE d.sam_account_name END,
		upn = CASE WHEN $16::boolean THEN $17::text ELSE d.upn END,
		display_name = CASE WHEN $18::boolean THEN $19::text ELSE d.display_name END,
		sid = CASE WHEN $20::boolean THEN $21::bytea ELSE d.sid END,
		consistency_guid = CASE WHEN $22::boolean THEN $23::bytea ELSE d.consistency_guid END,
		when_created = CASE WHEN $24::boolean THEN $25::timestamptz ELSE d.when_created END,
		when_changed = CASE WHEN $26::boolean THEN $27::timestamptz ELSE d.when_changed END,
		user_account_control = CASE WHEN $28::boolean THEN $29::bigint ELSE d.user_account_control END,
		enabled = CASE WHEN $28::boolean THEN $30::boolean ELSE d.enabled END,
		primary_group_id = CASE WHEN $31::boolean THEN $32::bigint ELSE d.primary_group_id END,
		lockout_time = CASE WHEN $33::boolean THEN $34::timestamptz ELSE d.lockout_time END,
		pwd_last_set = CASE WHEN $35::boolean THEN $36::timestamptz ELSE d.pwd_last_set END,
		account_expires = CASE WHEN $37::boolean THEN $38::timestamptz ELSE d.account_expires END,
		last_logon_timestamp = CASE WHEN $39::boolean THEN $40::timestamptz ELSE d.last_logon_timestamp END,
		inputs_read = d.inputs_read | $41::smallint,
		spn_present = CASE WHEN $42::boolean THEN $43::boolean ELSE d.spn_present END,
		cluster_spn = CASE WHEN $53::boolean THEN $54::boolean ELSE d.cluster_spn END,
		attributes = (d.attributes - $44::text[]) || $45::jsonb,
		observed_at = $46::timestamptz,
		observed_dsa = CASE WHEN $47::text <> '' THEN $47::text ELSE d.observed_dsa END
	WHERE d.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND d.connection_id = $1::uuid
	AND d.object_guid = $2::uuid AND d.observed_at <= $46::timestamptz
	RETURNING ` + historyNewRow + `),
	h AS (SELECT $48::boolean AS record, $49::text[] AS noise, $50::text[] AS new_keys, $51::text[] AS cred, $52::text[] AS perm),
	` + historyChanges + `
	SELECT 1 FROM ins`

// ancestryBudget bounds the rows one OU move may rewrite (TM-D32, decision work O(descendants x depth)
// inside the sync transaction). A move delegate chooses the OU and how often it moves, never the budget:
// per moved container and per Populate call, both constants.
var ancestryBudget = struct{ move, cycle int }{move: 50_000, cycle: 100_000}

// rewriteDescendants rewrites, in the caller's transaction, the chain of every row below moved: the
// part up to and including moved is kept, and what follows it becomes moved's current chain. The
// chain is nearest parent first, so a descendant's old chain beyond moved (its old ancestors) is
// replaced and its own nearer part is untouched. A chain that would pass 128 hops cannot be stored;
// the row gets an empty chain and ancestry_complete = false, which is "unknown" and out of scope,
// never a stale chain.
//
// Rows are found by ancestry (a grandchild whose parent is not yet synced is still below moved) through
// the GIN index on ancestry. The probe reads at most min(move budget, cycle budget left) + 1 rows. When
// the subtree is larger the chains are not rewritten: the rows are only marked ancestry_complete = false
// (a flag write that touches no indexed column and, on a repeat move, no row at all), which fails closed
// to out-of-scope. over reports that, left is the cycle's remaining row budget and is reduced by the rows
// rewritten. It runs only for a row that moved. The dn snapshots of the rewritten rows follow in the same
// transaction (DM-16.I5, rewriteDescendantDNs), only when the subtree is within budget.
func rewriteDescendants(ctx context.Context, tx store.Tx, connection ConnectionID, moved GUID, movedDN string, left *int) (over bool, err error) {
	limit := min(ancestryBudget.move, *left)
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM public.directory_objects d
			WHERE d.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND d.connection_id = $1::uuid
			AND d.object_guid <> $2::uuid AND d.ancestry @> ARRAY[$2::uuid] LIMIT $3) s`,
		string(connection), string(moved), limit+1).Scan(&n); err != nil {
		return false, writeErr("count descendants", err)
	}
	if n > limit {
		_, err := tx.Exec(ctx, `UPDATE public.directory_objects d SET ancestry_complete = false
			WHERE d.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND d.connection_id = $1::uuid
			AND d.object_guid <> $2::uuid AND d.ancestry @> ARRAY[$2::uuid] AND d.ancestry_complete`, string(connection), string(moved))
		if err != nil {
			return false, writeErr("mark descendants incomplete", err)
		}
		return true, nil
	}
	*left -= n
	// The dn pass reads the chains, so it goes first: a chain too long to store is emptied below.
	if err := rewriteDescendantDNs(ctx, tx, connection, moved, movedDN); err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `UPDATE public.directory_objects d SET
			ancestry = CASE WHEN array_position(d.ancestry, $2::uuid) + cardinality(m.ancestry) <= 128
				THEN d.ancestry[1:array_position(d.ancestry, $2::uuid)] || m.ancestry ELSE '{}' END,
			ancestry_complete = d.ancestry_complete AND array_position(d.ancestry, $2::uuid) + cardinality(m.ancestry) <= 128
		FROM public.directory_objects m
		WHERE m.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND m.connection_id = $1::uuid AND m.object_guid = $2::uuid
		AND d.tenant_id = m.tenant_id AND d.connection_id = m.connection_id AND d.object_guid <> m.object_guid
		AND d.ancestry @> ARRAY[$2::uuid]`, string(connection), string(moved))
	if err != nil {
		return false, writeErr("rewrite descendants", err)
	}
	return false, nil
}

// repairCompleteness recomputes ancestry_complete for every row reachable below root through
// parent_guid, top down: a row is complete when its parent is and its chain is the parent's chain
// plus the parent. It sets waiting descendants true when a parent arrives and unsets them when a
// parent stops being complete. root's own flag was set by the upsert. The walk is bounded by the
// chain limit and never revisits root, so a parent cycle in bad data ends.
func repairCompleteness(ctx context.Context, tx store.Tx, connection ConnectionID, root GUID) error {
	_, err := tx.Exec(ctx, `WITH RECURSIVE sub AS (
			SELECT c.object_guid, c.ancestry, 1 AS depth,
				r.ancestry_complete AND c.ancestry = ARRAY[r.object_guid] || r.ancestry AS ok
			FROM public.directory_objects r
			JOIN public.directory_objects c ON c.tenant_id = r.tenant_id AND c.connection_id = r.connection_id AND c.parent_guid = r.object_guid
			WHERE r.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND r.connection_id = $1::uuid AND r.object_guid = $2::uuid
			AND c.object_guid <> r.object_guid
		UNION ALL
			SELECT c.object_guid, c.ancestry, s.depth + 1, s.ok AND c.ancestry = ARRAY[s.object_guid] || s.ancestry
			FROM sub s
			JOIN public.directory_objects c ON c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
				AND c.connection_id = $1::uuid AND c.parent_guid = s.object_guid
			WHERE s.depth <= 128 AND c.object_guid <> $2::uuid
		), verdict AS (
			SELECT object_guid, bool_and(ok) AS ok FROM sub GROUP BY object_guid
		)
		UPDATE public.directory_objects d SET ancestry_complete = v.ok
		FROM verdict v
		WHERE d.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND d.connection_id = $1::uuid
		AND d.object_guid = v.object_guid AND d.ancestry_complete <> v.ok`, string(connection), string(root))
	if err != nil {
		return writeErr("repair ancestry completeness", err)
	}
	return nil
}

func validateObservation(o *Observation, entra bool) ([]byte, error) {
	bad := func(why string) ([]byte, error) { return nil, fmt.Errorf("%w: observation: %s", ErrInvalid, why) }
	if !validGUID(o.Object) {
		return bad("object guid")
	}
	if !validKinds[o.Kind] || o.Class == "" || len(o.Class) > 100 {
		return bad("kind or class")
	}
	if err := o.checkInputs(); err != nil {
		return bad(err.Error())
	}
	if o.PasswordChangeAt.IsZero() && o.PasswordChange != sd.PasswordChangeNotConfirmed {
		return bad("password change state without its read time")
	}
	if o.PasswordChange > sd.PasswordChangeNoDenyACE ||
		(!o.PasswordChangeAt.IsZero() && o.Kind != KindUser && o.Kind != KindInetOrgPerson) {
		return bad("password change state out of range or on a non-user")
	}
	if entra {
		if len(o.OnPremisesSecurityIdentifier) != 0 && (len(o.OnPremisesSecurityIdentifier) < 8 || len(o.OnPremisesSecurityIdentifier) > 68) {
			return bad("onPremisesSecurityIdentifier")
		}
		if len(o.OnPremisesImmutableID) > 64 || len(o.OnPremisesDomainName) > 255 || strings.ContainsRune(o.OnPremisesDomainName, 0) {
			return bad("onPremises anchor or domain")
		}
		if o.NC != "" || len(o.SID) > 0 || len(o.ConsistencyGUID) > 0 || !entraStates[o.State] {
			return bad("entra object with AD-only fields or state")
		}
	} else {
		if !validGUID(o.NC) || !adStates[o.State] || o.OnPremisesSyncEnabled != nil || o.CloudManaged ||
			len(o.OnPremisesSecurityIdentifier) > 0 || o.OnPremisesDomainName != "" || len(o.OnPremisesImmutableID) > 0 {
			return bad("AD object nc, state or cloud fields")
		}
		if len(o.ConsistencyGUID) != 0 {
			if _, err := guid.FromBytes(o.ConsistencyGUID); err != nil {
				return bad("ms-DS-ConsistencyGuid")
			}
		}
	}
	if len(o.SID) != 0 && (len(o.SID) < 8 || len(o.SID) > 68) {
		return bad("sid")
	}
	if o.Parent != "" && (!validGUID(o.Parent) || o.Parent == o.Object) {
		return bad("parent")
	}
	if len(o.Ancestry) > maxAncestryHops {
		return bad("ancestry")
	}
	seen := make(map[GUID]bool, len(o.Ancestry))
	for _, a := range o.Ancestry {
		// A chain that holds the object itself or repeats an ancestor is a cycle, not a chain.
		if !validGUID(a) || a == o.Object || seen[a] {
			return bad("ancestry")
		}
		seen[a] = true
	}
	if o.PrimaryGroup != "" && (!validGUID(o.PrimaryGroup) || o.PrimaryGroup == o.Object || o.Kind == KindGroup) {
		return bad("primary group")
	}
	if len(o.Members) > maxMembersEach || len(o.RemovedMembers) > maxMembersEach {
		return bad("members")
	}
	if len(o.Members) > 0 || len(o.RemovedMembers) > 0 || o.MembersComplete {
		if o.Kind != KindGroup {
			return bad("members on a non-group")
		}
		for _, m := range append(append([]GUID{}, o.Members...), o.RemovedMembers...) {
			if !validGUID(m) {
				return bad("member guid")
			}
		}
	}
	b := []byte("{}")
	attrs, err := o.merged(entra)
	if err != nil {
		return bad(err.Error())
	}
	if len(attrs) > 0 {
		if b, err = json.Marshal(attrs); err != nil || len(b) > maxAttributesSz {
			return bad("attributes")
		}
		var generic any
		if err := json.Unmarshal(b, &generic); err != nil || hasSecret(generic) {
			return bad("a secret attribute is never stored")
		}
	}
	if len(o.DN) > 4096 || utf8.RuneCountInString(o.RDN) > 1024 || utf8.RuneCountInString(o.SAMAccountName) > 256 || utf8.RuneCountInString(o.UPN) > 1024 || utf8.RuneCountInString(o.DisplayName) > 1024 || len(o.ObservedDSA) > 256 {
		return bad("value too long")
	}
	// PostgreSQL text cannot hold NUL; refuse rather than let the database error carry the value.
	for _, s := range []string{o.DN, o.RDN, o.SAMAccountName, o.UPN, o.DisplayName, o.ObservedDSA, o.Class} {
		if strings.ContainsRune(s, 0) {
			return bad("NUL in text")
		}
	}
	if strings.Contains(string(b), `\u0000`) {
		return bad("NUL in attributes")
	}
	return b, nil
}

// removeUnseen marks the active attr edges of group that this cycle did not refresh (observed_at older
// than the cycle) removed: the cycle read the whole membership.
func (w Writer) removeUnseen(ctx context.Context, tx store.Tx, attr string, connection ConnectionID, group GUID, observed time.Time) error {
	return w.endActiveEdges(ctx, tx, attr, connection, group, observed, false)
}

// endActiveEdges marks the active attr edges of group removed: those this cycle did not refresh (all false), or
// every one of them (all true: a patch could not say which members the group has, so none is trusted until a
// full read names them again; setEdge makes an edge active again).
func (Writer) endActiveEdges(ctx context.Context, tx store.Tx, attr string, connection ConnectionID, group GUID, observed time.Time, all bool) error {
	_, err := tx.Exec(ctx, `WITH edge AS (
			UPDATE public.links SET state = 'removed', observed_at = $3
			WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid
			AND source_guid = $2::uuid AND link_attr = $4 AND state = 'active' AND ($5::boolean OR observed_at < $3)
			RETURNING tenant_id, connection_id, source_guid, target_guid),
		dirty AS (
			INSERT INTO public.inventory_group_closure_dirty (tenant_id, connection_id, group_guid)
			SELECT DISTINCT tenant_id, connection_id, source_guid FROM edge ON CONFLICT DO NOTHING),
		tr AS (SELECT target_guid AS member_guid, 'remove'::text AS action FROM edge WHERE $4 = 'member')`+memberChangeTailHere,
		string(connection), string(group), observed.UTC(), attr, all)
	if err != nil {
		return writeErr("remove unseen "+attr, err)
	}
	return nil
}

// removeOtherPrimaryGroups: a user has one primary group, so any other active primary_group edge to the
// user is stale once the new one is observed.
func (Writer) removeOtherPrimaryGroups(ctx context.Context, tx store.Tx, connection ConnectionID, group, user GUID, observed time.Time) error {
	_, err := tx.Exec(ctx, `WITH edge AS (
			UPDATE public.links SET state = 'removed', observed_at = $4
			WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid
			AND link_attr = 'primary_group' AND target_guid = $3::uuid AND source_guid <> $2::uuid AND state = 'active' AND observed_at <= $4
			RETURNING tenant_id, connection_id, source_guid)
		INSERT INTO public.inventory_group_closure_dirty (tenant_id, connection_id, group_guid)
		SELECT DISTINCT tenant_id, connection_id, source_guid FROM edge ON CONFLICT DO NOTHING`,
		string(connection), string(group), string(user), observed.UTC())
	if err != nil {
		return writeErr("remove stale primary group", err)
	}
	return nil
}

// AnchorMatches resolves an anchor value across the given AD connections (DM-20.I1a): the number of AD
// objects whose ms-DS-ConsistencyGuid or objectGUID equals the 16-byte value (LDAP wire order, the
// decoded onPremisesImmutableId). Objects purged from the directory are not counted. The caller
// supplies the AD connections that have a HybridLink to the Entra tenant (the connection module's
// port, ADR-0003 F1); a connection that is not one of the tenant's AD forests is ErrUnknownConnection,
// so a wrong list is an error, never a silent undercount. A value that is not 16 bytes cannot be a
// GUID anchor and matches nothing here (string anchors are a separate lookup).
//
// Only user and inetOrgPerson rows count (DM-20.I1a is user-to-user); computers, gMSAs, groups and
// contacts sharing the GUID are not matches.
//
// The count, not a bool: more than one is DM-20 `ambiguous_anchor`.
func (Writer) AnchorMatches(ctx context.Context, tx store.Tx, adConnections []ConnectionID, anchor []byte) (int, error) {
	if len(adConnections) == 0 || len(adConnections) > 1000 {
		return 0, ErrInvalid
	}
	ids := make([]string, len(adConnections))
	for i, c := range adConnections {
		if !(Ref{c, "aaaaaaaa-0000-4000-8000-000000000000"}).Valid() {
			return 0, ErrInvalid
		}
		ids[i] = string(c)
	}
	if err := requireTenant(ctx, tx); err != nil {
		return 0, err
	}
	var ok int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.connections
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND kind = 'ad_forest' AND id = ANY($1::uuid[])`, ids).Scan(&ok); err != nil {
		return 0, fmt.Errorf("inventory: anchor connections: %w", err)
	}
	if ok != len(uniq(ids)) {
		return 0, ErrUnknownConnection
	}
	g, err := guid.FromBytes(anchor)
	if err != nil {
		return 0, nil
	}
	var n int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM public.directory_objects
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = ANY($1::uuid[])
		AND nc_guid IS NOT NULL AND state <> 'purged' AND kind IN ('user','inetorgperson') AND (consistency_guid = $2 OR object_guid = $3::uuid)`,
		ids, g.Bytes(), g.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("inventory: anchor matches: %w", err)
	}
	return n, nil
}

func uniq(s []string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, x := range s {
		m[x] = true
	}
	return m
}

// IsClusterSPN reports whether any servicePrincipalName value is of a failover-cluster class: the text
// before the first '/' equals MSClusterVirtualServer or MSServerCluster, case-insensitively (ad-expert,
// T-1477). Equality on the class, never a substring: MSServerClusterMgmtAPI is on cluster nodes, which are
// ordinary servers, and a host name that contains "cluster" proves nothing.
func IsClusterSPN(spns []string) bool {
	for _, v := range spns {
		class, _, ok := strings.Cut(v, "/")
		if ok && (strings.EqualFold(class, "MSClusterVirtualServer") || strings.EqualFold(class, "MSServerCluster")) {
			return true
		}
	}
	return false
}

// memberChangeTailHere is writer.go's constant tail under a name this file declares: the safe-primitives
// scan folds constants per file, and the tail holds only fixed placeholders, never data.
const memberChangeTailHere = memberChangeTail
