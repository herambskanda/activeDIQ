package connections

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"encoding/json/jsontext"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/connections/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// SessionStepUp reports whether the console session passed MFA inside the step-up window.
type SessionStepUp interface {
	Fresh(ctx context.Context, tid tenant.ID, sessionID string) (bool, error)
}

// deriveID turns a request key into a stable UUID, scoped to the operation, tenant and requester, so a
// retry lands on the same row and another caller's key can never name it.
func deriveID(op string, tid tenant.ID, requester authority.PrincipalID, parts ...string) string {
	h := sha256.New()
	for _, p := range append([]string{"activediq/connections/v1", op, tid.String(), string(requester)}, parts...) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (h *AttestHandlers) fail(what string, err error) error {
	h.log().Error("connections: "+what+" failed", "err", err)
	return apitypes.Internal("")
}

// connectionOf reads a connection of the caller's tenant. A missing one, another tenant's and a
// discarded one are the same 404. The routes' connections.* permissions are held tenant-wide (the
// host asks them at the tenant store root), so the grant covers every connection of the tenant.
func (h *AttestHandlers) connectionOf(ctx context.Context, tid tenant.ID, id apitypes.UUID) (connection.Connection, error) {
	if h.Registry == nil {
		return connection.Connection{}, h.fail("read", errors.New("no registry wired"))
	}
	cid, err := connection.ParseID(id.String())
	if err != nil {
		return connection.Connection{}, apitypes.NotFound("")
	}
	c, err := h.Registry.Get(ctx, tid, cid)
	if errors.Is(err, connection.ErrNotFound) || (err == nil && c.State == connection.StateDiscarded) {
		return connection.Connection{}, apitypes.NotFound("")
	}
	if err != nil {
		return connection.Connection{}, h.fail("read", err)
	}
	return c, nil
}

func viewConnection(c connection.Connection) (api.Connection, error) {
	var bad error
	uid := func(s string) apitypes.UUID {
		u, err := apitypes.ParseUUID(s)
		if err != nil {
			bad = err
		}
		return u
	}
	opt := func(s string) *apitypes.UUID {
		if s == "" {
			return nil
		}
		u := uid(s)
		return &u
	}
	out := api.Connection{ID: uid(string(c.ID)), Kind: api.ConnectionKind(c.Kind), DisplayName: c.DisplayName,
		State: api.ConnectionLifecycleState(c.State), CredentialID: uid(string(c.CredentialID)),
		DirectoryIdentity: opt(string(c.DirectoryIdentity)), LastVerificationID: opt(c.LastVerificationID),
		CreatedAt: apitypes.NewTimestamp(c.CreatedAt), UpdatedAt: apitypes.NewTimestamp(c.UpdatedAt)}
	if c.Transport != "" {
		t := api.ConnectionTransport(c.Transport)
		out.Transport = &t
	}
	if c.VerifiedAt != nil {
		t := apitypes.NewTimestamp(*c.VerifiedAt)
		out.VerifiedAt = &t
	}
	return out, bad
}

func viewResult(c connection.Connection, v connection.Verification) (api.ConnectionVerificationResult, error) {
	cv, err := viewConnection(c)
	if err != nil {
		return api.ConnectionVerificationResult{}, err
	}
	vid, err := apitypes.ParseUUID(string(v.ID))
	if err != nil {
		return api.ConnectionVerificationResult{}, err
	}
	return api.ConnectionVerificationResult{Connection: cv, Verification: api.ConnectionVerification{ID: vid,
		Kind: api.VerificationKind(v.Kind), Verdict: api.VerificationVerdict(v.Verdict),
		StartedAt: apitypes.NewTimestamp(v.StartedAt), CompletedAt: apitypes.NewTimestamp(v.CompletedAt),
		CheckListVersion: int64(v.CheckListVersion), Checks: checkRows(v)}}, nil
}

// CreateConnection implements api.Handlers. The ids come from the Idempotency-Key, so a retry is
// answered from the row it made.
func (h *AttestHandlers) CreateConnection(ctx context.Context, in api.CreateConnectionInput) (api.CreateConnectionOutput, error) {
	tid, chain, sid, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	if h.Registry == nil || h.Runner == nil || h.StepUp == nil {
		return nil, h.fail("create", errors.New("registry, runner or step-up not wired"))
	}
	fresh, err := h.StepUp.Fresh(ctx, tid, sid)
	if err != nil {
		return nil, h.fail("step-up check", err)
	}
	if !fresh {
		return nil, apitypes.StepUpRequired("")
	}
	b := in.Body
	ci := CreateInput{Kind: string(b.Kind), DisplayName: b.DisplayName}
	if b.Transport != nil {
		ci.Transport = string(*b.Transport)
	}
	var bad apitypes.Errors
	switch connection.Kind(ci.Kind) {
	case connection.KindADForest:
		if ci.Transport == "" {
			bad.AddBody(jsontext.Pointer("/transport"), "required", "an AD forest needs ldaps or starttls")
		}
	case connection.KindEntraTenant:
		if ci.Transport != "" {
			bad.AddBody(jsontext.Pointer("/transport"), "not_allowed", "an Entra tenant has no LDAP transport")
		}
		if b.CredentialID == nil {
			bad.AddBody(jsontext.Pointer("/credentialId"), "required", "an Entra tenant needs a registered credential")
		}
	}
	if strings.ContainsRune(ci.DisplayName, 0) {
		bad.AddBody(jsontext.Pointer("/displayName"), "invalid", "the name holds a character that is not allowed")
	}
	if bad.Len() > 0 {
		return nil, apitypes.Validation("the connection was refused").WithErrors(&bad)
	}
	requester := chain.Requester.ID
	ci.ConnectionID = deriveID("create", tid, requester, in.IdempotencyKey)
	generated := deriveID("credential", tid, requester, in.IdempotencyKey)
	if b.CredentialID == nil {
		ci.CredentialID, ci.Generate = generated, true
	} else {
		ci.CredentialID = strings.ToLower(b.CredentialID.String())
	}
	// replay answers from the row an earlier request with this key made, if there is one.
	replay := func() (api.CreateConnectionOutput, bool, error) {
		c, err := h.Registry.Get(ctx, tid, connection.ID(ci.ConnectionID))
		if errors.Is(err, connection.ErrNotFound) {
			return nil, false, nil
		}
		if err != nil {
			return nil, true, h.fail("create", err)
		}
		if string(c.Kind) != ci.Kind || c.DisplayName != ci.DisplayName || string(c.Transport) != ci.Transport ||
			string(c.CredentialID) != ci.CredentialID || (!ci.Generate && ci.CredentialID == generated) {
			return nil, true, apitypes.IdempotencyKeyReuse("")
		}
		v, err := viewConnection(c)
		if err != nil {
			return nil, true, h.fail("create", err)
		}
		return api.CreateConnection201{Body: v}, true, nil
	}
	if out, done, err := replay(); done {
		return out, err
	}
	raw, err := jsonv2.Marshal(ci)
	if err != nil {
		return nil, h.fail("create", err)
	}
	_, err = h.Runner.RunStore(ctx, operation.Request{Tenant: tid, Actor: chain, Action: CreateActionID, Input: raw,
		Operation: step.OperationID(ci.ConnectionID), FreshStepUp: true})
	// Success, or a concurrent request with the same key won the insert: both are read from the row.
	if out, done, rerr := replay(); done {
		return out, rerr
	}
	switch {
	case errors.Is(err, connection.ErrCredentialUnusable):
		bad.AddBody(jsontext.Pointer("/credentialId"), "unusable", "no such credential, or another connection already binds it")
		return nil, apitypes.Validation("the connection was refused").WithErrors(&bad)
	case errors.Is(err, operation.ErrDenied):
		return nil, apitypes.Forbidden("")
	case errors.Is(err, connection.ErrInvalid), errors.Is(err, operation.ErrInvalid):
		return nil, apitypes.Validation("the connection was refused")
	case err == nil:
		err = errors.New("the created connection cannot be read")
	}
	return nil, h.fail("create", err)
}

// GetConnection implements api.Handlers.
func (h *AttestHandlers) GetConnection(ctx context.Context, in api.GetConnectionInput) (api.GetConnectionOutput, error) {
	tid, _, _, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	c, err := h.connectionOf(ctx, tid, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	v, err := viewConnection(c)
	if err != nil {
		return nil, h.fail("read", err)
	}
	return api.GetConnection200{Body: v}, nil
}

// replayRun reads the run an earlier request with the same key recorded.
func (h *AttestHandlers) replayRun(ctx context.Context, tid tenant.ID, id connection.ID, vid connection.VerificationID) (connection.Verification, bool, error) {
	v, err := h.Registry.Verification(ctx, tid, id, vid)
	if errors.Is(err, connection.ErrVerificationNotFound) {
		return v, false, nil
	}
	if err != nil {
		return v, false, h.fail("read the run", err)
	}
	return v, true, nil
}

// runProblem maps the errors a verification can end with.
func (h *AttestHandlers) runProblem(what string, err error) error {
	switch {
	case errors.Is(err, connection.ErrRunInterrupted):
		// The answer says nothing about why; the log names the class only, never the error text.
		h.log().Warn("connections: "+what+" did not complete", "cause", client.CauseLabel(err))
		return apitypes.DirectoryUnavailable("the verification did not complete; retry with a new Idempotency-Key")
	case errors.Is(err, connection.ErrIllegalTransition), errors.Is(err, connection.ErrStateConflict):
		return wrongState()
	case errors.Is(err, connection.ErrNotFound):
		return apitypes.NotFound("")
	}
	return h.fail(what, err)
}

func wrongState() *apitypes.Problem {
	p := apitypes.Conflict("the connection is not a draft")
	code := connection.ReasonWrongState
	p.Code = &code
	return p
}

// reasonRoleChanged is the code of an activation refused because the role it grants was edited.
const reasonRoleChanged = "activation_role_changed"

// refused is the 409 of a refused activation: the reason code and every check that did not pass.
func refused(reason string, v connection.Verification) *apitypes.Problem {
	var es apitypes.Errors
	for _, c := range checkRows(v) {
		if c.Reason != nil && c.Outcome != api.VerificationOutcome(connection.OutcomeWarn) {
			es.AddBody(jsontext.Pointer("/checks").AppendToken(c.Check), *c.Reason, c.Title)
		}
	}
	p := apitypes.Conflict("activation was refused; the connection stays a draft").WithErrors(&es)
	p.Code = &reason
	return p
}

// VerifyConnection implements api.Handlers: an onboarding run on a draft.
func (h *AttestHandlers) VerifyConnection(ctx context.Context, in api.VerifyConnectionInput) (api.VerifyConnectionOutput, error) {
	tid, chain, _, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	c, err := h.connectionOf(ctx, tid, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	vid := connection.VerificationID(deriveID("verify", tid, chain.Requester.ID, string(c.ID), in.IdempotencyKey))
	v, done, err := h.replayRun(ctx, tid, c.ID, vid)
	if err != nil {
		return nil, err
	}
	if !done {
		svc := h.Lifecycle.Get()
		if svc == nil {
			return nil, h.fail("verify", errors.New("no connection service bound"))
		}
		if c.State != connection.StateDraft {
			return nil, wrongState()
		}
		out, err := svc.VerifyAs(ctx, tid, c.ID, connection.KindOnboarding, chain, vid)
		if err != nil {
			return nil, h.runProblem("verify", err)
		}
		c, v = out.Connection, out.Verification
	}
	res, err := viewResult(c, v)
	if err != nil {
		return nil, h.fail("verify", err)
	}
	return api.VerifyConnection200{Body: res}, nil
}

// ActivateConnection implements api.Handlers. The service enforces FR-17 and the activation gate; the
// route holds connections.manage and the step-up.
func (h *AttestHandlers) ActivateConnection(ctx context.Context, in api.ActivateConnectionInput) (api.ActivateConnectionOutput, error) {
	tid, chain, sid, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	if h.StepUp == nil {
		return nil, h.fail("activate", errors.New("no step-up checker wired"))
	}
	fresh, err := h.StepUp.Fresh(ctx, tid, sid)
	if err != nil {
		return nil, h.fail("step-up check", err)
	}
	if !fresh {
		return nil, apitypes.StepUpRequired("")
	}
	c, err := h.connectionOf(ctx, tid, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	vid := connection.VerificationID(deriveID("activate", tid, chain.Requester.ID, string(c.ID), in.IdempotencyKey))
	v, done, err := h.replayRun(ctx, tid, c.ID, vid)
	if err != nil {
		return nil, err
	}
	switch {
	case done && c.State != connection.StateActive:
		return nil, refused("activation_refused", v)
	case !done && c.State == connection.StateActive:
		// A retry of an activation that qualified on a run already recorded, which records none of its own.
		return h.alreadyActive(ctx, tid, c)
	case !done:
		svc := h.Lifecycle.Get()
		if svc == nil {
			return nil, h.fail("activate", errors.New("no connection service bound"))
		}
		if c.State != connection.StateDraft {
			return nil, wrongState()
		}
		out, err := svc.ActivateAs(ctx, tid, c.ID, chain, vid)
		var denied *connection.ActivationDeniedError
		var ae *connection.ActivationError
		var role *connection.ActivationRoleError
		switch {
		case errors.As(err, &role):
			p := apitypes.Conflict("the role " + role.Role + " no longer carries only its intended permissions; restore or rename it, then activate")
			code := reasonRoleChanged
			p.Code = &code
			return nil, p
		case errors.As(err, &denied):
			return nil, apitypes.Forbidden("activation needs the permission " + denied.Privilege + " on this connection")
		case errors.As(err, &ae) && ae.Code == connection.ReasonWrongState:
			// A concurrent request activated it between the read and the write.
			if now, rerr := h.connectionOf(ctx, tid, in.ConnectionID); rerr == nil && now.State == connection.StateActive {
				return h.alreadyActive(ctx, tid, now)
			}
			return nil, wrongState()
		case errors.As(err, &ae):
			return nil, refused(ae.Code, out.Verification)
		case err != nil:
			return nil, h.runProblem("activate", err)
		}
		c, v = out.Connection, out.Verification
	}
	res, err := viewResult(c, v)
	if err != nil {
		return nil, h.fail("activate", err)
	}
	return api.ActivateConnection200{Body: res}, nil
}

// alreadyActive answers activate on an active connection with the connection and its newest run. It
// changes nothing, so a retried activation is safe.
func (h *AttestHandlers) alreadyActive(ctx context.Context, tid tenant.ID, c connection.Connection) (api.ActivateConnectionOutput, error) {
	if c.LastVerificationID == "" {
		return nil, wrongState()
	}
	v, ok, err := h.replayRun(ctx, tid, c.ID, connection.VerificationID(c.LastVerificationID))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, h.fail("activate", errors.New("the active connection's newest run cannot be read"))
	}
	res, err := viewResult(c, v)
	if err != nil {
		return nil, h.fail("activate", err)
	}
	return api.ActivateConnection200{Body: res}, nil
}

// maxHealthRows is the contract's bound.
const maxHealthRows = 256

// ListConnectionHealth implements api.Handlers: one row per active or suspended connection. A draft has
// no health, so it has no row; listConnections lists it.
func (h *AttestHandlers) ListConnectionHealth(ctx context.Context, _ api.ListConnectionHealthInput) (api.ListConnectionHealthOutput, error) {
	tid, _, _, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	if h.Registry == nil || h.Inventory == nil {
		return nil, h.fail("health", errors.New("registry or inventory not wired"))
	}
	cs, err := h.Registry.List(ctx, tid, false)
	if err != nil {
		return nil, h.fail("health", err)
	}
	slices.SortStableFunc(cs, func(a, b connection.Connection) int {
		if n := strings.Compare(a.DisplayName, b.DisplayName); n != 0 {
			return n
		}
		return strings.Compare(string(a.ID), string(b.ID))
	})
	items := []api.ConnectionHealth{}
	now := time.Now()
	for _, c := range cs {
		if (c.State != connection.StateActive && c.State != connection.StateSuspended) || len(items) == maxHealthRows {
			continue
		}
		row, err := h.health(ctx, tid, c, now)
		if err != nil {
			return nil, h.fail("health", err)
		}
		items = append(items, row)
	}
	return api.ListConnectionHealth200{Body: api.ConnectionHealthList{Items: items}}, nil
}

func (h *AttestHandlers) health(ctx context.Context, tid tenant.ID, c connection.Connection, now time.Time) (api.ConnectionHealth, error) {
	var row api.ConnectionHealth
	id, err := apitypes.ParseUUID(string(c.ID))
	if err != nil {
		return row, err
	}
	dcs, err := h.Registry.DomainControllers(ctx, tid, c.ID)
	if err != nil {
		return row, err
	}
	f, err := h.Inventory.Freshness(ctx, tid, inventory.FreshnessQuery{Connections: []inventory.ConnectionID{inventory.ConnectionID(c.ID)},
		Now: now, Threshold: c.SyncInterval})
	if err != nil {
		return row, err
	}
	row = api.ConnectionHealth{ID: id, DisplayName: c.DisplayName, DcTotal: int64(len(dcs))}
	for _, d := range dcs {
		if d.Reachable {
			row.DcReachable++
		}
	}
	if as := f.Label.AsOf; !as.IsZero() {
		t, lag := apitypes.NewTimestamp(as), max(int64(now.Sub(as)/time.Second), 0)
		row.LastSyncAt, row.LagSeconds = &t, &lag
	}
	state := "synced"
	switch {
	case c.State == connection.StateSuspended:
		state = "suspended"
	case row.DcTotal > 0 && row.DcReachable == 0:
		state = "dc_unreachable"
	case f.Label.State != report.FreshnessSynced || row.DcReachable < row.DcTotal:
		state = "lagging"
	}
	row.State = api.ConnectionHealthState(state)
	return row, nil
}
