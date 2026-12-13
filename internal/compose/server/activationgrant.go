package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// kindActivationGrant is the event of one role granted to the person who activated a connection.
const kindActivationGrant audit.Kind = "connection.access.granted"

// activationGrant is the activation hook that gives the activator, and nobody else, the console roles
// (consoleRoles) on the new connection's naming context, in the activation's transaction. It grants under
// the activator's own authority through rbac.Grants.Grant: someone who does not already hold those
// permissions there, and is not a personal tenant-owner, cannot activate (DM-36.I1).
type activationGrant struct {
	grants *rbac.Grants
	sink   audit.Sink
	log    *slog.Logger
}

func newActivationGrant(az *rbac.Authorizer, sink audit.Sink, log *slog.Logger) (*activationGrant, error) {
	if err := registerConsoleRoleScopes(); err != nil {
		return nil, err
	}
	g, err := rbac.NewGrants(az)
	if err != nil {
		return nil, fmt.Errorf("server: activation grant: %w", err)
	}
	if sink == nil || log == nil {
		return nil, errors.New("server: activation grant needs an audit sink and a logger")
	}
	return &activationGrant{grants: g, sink: sink, log: log}, nil
}

// ConnectionActivated implements connection.ActivationHook.
func (h *activationGrant) ConnectionActivated(ctx context.Context, tx store.Tx, tid tenant.ID, c connection.Connection, by authority.Chain) error {
	if c.Kind != connection.KindADForest {
		return nil // only an AD forest has a naming context to grant on
	}
	// Access is administered by a person acting directly (rbac.ErrActorNotDirect). A system or
	// delegated activation (the lab bootstrap) succeeds and grants nothing.
	if by.Validate() != nil || by.Requester.Kind != authority.Human || len(by.Via) > 0 {
		h.log.InfoContext(ctx, "activation grant skipped: the activator is not a person acting directly",
			"tenant_id", tid.String(), "connectionId", string(c.ID), "actorKind", fmt.Sprint(by.Requester.Kind))
		return nil
	}
	if c.DirectoryIdentity == "" {
		return errors.New("server: activation grant: the connection has no directory identity")
	}
	for _, r := range consoleRoles {
		if err := h.grant(ctx, tx, tid, c, by, r); err != nil {
			return err
		}
	}
	return nil
}

func (h *activationGrant) grant(ctx context.Context, tx store.Tx, tid tenant.ID, c connection.Connection, by authority.Chain, r consoleRole) error {
	rid := roleID(r.Name, tid)
	_, err := h.grants.Role(ctx, tx, rid)
	switch {
	case errors.Is(err, rbac.ErrNotFound):
		// Creating a role authorises nothing; the Grant below is what is checked.
		err = h.grants.CreateRole(ctx, tx, by, rid, r.Name, rbac.Tier2, r.Perms)
		if errors.Is(err, rbac.ErrExists) { // another role holds the name
			return &connection.ActivationRoleError{Role: r.Name}
		}
		if err != nil {
			return fmt.Errorf("server: activation grant: new role %q: %w", r.Name, err)
		}
	case err != nil:
		return fmt.Errorf("server: activation grant: read role %q: %w", r.Name, err)
	}
	if err := h.onlyIntended(ctx, tx, rid, r); err != nil {
		return err
	}
	var aid string
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&aid); err != nil {
		return err
	}
	root := namingContextRoot(c)
	err = h.grants.Grant(ctx, tx, by, rbac.GrantInput{
		ID: aid, RoleID: rid, Subject: rbac.SubjectRef{Kind: rbac.SubjectAccount, Account: string(by.Requester.ID)},
		Roots: []rbac.Root{root},
	})
	perms := permissionNames(r.Perms)
	if errors.Is(err, rbac.ErrEscalation) {
		return &connection.ActivationDeniedError{Privilege: strings.Join(perms, ", ")}
	}
	if err != nil {
		return fmt.Errorf("server: activation grant: grant role %q: %w", r.Name, err)
	}
	// Grant holds a share lock on the role until commit, so this second read cannot be overtaken by an
	// edit that landed between the first read and the grant.
	if err := h.onlyIntended(ctx, tx, rid, r); err != nil {
		return err
	}
	return h.sink.Append(ctx, tx, audit.Event{
		ID: aid + ".granted", Kind: kindActivationGrant, At: time.Now().UTC(), Actor: by,
		Target:    authority.TargetRef{Connection: string(c.ID), GUID: string(c.ID), Class: "connection"},
		Component: "connection", Outcome: audit.Success, Reason: "connection_activation",
		Changes: []audit.Change{
			{Attribute: "assignment_id", After: []string{aid}},
			{Attribute: "role", After: []string{r.Name}},
			{Attribute: "permissions", After: perms},
			{Attribute: "scope", After: []string{string(root.Kind) + ":" + root.Connection + "/" + root.GUID}},
		},
	})
}

// onlyIntended refuses a role that carries anything beyond the intended permissions: an edited console
// role must never widen what activation hands out.
func (h *activationGrant) onlyIntended(ctx context.Context, tx store.Tx, rid string, r consoleRole) error {
	v, err := h.grants.Role(ctx, tx, rid)
	if err != nil {
		return fmt.Errorf("server: activation grant: read role %q: %w", r.Name, err)
	}
	if v.BuiltIn || slices.ContainsFunc(v.Permissions, func(p authz.Permission) bool { return !slices.Contains(r.Perms, p) }) {
		return &connection.ActivationRoleError{Role: r.Name}
	}
	return nil
}

func permissionNames(ps []authz.Permission) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = string(p)
	}
	return out
}
