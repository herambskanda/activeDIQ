package operation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ConsentPolicy is the SaaS profile's tenant-consent check (ADR-0009 §7.3). The composition root sets
// Config.Consent for a profile that asks for consent and leaves it nil for self-hosted, where operator
// and owner are the same customer: the choice is made at composition, not by a runtime conditional in
// domain code (ADR-0002 rule 1).
type ConsentPolicy interface {
	// VerifyConsent returns nil only when c is a valid co-signature of planHash by an enabled
	// tenant-owner of t, with a fresh step-up on t. It reads tx, which the runner opens read only.
	VerifyConsent(ctx context.Context, tx store.Tx, t tenant.ID, planHash string, c TenantConsent) error
}

// Reasons recorded when platform rules refuse a run.
const (
	ReasonConsentRequired = "tenant_consent_required"
	ReasonConsentInvalid  = "tenant_consent_invalid"
	ReasonPlatformAudit   = "platform_audit_unavailable"
)

// ErrConsentRequired is wrapped by the refusal of a RequiresTenantConsent Action run without a valid
// tenant-owner co-signature under a profile that requires one.
var ErrConsentRequired = errors.New("operation: this Action needs a tenant-owner co-signature")

// checkConsent enforces RequiresTenantConsent. It runs after Plan, because the co-signature binds the
// plan hash, and before anything is authorised or applied.
func (u *run) checkConsent(ctx context.Context) error {
	if !u.d.RequiresTenantConsent || u.r.cfg.Consent == nil {
		return nil
	}
	c := u.req.Consent
	if c == nil {
		return u.denied(ReasonConsentRequired, ErrConsentRequired)
	}
	// The operator cannot co-sign for itself, and the owner must have confirmed this very plan.
	if c.Owner == "" || c.Owner == u.req.Actor.Requester.ID || c.PlanHash != u.planHash || !c.StepUp {
		return u.denied(ReasonConsentInvalid, ErrConsentRequired)
	}
	err := u.r.cfg.DB.WithTenant(ctx, u.req.Tenant, func(ctx context.Context, tx store.Tx) error {
		return u.r.cfg.Consent.VerifyConsent(ctx, tx, u.req.Tenant, u.planHash, *c)
	})
	if err != nil {
		return u.denied(ReasonConsentInvalid, errors.Join(ErrConsentRequired, err))
	}
	return nil
}

// platformReady fails closed when a platform Action runs on a runner with nowhere to record it.
func (u *run) platformReady() error {
	if u.d.PlatformAudit && u.r.cfg.PlatformAudit == nil {
		return u.failed(ReasonPlatformAudit, errors.New("operation: no platform audit sink configured"))
	}
	return nil
}

// platformDetails returns the event's public details in key order: the co-signer, the input digest and the
// tenant binding (ADR-0009 §6). A digest and IDs only: the platform chain never holds input values.
func (u *run) platformDetails(extra []audit.Detail) []audit.Detail {
	sum := sha256.Sum256(u.req.Input)
	var out []audit.Detail
	if u.req.Consent != nil && u.d.RequiresTenantConsent && u.r.cfg.Consent != nil {
		out = append(out, audit.Detail{Key: "consent_by", Value: string(u.req.Consent.Owner)})
	}
	out = append(out, audit.Detail{Key: "input_digest", Value: hex.EncodeToString(sum[:])},
		audit.Detail{Key: "tenant", Value: u.req.Tenant.String()})
	out = append(extra, out...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// appendBoth records ev on the tenant chain and, for a PlatformAudit Action, on the platform chain, in
// tx. Both are buffered in one transaction and chained by the same commit hook, so a commit has both
// or neither (ADR-0009 §6; fitness item 8).
func (u *run) appendBoth(ctx context.Context, tx store.Tx, ev audit.Event) error {
	if u.d.PlatformAudit {
		ev.Details = u.platformDetails(ev.Details)
	}
	if err := u.r.cfg.Audit.Append(ctx, tx, ev); err != nil {
		return err
	}
	if !u.d.PlatformAudit {
		return nil
	}
	if u.r.cfg.PlatformAudit == nil {
		return errors.New("operation: no platform audit sink configured")
	}
	pe := ev
	pe.ID = "platform:" + ev.ID
	pe.Changes, pe.Snapshots = nil, nil // digests and IDs only (PS-11); the values are on the tenant chain
	if err := u.r.cfg.PlatformAudit.AppendPlatform(ctx, tx, pe); err != nil {
		return fmt.Errorf("platform audit: %w", err)
	}
	return nil
}

// alertOwners tells the tenant-owners of the bound tenant that a platform Action ran (ADR-0009 §6).
func (u *run) alertOwners(ctx context.Context) {
	if !u.d.PlatformAudit || u.r.cfg.Alerts == nil {
		return
	}
	u.r.cfg.Alerts.Alert(ctx, Alert{Severity: "high", Reason: "platform_action", Operation: string(u.req.Operation),
		Principal: u.req.Actor.Requester.ID, Tenant: u.req.Tenant, Initiator: u.req.Actor})
}
