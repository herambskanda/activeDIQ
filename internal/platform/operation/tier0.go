package operation

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// The two sources of a tier0_after_write finding (ADR-0005 rule 7), and the Action's own Verify.
const (
	Tier0SourceConnector = "connector_report"
	Tier0SourceServer    = "server_reread"
	Tier0SourceAction    = "action_verify"
)

// Toucher is implemented by an Action that names the objects, besides the target, that a step's typed
// change touches. The server's Tier-0 re-read covers each (ADR-0005 rule 7). Actions made by Define
// implement it.
type Toucher interface {
	Touched(p StepPlan) []authority.TargetRef
}

// AlsoAuthorizer is implemented by an Action whose step needs authority over objects besides its
// target (a move's destination parent). The runner authorises each one live at Plan and again
// immediately before Apply, with the step's own permission. Actions made by Define implement it.
type AlsoAuthorizer interface {
	AlsoAuthorize(p StepPlan) []authority.TargetRef
}

// tier0Report is one tier0_after_write finding: what, from which source, on which DC.
type tier0Report struct {
	findings []step.Tier0Finding
	source   string
	dc       string
	also     string // another Verify reason seen on the same step, recorded in the event's detail only
}

// unclassified is the audit/alert text of a finding with no basis.
const unclassified = "unclassified"

// render gives "guid:C2,C5" or "guid:unclassified" per finding, cleaned and capped.
func render(fs []step.Tier0Finding) []string {
	fs = CleanFindings(fs)
	out := make([]string, len(fs))
	for i, f := range fs {
		b := unclassified
		if len(f.Bases) > 0 {
			b = strings.Join(f.Bases, ",")
		}
		out[i] = f.Object + ":" + b
	}
	return out
}

// reportFor completes a finding: an Action that named nothing means the target, unclassified.
func (c *claimed) reportFor(rep *tier0Report) tier0Report {
	out := tier0Report{source: Tier0SourceAction, dc: c.op.Pins[c.plan.Target.NC]}
	if rep != nil {
		out = *rep
	}
	if len(out.findings) == 0 {
		out.findings = []step.Tier0Finding{{Object: c.plan.Target.GUID}}
	}
	return out
}

// details are the audit details of a finding. Details are sorted by key. An event may name a dc only
// beside the step's credential_id (requireCredentialDetail), so a step without one says finding_dc.
func (t *tier0Report) details(c *claimed) []audit.Detail {
	if t == nil {
		return nil
	}
	rep := c.reportFor(t)
	dc := BoundText(rep.dc, maxDCName)
	kv := []any{"finding_dc", dc}
	if c.credentialID != "" && !c.unresolved {
		kv = []any{"credential_id", c.credentialID, "dc", dc}
	}
	kv = append(kv, "objects", strings.Join(render(rep.findings), ";"))
	if n := len(rep.findings) - MaxFindings; n > 0 {
		kv = append(kv, "objects_omitted", n)
	}
	if rep.also != "" {
		kv = append(kv, "other_reason", rep.also)
	}
	kv = append(kv, "source", rep.source)
	return detail(kv...)
}

// otherReason is the Verify reason that tier0_after_write outranked, kept for the event's detail.
func otherReason(merr, verr error, v Verdict) string {
	switch {
	case merr != nil:
		return "mint_failed"
	case verr != nil && !errors.Is(verr, ErrDeferVerify):
		return "verify_error"
	case verr == nil && !v.OK && v.Reason != "" && v.Reason != ReasonTier0AfterWrite:
		return v.Reason
	}
	return ""
}

// rereadTier0 is the server's own guard (source 2): it reads, live, the Tier-0 fact of the target and
// every object the step touches, retrying on the pin and then trying one other DC of the naming
// context. A fact that is tier0 on any read, or still unknown after both, is a finding; a pin outage
// alone is not. It returns nil when nothing is tier0 (or no facts reader is wired).
func (r *Runner) rereadTier0(ctx context.Context, c *claimed) *tier0Report {
	if r.cfg.Facts == nil {
		return nil
	}
	targets := []authority.TargetRef{c.plan.Target}
	if tc, ok := c.act.(Toucher); ok {
		for _, x := range tc.Touched(c.plan) {
			if !slices.ContainsFunc(targets, func(y authority.TargetRef) bool { return y.GUID == x.GUID }) {
				targets = append(targets, x)
			}
		}
	}
	rep := &tier0Report{source: Tier0SourceServer, dc: c.op.Pins[c.plan.Target.NC]}
	for _, tg := range targets {
		hit, dc := r.readTier0(ctx, c, tg)
		if hit {
			rep.findings = append(rep.findings, step.Tier0Finding{Object: tg.GUID}) // the facts carry no basis
			rep.dc = dc
		}
	}
	if len(rep.findings) == 0 {
		return nil
	}
	return rep
}

// readTier0 reports whether tg counts as tier0 and the DC the deciding read was made on. The read goes
// through the operation's Pinned handle; the one other-DC fallback is Pinned.withOther.
func (r *Runner) readTier0(ctx context.Context, c *claimed, tg authority.TargetRef) (bool, string) {
	q := authority.FactsQuery{Target: tg, Tier0: true}
	pin := c.op.Pins[tg.NC]
	pinned := r.pinnedOf(Descriptor{Target: TargetAD}, c.op.Tenant, c.op.Pins, c.op.DSAs, c.op.PinExact)
	for try := 1; ; try++ {
		f, err := r.cfg.Facts.Facts(pinned.StepCtx(ctx), pinned.Pins(), q)
		if err == nil {
			return f.Tier0, pin
		}
		if try >= max(r.cfg.Attempts, 1) || ctx.Err() != nil {
			break
		}
		r.sleep(r.backoffFor(try))
	}
	// One other DC: chosen explicitly (never the pinned one), and read by its host and its DSA GUID.
	if fp, ok := r.cfg.Pinner.(FallbackPinner); ok {
		pctx := authority.WithTenant(ctx, c.op.Tenant.String())
		if p, err := fp.PinOther(pctx, tg.Connection, tg.NC, DCPin{Host: pin, DSAGUID: c.op.DSAs[tg.NC]}); err == nil &&
			p.Host != "" && validDSAGUID(p.DSAGUID) && !strings.EqualFold(p.Host, pin) && !strings.EqualFold(p.DSAGUID, c.op.DSAs[tg.NC]) {
			other := pinned.withOther(tg.NC, p)
			if f, err := r.cfg.Facts.Facts(other.StepCtx(ctx), other.Pins(), q); err == nil {
				return f.Tier0, p.Host
			}
		}
	}
	return true, pin // still unknown on every DC tried: counts as tier0
}
