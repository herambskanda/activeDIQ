package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// platformRec marks a record the fake platform sink appended to a transaction.
type platformRec struct{ audit.Event }

type platformSink struct{ fail bool }

func (p platformSink) AppendPlatform(_ context.Context, tx store.Tx, ev audit.Event) error {
	if p.fail {
		return errors.New("platform chain unavailable")
	}
	if err := ev.Validate(); err != nil {
		return err
	}
	ft := tx.(*storetest.FakeTx)
	ft.Records = append(ft.Records, platformRec{ev})
	return nil
}

// fakeConsentPolicy is a fake consent policy's consent policy: it accepts one owner's co-signature.
type fakeConsentPolicy struct{ owner authority.PrincipalID }

func (f fakeConsentPolicy) VerifyConsent(_ context.Context, _ store.Tx, _ tenant.ID, _ string, c TenantConsent) error {
	if c.Owner != f.owner {
		return errors.New("not an owner of the tenant")
	}
	return nil
}

func platformDesc(consent bool) func(*Descriptor) {
	return func(d *Descriptor) {
		d.StepUp, d.PlatformAudit, d.RequiresTenantConsent = true, true, consent
	}
}

func platformReq() Request {
	r := req()
	r.FreshStepUp = true
	return r
}

func hasDetail(ds []audit.Detail, k string) (string, bool) {
	for _, d := range ds {
		if d.Key == k {
			return d.Value, true
		}
	}
	return "", false
}

// Fitness item 8: the override writes both records or fails.
func TestPlatformActionWritesBothRecords(t *testing.T) {
	var alerts []Alert
	var told tenant.ID
	r, db := newRunnerCfg(t, behaviour{verifyOK: true, desc: platformDesc(false)}, nil, factsFake{}, sink{}, func(c *Config) {
		c.PlatformAudit = platformSink{}
		c.Alerts = alertFn(func(t tenant.ID, a Alert) { alerts, told = append(alerts, a), t })
	})
	rq := platformReq()
	if _, err := r.RunStore(context.Background(), rq); err != nil {
		t.Fatal(err)
	}
	if len(db.committed) != 1 || len(db.platform) != 1 || len(db.writes) != 1 {
		t.Fatalf("tenant=%d platform=%d writes=%d", len(db.committed), len(db.platform), len(db.writes))
	}
	pe := db.platform[0]
	if pe.ID != "platform:"+db.committed[0].ID || pe.Kind != "settings.thing.changed" || pe.PlanHash != db.committed[0].PlanHash {
		t.Fatalf("platform event = %+v", pe)
	}
	if len(pe.Changes) != 0 || len(pe.Snapshots) != 0 {
		t.Fatal("the platform chain carries attribute values")
	}
	if v, ok := hasDetail(pe.Details, "tenant"); !ok || v != rq.Tenant.String() {
		t.Fatalf("no tenant binding in %+v", pe.Details)
	}
	if v, ok := hasDetail(pe.Details, "input_digest"); !ok || len(v) != 64 {
		t.Fatalf("no input digest in %+v", pe.Details)
	}
	if len(alerts) != 1 || alerts[0].Reason != "platform_action" || told != rq.Tenant {
		t.Fatalf("alerts = %+v", alerts)
	}
}

type alertFn func(tenant.ID, Alert)

func (f alertFn) Alert(_ context.Context, _ store.Tx, t tenant.ID, a Alert) error {
	f(t, a)
	return nil
}

func TestPlatformAuditFailureLeavesNeitherRecordNorWrite(t *testing.T) {
	r, db := newRunnerCfg(t, behaviour{verifyOK: true, desc: platformDesc(false)}, nil, factsFake{}, sink{}, func(c *Config) {
		c.PlatformAudit = platformSink{fail: true}
	})
	_, err := r.RunStore(context.Background(), platformReq())
	if err == nil || len(db.writes) != 0 || len(db.committed) != 0 || len(db.platform) != 0 {
		t.Fatalf("err=%v writes=%v tenant=%d platform=%d", err, db.writes, len(db.committed), len(db.platform))
	}
}

func TestTenantAuditFailureLeavesNoPlatformRecord(t *testing.T) {
	r, db := newRunnerCfg(t, behaviour{verifyOK: true, desc: platformDesc(false)}, nil, factsFake{}, sink{fail: true}, func(c *Config) {
		c.PlatformAudit = platformSink{}
	})
	if _, err := r.RunStore(context.Background(), platformReq()); err == nil || len(db.writes) != 0 || len(db.platform) != 0 {
		t.Fatalf("err=%v writes=%v platform=%d", err, db.writes, len(db.platform))
	}
}

func TestPlatformActionWithoutSinkFailsClosed(t *testing.T) {
	r, db := newRunner(t, behaviour{verifyOK: true, desc: platformDesc(false)}, nil, factsFake{}, sink{})
	if _, err := r.RunStore(context.Background(), platformReq()); err == nil || len(db.writes) != 0 {
		t.Fatalf("err=%v writes=%v", err, db.writes)
	}
}

func TestDeniedPlatformActionIsOnBothChains(t *testing.T) {
	az := &authzFake{deny: map[authority.PrincipalID]bool{"alice": true}}
	r, db := newRunnerCfg(t, behaviour{verifyOK: true, desc: platformDesc(false)}, az, factsFake{}, sink{}, func(c *Config) {
		c.PlatformAudit = platformSink{}
	})
	if _, err := r.RunStore(context.Background(), platformReq()); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if len(db.committed) != 1 || len(db.platform) != 1 || db.platform[0].Outcome != audit.Denied {
		t.Fatalf("tenant=%d platform=%+v", len(db.committed), db.platform)
	}
}

// Fitness item 9: RequiresTenantConsent is enforced under a fake consent policy.
func TestRequiresTenantConsentUnderFakeConsentPolicy(t *testing.T) {
	withConsent := func(c *Config) { c.PlatformAudit = platformSink{}; c.Consent = fakeConsentPolicy{owner: "owner-1"} }
	run := func(t *testing.T, mutate func(*Request, string)) (error, *fakeDB) {
		r, db := newRunnerCfg(t, behaviour{verifyOK: true, desc: platformDesc(true)}, nil, factsFake{}, sink{}, withConsent)
		rq := platformReq()
		// Learn the plan hash the way an owner's console would: a dry run of the same input.
		prev, err := r.PreviewStore(context.Background(), rq)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&rq, prev.PlanHash)
		_, err = r.RunStore(context.Background(), rq)
		return err, db
	}
	for name, tc := range map[string]struct {
		mutate func(*Request, string)
		reason string
	}{
		"no co-signature": {func(*Request, string) {}, ReasonConsentRequired},
		"other plan":      {func(r *Request, _ string) { r.Consent = &TenantConsent{Owner: "owner-1", PlanHash: "x", StepUp: true} }, ReasonConsentInvalid},
		"no step-up":      {func(r *Request, h string) { r.Consent = &TenantConsent{Owner: "owner-1", PlanHash: h} }, ReasonConsentInvalid},
		"operator itself": {func(r *Request, h string) { r.Consent = &TenantConsent{Owner: "alice", PlanHash: h, StepUp: true} }, ReasonConsentInvalid},
		"not an owner":    {func(r *Request, h string) { r.Consent = &TenantConsent{Owner: "mallory", PlanHash: h, StepUp: true} }, ReasonConsentInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			err, db := run(t, tc.mutate)
			if !errors.Is(err, ErrDenied) || !errors.Is(err, ErrConsentRequired) && tc.reason == ReasonConsentRequired {
				t.Fatalf("err = %v", err)
			}
			if len(db.writes) != 0 {
				t.Fatal("the Action ran without a valid co-signature")
			}
			if len(db.committed) != 1 || db.committed[0].Reason != tc.reason || len(db.platform) != 1 {
				t.Fatalf("tenant=%+v platform=%d", db.committed, len(db.platform))
			}
		})
	}
	t.Run("valid co-signature", func(t *testing.T) {
		err, db := run(t, func(r *Request, h string) { r.Consent = &TenantConsent{Owner: "owner-1", PlanHash: h, StepUp: true} })
		if err != nil || len(db.writes) != 1 {
			t.Fatalf("err=%v writes=%v", err, db.writes)
		}
		for _, evs := range [][]audit.Event{db.committed, db.platform} {
			if v, ok := hasDetail(evs[0].Details, "consent_by"); !ok || v != "owner-1" {
				t.Fatalf("co-signer not recorded: %+v", evs[0].Details)
			}
		}
	})
}

// Self-hosted composition leaves Config.Consent nil: the attribute is inert.
func TestRequiresTenantConsentIsInertWithoutConsentPolicy(t *testing.T) {
	r, db := newRunnerCfg(t, behaviour{verifyOK: true, desc: platformDesc(true)}, nil, factsFake{}, sink{}, func(c *Config) {
		c.PlatformAudit = platformSink{}
	})
	if _, err := r.RunStore(context.Background(), platformReq()); err != nil || len(db.writes) != 1 {
		t.Fatalf("err=%v writes=%v", err, db.writes)
	}
}

func TestDescriptorPlatformRules(t *testing.T) {
	for name, d := range map[string]Descriptor{
		"platform without step-up":   {PlatformAudit: true},
		"consent without platform":   {StepUp: true, RequiresTenantConsent: true},
		"consent platform no stepup": {PlatformAudit: true, RequiresTenantConsent: true},
	} {
		d.ID, d.Version, d.Permission, d.Input, d.AuditKind, d.Target, d.Reversibility = "a.b.c", 1, "a.b.c", "#/x", "a.b", TargetStore, Reversible
		if err := d.validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
