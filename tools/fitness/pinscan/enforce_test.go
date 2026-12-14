package main

// O-F4K.pin on the repository itself and on planted violations.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var repo = sync.OnceValues(func() (*Result, error) {
	cfg := defaultConfig("../../..")
	cfg.CG = "cha"
	res, err := scan(cfg)
	if err != nil {
		return nil, err
	}
	return res, markCHAOnly(cfg, res)
})

func TestRepositoryReadsArePinnedOrAllowed(t *testing.T) {
	res, err := repo()
	if err != nil {
		t.Fatal(err)
	}
	bad, err := enforce(res, "../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range bad {
		t.Error(v)
	}
}

// notFromOperations fails when a site of the file is reached (type-flow graph) from an operation phase.
func notFromOperations(t *testing.T, file string) {
	t.Helper()
	res, err := repo()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range res.Sites {
		if !strings.HasPrefix(s.File, file) || s.Class == "pinned" {
			continue
		}
		n++
		for _, p := range s.VTAPhases {
			if operationPhase(p) {
				t.Errorf("%s:%d is reached from operation phase %q: %s", s.File, s.Pos.Line, p, s.Via)
			}
		}
	}
	if n == 0 {
		t.Fatalf("no unpinned read site in %s: the scan lost it", file)
	}
}

// noRule fails when the repository breaks an import rule. It is what holds a CHA-only "noise" site, which
// has no type-flow phases for notFromOperations to see.
func noRule(t *testing.T, rule string) {
	t.Helper()
	res, err := repo()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range res.RuleViolations {
		if strings.Contains(v, rule) {
			t.Error(v)
		}
	}
}

func TestPerDCNotReachableFromOperationRoots(t *testing.T) {
	noRule(t, "R-PERDC")
	notFromOperations(t, "internal/directory/client/perdc.go")
}

func TestVerifyConnectionNotReachableFromOperationRoots(t *testing.T) {
	notFromOperations(t, "internal/directory/client/verify.go")
}

func TestDisplayReadNotReachableFromOperationRoots(t *testing.T) {
	notFromOperations(t, "internal/modules/helpdesk/live.go")
}

func TestSyncReadsNotReachableFromOperationRoots(t *testing.T) {
	noRule(t, "R-SYNC")
	notFromOperations(t, "internal/directory/sync/")
}

// planted runs the scan over testdata/fixture with one violation written into it and wants every
// fragment among the violations.
func planted(t *testing.T, file, src string, want ...string) {
	t.Helper()
	files := map[string]string{}
	if file != "" {
		files[file] = src
	}
	plantedFiles(t, files, want...)
}

func plantedFiles(t *testing.T, files map[string]string, want ...string) {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("testdata/fixture")); err != nil {
		t.Fatal(err)
	}
	for file, src := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, file), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := defaultConfig(root)
	cfg.CG, cfg.Strict = "cha", false // the fixture holds only what each violation needs
	res, err := scan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := markCHAOnly(cfg, res); err != nil {
		t.Fatal(err)
	}
	bad, err := enforce(res, root)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(bad, "\n")
	if len(want) == 0 && len(bad) != 0 {
		t.Fatalf("the clean fixture has violations:\n%s", all)
	}
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("missing violation %q in:\n%s", w, all)
		}
	}
}

const (
	planFile = "internal/modules/m/planted.go"
	opFile   = "internal/platform/operation/planted.go"
)

func module(body string) string {
	return `package m

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

var (
	_ authority.Pins
	_ context.Context
)

` + body
}

func kernel(body string) string {
	return `package operation

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

var (
	_ authority.Pins
	_ context.Context
)

` + body
}

func TestOPinFixtureClean(t *testing.T) { planted(t, "", "") }

func TestOPinFixtureRawPinsInPlanFails(t *testing.T) {
	planted(t, planFile, module(`func Raw(ctx context.Context, pc operation.PlanContext, r authority.Reader) {
	_, _ = r.Facts(ctx, nil, authority.FactsQuery{})
}`), "UNPINNED read")
}

func TestOPinFixtureLiteralPinsInPlanFails(t *testing.T) {
	planted(t, planFile, module(`func Literal(ctx context.Context, pc operation.PlanContext, r authority.Reader) {
	_, _ = r.Facts(ctx, authority.Pins{"nc": "dc1"}, authority.FactsQuery{})
}`), "UNPROVEN read")
}

func TestOPinFixtureNilPinsInAuthorizerFails(t *testing.T) {
	planted(t, opFile, kernel(`type planted struct{ r authority.Reader }

func (p planted) Authorize(ctx context.Context) error {
	_, err := p.r.Facts(ctx, nil, authority.FactsQuery{})
	return err
}

func (r *Runner) Approve(ctx context.Context) {
	var a Authorizer = planted{}
	_ = a.Authorize(r.pin.StepCtx(ctx))
}`), "UNPINNED read")
}

func TestOPinFixtureRefresherNilPinsFails(t *testing.T) {
	planted(t, opFile, kernel(`type refresher struct{ r authority.Reader }

func (f refresher) Refresh(ctx context.Context) { _, _ = f.r.Facts(ctx, nil, authority.FactsQuery{}) }

func (r *Runner) Reconcile(ctx context.Context) { refresher{}.Refresh(ctx) }`), "UNPINNED read")
}

func TestOPinFixtureLiteralOutsidePinGoFails(t *testing.T) {
	planted(t, opFile, kernel(`func (r *Runner) Sweep() Pinned { return Pinned{pins: authority.Pins{}} }`), "pin.lit: a Pinned literal outside pin.go")
}

func TestOPinFixtureDescribeOnPlanCtxFails(t *testing.T) {
	planted(t, opFile, kernel(`type describer interface {
	Describe(context.Context, authority.FactsQuery) error
}

func (r *Runner) Replan(ctx context.Context, d describer) { _ = d.Describe(context.Background(), authority.FactsQuery{}) }`), "UNPINNED read")
}

func TestOPinFixtureNewSinkWithoutAllowRowFails(t *testing.T) {
	planted(t, opFile, kernel(`type forest interface {
	ReadForestSetting(context.Context, string) error
}

func (r *Runner) SubmitDirectory(ctx context.Context, f forest) { _ = f.ReadForestSetting(ctx, "recycle") }`), "no forestwide.json row")
}

func TestOPinFixtureNilPinsInsideWithTenantClosureFails(t *testing.T) {
	planted(t, opFile, kernel(`func (r *Runner) SubmitDirectory(ctx context.Context, rd authority.Reader) {
	_ = r.db.WithTenant(ctx, func(ctx context.Context) error {
		_, err := rd.Facts(ctx, nil, authority.FactsQuery{})
		return err
	})
}`), "UNPINNED read")
}

func TestOPinFixtureRecheckDropsPinsFromFails(t *testing.T) {
	planted(t, opFile, kernel(`func (r *Runner) recheck(ctx context.Context) error { return r.authz.Authorize(ctx) }

func (r *Runner) Approve(ctx context.Context) { _ = r.recheck(ctx) }`), "authorise: the ctx does not come from Pinned.StepCtx")
}

func TestOPinFixtureHandlerNilPinsReadFails(t *testing.T) {
	planted(t, "internal/modules/m/handler.go", `package m

import (
	"net/http"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

type H struct {
	r  *operation.Runner
	rd authority.Reader
}

func (h *H) Post(w http.ResponseWriter, q *http.Request) {
	_, _ = h.rd.Facts(q.Context(), nil, authority.FactsQuery{})
	h.r.Submit(q.Context())
}

var _ operation.Runner`, "UNPINNED read", "handler-submit")
}

// connReads is the fixture's ConnectorReads, planted beside the violation.
const connReadsFile = "internal/directory/client/reads.go"

const connReads = `package client

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

type ConnectorReads struct{}

func (ConnectorReads) Attributes(context.Context, string) error { return nil }

func (ConnectorReads) ChildCount(context.Context, authority.Pins, string) error { return nil }
`

func TestOPinFixtureAttributesInActionFails(t *testing.T) {
	plantedFiles(t, map[string]string{connReadsFile: connReads, planFile: module(`type reader interface {
	Attributes(context.Context, string) error
}

func Act(ctx context.Context, pc operation.PlanContext, r reader) { _ = r.Attributes(ctx, "guid") }`)},
		"reader.Attributes: UNPINNED read (no pins parameter: the connector picks the DC)")
}

func TestOPinFixtureAttributesOnStepCtxFails(t *testing.T) {
	plantedFiles(t, map[string]string{connReadsFile: connReads, "internal/modules/m/planted.go": `package m

import (
	"context"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

func Act(ctx context.Context, pc operation.PlanContext, p operation.Pinned, r client.ConnectorReads) {
	_ = r.Attributes(p.StepCtx(ctx), "guid")
}
`}, "ConnectorReads.Attributes: UNPINNED read (no pins parameter: the connector picks the DC)")
}

func TestOPinFixtureNilPinsChildCountFails(t *testing.T) {
	plantedFiles(t, map[string]string{connReadsFile: connReads, planFile: module(`type counter interface {
	ChildCount(context.Context, authority.Pins, string) error
}

func Act(ctx context.Context, pc operation.PlanContext, r counter) { _ = r.ChildCount(ctx, nil, "guid") }`)},
		"counter.ChildCount: UNPINNED read (pins nil)")
}

func TestOPinFixtureBoundMethodValueFails(t *testing.T) {
	planted(t, planFile, module(`func Act(ctx context.Context, pc operation.PlanContext, r authority.Reader) {
	f := r.Facts
	_, _ = f(ctx, nil, authority.FactsQuery{})
}`), "method-value: Reader.Facts")
}

func TestOPinFixtureMethodExpressionFails(t *testing.T) {
	planted(t, planFile, module(`func Act(ctx context.Context, pc operation.PlanContext, r authority.Reader) {
	f := authority.Reader.Facts
	_, _ = f(r, ctx, nil, authority.FactsQuery{})
}`), "method-value: Reader.Facts")
}

func TestOPinFixtureForgedPlanContextFails(t *testing.T) {
	planted(t, planFile, module(`func Act(ctx context.Context, r authority.Reader) {
	pc := operation.PlanContext{Pins: authority.Pins{"nc": "any"}}
	_, _ = r.Facts(ctx, pc.Pins, authority.FactsQuery{})
}`), "pin.plan: PlanContext.Pins is not filled from Pinned.Pins()")
}

func TestOPinFixturePlanContextPinsWrittenFails(t *testing.T) {
	planted(t, planFile, module(`func Act(ctx context.Context, pc operation.PlanContext, r authority.Reader) {
	pc.Pins["nc"] = "any"
	_, _ = r.Facts(ctx, pc.Pins, authority.FactsQuery{})
}`), "pin.plan: PlanContext.Pins is written to")
}

func TestOPinFixturePinnedFieldWriteFails(t *testing.T) {
	planted(t, opFile, kernel(`func (r *Runner) Sweep(raw authority.Pins) Pinned {
	var p Pinned
	p.pins = raw
	return p
}`), "pin.lit: a Pinned field is written or its address taken outside pin.go")
}

const syncFile = "internal/directory/sync/engine.go"

func TestOPinFixtureSyncEngineInModuleFails(t *testing.T) {
	plantedFiles(t, map[string]string{
		syncFile: `package sync

type Engine struct{}

func (Engine) FullCycle() {}
`,
		planFile: `package m

import "github.com/skenzeriq/activediq/internal/directory/sync"

func Act(e sync.Engine) { e.FullCycle() }
`}, "R-SYNC: the sync engine is used by an operation or Action package")
}

func TestOPinFixturePerDCInModuleFails(t *testing.T) {
	plantedFiles(t, map[string]string{
		"internal/directory/client/perdc.go": `package client

type ConnectorPerDC struct{}
`,
		planFile: `package m

import "github.com/skenzeriq/activediq/internal/directory/client"

var _ client.ConnectorPerDC
`}, "R-PERDC: the per-DC reader is used by an operation or Action package")
}

func TestOPinNoiseVerdictNeedsAnImportRule(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
		t.Fatal(err)
	}
	row := `[{"site":"internal/modules/m/m.go m.Act Reader.Read","verdict":"noise","why":"x"}]`
	if err := os.WriteFile(filepath.Join(root, dir, "cha-reviewed.json"), []byte(row), 0o600); err != nil {
		t.Fatal(err)
	}
	bad, err := enforce(&Result{Sites: []Site{{File: "internal/modules/m/m.go", Caller: "m.Act", Sink: "Reader.Read", CHAOnly: true}}}, root)
	if err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(bad, "\n"); !strings.Contains(all, "may not be noise") {
		t.Fatalf("a noise verdict outside the guarded files passed: %q", all)
	}
}

// An operation job body (RunChunk) is an operation phase, so an R-CONN or R-DISPLAY row does not cover it.
func TestOPinFixtureApplyJobIsAnOperationPhaseFails(t *testing.T) {
	plantedFiles(t, map[string]string{
		"internal/platform/jobs/jobs.go": `package jobs

import "context"

type Kind struct{ Run func(context.Context) }
`,
		opFile: `package operation

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
)

func (r *Runner) Jobs(rd authority.Reader) jobs.Kind {
	return jobs.Kind{Run: func(ctx context.Context) { r.RunChunk(ctx, rd) }}
}

func (r *Runner) RunChunk(ctx context.Context, rd authority.Reader) {
	_, _ = rd.Facts(ctx, nil, authority.FactsQuery{})
}
`,
		dir + "/forestwide.json": `[{"site":"internal/platform/operation/planted.go (*platform/operation.Runner).RunChunk Reader.Facts",
"rule":"R-CONN","carrier":"x","phases_allowed":[],"test":"TestPlanted","reviewer":"x"}]`,
		"internal/x_test.go": "package x\n\nfunc TestPlanted() {}\n",
	}, `does not allow operation phase "apply"`)
}

// A root or sink spec that matches nothing is a violation, not silence.
func TestOPinSpecMatchingNothingFails(t *testing.T) {
	cfg := defaultConfig("testdata/fixture")
	res, err := scan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(res.Unmatched, "\n")
	for _, w := range []string{"Runner ^expirePlan$ matches nothing", "sink interface internal/directory/client.Reads matches nothing",
		"sink type internal/directory/client.ConnectorReads matches nothing"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in:\n%s", w, all)
		}
	}
}
