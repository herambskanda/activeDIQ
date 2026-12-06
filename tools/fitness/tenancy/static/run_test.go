package static

// T5 tests (ADR-0002 acceptance 4 and 5): each rule runs on a throw-away Go module that holds the
// platform packages in the layout of blueprint §1.1, stub pgx and River modules, and one offending
// file. The module is type-checked for real, so what is proven is what the CI job does.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/tools/fitness/tenancy/registry"
)

const module = "fx.test"

// baseFiles is a clean product: every platform package, using its powers where it may.
var baseFiles = map[string]string{
	"internal/platform/tenant/tenant.go": `package tenant

// ID is a tenant identifier. It has no decoder: only the owner packages can mint one.
type ID [16]byte

func (i ID) String() string { return "" }

// FromBytes mints an ID.
func FromBytes(b [16]byte) ID { return ID(b) }
`,
	"internal/platform/store/store.go": `package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"fx.test/internal/platform/tenant"
)

type Tx struct{ c *pgx.Conn }

func WithTenantTx(ctx context.Context, id tenant.ID, fn func(Tx) error) error {
	_ = "SELECT set_config('app.tenant_id', $1, true)"
	return fn(Tx{})
}

func WithPlatform(ctx context.Context, fn func(Tx) error) error { return fn(Tx{}) }
`,
	"internal/platform/authn/authn.go": `package authn

import "fx.test/internal/platform/tenant"

func Principal() tenant.ID { return tenant.ID{1} }
`,
	"internal/platform/jobs/jobs.go": `package jobs

import (
	"github.com/riverqueue/river"

	"fx.test/internal/platform/tenant"
)

var _ = river.Client{}

func Decode(b [16]byte) tenant.ID { return tenant.ID(b) }
`,
}

const stubPgx = "package pgx\n\ntype Conn struct{}\n"
const stubRiver = "package river\n\ntype Client struct{}\n"

// build writes baseFiles plus extra into a temp module and returns its root.
func build(t *testing.T, extra map[string]string) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, s string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module "+module+"\n\ngo 1.22\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.0.0\n\tgithub.com/riverqueue/river v0.0.0\n)\n\n"+
		"replace github.com/jackc/pgx/v5 => ./stubs/pgx\nreplace github.com/riverqueue/river => ./stubs/river\n")
	write("stubs/pgx/go.mod", "module github.com/jackc/pgx/v5\n\ngo 1.22\n")
	write("stubs/pgx/pgx.go", stubPgx)
	write("stubs/river/go.mod", "module github.com/riverqueue/river\n\ngo 1.22\n")
	write("stubs/river/river.go", stubRiver)
	for k, v := range baseFiles {
		write(k, v)
	}
	for k, v := range extra {
		write(k, v)
	}
	return root
}

func runStatic(t *testing.T, root string, reg *registry.Registry) []Finding {
	t.Helper()
	if reg == nil {
		reg = &registry.Registry{}
	}
	cmd := exec.Command("go", "build", "./...")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOPROXY=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the fixture module must compile: %v\n%s", err, out)
	}
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOPROXY", "off")
	fs, err := Run(root, DefaultConfig(module, reg))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func dump(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString("  " + f.String() + "\n")
	}
	return b.String()
}

// wantAt requires a finding of the rule at file:line.
func wantAt(t *testing.T, fs []Finding, rule, file string, line int) {
	t.Helper()
	for _, f := range fs {
		if f.Rule == rule && f.File == file && (line == 0 || f.Line == line) {
			return
		}
	}
	t.Errorf("no [%s] finding at %s:%d; got:\n%s", rule, file, line, dump(fs))
}

func wantNone(t *testing.T, fs []Finding) {
	t.Helper()
	if len(fs) > 0 {
		t.Fatalf("expected no findings; got:\n%s", dump(fs))
	}
}

func TestCleanModulePasses(t *testing.T) {
	wantNone(t, runStatic(t, build(t, nil), nil))
}

// Acceptance 4: file and line are named.
func TestMintingOutsideAllowedPackages(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go": `package m

import "fx.test/internal/platform/tenant"

func Literal() tenant.ID { return tenant.ID{1, 2} } // line 5

func Convert(b [16]byte) tenant.ID { return tenant.ID(b) } // line 7

func Via(b [16]byte) tenant.ID { return tenant.FromBytes(b) } // line 9

func Index(i tenant.ID) byte { return i[0] } // line 11

func Slice(i tenant.ID) []byte { return i[:] } // line 13
`,
		"internal/modules/m/m_test.go": `package m

import "fx.test/internal/platform/tenant"

func fixture() tenant.ID { return tenant.ID{9} } // a test may mint
`,
	})
	fs := runStatic(t, root, nil)
	for _, line := range []int{5, 7, 9, 11, 13} {
		wantAt(t, fs, RuleMint, "internal/modules/m/m.go", line)
	}
	for _, f := range fs {
		if strings.HasSuffix(f.File, "_test.go") {
			t.Errorf("a test file may mint a tenant.ID, got %s", f)
		}
	}
	if len(fs) != 5 {
		t.Errorf("want exactly 5 findings, got:\n%s", dump(fs))
	}
}

// tenanttestFiles is test support under the tenant tree, as in the product: it mints by design, so
// product packages must not reach its minting functions in any form.
var tenanttestFiles = map[string]string{
	"internal/platform/tenant/tenanttest/tenanttest.go": `package tenanttest

import "fx.test/internal/platform/tenant"

func NewID() tenant.ID { return tenant.ID{3} }

type Fixture struct{}

func (Fixture) ID() tenant.ID { return tenant.ID{4} }

// Name returns no ID: using it is fine.
func Name() string { return "t" }
`,
	"internal/platform/tenant/vars.go": `package tenant

// Shared is the kind of variable that must not exist: every reader would get a ready-made ID.
var Shared = ID{5}

var SharedPtr = &ID{6}

var Count = 3
`,
}

func with(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range tenanttestFiles {
		out[k] = v
	}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// T-1428 acceptance 1: package-level initializers are judged like function bodies, including a
// package that reaches tenant.ID only through tenanttest.
func TestMintingInPackageLevelInitializers(t *testing.T) {
	root := build(t, with(map[string]string{
		"internal/modules/p/p.go": `package p

import (
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/tenanttest"
)

var A = tenanttest.NewID() // line 8

var B = tenant.FromBytes([16]byte{}) // line 10

var C = tenant.ID{1} // line 12

var D = tenant.ID([16]byte{}) // line 14

var (
	E, F = 1, tenant.ID{2} // line 17
)

var G = func() tenant.ID { return tenant.ID{} }() // line 20

var Name = tenanttest.Name()
`,
	}))
	fs := runStatic(t, root, nil)
	for _, line := range []int{8, 10, 12, 14, 17, 20} {
		wantAt(t, fs, RuleMint, "internal/modules/p/p.go", line)
	}
	if len(fs) != 6 {
		t.Errorf("want exactly 6 findings (Name is innocent), got:\n%s", dump(fs))
	}
}

// T-1428 acceptance 2: a function or method value is a mint at the point it is taken.
func TestMintingByFunctionAndMethodValues(t *testing.T) {
	root := build(t, with(map[string]string{
		"internal/modules/p/p.go": `package p

import (
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/tenanttest"
)

func FuncValue() tenant.ID {
	f := tenanttest.NewID // line 9
	return f()
}

func MethodValue() tenant.ID {
	m := tenanttest.Fixture{}.ID // line 14
	return m()
}

func MethodExpr() tenant.ID {
	return tenanttest.Fixture.ID(tenanttest.Fixture{}) // line 19
}

func TenantFuncValue() tenant.ID {
	g := tenant.FromBytes // line 23
	return g([16]byte{})
}

var Pkg = tenanttest.NewID // line 27

func Innocent() string { return tenanttest.Name() + tenant.ID{}.String() } // ID{} is line 29

type Embed struct{ tenanttest.Fixture }

func Promoted(e Embed) tenant.ID { return e.ID() } // line 33
`,
	}))
	fs := runStatic(t, root, nil)
	for _, line := range []int{9, 14, 19, 23, 27, 29, 33} {
		wantAt(t, fs, RuleMint, "internal/modules/p/p.go", line)
	}
	if len(fs) != 7 {
		t.Errorf("want exactly 7 findings, got:\n%s", dump(fs))
	}
}

// T-1428 acceptance 3: reading an exported tenant.ID variable of the tenant tree is a mint.
func TestMintingByExportedTenantIDVariable(t *testing.T) {
	root := build(t, with(map[string]string{
		"internal/modules/p/p.go": `package p

import "fx.test/internal/platform/tenant"

func Read() tenant.ID { return tenant.Shared } // line 5

func ReadPtr() *tenant.ID { return tenant.SharedPtr } // line 7

func Other() int { return tenant.Count }

func Tenanted(id tenant.ID) string { return id.String() }
`,
		"internal/modules/p/p_test.go": `package p

import "fx.test/internal/platform/tenant"

var fixture = tenant.Shared // a test may mint
`,
	}))
	fs := runStatic(t, root, nil)
	wantAt(t, fs, RuleMint, "internal/modules/p/p.go", 5)
	wantAt(t, fs, RuleMint, "internal/modules/p/p.go", 7)
	if len(fs) != 2 {
		t.Errorf("want exactly 2 findings (Count is not an ID, tests may mint), got:\n%s", dump(fs))
	}
}

// carrierFiles are tenant-tree values whose type only carries a tenant.ID (T-1430): none is an ID
// itself, each hands its holder one.
var carrierFiles = map[string]string{
	"internal/platform/tenant/tenanttest/carriers.go": `package tenanttest

import "fx.test/internal/platform/tenant"

var Mint = NewID
var MintPtr = func() *tenant.ID { x := NewID(); return &x }

func IDs() []tenant.ID { return []tenant.ID{{7}} }

type Pair struct{ ID tenant.ID }

func MkPair() Pair { return Pair{ID: tenant.ID{8}} }

var Default = Pair{ID: tenant.ID{9}}

func Maker() func() tenant.ID { return NewID }

var All = []tenant.ID{{10}}

type Named struct{ Pair }

func MkNamed() Named { return Named{} }

func ByName() map[string]tenant.ID { return nil }
func Grid() [2]tenant.ID           { return [2]tenant.ID{} }
func Feed() <-chan tenant.ID       { return nil }
func Ptrs() []*tenant.ID           { return nil }

type Minter interface{ Next() tenant.ID }

var Source Minter

// Carry no ID: reading these is fine.
var Label = func() string { return "x" }
var Names = []string{"a"}

func Labels() map[string]string { return nil }

type Plain struct{ Name string }

func MkPlain() Plain { return Plain{} }

// A func that only takes an ID mints nothing.
var Accept = func(tenant.ID) {}

// A recursive type that carries no ID must terminate.
type List struct{ Next *List }

func MkList() *List { return nil }
`,
}

// T-1430 acceptance 1: a tenant-tree func whose result carries a tenant.ID is a mint.
func TestMintingByFuncResultCarryingATenantID(t *testing.T) {
	root := build(t, with(withCarriers(map[string]string{
		"internal/modules/p/p.go": `package p

import (
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/tenanttest"
)

func B() tenant.ID { return tenanttest.IDs()[0] } // line 8: slice

func C() tenant.ID { return tenanttest.MkPair().ID } // line 10: struct field

func E() tenant.ID { return tenanttest.Maker()() } // line 12: func result

func Embedded() tenant.ID { return tenanttest.MkNamed().ID } // line 14: embedded struct

func Map() tenant.ID { return tenanttest.ByName()["a"] } // line 16: map element

func Arr() tenant.ID { return tenanttest.Grid()[0] } // line 18: array

func Chan() tenant.ID { return <-tenanttest.Feed() } // line 20: channel

func PtrSlice() *tenant.ID { return tenanttest.Ptrs()[0] } // line 22: slice of pointers

func Iface() tenant.ID { return tenanttest.Source.Next() } // line 24: interface var

func Innocent() int { return len(tenanttest.Labels()) + len(tenanttest.MkPlain().Name) } // no ID

func Recursive() *tenanttest.List { return tenanttest.MkList() } // terminates, no ID
`,
	})))
	fs := runStatic(t, root, nil)
	for _, line := range []int{8, 10, 12, 14, 16, 18, 20, 22, 24} {
		wantAt(t, fs, RuleMint, "internal/modules/p/p.go", line)
	}
	for _, f := range fs {
		if f.Line > 24 {
			t.Errorf("a func whose result carries no ID is innocent, got %s", f)
		}
	}
	if len(fs) != 10 { // line 24 is two: the variable and its Next method
		t.Errorf("want exactly 10 findings, got:\n%s", dump(fs))
	}
}

// T-1430 acceptance 2: an exported tenant-tree variable whose type carries a tenant.ID is a mint,
// a func-typed variable included.
func TestMintingByExportedVariableCarryingATenantID(t *testing.T) {
	root := build(t, with(withCarriers(map[string]string{
		"internal/modules/p/p.go": `package p

import (
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/tenanttest"
)

func A() tenant.ID { return tenanttest.Mint() } // line 8: func-typed var

func D() tenant.ID { return tenanttest.Default.ID } // line 10: struct var

func F() tenant.ID { return tenanttest.All[0] } // line 12: slice var

func J() *tenant.ID { return tenanttest.MintPtr() } // line 14: func-typed var, *ID result

func Innocent() int {
	tenanttest.Accept(tenant.ID{}) // line 17: the literal is the only finding here
	return len(tenanttest.Label()) + len(tenanttest.Names)
}
`,
		"internal/modules/p/p_test.go": `package p

import "fx.test/internal/platform/tenant/tenanttest"

var fixture = tenanttest.Default // a test may mint
`,
	})))
	fs := runStatic(t, root, nil)
	for _, line := range []int{8, 10, 12, 14, 17} {
		wantAt(t, fs, RuleMint, "internal/modules/p/p.go", line)
	}
	if len(fs) != 5 {
		t.Errorf("want exactly 5 findings (Label, Names and Accept carry no ID, tests may mint), got:\n%s", dump(fs))
	}
}

// The tenant tree, authn and the job wrapper may use carriers.
func TestCarrierFormsAllowedInOwnerPackages(t *testing.T) {
	root := build(t, with(withCarriers(map[string]string{
		"internal/platform/authn/more.go": `package authn

import "fx.test/internal/platform/tenant/tenanttest"

var A = tenanttest.Mint()
var B = tenanttest.IDs()
var C = tenanttest.Default.ID
`,
	})))
	wantNone(t, runStatic(t, root, nil))
}

func withCarriers(m map[string]string) map[string]string {
	for k, v := range carrierFiles {
		m[k] = v
	}
	return m
}

// The tenant tree itself, authn and the job wrapper keep their power in every form.
func TestMintingFormsAllowedInOwnerPackages(t *testing.T) {
	root := build(t, with(map[string]string{
		"internal/platform/authn/more.go": `package authn

import (
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/tenanttest"
)

var A = tenanttest.NewID()
var f = tenanttest.NewID
var m = tenanttest.Fixture{}.ID
var S = tenant.Shared
`,
	}))
	wantNone(t, runStatic(t, root, nil))
}

// T-1433: an interface (any) can box a tenant.ID that the static-type checks never see; asserting it
// back out of the interface outside the mint allowlist is a mint.
func TestMintingByTypeAssertion(t *testing.T) {
	root := build(t, map[string]string{
		"internal/platform/tenant/deep/deep.go": `package deep

import "fx.test/internal/platform/tenant"

type Carrier struct{ T tenant.ID }

func Any() any { return tenant.ID{} } // the tenant tree may mint and box
`,
		"internal/modules/p/p.go": `package p

import (
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/deep"
)

func Value() tenant.ID { return deep.Any().(tenant.ID) } // line 8

func Pointer(x any) *tenant.ID { return x.(*tenant.ID) } // line 10

func CommaOk(x any) bool { _, ok := x.(tenant.ID); return ok } // line 12

func Switch(x any) {
	switch v := x.(type) {
	case int:
		_ = v
	case tenant.ID: // line 18
		_ = v
	case *tenant.ID: // line 20
		_ = v
	}
}

func Carrying(x any) deep.Carrier { return x.(deep.Carrier) } // line 25

var Pkg = deep.Any().(tenant.ID) // line 27

func Slice(x any) []tenant.ID { return x.([]tenant.ID) } // line 29

func Map(x any) map[string]tenant.ID { return x.(map[string]tenant.ID) } // line 31

func Array(x any) [2]tenant.ID { return x.([2]tenant.ID) } // line 33

func Chan(x any) chan tenant.ID { return x.(chan tenant.ID) } // line 35

func DoublePtr(x any) **tenant.ID { return x.(**tenant.ID) } // line 37

type Sl []tenant.ID

func Named(x any) Sl { return x.(Sl) } // line 41

type Inner struct{ T tenant.ID }
type Outer struct{ In Inner }

func Nested(x any) Outer { return x.(Outer) } // line 46

func Unnamed(x any) struct{ T tenant.ID } { return x.(struct{ T tenant.ID }) } // line 48

type Node struct {
	Next *Node
	T    tenant.ID
}

func Recursive(x any) *Node { return x.(*Node) } // line 55

func Func(x any) func() tenant.ID { return x.(func() tenant.ID) } // line 57

func Iface(x any) interface{ ID() tenant.ID } { return x.(interface{ ID() tenant.ID }) } // line 59

type Loop struct{ Next *Loop }

func FineRecursive(x any) *Loop { return x.(*Loop) }

func FineFuncParam(x any) func(tenant.ID) { return x.(func(tenant.ID)) }

func Fine(x any) string { s, _ := x.(string); return s }

func FineSwitch(x any) {
	switch x.(type) {
	case error, int:
	}
}
`,
		"internal/modules/p/p_test.go": `package p

import "fx.test/internal/platform/tenant"

func fixture(x any) tenant.ID { return x.(tenant.ID) } // a test may assert
`,
		"internal/platform/authn/ctx.go": `package authn

import "fx.test/internal/platform/tenant"

func FromContext(x any) tenant.ID { return x.(tenant.ID) } // authn reads context values
`,
	})
	fs := runStatic(t, root, nil)
	for _, line := range []int{8, 10, 12, 18, 20, 25, 27, 29, 31, 33, 35, 37, 41, 46, 48, 55, 57, 59} {
		wantAt(t, fs, RuleMint, "internal/modules/p/p.go", line)
	}
	if len(fs) != 18 {
		t.Errorf("want exactly 18 findings, got:\n%s", dump(fs))
	}
}

// T-1433: a type assertion to a type parameter is judged where a caller picks a type argument that
// carries a tenant.ID, whichever package the generic lives in.
// genericProduct is the product package of TestMintingByGenericTypeAssertion; every line marked
// "// want" must be reported, and nothing else.
const genericProduct = `package p

import (
	"context"

	"fx.test/internal/modules/box"
	"fx.test/internal/platform/authn"
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/deep"
)

func cast[T any](x any) T { return x.(T) } // judged where instantiated, not here

func Local() tenant.ID { return cast[tenant.ID](deep.Any()) } // want

func TreeCast() tenant.ID { return deep.Cast[tenant.ID](deep.Any()) } // want

func Ctx(ctx context.Context) tenant.ID { v, _ := authn.CtxVal[tenant.ID](ctx); return v } // want

func Inferred(x any) []tenant.ID { var out []tenant.ID; return pick(x, out) } // want

func pick[T any](x any, _ T) T { return cast[T](x) } // reaches the assertion through cast

func Method() tenant.ID { return box.Box[tenant.ID]{}.Get(deep.Any()) } // want

func Value() tenant.ID { b := box.Box[tenant.ID]{}; f := b.Get; return f(nil) } // want

func Switch[T any](x any) {
	switch x.(type) {
	case T:
	}
}

func UseSwitch(x any) { Switch[tenant.ID](x) } // want

func Constrained[T interface{ tenant.ID | int }](x any) T { return x.(T) } // want

type Holder[T any] struct{ V T }

func Wrapped(x any) Holder[tenant.ID] { return cast[Holder[tenant.ID]](x) } // want

func FineString(x any) string { return cast[string](x) }

func FineCtx(ctx context.Context) int { v, _ := authn.CtxVal[int](ctx); return v }

func FineBox() string { return box.Box[string]{}.Get(nil) }

func Factory() tenant.ID { return box.New[tenant.ID]().Get(deep.Any()) } // want

func Convert() tenant.ID { var g box.Getter[tenant.ID] = box.Box[tenant.ID]{}; return g.Get(deep.Any()) } // want

func Behind[T any]() box.Getter[T] { return box.New[T]() } // reaches the assertion through New

func ViaBehind() tenant.ID { return Behind[tenant.ID]().Get(deep.Any()) } // want

func FineFactory() string { return box.New[string]().Get(nil) }

func FineConvert() string { var g box.Getter[string] = box.Box[string]{}; return g.Get(nil) }

func Plain[T any](v T) T { return v } // no assertion, so passing an ID through is not a mint

func FinePlain(id tenant.ID) tenant.ID { return Plain(id) }
`

func TestMintingByGenericTypeAssertion(t *testing.T) {
	root := build(t, map[string]string{
		"internal/platform/tenant/deep/deep.go": `package deep

import "fx.test/internal/platform/tenant"

func Any() any { return tenant.ID{} }

// Cast lives in the tenant tree, where asserting is allowed.
func Cast[T any](x any) T { return x.(T) }
`,
		"internal/modules/box/box.go": `package box

// Box is outside the mint allowlist: its assertion to T is judged where a caller picks T.
type Box[T any] struct{}

func (Box[T]) Get(x any) T { return x.(T) }

// Getter behind an interface: the assertion is in impl, reached through New.
type Getter[T any] interface{ Get(any) T }

type impl[T any] struct{}

func (impl[T]) Get(x any) T { return x.(T) }

func New[T any]() Getter[T] { return impl[T]{} }
`,
		"internal/platform/authn/ctx.go": `package authn

import "context"

type key struct{}

func CtxVal[T any](ctx context.Context) (T, bool) { v, ok := ctx.Value(key{}).(T); return v, ok }
`,
		"internal/modules/p/p.go": genericProduct,
	})
	fs := runStatic(t, root, nil)
	// A line may carry two findings (the generic type and the method call on it), so the exact check is
	// on the set of lines.
	wantLines := map[int]bool{}
	for i, l := range strings.Split(genericProduct, "\n") {
		if strings.Contains(l, "// want") {
			wantAt(t, fs, RuleMint, "internal/modules/p/p.go", i+1)
			wantLines[i+1] = true
		}
	}
	for _, f := range fs {
		if f.File != "internal/modules/p/p.go" || f.Rule != RuleMint || !wantLines[f.Line] {
			t.Errorf("unexpected finding %s", f)
		}
	}
}

func TestMintingByRegisteredFunction(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/enroll/enroll.go": `package enroll

import "fx.test/internal/platform/tenant"

func Bootstrap() tenant.ID { return tenant.ID{7} }

func Other() tenant.ID { return tenant.ID{8} }
`,
	})
	reg := &registry.Registry{PlatformPaths: []registry.PlatformPath{
		{Package: "internal/modules/enroll", Function: "Bootstrap", Reason: "first-run bootstrap", MintsTenantID: true},
	}}
	fs := runStatic(t, root, reg)
	wantAt(t, fs, RuleMint, "internal/modules/enroll/enroll.go", 7)
	if len(fs) != 1 {
		t.Errorf("only Other may be reported; got:\n%s", dump(fs))
	}
}

func TestWithPlatformCallSites(t *testing.T) {
	src := `package m

import (
	"context"

	"fx.test/internal/platform/store"
)

type S struct{}

func (S) Enroll(ctx context.Context) error {
	return store.WithPlatform(ctx, func(store.Tx) error { return nil }) // line 12
}

func Sneaky(ctx context.Context) error {
	return store.WithPlatform(ctx, func(store.Tx) error { return nil }) // line 16
}
`
	root := build(t, map[string]string{"internal/modules/m/m.go": src})
	reg := &registry.Registry{PlatformPaths: []registry.PlatformPath{
		{Package: "internal/modules/m", Function: "S.Enroll", Reason: "device enrolment is tenantless", WithPlatform: true},
	}}
	fs := runStatic(t, root, reg)
	wantAt(t, fs, RuleWithPlat, "internal/modules/m/m.go", 16)
	if len(fs) != 1 {
		t.Errorf("only Sneaky may be reported; got:\n%s", dump(fs))
	}
}

func TestImportBoundaries(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go": `package m

import (
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
)

var _ pgx.Conn
var _ river.Client
`,
	})
	fs := runStatic(t, root, nil)
	wantAt(t, fs, RulePgx, "internal/modules/m/m.go", 4)
	wantAt(t, fs, RuleRiver, "internal/modules/m/m.go", 5)
}

func TestSetConfigAndSetText(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go": `package m

const a = "SELECT set_config('app.tenant_id', 'x', false)" // line 3

const b = "SET LOCAL app.tenant_id = 'x'" // line 5

const c = "SET ROLE postgres" // line 7

const fine = "SELECT 1 FROM settings"
`,
		"internal/modules/m/queries.sql": "SELECT 1;\nSELECT set_config('app.tenant_id', 'x', true);\n",
	})
	fs := runStatic(t, root, nil)
	for _, line := range []int{3, 5, 7} {
		wantAt(t, fs, RuleSetConfig, "internal/modules/m/m.go", line)
	}
	wantAt(t, fs, RuleSetConfig, "internal/modules/m/queries.sql", 2)
	if len(fs) != 4 {
		t.Errorf("want 4 findings; got:\n%s", dump(fs))
	}
}

var tenantsGlobal = registry.GlobalTable{Table: "public.tenants", Reason: "the tenant directory", Owner: "internal/platform/tenant"}

func TestGlobalTableSQL(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go": `package m

const q = "SELECT id FROM public.tenants" // line 3

const ok = "SELECT id FROM tenant_settings"
`,
		"internal/modules/m/queries.sql":                   "-- name: ListTenants :many\nSELECT id\nFROM tenants;\n",
		"internal/platform/tenant/queries.sql":             "SELECT id FROM tenants;\n",
		"internal/platform/store/reportsql/identifiers.go": "package reportsql\n\nvar Tables = []string{\"tenants\"} // line 3\n",
	})
	fs := runStatic(t, root, &registry.Registry{GlobalTables: []registry.GlobalTable{tenantsGlobal}})
	wantAt(t, fs, RuleGlobalSQL, "internal/modules/m/m.go", 3)
	wantAt(t, fs, RuleGlobalSQL, "internal/modules/m/queries.sql", 3)
	wantAt(t, fs, RuleGlobalSQL, "internal/platform/store/reportsql/identifiers.go", 3)
	if len(fs) != 3 {
		t.Errorf("the owning package may name its table; want 3 findings, got:\n%s", dump(fs))
	}
}

func TestJobTypesCarryATenant(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/jobs.go": `package m

import "fx.test/internal/platform/tenant"

type NoTenant struct{ N int }

func (NoTenant) Kind() string { return "no_tenant" } // the type is on line 5

type WithTenant struct {
	Tenant tenant.ID
	N      int
}

func (WithTenant) Kind() string { return "with_tenant" }

type Platform struct{}

func (Platform) Kind() string { return "platform" }

type NotAJob struct{}
`,
	})
	reg := &registry.Registry{PlatformJobs: []registry.PlatformJob{{Type: "internal/modules/m.Platform", Reason: "sweeps every tenant"}}}
	fs := runStatic(t, root, reg)
	wantAt(t, fs, RuleJob, "internal/modules/m/jobs.go", 5)
	if len(fs) != 1 {
		t.Errorf("only NoTenant may be reported; got:\n%s", dump(fs))
	}
}

func TestTenantIDHasNoDecoder(t *testing.T) {
	root := build(t, map[string]string{
		"internal/platform/tenant/decode.go": `package tenant

func (i *ID) UnmarshalText(b []byte) error { return nil } // line 3
`,
	})
	fs := runStatic(t, root, nil)
	wantAt(t, fs, RuleIDDecoders, "internal/platform/tenant/decode.go", 3)
}

// Acceptance 5: a registry entry that names something that does not exist fails.
func TestStaleRegistryEntries(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go": "package m\n\nfunc Real() {}\n",
	})
	reg := &registry.Registry{
		PlatformPaths: []registry.PlatformPath{
			{Package: "internal/modules/gone", Function: "F", Reason: "r", WithPlatform: true},
			{Package: "internal/modules/m", Function: "Missing", Reason: "r", WithPlatform: true},
			{Package: "internal/modules/m", Function: "Real", Reason: "r", WithPlatform: true},
			{Package: "internal/modules/m", Function: "Real", Reason: "r", MintsTenantID: true},
		},
		PlatformJobs: []registry.PlatformJob{{Type: "internal/modules/m.Nope", Reason: "r"}},
		GlobalTables: []registry.GlobalTable{{Table: "public.x", Reason: "r", Owner: "internal/modules/nowhere"}},
	}
	fs := runStatic(t, root, reg)
	var msgs []string
	for _, f := range fs {
		if f.Rule == "registry-stale" {
			msgs = append(msgs, f.Msg)
		}
	}
	for _, sub := range []string{
		"platformPaths[internal/modules/gone.F]: names a package that does not exist",
		"platformPaths[internal/modules/m.Missing]: names a function that does not exist",
		"platformPaths[internal/modules/m.Real]: is listed with withPlatform but the function no longer calls WithPlatform",
		"platformPaths[internal/modules/m.Real]: is listed with mintsTenantID but the function no longer mints a tenant.ID",
		"platformJobs[internal/modules/m.Nope]",
		"globalTables[public.x]: owning package directory internal/modules/nowhere does not exist",
	} {
		found := false
		for _, m := range msgs {
			if strings.Contains(m, sub) {
				found = true
			}
		}
		if !found {
			t.Errorf("no stale-registry finding %q; got:\n%s", sub, dump(fs))
		}
	}
}

func TestOpenAPITenantParameters(t *testing.T) {
	const doc = `openapi: 3.1.0
info: {title: t, version: "1"}
paths:
  /users:
    get:
      parameters:
        - {name: tenant_id, in: query, schema: {type: string}}
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: "#/components/schemas/NewUser"}
  /groups:
    get:
      parameters:
        - $ref: "#/components/parameters/TenantHeader"
  /clean:
    get:
      parameters:
        - {name: limit, in: query, schema: {type: integer}}
  /tenants:
    x-activediq-scope: platform
    get:
      parameters:
        - {name: tenant_id, in: query, schema: {type: string}}
components:
  parameters:
    TenantHeader: {name: X-Tenant-ID, in: header, schema: {type: string}}
  schemas:
    NewUser:
      type: object
      properties:
        name: {type: string}
        owner: {$ref: "#/components/schemas/Owner"}
    Owner:
      type: object
      properties:
        tenantId: {type: string}
        tenant_id: {type: string}
`
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "api", "openapi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "api", "openapi", "openapi.yaml"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, present, err := CheckOpenAPI(root)
	if err != nil || !present {
		t.Fatalf("present=%v err=%v", present, err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.Msg)
	}
	all := strings.Join(got, "\n")
	for _, sub := range []string{
		`GET /users is a tenant-scope operation and declares the query parameter "tenant_id"`,
		`POST /users is a tenant-scope operation and declares the body field "tenant_id"`,
		`GET /groups is a tenant-scope operation and declares the header parameter "X-Tenant-ID"`,
	} {
		if !strings.Contains(all, sub) {
			t.Errorf("missing finding %q in:\n%s", sub, all)
		}
	}
	if strings.Contains(all, "/clean") || strings.Contains(all, "/tenants") {
		t.Errorf("clean and platform-scope operations must not be reported:\n%s", all)
	}
	if _, present, _ := CheckOpenAPI(t.TempDir()); present {
		t.Error("with no api/openapi directory the check must report not present")
	}
}

// F-POOL-1: fleet_ca_trust_anchors is named in SQL only inside fleetsql.
func TestPoolFunctionSQL(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go":                      "package m\n\nconst q = \"SELECT * FROM public.fleet_ca_trust_anchors()\" // line 3\n",
		"internal/modules/m/queries.sql":               "-- name: Anchors :many\nSELECT * FROM fleet_ca_trust_anchors();\n",
		"internal/platform/fleet/fleetsql/anchors.go":  "package fleetsql\n\nconst Q = \"SELECT * FROM public.fleet_ca_trust_anchors()\"\n",
		"internal/platform/fleet/fleetsql/anchors.sql": "SELECT * FROM fleet_ca_trust_anchors();\n",
		"internal/modules/m/unrelated.go":              "package m\n\nconst ok = \"SELECT 1\"\n",
	})
	fs := runStatic(t, root, nil)
	wantAt(t, fs, RulePoolSQL, "internal/modules/m/m.go", 3)
	wantAt(t, fs, RulePoolSQL, "internal/modules/m/queries.sql", 2)
	if len(fs) != 2 {
		t.Errorf("fleetsql may name the function; want 2 findings, got:\n%s", dump(fs))
	}
}

// ADR-0005 rule 11: audit_event is named in SQL only inside platform/audit; tests may read the chain.
func TestAuditEventSQL(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go":           "package m\n\nconst q = \"SELECT envelope FROM audit_event WHERE seq > 1\" // line 3\n",
		"internal/modules/m/queries.sql":    "-- name: Events :many\nSELECT * FROM public.audit_event;\n",
		"internal/modules/m/m_test.go":      "package m\n\nconst qt = \"SELECT count(*) FROM audit_event\"\n",
		"internal/platform/audit/reader.go": "package audit\n\nconst q = \"SELECT seq FROM audit_event\"\n",
		"internal/modules/m/unrelated.go":   "package m\n\nconst ok = \"SELECT 1 FROM audit_event_kinds, audit_head\"\n",
	})
	fs := runStatic(t, root, nil)
	wantAt(t, fs, RuleAuditSQL, "internal/modules/m/m.go", 3)
	wantAt(t, fs, RuleAuditSQL, "internal/modules/m/queries.sql", 2)
	if len(fs) != 2 {
		t.Errorf("platform/audit and test files may name the table; want 2 findings, got:\n%s", dump(fs))
	}
}

// T-1430 security review: carriesID has no depth bound, so neither an ID nested four named structs
// deep nor a shallow field whose type was first reached deep through a sibling escapes.
func TestMintingCarrierNestedDeepAndBesideADeepSibling(t *testing.T) {
	root := build(t, with(map[string]string{
		"internal/platform/tenant/deep/deep.go": `package deep

import "fx.test/internal/platform/tenant"

type Pair struct{ ID tenant.ID }
type W1 struct{ P Pair }
type W2 struct{ W W1 }
type W3 struct{ W W2 }
type L4 struct{ X W3 }

func MkL4() L4 { return L4{} }

// Deep reaches Pair first; Flat must still be judged.
type Mixed struct {
	Deep W2
	Flat Pair
}

func MkMixed() Mixed { return Mixed{} }

// Recursive types and an ID-free generic terminate.
type List struct{ Next *List }

func MkList() *List { return nil }

type Holder[P any] struct{ V P }

func MkHeld() Holder[tenant.ID] { return Holder[tenant.ID]{} }
func MkInt() Holder[int]        { return Holder[int]{} }
`,
		"internal/modules/p/p.go": `package p

import (
	"fx.test/internal/platform/tenant"
	"fx.test/internal/platform/tenant/deep"
)

func Four() tenant.ID { return deep.MkL4().X.W.W.P.ID } // line 8

func Beside() tenant.ID { return deep.MkMixed().Flat.ID } // line 10

func Held() tenant.ID { return deep.MkHeld().V } // line 12

func Innocent() int {
	_ = deep.MkList()
	return deep.MkInt().V // no ID
}
`,
	}))
	fs := runStatic(t, root, nil)
	for _, line := range []int{8, 10, 12} {
		wantAt(t, fs, RuleMint, "internal/modules/p/p.go", line)
	}
	if len(fs) != 3 {
		t.Errorf("want exactly 3 findings, got:\n%s", dump(fs))
	}
}

// T-1431: a file behind the lab build tag is analysed by the second pass.
func TestLabTaggedFilesAreAnalysed(t *testing.T) {
	root := build(t, map[string]string{
		"internal/modules/m/m.go": "package m\n",
		"internal/modules/m/lab_lab.go": `//go:build lab

package m

import "fx.test/internal/platform/tenant"

func Mint(b [16]byte) tenant.ID { return tenant.ID(b) } // line 7
`,
	})
	fs := runStatic(t, root, nil)
	wantAt(t, fs, RuleMint, "internal/modules/m/lab_lab.go", 7)
	if len(fs) != 1 {
		t.Errorf("want exactly 1 finding, got:\n%s", dump(fs))
	}
}

// T-1701: a windows-only file is type-checked and analysed (it used to be invisible to the host-GOOS load).
func TestWindowsOnlyFilesAreAnalysed(t *testing.T) {
	root := build(t, map[string]string{
		"internal/platform/agent/mint_windows.go": `package agent

import "fx.test/internal/platform/tenant"

func Mint() tenant.ID { return tenant.ID{3} } // line 5
`,
	})
	wantAt(t, runStatic(t, root, nil), RuleMint, "internal/platform/agent/mint_windows.go", 5)
}
