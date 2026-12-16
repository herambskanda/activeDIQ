package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const opinTyped = `package operation

import "context"

type Verdict struct {
	OK     bool
	Object string
}

type Typed struct {
	Verify  func(ctx context.Context, o Out) Verdict
	Created func(o Out) string
}

type Out struct{ Object string }

type recordSpec struct {
	verified bool
	object   string
}

func recordRef(string) {}

func record(s recordSpec) {
	switch {
	case s.verified:
		recordRef(s.object)
	}
}

func verify(v Verdict) recordSpec {
	var s recordSpec
	switch {
	case !v.OK:
	default:
		s.verified, s.object = true, v.Object
	}
	return s
}
`

const opinModule = `package m

import (
	"context"

	"op.test/internal/platform/operation"
)

type ref struct{ guid string }

func child(context.Context, string) string  { return "" }
func object(context.Context, ref)           {}
func guidOf(o operation.Out) (g string)     { return o.Object }

func New(create bool) operation.Typed {
	t := operation.Typed{Verify: func(ctx context.Context, o operation.Out) operation.Verdict {
		r := ref{guid: child(ctx, "parent")}
		//BODY
		object(ctx, r)
		return operation.Verdict{OK: true, Object: r.guid}
	}}
	if create {
		t.Created = func(o operation.Out) string { return o.Object }
	}
	return t
}
`

func opinTree(t *testing.T, typed, module string) []Violation {
	t.Helper()
	dir := t.TempDir()
	for name, src := range map[string]string{
		"go.mod":                               "module op.test\n\ngo 1.27.0\n",
		"internal/platform/operation/typed.go": typed,
		"internal/modules/m/m.go":              module,
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	vs, _, err := CheckOpin(dir)
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

func TestOpinCreateVerify(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		bad  bool
	}{
		"locates the object itself":  {"", false},
		"compares with Out":          {"if r.guid != o.Object { return operation.Verdict{} }", false},
		"reads Out's object":         {"r.guid = o.Object", true},
		"reads it through a local":   {"g := o.Object\n\t\tr = ref{guid: g}", true},
		"reads it through a helper":  {"r.guid = guidOf(o)", true},
		"reads it inside a closure":  {"func() { object(ctx, ref{guid: o.Object}) }()", true},
		"passes Out to a ctx reader": {"r.guid = child(ctx, o.Object)", true},
	} {
		t.Run(name, func(t *testing.T) {
			vs := opinTree(t, opinTyped, strings.Replace(opinModule, "//BODY", c.body, 1))
			if got := len(vs) > 0; got != c.bad {
				t.Fatalf("violations %v, want bad=%v", vs, c.bad)
			}
		})
	}
}

func TestOpinVerdict(t *testing.T) {
	module := strings.Replace(opinModule, "//BODY", "", 1)
	for name, c := range map[string][2]string{
		"ref outside case s.verified":  {"\tswitch {\n\tcase s.verified:", "\trecordRef(s.object)\n\tswitch {\n\tcase s.verified:"},
		"object set before the switch": {"var s recordSpec\n", "var s recordSpec\n\ts.object = v.Object\n"},
		"object set under !OK":         {"case !v.OK:\n", "case !v.OK:\n\t\ts.object = v.Object\n"},
		"object set in a literal":      {"var s recordSpec\n", "s := recordSpec{object: v.Object}\n"},
		"no !OK case":                  {"case !v.OK:\n", "case v.Object == \"\":\n"},
	} {
		t.Run(name, func(t *testing.T) {
			src := strings.Replace(opinTyped, c[0], c[1], 1)
			if src == opinTyped {
				t.Fatal("the fixture edit did not apply")
			}
			if vs := opinTree(t, src, module); len(vs) == 0 {
				t.Fatal("passed")
			}
		})
	}
}

func TestOpinOnTheRepository(t *testing.T) {
	vs, rep, err := CheckOpin("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
	if rep.Creates == 0 || rep.Refs == 0 || rep.Objects == 0 {
		t.Fatalf("a rule found nothing to check: %+v", rep)
	}
}
