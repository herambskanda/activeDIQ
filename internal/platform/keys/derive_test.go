package keys

import (
	"bytes"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func TestDeriveSeparatesTenantPurposeVersion(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, DEKSize)
	d1, _ := DEKFromBytes(1, bytes.Clone(raw))
	d2, _ := DEKFromBytes(2, bytes.Clone(raw))
	ta, tb := tenant.New(), tenant.New()
	a, err := d1.Derive(ta, "p", 32)
	if err != nil || len(a) != 32 {
		t.Fatalf("derive: %v %d", err, len(a))
	}
	again, _ := d1.Derive(ta, "p", 32)
	if !bytes.Equal(a, again) {
		t.Fatal("not deterministic")
	}
	for name, f := range map[string]func() ([]byte, error){
		"tenant":  func() ([]byte, error) { return d1.Derive(tb, "p", 32) },
		"purpose": func() ([]byte, error) { return d1.Derive(ta, "q", 32) },
		"version": func() ([]byte, error) { return d2.Derive(ta, "p", 32) },
	} {
		b, err := f()
		if err != nil || bytes.Equal(a, b) {
			t.Fatalf("%s: not separated (%v)", name, err)
		}
	}
	if bytes.Contains(a, raw[:8]) {
		t.Fatal("derived key contains the DEK")
	}
}

func TestDeriveRefusesBadInput(t *testing.T) {
	d, _ := DEKFromBytes(1, bytes.Repeat([]byte{1}, DEKSize))
	for _, c := range []struct {
		t tenant.ID
		p string
		n int
	}{{tenant.ID{}, "p", 32}, {tenant.New(), "", 32}, {tenant.New(), "p", 31}, {tenant.New(), "p", MaxDerived + 1}} {
		if _, err := d.Derive(c.t, c.p, c.n); Code(err) != InvalidContext {
			t.Fatalf("%+v: %v", c, err)
		}
	}
	var zero DEK
	if _, err := zero.Derive(tenant.New(), "p", 32); err == nil {
		t.Fatal("zero DEK derived")
	}
}
