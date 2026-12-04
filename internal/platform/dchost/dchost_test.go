package dchost

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	probeErr := errors.New("boom")
	for _, c := range []struct {
		name    string
		probe   Probe
		wantErr error
		anyErr  bool
	}{
		{"member server passes", func() (Role, error) { return RoleOther, nil }, nil, false},
		{"DC refused", func() (Role, error) { return RoleDomainController, nil }, ErrDomainController, false},
		{"probe error fails closed", func() (Role, error) { return RoleOther, probeErr }, probeErr, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := Check(c.probe)
			if c.wantErr == nil && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.wantErr != nil && !errors.Is(err, c.wantErr) {
				t.Fatalf("got %v, want %v", err, c.wantErr)
			}
		})
	}
}

func TestEnforce(t *testing.T) {
	var recorded error
	var buf bytes.Buffer
	if code := enforce(func() (Role, error) { return RoleDomainController, nil }, &buf, func(e error) { recorded = e }); code != 3 {
		t.Fatalf("exit code %d, want 3", code)
	}
	if !strings.Contains(buf.String(), "domain controller") || !errors.Is(recorded, ErrDomainController) {
		t.Fatalf("message %q, recorded %v", buf.String(), recorded)
	}
	buf.Reset()
	recorded = nil
	if code := enforce(func() (Role, error) { return RoleOther, nil }, &buf, func(e error) { recorded = e }); code != 0 || buf.Len() != 0 || recorded != nil {
		t.Fatalf("member server: code %d out %q rec %v", code, buf.String(), recorded)
	}
}
