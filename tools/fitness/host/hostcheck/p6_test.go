package hostcheck

import (
	"encoding/base32"
	"errors"
	"strings"
	"testing"
)

// RFC 6238 appendix B: the SHA-1 secret "12345678901234567890" at T=59 gives 94287082, so 287082 in six digits.
func TestTOTPMatchesRFC6238(t *testing.T) {
	seed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	got, err := totp(seed, 59/30)
	if err != nil || got != "287082" {
		t.Fatalf("totp = %q, %v; want 287082", got, err)
	}
}

func TestP6ErrorNamesTheStep(t *testing.T) {
	e := &P6Error{Step: P6Egress, Err: errors.New("tcp 203.0.113.9:443")}
	if !strings.Contains(e.Error(), "P6 FAIL step=egress") || !strings.Contains(e.Error(), "203.0.113.9:443") {
		t.Fatalf("error = %q", e.Error())
	}
}

func TestRedactRemovesSecrets(t *testing.T) {
	if got := redact("bind hunter2 ok", "hunter2", ""); strings.Contains(got, "hunter2") {
		t.Fatalf("redact left the secret: %q", got)
	}
}
