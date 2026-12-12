package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/connector"
)

// A refused credential, or a refusal mark that cannot be trusted, is exit 78; every other failure is 1.
func TestMainExitCode78(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"refused", connector.ErrCredentialRefused, 78},
		{"refused, wrapped", fmt.Errorf("connector: open directory session: code BIND_FAILED: %w", connector.ErrCredentialRefused), 78},
		{"unsafe mark", fmt.Errorf("%w: file is not restricted", connector.ErrRefusedMarkUnsafe), 78},
		{"not enrolled", connector.ErrNotEnrolled, 1},
		{"state dir unsafe", connector.ErrStateDirUnsafe, 1},
		{"other", errors.New("dc unreachable"), 1},
	}
	for _, c := range cases {
		if got := exitCode(c.err); got != c.want {
			t.Errorf("%s: exitCode = %d, want %d", c.name, got, c.want)
		}
	}
}
