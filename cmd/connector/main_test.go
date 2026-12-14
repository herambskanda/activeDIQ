package main

import (
	"errors"
	"fmt"
	"strings"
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

// Bad arguments and a missing token are usage errors (2); the output never echoes standard input.
func TestEnrolUsage(t *testing.T) {
	noEnv := func(string) string { return "" }
	cases := []struct {
		name, stdin string
		args        []string
		want        int
	}{
		{"no arguments", "", nil, 2},
		{"too many", "", []string{"a:1", "p", "f", "x"}, 2},
		{"no token", "", []string{"a:1", "p"}, 2},
		{"no configuration", "tok-secret\n", []string{"a:1", "p"}, 1},
	}
	for _, c := range cases {
		var out strings.Builder
		if got := enrol(c.args, noEnv, strings.NewReader(c.stdin), &out); got != c.want || strings.Contains(out.String(), "tok-secret") {
			t.Errorf("%s: exit = %d, want %d; output %q", c.name, got, c.want, out.String())
		}
	}
}
