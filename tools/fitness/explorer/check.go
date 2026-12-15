package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/skenzeriq/activediq/tools/fitness/internal/boundtest"
)

// Violation is one failed rule.
type Violation struct{ Check, Rule, Where, Msg string }

func (v Violation) String() string {
	return fmt.Sprintf("%s %s [%s]: %s", v.Where, v.Check, v.Rule, v.Msg)
}

// Options configures one run.
type Options struct {
	Root       string
	StaticOnly bool
	Runner     boundtest.Runner // nil means go test
	Bindings   []binding        // nil means defaultBindings
}

// Result is what a run found.
type Result struct {
	Violations   []Violation
	Pending, Ran []string
}

// Run executes the static rules and, unless StaticOnly, the bound tests.
func Run(ctx context.Context, o Options) (*Result, error) {
	res := &Result{Ran: []string{"EX1 static", "EX3 contract", "EX9 imports"}}
	if err := checkStatic(o.Root, res); err != nil {
		return nil, err
	}
	if err := checkContract(o.Root, res); err != nil {
		return nil, err
	}
	if !o.StaticOnly {
		if err := runBindings(ctx, o, res); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(res.Violations, func(a, b Violation) int {
		return strings.Compare(a.Check+" "+a.Where, b.Check+" "+b.Where)
	})
	return res, nil
}
