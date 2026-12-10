//go:build linux

package proc

import (
	"math/rand"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/corpus/corpustest"
)

// TestConstantArgv is FF-SP8: for hostile and mutated paths, a path that is accepted yields exactly the
// launcher's constant argv with that path as its last element; a refused one starts nothing.
func TestConstantArgv(t *testing.T) {
	pool := append(corpustest.HostileStrings(t, "proc"), "/opt/activediq/"+ParserBinaryName())
	corpustest.ConstantArgv(t, corpustest.ArgvSpec{
		Impl: "go/proc",
		Gen: func(rng *rand.Rand) any {
			s := pool[rng.Intn(len(pool))]
			if rng.Intn(2) == 0 {
				s = corpustest.Mutate(rng, s)
			}
			return s
		},
		Observe: func(req any) ([]string, error) {
			path := req.(string)
			if !parserBinary(path) {
				return nil, ErrNotParserBinary
			}
			return stageCommand(path).Args, nil
		},
		Template: func(req any) []corpustest.Elem {
			return []corpustest.Elem{corpustest.C("/proc/self/exe"), corpustest.C(stageArg), corpustest.C(req.(string))}
		},
	})
}
