package proc

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/corpus"
	"github.com/skenzeriq/activediq/internal/platform/corpus/corpustest"
)

var testLimits = ParserLimits{MemoryBytes: 64 << 20, CPUs: 1, PIDs: 16}

func TestCorpus(t *testing.T) {
	corpustest.Run(t, "go/proc", "proc", func(r corpus.Record) (corpus.Result, error) {
		_, err := StartParser(string(r.Inputs()[0]), testLimits, io.Discard)
		if errors.Is(err, ErrNotParserBinary) {
			return corpustest.Err("NotParserBinary"), nil
		}
		return corpus.Result{}, err
	})
}

func TestParserPathAcceptsTheShippedName(t *testing.T) {
	if p := filepath.Join(t.TempDir(), ParserBinaryName()); !parserBinary(p) {
		t.Fatalf("refused %q", p)
	}
}

func TestStartParserNeedsEveryLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), ParserBinaryName())
	for _, l := range []ParserLimits{{CPUs: 1, PIDs: 1}, {MemoryBytes: 1, PIDs: 1}, {MemoryBytes: 1, CPUs: 1}} {
		if _, err := StartParser(p, l, io.Discard); err == nil {
			t.Errorf("%+v started", l)
		}
	}
	if _, err := StartParser(p, testLimits, nil); err == nil {
		t.Error("started without a diagnostic writer")
	}
}

// Whatever is accepted is a clean path to the one binary.
func FuzzParserPath(f *testing.F) {
	corpustest.Seed(f, "proc")
	f.Fuzz(func(t *testing.T, in []byte) {
		p := string(in)
		if parserBinary(p) && (filepath.Base(p) != ParserBinaryName() || filepath.Clean(p) != p || !filepath.IsAbs(p) ||
			strings.ContainsAny(p, "\x00\r\n")) {
			t.Fatalf("accepted %q", p)
		}
	})
}
