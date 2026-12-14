package parserhost

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/migrationparser"
	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// These tests are of the host's protocol and clock logic. Their child is a goroutine over pipes and
// confines nothing; the sandbox is proven in sandbox_linux_test.go.
type pipeChild struct {
	inW  *io.PipeWriter
	outR *io.PipeReader
	inR  *io.PipeReader
	outW *io.PipeWriter
	done chan error
}

func (c *pipeChild) stdin() io.WriteCloser { return c.inW }
func (c *pipeChild) stdout() io.Reader     { return c.outR }
func (c *pipeChild) kill() {
	_ = c.inR.CloseWithError(io.ErrClosedPipe)
	_ = c.outW.Close()
}
func (c *pipeChild) finish() (bool, string, string, error) {
	c.kill()
	return <-c.done == nil, "", "", nil
}

func fake(t *testing.T, l Limits, parser func(in io.Reader, out io.Writer) error) *Host {
	t.Helper()
	h, err := New(Config{Binary: "/unused", Limits: l, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	h.launch = func(string, Limits) (child, error) {
		c := &pipeChild{done: make(chan error, 1)}
		c.inR, c.inW = io.Pipe()
		c.outR, c.outW = io.Pipe()
		go func() {
			err := parser(c.inR, c.outW)
			_ = c.outW.Close()
			c.done <- err
		}()
		return c, nil
	}
	return h
}

func serve(parse migrationparser.ParseFunc) func(io.Reader, io.Writer) error {
	return func(in io.Reader, out io.Writer) error {
		return migrationparser.Serve(in, out, map[string]migrationparser.ParseFunc{"csv": parse})
	}
}

func count(r io.Reader, _ wire.Job, emit func(wire.Record) error) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return emit(wire.Record{Ref: "n", Kind: "probe", Name: strings.Repeat("x", len(b)), Declared: wire.DeclaredExact})
}

func do(h *Host, src io.Reader) (names []string, err error) {
	err = h.Run(context.Background(), "job", wire.Job{Kind: "csv"}, src, func(r wire.Record) error {
		names = append(names, r.Name)
		return nil
	})
	return names, err
}

func breach(t *testing.T, err error, limit string) {
	t.Helper()
	var b *Breach
	if !errors.As(err, &b) || b.Limit != limit {
		t.Fatalf("err = %v, want breach %s", err, limit)
	}
}

type slow struct {
	chunks int
	wait   time.Duration
}

func (s *slow) Read(p []byte) (int, error) {
	if s.chunks == 0 {
		return 0, io.EOF
	}
	s.chunks--
	time.Sleep(s.wait)
	p[0] = 'a'
	return 1, nil
}

func TestWallTimeExcludesWaitingForTheSource(t *testing.T) {
	h := fake(t, Limits{WallTime: 200 * time.Millisecond}, serve(count))
	names, err := do(h, &slow{chunks: 4, wait: 150 * time.Millisecond}) // 600 ms of client waits
	if err != nil || len(names) != 1 || names[0] != "xxxx" {
		t.Fatalf("%q %v", names, err)
	}
	h = fake(t, Limits{WallTime: 100 * time.Millisecond}, func(in io.Reader, out io.Writer) error {
		_ = wire.Write(out, wire.TypeHello, []byte(`{"version":1}`))
		_, err := io.Copy(io.Discard, in)
		time.Sleep(time.Second)
		return err
	})
	_, err = do(h, strings.NewReader("a"))
	breach(t, err, LimitWallTime)
}

func TestOutputIsRefusedUnlessItMatchesTheSchema(t *testing.T) {
	ok := `{"ref":"r","kind":"k","name":"n","declared":"exact"}`
	for name, frames := range map[string][][2]string{
		"unknown member":    {{"record", `{"ref":"r","kind":"k","name":"n","declared":"exact","x":1}`}},
		"duplicate member":  {{"record", `{"ref":"r","ref":"s","kind":"k","name":"n","declared":"exact"}`}},
		"declared manual":   {{"record", `{"ref":"r","kind":"k","name":"n","declared":"manual"}`}},
		"changed, no diff":  {{"record", `{"ref":"r","kind":"k","name":"n","declared":"changed"}`}},
		"config not object": {{"record", `{"ref":"r","kind":"k","name":"n","declared":"exact","config":[1]}`}},
		"invalid utf-8":     {{"record", "{\"ref\":\"\xff\",\"kind\":\"k\",\"name\":\"n\",\"declared\":\"exact\"}"}},
		"wrong count":       {{"record", ok}, {"done", `{"records":2}`}},
		"after done":        {{"done", `{"records":0}`}, {"record", ok}},
		"second hello":      {{"hello", `{"version":1}`}},
		"bad error code":    {{"error", `{"code":"Has Content"}`}},
		"raw entry name":    {{"error", `{"code":"zip_ratio","where":{"entry":"a\u000ab"}}`}},
		"label with text":   {{"error", `{"code":"secret_column","where":{"label":"Hunter2!"}}`}},
	} {
		t.Run(name, func(t *testing.T) {
			h := fake(t, Limits{}, func(in io.Reader, out io.Writer) error {
				_ = wire.Write(out, wire.TypeHello, []byte(`{"version":1}`))
				_, _ = io.Copy(io.Discard, in)
				types := map[string]wire.Type{"hello": wire.TypeHello, "record": wire.TypeRecord, "done": wire.TypeDone, "error": wire.TypeError}
				for _, f := range frames {
					_ = wire.Write(out, types[f[0]], []byte(f[1]))
				}
				return nil
			})
			_, err := do(h, strings.NewReader("a"))
			breach(t, err, OutputInvalid)
		})
	}
	// A frame that announces more than its maximum is refused before anything is allocated.
	h := fake(t, Limits{}, func(in io.Reader, out io.Writer) error {
		_ = wire.Write(out, wire.TypeHello, []byte(`{"version":1}`))
		_, _ = io.Copy(io.Discard, in)
		_, err := out.Write([]byte{byte(wire.TypeRecord), 0xff, 0xff, 0xff, 0xff})
		return err
	})
	_, err := do(h, strings.NewReader("a"))
	breach(t, err, OutputInvalid)
	// Done before the whole file was handed over.
	h = fake(t, Limits{}, func(_ io.Reader, out io.Writer) error {
		_ = wire.Write(out, wire.TypeHello, []byte(`{"version":1}`))
		return wire.Write(out, wire.TypeDone, []byte(`{"records":0}`))
	})
	_, err = do(h, &slow{chunks: 3, wait: 50 * time.Millisecond})
	breach(t, err, OutputInvalid)
}

func TestSourceAndConsumerErrorsAreNotBreaches(t *testing.T) {
	boom := errors.New("boom")
	h := fake(t, Limits{}, serve(count))
	_, err := do(h, io.MultiReader(strings.NewReader("a"), errReader{boom}))
	var b *Breach
	if !errors.Is(err, boom) || errors.As(err, &b) {
		t.Fatalf("source: %v", err)
	}
	err = h.Run(context.Background(), "job", wire.Job{Kind: "csv"}, strings.NewReader("a"), func(wire.Record) error { return boom })
	if !errors.Is(err, boom) || errors.As(err, &b) {
		t.Fatalf("emit: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestOneParserPerJobAndAQueueBehindTheCeiling(t *testing.T) {
	release := make(chan struct{})
	running := make(chan struct{})
	var once sync.Once
	h := fake(t, Limits{}, serve(func(r io.Reader, _ wire.Job, _ func(wire.Record) error) error {
		once.Do(func() { close(running) })
		<-release
		_, err := io.Copy(io.Discard, r)
		return err
	}))
	first := make(chan error, 1)
	go func() { _, err := do(h, strings.NewReader("a")); first <- err }()
	<-running
	if _, err := do(h, strings.NewReader("a")); !errors.Is(err, ErrJobBusy) {
		t.Fatalf("same job: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := h.Run(ctx, "other", wire.Job{Kind: "csv"}, strings.NewReader("a"), func(wire.Record) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued job: %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

func TestKindAndLimits(t *testing.T) {
	h := fake(t, Limits{}, serve(count))
	if err := h.Run(context.Background(), "j", wire.Job{Kind: "db_dump"}, strings.NewReader(""), nil); !errors.Is(err, ErrKind) {
		t.Fatalf("db_dump: %v", err)
	}
	if h.limits != DefaultLimits() || h.limits.MemoryBytes != 512<<20 || h.limits.WallTime != 30*time.Minute {
		t.Fatalf("defaults: %+v", h.limits)
	}
	for _, l := range []Limits{{MemoryBytes: 513 << 20}, {WallTime: 31 * time.Minute}, {CPUs: 3}, {PIDs: -1}, {Records: 2_000_000}, {OutputBytes: 2 << 30}} {
		if _, err := New(Config{Binary: "/p", Limits: l}); err == nil {
			t.Errorf("%+v: a limit was raised", l)
		}
	}
	if _, err := New(Config{Binary: "relative"}); err == nil {
		t.Error("a relative binary path was accepted")
	}
}

// The parser chooses Code, Entry and Label; each can spell out a value of the file, and a Breach is what
// reaches the audit trail (ADR-0002: never a value).
func TestARefusalCarriesNoParserText(t *testing.T) {
	secrets := wire.Secrets{Attrs: []string{"unicodePwd"}, Labels: []string{"password"}}
	refuse := func(failure string) *Breach {
		t.Helper()
		h := fake(t, Limits{}, func(in io.Reader, out io.Writer) error {
			_ = wire.Write(out, wire.TypeHello, []byte(`{"version":1}`))
			_, _ = io.Copy(io.Discard, in)
			return wire.Write(out, wire.TypeError, []byte(failure))
		})
		err := h.Run(t.Context(), "job", wire.Job{Kind: "csv", Secrets: secrets}, strings.NewReader("a"),
			func(wire.Record) error { return nil })
		var b *Breach
		if !errors.As(err, &b) || b.Limit != ParserRejected {
			t.Fatalf("err = %v, want breach %s", err, ParserRejected)
		}
		return b
	}
	b := refuse(`{"code":"hunter2","where":{"entry":"\"Hunter2!\"","label":"hunter2","sheet":1,"row":2,"column":3}}`)
	if want := (wire.Location{Label: wire.CodeOther, Sheet: 1, Row: 2, Column: 3}); b.Code != wire.CodeOther || b.Where != want {
		t.Errorf("breach = %q %+v, want %q %+v", b.Code, b.Where, wire.CodeOther, want)
	}
	if said := strings.ToLower(b.Error() + " " + b.Where.String()); strings.Contains(said, "hunter") {
		t.Errorf("the parser's text is in %q", said)
	}
	for _, label := range []string{"password", "unicodepwd"} { // the job's own list entries are kept
		b = refuse(`{"code":"secret_column","where":{"label":"` + label + `"}}`)
		if b.Code != "secret_column" || b.Where.Label != label {
			t.Errorf("breach = %q %+v, want secret_column %s", b.Code, b.Where, label)
		}
	}
}

// Every code a shipped parser refuses with is in the closed vocabulary: none is recorded as "other".
func TestEveryParserCodeIsInTheVocabulary(t *testing.T) {
	files, err := filepath.Glob("../../../migrationparser/formats/*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`reject(?:At)?\("([^"]*)"`)
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range literal.FindAllStringSubmatch(string(src), -1) {
			found++
			if wire.ClosedCode(m[1]) != m[1] {
				t.Errorf("%s: code %q is not in the vocabulary", f, m[1])
			}
		}
	}
	if found == 0 {
		t.Fatal("no refusal found: the parser sources moved")
	}
}

// ADR-0002 item 4: no sandbox, no importer; Windows is refused even when its probe would pass.
func TestAdmit(t *testing.T) {
	failed := errors.New("no delegation")
	for _, c := range []struct {
		goos   string
		probe  error
		want   error
		probed bool
	}{
		{"linux", nil, nil, true},
		{"linux", failed, failed, true},
		{"windows", nil, ErrUnavailable, false},
	} {
		probed := false
		err := Admit(t.Context(), c.goos, func(context.Context) error { probed = true; return c.probe })
		if !errors.Is(err, c.want) || probed != c.probed {
			t.Errorf("Admit(%s, probe %v) = %v, probed %v", c.goos, c.probe, err, probed)
		}
	}
}
