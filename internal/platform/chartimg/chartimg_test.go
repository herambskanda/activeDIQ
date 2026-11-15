package chartimg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/golden.json (a reviewed change; records the Go version)")

func sample(n int) ([]string, []int64) {
	l, v := make([]string, n), make([]int64, n)
	for i := range l {
		l[i] = fmt.Sprintf("Department %03d", i)
		v[i] = int64((i*7919)%900 + 3)
	}
	return l, v
}

type tcase struct {
	name string
	spec Spec
}

// corpus is every chart type across the states of ADR-0014 CI2.
func corpus() []tcase {
	var cs []tcase
	for _, k := range []Kind{Bar, Column, Line, Donut} {
		l5, v5 := sample(5)
		l1000, v1000 := sample(1000)
		add := func(state string, s Spec) {
			s.Kind = k
			if s.Title == "" {
				s.Title = "Users per department"
			}
			cs = append(cs, tcase{k.String() + "/" + state, s})
		}
		add("normal", Spec{Labels: l5, Values: v5})
		add("empty", Spec{})
		add("single", Spec{Labels: []string{"Finance"}, Values: []int64{412}})
		add("all-none", Spec{Labels: []string{"(none)"}, Values: []int64{9000}})
		add("zeros", Spec{Labels: []string{"A", "B"}, Values: []int64{0, 0}})
		add("1000-groups", Spec{Labels: l1000, Values: v1000})
		add("cut-off", Spec{Labels: l5, Values: v5, Total: 25000})
		add("long-label", Spec{Labels: []string{strings.Repeat("Very long department name ", 12), "Short"}, Values: []int64{120, 80}})
		add("markup-label", Spec{Labels: []string{`<script>alert(1)</script>`, `=HYPERLINK("x")`, `"&'`}, Values: []int64{5, 9, 2}})
		add("wide-glyph", Spec{Labels: []string{"财务部", "Zoë 🙂", "a‮b\x00c"}, Values: []int64{5, 9, 2}})
		add("footer", Spec{Labels: l5, Values: v5, Footer: []string{"Report: Users per department  v3", "sha256: 0123456789abcdef", "as of 2026-11-15T10:00:00Z"}})
	}
	return cs
}

func pixelHash(t *testing.T, s Spec) string {
	t.Helper()
	img, err := RenderRGBA(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(img.Pix)
	return hex.EncodeToString(h[:])
}

type manifest struct {
	GoVersion string            `json:"go_version"`
	Pixels    map[string]string `json:"sha256_rgba"`
}

// TestGolden is CI2 and the per-case output CI3 compares across profiles.
func TestGolden(t *testing.T) {
	got := manifest{Pixels: map[string]string{}}
	for _, c := range corpus() {
		got.Pixels[c.name] = pixelHash(t, c.spec)
	}
	path := filepath.Join("testdata", "golden.json")
	if *update {
		got.GoVersion = goVersion()
		b, _ := json.MarshalIndent(got, "", "  ")
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want manifest
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(got.Pixels))
	for n := range got.Pixels {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if want.Pixels[n] != got.Pixels[n] {
			t.Errorf("%s: pixels differ from golden (golden recorded with %s)", n, want.Pixels[n])
		}
	}
	if len(want.Pixels) != len(got.Pixels) {
		t.Errorf("golden has %d cases, corpus has %d", len(want.Pixels), len(got.Pixels))
	}
	if os.Getenv("CHARTIMG_OUT") != "" { // CI3: per-case output for the cross-profile comparison
		b, _ := json.MarshalIndent(got, "", "  ")
		_ = os.WriteFile(os.Getenv("CHARTIMG_OUT"), b, 0o644)
	}
}

func TestDeterministic(t *testing.T) {
	for _, c := range corpus()[:11] {
		if a, b := pixelHash(t, c.spec), pixelHash(t, c.spec); a != b {
			t.Errorf("%s: two renders differ", c.name)
		}
	}
}

// TestSameBytesEverywhere is the CI5 premise: one render function, so the PDF, the PNG export and the
// mail image receive the same PNG bytes.
func TestPNGDecodesToRGBA(t *testing.T) {
	l, v := sample(5)
	spec := Spec{Kind: Column, Title: "t", Labels: l, Values: v}
	b, err := RenderPNG(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() != DefaultWidth || img.Bounds().Dy() != DefaultHeight {
		t.Fatalf("size %v", img.Bounds())
	}
	rgba, _ := RenderRGBA(context.Background(), spec)
	h1 := sha256.Sum256(rgba.Pix)
	h2 := pixelHash(t, spec)
	if hex.EncodeToString(h1[:]) != h2 {
		t.Fatal("RenderPNG and RenderRGBA draw different pixels")
	}
}

func TestChartIsNotBlank(t *testing.T) {
	l, v := sample(5)
	for _, k := range []Kind{Bar, Column, Line, Donut} {
		img, _ := RenderRGBA(context.Background(), Spec{Kind: k, Title: "x", Labels: l, Values: v})
		nonWhite := 0
		for i := 0; i < len(img.Pix); i += 4 {
			if img.Pix[i] != 0xff || img.Pix[i+1] != 0xff || img.Pix[i+2] != 0xff {
				nonWhite++
			}
		}
		if nonWhite < 2000 {
			t.Errorf("%s: only %d non-surface pixels", k, nonWhite)
		}
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	l, v := sample(3)
	tests := []struct {
		name string
		spec Spec
		want error
	}{
		{"kind", Spec{Labels: l, Values: v}, ErrKind},
		{"length", Spec{Kind: Bar, Labels: l, Values: v[:2]}, ErrData},
		{"negative", Spec{Kind: Bar, Labels: l, Values: []int64{1, -1, 1}}, ErrData},
		{"too wide", Spec{Kind: Bar, Width: MaxWidth + 1}, ErrSize},
		{"too tall", Spec{Kind: Bar, Height: MaxHeight + 1}, ErrSize},
		{"too small", Spec{Kind: Bar, Width: 10, Height: 10}, ErrSize},
	}
	for _, tc := range tests {
		if _, err := RenderPNG(ctx, tc.spec); !errors.Is(err, tc.want) {
			t.Errorf("%s: err %v, want %v", tc.name, err, tc.want)
		}
	}
	l2, v2 := sample(1001)
	if _, err := RenderPNG(ctx, Spec{Kind: Bar, Labels: l2, Values: v2}); !errors.Is(err, ErrTooMany) {
		t.Errorf("1001 groups: %v", err)
	}
	if _, err := RenderPNG(ctx, Spec{Kind: Bar, Width: MaxWidth, Height: MaxHeight, Labels: l, Values: v}); err != nil {
		t.Errorf("max size refused: %v", err)
	}
}

func TestContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l, v := sample(5)
	if _, err := RenderPNG(ctx, Spec{Kind: Line, Labels: l, Values: v}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	l, v := sample(1000)
	if _, err := RenderPNG(ctx, Spec{Kind: Line, Labels: l, Values: v}); err == nil {
		t.Fatal("expired deadline rendered")
	}
}

func TestSVGEscapesEverything(t *testing.T) {
	sc, err := Build(Spec{Kind: Bar, Title: `<img src=x onerror=1>`, Labels: []string{`</text><script>`, `"&'`}, Values: []int64{1, 2}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(sc.SVG())
	for _, bad := range []string{"<script", "<img", "</text><script"} {
		if strings.Contains(s, bad) {
			t.Errorf("SVG contains %q", bad)
		}
	}
	if !strings.Contains(s, "&lt;script&gt;") {
		t.Error("label not escaped")
	}
}

func TestCleanLabels(t *testing.T) {
	if got := clean("a\x00b‮c d\xff"); got != "a�b�c�d�" {
		t.Errorf("clean = %q", got)
	}
	if n := len([]rune(clean(strings.Repeat("x", 1000)))); n != MaxLabelRunes+1 {
		t.Errorf("long label = %d runes", n)
	}
}

func TestDescriptionCarriesNumbers(t *testing.T) {
	sc, _ := Build(Spec{Kind: Bar, Title: "T", Labels: []string{"Finance"}, Values: []int64{1412}})
	if !strings.Contains(sc.Desc, "Finance: 1,412") {
		t.Errorf("desc = %q", sc.Desc)
	}
}

func TestOtherBucketReconciles(t *testing.T) {
	l, v := sample(100)
	sc, _ := Build(Spec{Kind: Bar, Title: "T", Labels: l, Values: v})
	if !strings.Contains(sc.Desc, "(other: 77 groups)") {
		t.Errorf("no other bucket: %s", sc.Desc)
	}
	_, dv, _ := collapse(Bar, l, v, 100)
	if sum(dv) != sum(v) || len(dv) != MaxDrawn {
		t.Errorf("collapsed sum %d len %d, want %d %d", sum(dv), len(dv), sum(v), MaxDrawn)
	}
}

func TestTrig(t *testing.T) {
	for _, tc := range []struct {
		u    int64
		want int64
	}{{0, 0}, {quarter, q30One}, {2 * quarter, 0}, {3 * quarter, -q30One}, {quarter / 2, 759250125}} {
		got := sinQ30(tc.u)
		if d := got - tc.want; d < -64 || d > 64 {
			t.Errorf("sin(%d) = %d, want %d", tc.u, got, tc.want)
		}
	}
	if isqrt(0) != 0 || isqrt(99) != 9 || isqrt(100) != 10 || isqrt(1<<62) != 1<<31 {
		t.Error("isqrt")
	}
}

func TestNiceMax(t *testing.T) {
	for _, tc := range []struct{ in, axis, step int64 }{{0, 4, 1}, {3, 3, 1}, {5, 5, 1}, {6, 6, 2}, {412, 500, 100}, {1412, 1500, 500}} {
		a, s := niceMax(tc.in)
		if a != tc.axis || s != tc.step {
			t.Errorf("niceMax(%d) = %d,%d want %d,%d", tc.in, a, s, tc.axis, tc.step)
		}
	}
}

func TestFontFilesPinned(t *testing.T) {
	want := map[string]string{
		"fonts/IBMPlexSans-Regular.ttf":  "b47ebd72b5ce53b60f909033ff84d6fc12358cc147e2981f8c321ad3f36246b6",
		"fonts/IBMPlexSans-SemiBold.ttf": "c51119b25f4a296da2b66edf3201b9aa1735091ed7efc1fca0313346f3851a4d",
		"fonts/IBMPlexMono-Regular.ttf":  "7c6fbddca4b700be918f5f6183d9bd4464fa427fe435f0b480d77fe2bb8c5a43",
	}
	for p, h := range want {
		b, err := fontFS.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != h {
			t.Errorf("%s changed (SHA-256 %x)", p, sum)
		}
	}
	for _, f := range []string{"fonts/OFL-IBM-Plex-Sans.txt", "fonts/OFL-IBM-Plex-Mono.txt"} {
		if b, err := os.ReadFile(f); err != nil || !bytes.Contains(b, []byte("SIL OPEN FONT LICENSE")) {
			t.Errorf("%s missing or not the OFL: %v", f, err)
		}
	}
}

func TestPNGSizeLimit(t *testing.T) {
	l, v := sample(1000)
	b, err := RenderPNG(context.Background(), Spec{Kind: Line, Labels: l, Values: v, Width: MaxWidth, Height: MaxHeight})
	if err != nil || len(b) > MaxPNGBytes {
		t.Fatalf("err %v size %d", err, len(b))
	}
}

func BenchmarkRender1000Line(b *testing.B) {
	l, v := sample(1000)
	for i := 0; i < b.N; i++ {
		if _, err := RenderPNG(context.Background(), Spec{Kind: Line, Title: "x", Labels: l, Values: v}); err != nil {
			b.Fatal(err)
		}
	}
}

func goVersion() string { return runtimeVersion() }

func TestSVGIsWellFormedAndOnlyKnownElements(t *testing.T) {
	l, v := sample(5)
	for _, k := range []Kind{Bar, Column, Line, Donut} {
		sc, err := Build(Spec{Kind: k, Title: `<x>&"`, Labels: append(l[:4:4], "</text><script>"), Values: v})
		if err != nil {
			t.Fatal(err)
		}
		dec := xml.NewDecoder(bytes.NewReader(sc.SVG()))
		known := map[string]bool{"svg": true, "title": true, "rect": true, "polygon": true, "text": true}
		for {
			tok, err := dec.Token()
			if err != nil {
				if err.Error() != "EOF" {
					t.Fatalf("%s: %v", k, err)
				}
				break
			}
			if se, ok := tok.(xml.StartElement); ok && !known[se.Name.Local] {
				t.Errorf("%s: unexpected element %q", k, se.Name.Local)
			}
		}
	}
}
