package chartpng

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"image/png"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/chartimg"
	"github.com/skenzeriq/activediq/internal/platform/export"
)

var spec = chartimg.Spec{Kind: chartimg.Bar, Title: "Users per department", Labels: []string{"Finance", "IT"}, Values: []int64{412, 977}}

func TestWritePNGWithFooter(t *testing.T) {
	about := []export.AboutLine{{Label: "Report", Value: "users-by-department v3"}, {Label: "SHA-256", Value: "abc123"}, {Label: "As of", Value: "2026-11-15T10:00:00Z"}}
	var b bytes.Buffer
	if err := Write(context.Background(), &b, spec, about); err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(&b)
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() != chartimg.DefaultWidth || img.Bounds().Dy() != chartimg.DefaultHeight {
		t.Fatalf("size %v", img.Bounds())
	}
	// The footer changes the image: it is not the footer-less render.
	var with bytes.Buffer
	_ = Write(context.Background(), &with, spec, about)
	if sha256.Sum256(with.Bytes()) == sha256.Sum256(mustPNG(t, spec)) {
		t.Fatal("footer not drawn")
	}
}

func mustPNG(t *testing.T, s chartimg.Spec) []byte {
	b, err := chartimg.RenderPNG(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFooterLines(t *testing.T) {
	got := Footer([]export.AboutLine{{Label: " A ", Value: "b"}})
	if len(got) != 1 || got[0] != "A: b" {
		t.Fatalf("%q", got)
	}
	var many []export.AboutLine
	for i := 0; i < 30; i++ {
		many = append(many, export.AboutLine{Label: fmt.Sprint("L", i), Value: "v"})
	}
	g := Footer(many)
	if len(g) != MaxFooterLines || g[len(g)-1] != "… 19 more lines are in the other export formats" {
		t.Fatalf("%d %q", len(g), g[len(g)-1])
	}
}

func TestFooterCarriesNoMarkupPath(t *testing.T) {
	var b bytes.Buffer
	err := Write(context.Background(), &b, spec, []export.AboutLine{{Label: "<b>x</b>", Value: "=1+1\x00‮"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(&b); err != nil {
		t.Fatal(err)
	}
}
