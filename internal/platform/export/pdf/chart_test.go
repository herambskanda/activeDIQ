package pdf

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/chartimg"
	"github.com/skenzeriq/activediq/internal/platform/export"
	"github.com/skenzeriq/activediq/internal/platform/export/pdf/pdftest"
)

func chartSpec() chartimg.Spec {
	return chartimg.Spec{Kind: chartimg.Column, Title: "Users per department",
		Labels: []string{"Finance", "HR", "IT"}, Values: []int64{412, 120, 977}}
}

// The PDF's chart pixels are the renderer's pixels (ADR-0014 decision 5, CI5).
func TestChartPixelsEqualRenderer(t *testing.T) {
	img, err := chartimg.RenderRGBA(context.Background(), chartSpec())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := render(t, Options{Title: "T", Chart: img, About: []export.AboutLine{{Label: "Report", Value: "x"}}},
		[]export.Column{{Label: "Dept"}}, []export.Cell{export.Text("Finance")})
	doc := pdftest.Parse(t, raw)
	var found *pdftest.Object
	for _, o := range doc.Objs {
		if strings.Contains(o.Dict, "/Subtype /Image") {
			if found != nil {
				t.Fatal("more than one image")
			}
			found = o
		}
	}
	if found == nil {
		t.Fatal("no image XObject")
	}
	b := img.Bounds()
	if !strings.Contains(found.Dict, "/Width 1200 /Height 640") || !strings.Contains(found.Dict, "/DeviceRGB") {
		t.Fatalf("dict %q", found.Dict)
	}
	want := make([]byte, 0, b.Dx()*b.Dy()*3)
	for i := 0; i < len(img.Pix); i += 4 {
		want = append(want, img.Pix[i], img.Pix[i+1], img.Pix[i+2])
	}
	if !bytes.Equal(found.Stream, want) {
		t.Fatal("embedded pixels differ from the renderer's pixels")
	}
	for _, o := range doc.Objs {
		if strings.Contains(string(o.Stream), "/Im1 Do") {
			if !strings.Contains(string(o.Stream), "q 600.00 0 0 320.00 ") { // 2 pixels per point
				t.Fatalf("placement %q", o.Stream)
			}
			return
		}
	}
	t.Fatal("no page draws the chart")
}

func TestChartPageBreakAndTextStillThere(t *testing.T) {
	img, _ := chartimg.RenderRGBA(context.Background(), chartSpec())
	var about []export.AboutLine
	for i := 0; i < 30; i++ { // pushes the chart past the room left on page 1
		about = append(about, export.AboutLine{Label: "Line", Value: "value"})
	}
	raw, _ := render(t, Options{Title: "T", Chart: img, About: about}, []export.Column{{Label: "Dept"}}, []export.Cell{export.Text("Finance")})
	doc := pdftest.Parse(t, raw)
	if n := len(doc.Pages(t)); n < 2 {
		t.Fatalf("pages = %d", n)
	}
	if !strings.Contains(strings.Join(pdftest.Text(t, raw), "\n"), "Finance") {
		t.Fatal("table text lost")
	}
	doc.AssertNoActions(t)
}

func TestChartAlphaFlattenedOnWhite(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 2, 1))
	img.Set(0, 0, color.NRGBA{0, 0, 0, 0})
	img.Set(1, 0, color.NRGBA{0, 0, 0, 255})
	raw, _ := render(t, Options{Chart: img}, []export.Column{{Label: "A"}}, []export.Cell{export.Text("x")})
	for _, o := range pdftest.Parse(t, raw).Objs {
		if strings.Contains(o.Dict, "/Subtype /Image") && !bytes.Equal(o.Stream, []byte{255, 255, 255, 0, 0, 0}) {
			t.Fatalf("pixels %v", o.Stream)
		}
	}
}

func TestChartSizeRefused(t *testing.T) {
	_, err := NewWriter(&bytes.Buffer{}, Options{Chart: image.NewRGBA(image.Rect(0, 0, 2401, 1600))})
	if err != ErrChartSize {
		t.Fatalf("err %v", err)
	}
	_, err = NewWriter(&bytes.Buffer{}, Options{Chart: image.NewRGBA(image.Rect(0, 0, 0, 0))})
	if err != ErrChartSize {
		t.Fatalf("empty: %v", err)
	}
}

func TestNoChartNoImage(t *testing.T) {
	raw, _ := render(t, Options{}, []export.Column{{Label: "A"}}, []export.Cell{export.Text("x")})
	if bytes.Contains(raw, []byte("/Subtype /Image")) || bytes.Contains(raw, []byte("/XObject")) {
		t.Fatal("image without a chart")
	}
}
