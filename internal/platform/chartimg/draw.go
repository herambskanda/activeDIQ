package chartimg

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"runtime"
	"strings"
	"time"

	"golang.org/x/image/font"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

// DefaultDeadline bounds one render when the caller's context has none (ADR-0014 decision 8).
const DefaultDeadline = 5 * time.Second

var slots = make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))

// acquire takes a render slot (at most GOMAXPROCS/2 renders at once) or fails with the context's error.
func acquire(ctx context.Context) (func(), error) {
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Rasterize draws the scene. The image is opaque RGBA on the surface colour.
func (sc *Scene) Rasterize(ctx context.Context) (*image.RGBA, error) {
	img := image.NewRGBA(image.Rect(0, 0, sc.W, sc.H))
	draw.Draw(img, img.Bounds(), image.NewUniform(colSurface), image.Point{}, draw.Src)
	for _, r := range sc.Rects {
		draw.Draw(img, image.Rect(r.X, r.Y, r.X+r.W, r.Y+r.H).Intersect(img.Bounds()), image.NewUniform(r.Fill), image.Point{}, draw.Src)
	}
	var rz vector.Rasterizer
	for i, p := range sc.Polys {
		if i%32 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		fillPoly(&rz, img, p)
	}
	fs := faces{}
	defer fs.close()
	for i, t := range sc.Texts {
		if i%32 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		fc, err := fs.get(t.Font, t.Size)
		if err != nil {
			return nil, err
		}
		x := fixed.I(t.X)
		switch t.Anchor {
		case Middle:
			x -= font.MeasureString(fc, t.Str) / 2
		case End:
			x -= font.MeasureString(fc, t.Str)
		}
		d := font.Drawer{Dst: img, Src: image.NewUniform(t.Fill), Face: fc, Dot: fixed.Point26_6{X: x, Y: fixed.I(t.Y)}}
		d.DrawString(t.Str)
	}
	return img, nil
}

// fillPoly draws one polygon through a rasteriser sized to its bounding box.
func fillPoly(rz *vector.Rasterizer, img *image.RGBA, p Poly) {
	if len(p.Pts) < 3 {
		return
	}
	minX, minY, maxX, maxY := p.Pts[0].X, p.Pts[0].Y, p.Pts[0].X, p.Pts[0].Y
	for _, q := range p.Pts {
		minX, maxX = min(minX, q.X), max(maxX, q.X)
		minY, maxY = min(minY, q.Y), max(maxY, q.Y)
	}
	bb := image.Rect(int(minX>>6), int(minY>>6), int(maxX>>6)+2, int(maxY>>6)+2).Intersect(img.Bounds())
	if bb.Empty() {
		return
	}
	rz.Reset(bb.Dx(), bb.Dy())
	// Coordinates are int32/64: one exact division per value, then a subtraction. No multiply-add.
	pf := func(q Pt) (float32, float32) {
		return float32(q.X-int32(bb.Min.X)*64) / 64, float32(q.Y-int32(bb.Min.Y)*64) / 64
	}
	x, y := pf(p.Pts[0])
	rz.MoveTo(x, y)
	for _, q := range p.Pts[1:] {
		x, y = pf(q)
		rz.LineTo(x, y)
	}
	rz.ClosePath()
	rz.Draw(img, bb, image.NewUniform(p.Fill), image.Point{})
}

// PNG encodes the rasterised scene. The result is at most MaxPNGBytes.
func (sc *Scene) PNG(ctx context.Context) ([]byte, error) {
	img, err := sc.Rasterize(ctx)
	if err != nil {
		return nil, err
	}
	return encodePNG(img)
}

func encodePNG(img *image.RGBA) ([]byte, error) {
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil, err
	}
	if buf.Len() > MaxPNGBytes {
		return nil, ErrTooLarge
	}
	return buf.Bytes(), nil
}

func withDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, DefaultDeadline)
}

// RenderRGBA builds and draws the chart.
func RenderRGBA(ctx context.Context, s Spec) (*image.RGBA, error) {
	ctx, cancel := withDeadline(ctx)
	defer cancel()
	release, err := acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	sc, err := Build(s)
	if err != nil {
		return nil, err
	}
	return sc.Rasterize(ctx)
}

// RenderPNG builds, draws and encodes the chart. The PDF, the PNG export and the mail inline image
// all come from here, so they carry the same pixels (CI5).
func RenderPNG(ctx context.Context, s Spec) ([]byte, error) {
	img, err := RenderRGBA(ctx, s)
	if err != nil {
		return nil, err
	}
	return encodePNG(img)
}

// SVG writes the scene as markup for the HTML export. Every string goes through the XML escaper;
// there is no other path from data to markup.
func (sc *Scene) SVG() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img"><title>%s</title>`,
		sc.W, sc.H, sc.W, sc.H, xmlEscape(sc.Desc))
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, sc.W, sc.H)
	for _, r := range sc.Rects {
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" fill="#%02x%02x%02x"/>`, r.X, r.Y, r.W, r.H, r.Fill.R, r.Fill.G, r.Fill.B)
	}
	for _, p := range sc.Polys {
		b.WriteString(`<polygon points="`)
		for i, q := range p.Pts {
			if i > 0 {
				b.WriteByte(' ')
			}
			fmt.Fprintf(&b, "%d.%02d,%d.%02d", q.X>>6, (q.X&63)*100/64, q.Y>>6, (q.Y&63)*100/64)
		}
		fmt.Fprintf(&b, `" fill="#%02x%02x%02x"/>`, p.Fill.R, p.Fill.G, p.Fill.B)
	}
	anchors := [...]string{"start", "middle", "end"}
	families := [...]string{"IBM Plex Sans", "IBM Plex Sans", "IBM Plex Mono"}
	for _, t := range sc.Texts {
		w := 400
		if t.Font == SansBold {
			w = 600
		}
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-family="%s, sans-serif" font-weight="%d" font-size="%d" text-anchor="%s" fill="#%02x%02x%02x">%s</text>`,
			t.X, t.Y, families[t.Font], w, t.Size, anchors[t.Anchor], t.Fill.R, t.Fill.G, t.Fill.B, xmlEscape(t.Str))
	}
	b.WriteString(`</svg>`)
	return []byte(b.String())
}

var xmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")

func xmlEscape(s string) string { return xmlEscaper.Replace(s) }
