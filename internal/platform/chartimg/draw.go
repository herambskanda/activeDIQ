package chartimg

import (
	"bytes"
	"context"
	"encoding/xml"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"runtime"
	"strconv"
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

// SVG writes the scene as markup for the HTML export. It is built with encoding/xml tokens: every
// attribute value and text node is escaped by the encoder, and no markup is assembled from strings.
func (sc *Scene) SVG() []byte {
	var b bytes.Buffer
	e := xml.NewEncoder(&b)
	attr := func(k, v string) xml.Attr { return xml.Attr{Name: xml.Name{Local: k}, Value: v} }
	num := func(k string, v int) xml.Attr { return attr(k, strconv.Itoa(v)) }
	hex := func(c color.RGBA) xml.Attr { return attr("fill", "#"+hex2(c.R)+hex2(c.G)+hex2(c.B)) }
	start := func(name string, a ...xml.Attr) {
		_ = e.EncodeToken(xml.StartElement{Name: xml.Name{Local: name}, Attr: a})
	}
	end := func(name string) { _ = e.EncodeToken(xml.EndElement{Name: xml.Name{Local: name}}) }
	leaf := func(name string, a ...xml.Attr) { start(name, a...); end(name) }

	start("svg", attr("xmlns", "http://www.w3.org/2000/svg"), num("width", sc.W), num("height", sc.H),
		attr("viewBox", "0 0 "+strconv.Itoa(sc.W)+" "+strconv.Itoa(sc.H)), attr("role", "img"))
	start("title")
	_ = e.EncodeToken(xml.CharData(sc.Desc))
	end("title")
	leaf("rect", num("width", sc.W), num("height", sc.H), attr("fill", "#ffffff"))
	for _, r := range sc.Rects {
		leaf("rect", num("x", r.X), num("y", r.Y), num("width", r.W), num("height", r.H), hex(r.Fill))
	}
	for _, p := range sc.Polys {
		var pts []string
		for _, q := range p.Pts {
			pts = append(pts, frac(q.X)+","+frac(q.Y))
		}
		leaf("polygon", attr("points", strings.Join(pts, " ")), hex(p.Fill))
	}
	anchors := [...]string{"start", "middle", "end"}
	families := [...]string{"IBM Plex Sans", "IBM Plex Sans", "IBM Plex Mono"}
	for _, t := range sc.Texts {
		w := 400
		if t.Font == SansBold {
			w = 600
		}
		start("text", num("x", t.X), num("y", t.Y), attr("font-family", families[t.Font]+", sans-serif"), num("font-weight", w),
			num("font-size", t.Size), attr("text-anchor", anchors[t.Anchor]), hex(t.Fill))
		_ = e.EncodeToken(xml.CharData(t.Str))
		end("text")
	}
	end("svg")
	_ = e.Flush()
	return b.Bytes()
}

// frac prints a 1/64 pixel value with two decimals.
func frac(v int32) string {
	s := ""
	if v < 0 {
		s, v = "-", -v
	}
	return s + strconv.Itoa(int(v>>6)) + "." + string([]byte{'0' + byte((v&63)*100/64/10), '0' + byte((v&63)*100/64%10)})
}

func hex2(b byte) string { return string([]byte{"0123456789abcdef"[b>>4], "0123456789abcdef"[b&15]}) }
