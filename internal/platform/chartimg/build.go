package chartimg

import (
	"fmt"
	"image/color"

	"golang.org/x/image/font"
)

const (
	padX     = 32
	titleY   = 40
	capSize  = 13
	tickSize = 13
	valSize  = 13
	labSize  = 14
)

type builder struct {
	sc *Scene
	fs faces
}

func (b *builder) text(x, y int, s string, f Font, size int, c color.RGBA, a Anchor) {
	b.sc.Texts = append(b.sc.Texts, Text{X: x, Y: y, Str: s, Font: f, Size: size, Fill: c, Anchor: a})
}

func (b *builder) rect(x, y, w, h int, c color.RGBA) {
	if w > 0 && h > 0 {
		b.sc.Rects = append(b.sc.Rects, Rect{x, y, w, h, c})
	}
}

// width is the advance of s in whole pixels, rounded up.
func (b *builder) width(s string, f Font, size int) int {
	fc, err := b.fs.get(f, size)
	if err != nil {
		return 0
	}
	return int((font.MeasureString(fc, s) + 63) >> 6)
}

// fit cuts s with an ellipsis so it is at most max pixels wide.
func (b *builder) fit(s string, f Font, size, max int) string {
	if b.width(s, f, size) <= max {
		return s
	}
	rs := []rune(s)
	for n := len(rs) - 1; n > 0; n-- {
		t := string(rs[:n]) + "…"
		if b.width(t, f, size) <= max {
			return t
		}
	}
	return "…"
}

// Build lays the chart out. It does no drawing.
func Build(s Spec) (*Scene, error) {
	w, h, err := s.size()
	if err != nil {
		return nil, err
	}
	if s.Kind < Bar || s.Kind > Donut {
		return nil, ErrKind
	}
	if len(s.Labels) != len(s.Values) {
		return nil, ErrData
	}
	if len(s.Labels) > MaxGroups {
		return nil, ErrTooMany
	}
	for _, v := range s.Values {
		if v < 0 {
			return nil, ErrData
		}
	}
	labels := make([]string, len(s.Labels))
	for i, l := range s.Labels {
		labels[i] = clean(l)
	}
	values := append([]int64(nil), s.Values...)
	total := s.Total
	if total < len(labels) {
		total = len(labels)
	}

	b := &builder{sc: &Scene{W: w, H: h}, fs: faces{}}
	defer b.fs.close()

	// Footer block height first, so the plot area is what remains.
	footH := 0
	if len(s.Footer) > 0 {
		footH = 14 + 18*len(s.Footer)
	}
	b.text(padX, titleY, b.fit(clean(s.Title), SansBold, 20, w-2*padX), SansBold, 20, colText, Start)

	drawn, dvals, note := collapse(s.Kind, labels, values, total)
	b.sc.Desc = s.describe(drawn, dvals)
	if note != "" {
		b.text(padX, titleY+22, note, Sans, capSize, colText3, Start)
	}
	top := titleY + 36
	plot := plotArea{x: padX, y: top, w: w - 2*padX, h: h - top - footH - 16}
	switch {
	case len(drawn) == 0 || sum(dvals) == 0 && s.Kind == Donut:
		b.text(w/2, plot.y+plot.h/2, "No data", Sans, 16, colText3, Middle)
	case s.Kind == Bar:
		b.bar(plot, drawn, dvals)
	case s.Kind == Column:
		b.column(plot, drawn, dvals)
	case s.Kind == Line:
		b.line(plot, drawn, dvals)
	case s.Kind == Donut:
		b.donut(plot, drawn, dvals)
	}
	if len(s.Footer) > 0 {
		fy := h - footH
		b.rect(padX, fy, w-2*padX, 1, colLine)
		for i, l := range s.Footer {
			b.text(padX, fy+14+18*i+12, b.fit(clean(l), Mono, 12, w-2*padX), Mono, 12, colText3, Start)
		}
	}
	return b.sc, nil
}

type plotArea struct{ x, y, w, h int }

func sum(v []int64) (t int64) {
	for _, x := range v {
		t += x
	}
	return
}

// collapse keeps the first MaxDrawn categories of a bar, column or donut and sums the rest into
// "(other)", returning the caption that says so. A line keeps every point.
func collapse(k Kind, labels []string, values []int64, total int) ([]string, []int64, string) {
	if k == Line || len(labels) <= MaxDrawn {
		note := ""
		if total > len(labels) {
			note = fmt.Sprintf("%s of %s groups shown; the table has the rest", thousands(int64(len(labels))), thousands(int64(total)))
		}
		return labels, values, note
	}
	l := append([]string(nil), labels[:MaxDrawn-1]...)
	v := append([]int64(nil), values[:MaxDrawn-1]...)
	l = append(l, fmt.Sprintf("(other: %s groups)", thousands(int64(total-(MaxDrawn-1)))))
	v = append(v, sum(values[MaxDrawn-1:]))
	return l, v, fmt.Sprintf("%d of %s groups drawn; the rest are summed as (other)", MaxDrawn-1, thousands(int64(total)))
}

// niceMax returns an axis maximum and step: step is 1, 2 or 5 times a power of ten, at most 5 steps.
func niceMax(maxv int64) (axis, step int64) {
	if maxv <= 0 {
		return 4, 1
	}
	step = 1
	for {
		for _, m := range []int64{1, 2, 5} {
			s := step * m
			if (maxv+s-1)/s <= 5 {
				return ((maxv + s - 1) / s) * s, s
			}
		}
		step *= 10
	}
}

func maxOf(v []int64) (m int64) {
	for _, x := range v {
		m = max(m, x)
	}
	return
}

func (b *builder) valueAxisV(p plotArea, axis, step int64, left, bottom int) (x0, y0, w, h int) {
	x0, y0 = p.x+left, p.y+8
	w, h = p.w-left, p.h-bottom-8
	for t := int64(0); t <= axis; t += step {
		y := y0 + h - int(int64(h)*t/axis)
		b.rect(x0, y, w, 1, colLine)
		b.text(x0-8, y+5, thousands(t), Sans, tickSize, colText3, End)
	}
	return
}

func (b *builder) column(p plotArea, labels []string, vals []int64) {
	axis, step := niceMax(maxOf(vals))
	left := b.width(thousands(axis), Sans, tickSize) + 16
	x0, y0, w, h := b.valueAxisV(p, axis, step, left, 36)
	n := len(labels)
	slot := w / n
	barW := max(2, slot*6/10)
	for i := range labels {
		bx := x0 + i*slot + (slot-barW)/2
		bh := int(int64(h) * vals[i] / axis)
		if vals[i] > 0 {
			bh = max(bh, 1)
		}
		b.rect(bx, y0+h-bh, barW, bh, colSignal)
		if slot >= 44 {
			b.text(bx+barW/2, y0+h-bh-6, thousands(vals[i]), Sans, valSize, colText, Middle)
		}
		if slot >= 64 || i%(64/max(slot, 1)+1) == 0 {
			b.text(x0+i*slot+slot/2, y0+h+22, b.fit(labels[i], Sans, tickSize, max(slot*2-6, 40)), Sans, tickSize, colText2, Middle)
		}
	}
	b.rect(x0, y0+h, w, 1, colText3)
}

func (b *builder) bar(p plotArea, labels []string, vals []int64) {
	axis, step := niceMax(maxOf(vals))
	labW := 0
	for _, l := range labels {
		labW = max(labW, b.width(l, Sans, labSize))
	}
	labW = min(labW, p.w/3)
	valW := b.width(thousands(maxOf(vals)), Sans, valSize) + 12
	x0 := p.x + labW + 16
	w := p.w - labW - 16 - valW
	n := len(labels)
	rowH := min(p.h/n, 44)
	for t := int64(0); t <= axis; t += step {
		b.rect(x0+int(int64(w)*t/axis), p.y, 1, rowH*n, colLine)
	}
	for i := range labels {
		y := p.y + i*rowH
		bh := max(rowH*6/10, 2)
		bw := int(int64(w) * vals[i] / axis)
		if vals[i] > 0 {
			bw = max(bw, 1)
		}
		by := y + (rowH-bh)/2
		b.rect(x0, by, bw, bh, colSignal)
		b.text(x0-10, by+bh/2+5, b.fit(labels[i], Sans, labSize, labW), Sans, labSize, colText2, End)
		b.text(x0+bw+8, by+bh/2+5, thousands(vals[i]), Sans, valSize, colText, Start)
	}
	b.rect(x0, p.y, 1, rowH*n, colText3)
}

func (b *builder) line(p plotArea, labels []string, vals []int64) {
	axis, step := niceMax(maxOf(vals))
	left := b.width(thousands(axis), Sans, tickSize) + 16
	x0, y0, w, h := b.valueAxisV(p, axis, step, left, 36)
	n := len(labels)
	px := func(i int) int32 {
		if n == 1 {
			return int32((x0 + w/2) * 64)
		}
		return int32(x0*64) + int32(int64(w-1)*64*int64(i)/int64(n-1))
	}
	py := func(i int) int32 { return int32(y0*64) + int32(int64(h)*64) - int32(int64(h)*64*vals[i]/axis) }
	thick := int32(3 * 64)
	for i := 1; i < n; i++ {
		b.segment(px(i-1), py(i-1), px(i), py(i), thick, colSignal)
	}
	every := n/12 + 1
	for i := 0; i < n; i++ {
		x, y := px(i), py(i)
		b.sc.Polys = append(b.sc.Polys, Poly{Pts: []Pt{{x - 4*64, y}, {x, y - 4*64}, {x + 4*64, y}, {x, y + 4*64}}, Fill: colSignal})
		if i%every == 0 || i == n-1 {
			b.text(int(x/64), y0+h+22, b.fit(labels[i], Sans, tickSize, max(w/min(n, 12), 40)), Sans, tickSize, colText2, Middle)
		}
	}
	if n <= 12 {
		for i := 0; i < n; i++ {
			b.text(int(px(i)/64), int(py(i)/64)-10, thousands(vals[i]), Sans, valSize, colText, Middle)
		}
	}
	b.rect(x0, y0+h, w, 1, colText3)
}

// segment adds a thick line as a quadrilateral. Offsets use an integer square root.
func (b *builder) segment(x0, y0, x1, y1, thick int32, c color.RGBA) {
	dx, dy := int64(x1-x0), int64(y1-y0)
	l := isqrt(dx*dx + dy*dy)
	if l == 0 {
		return
	}
	nx, ny := int32(-dy*int64(thick)/2/l), int32(dx*int64(thick)/2/l)
	b.sc.Polys = append(b.sc.Polys, Poly{Pts: []Pt{{x0 + nx, y0 + ny}, {x1 + nx, y1 + ny}, {x1 - nx, y1 - ny}, {x0 - nx, y0 - ny}}, Fill: c})
}

func (b *builder) donut(p plotArea, labels []string, vals []int64) {
	total := sum(vals)
	size := min(p.h, p.w/2)
	rOut := int64(size / 2)
	rIn := rOut * 6 / 10
	cx, cy := int64(p.x)+rOut+8, int64(p.y)+int64(p.h)/2
	var acc int64
	for i, v := range vals {
		if v == 0 {
			continue
		}
		a0 := acc * turn / total
		acc += v
		a1 := acc * turn / total
		if i == len(vals)-1 {
			a1 = turn
		}
		b.sc.Polys = append(b.sc.Polys, Poly{Pts: sector(cx, cy, rIn, rOut, a0, a1), Fill: sliceColour(i, len(vals), labels[i])})
	}
	b.text(int(cx), int(cy)+8, thousands(total), SansBold, 24, colText, Middle)
	// Legend: every slice is named and valued, so colour is never the only carrier.
	lx := int(cx+rOut) + 40
	rowH := min(28, p.h/len(labels))
	ly := p.y + (p.h-rowH*len(labels))/2
	for i := range labels {
		y := ly + i*rowH
		b.rect(lx, y+rowH/2-6, 12, 12, sliceColour(i, len(vals), labels[i]))
		pct := vals[i] * 1000 / total
		val := fmt.Sprintf("%s  (%d.%d%%)", thousands(vals[i]), pct/10, pct%10)
		vw := b.width(val, Sans, valSize)
		b.text(p.x+p.w, y+rowH/2+5, val, Sans, valSize, colText, End)
		b.text(lx+22, y+rowH/2+5, b.fit(labels[i], Sans, labSize, p.x+p.w-lx-22-vw-16), Sans, labSize, colText2, Start)
	}
}

func sliceColour(i, n int, label string) color.RGBA {
	if i == n-1 && n == MaxDrawn && len(label) > 6 && label[:6] == "(other" {
		return colOther
	}
	return palette[i%len(palette)]
}

// sector is the polygon of an annular sector between angles a0 and a1 (turn units).
func sector(cx, cy, rIn, rOut, a0, a1 int64) []Pt {
	const stepU = 256
	pt := func(r, a int64) Pt {
		return Pt{int32(cx*64 + r*64*sinQ30(a)>>30), int32(cy*64 - r*64*cosQ30(a)>>30)}
	}
	var pts []Pt
	for a := a0; ; a += stepU {
		if a > a1 {
			a = a1
		}
		pts = append(pts, pt(rOut, a))
		if a == a1 {
			break
		}
	}
	for a := a1; ; a -= stepU {
		if a < a0 {
			a = a0
		}
		pts = append(pts, pt(rIn, a))
		if a == a0 {
			break
		}
	}
	return pts
}

