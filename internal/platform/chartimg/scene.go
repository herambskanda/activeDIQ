package chartimg

import (
	"image/color"
)

// Font selects one of the three embedded faces.
type Font uint8

const (
	Sans Font = iota
	SansBold
	Mono
)

// Anchor is the horizontal alignment of a text run at its X.
type Anchor uint8

const (
	Start Anchor = iota
	Middle
	End
)

// Pt is a polygon vertex in 1/64 pixel.
type Pt struct{ X, Y int32 }

// Rect is a filled axis-aligned rectangle in whole pixels.
type Rect struct {
	X, Y, W, H int
	Fill       color.RGBA
}

// Poly is a filled polygon (non-zero winding, anti-aliased).
type Poly struct {
	Pts  []Pt
	Fill color.RGBA
}

// Text is one run at a baseline. Str is already sanitised and, when needed, cut to fit.
type Text struct {
	X, Y   int
	Str    string
	Font   Font
	Size   int
	Fill   color.RGBA
	Anchor Anchor
}

// Scene is a drawable chart. Items draw in order: rectangles, polygons, then text, each in the order
// given, so layout code controls z-order by item type only.
type Scene struct {
	W, H  int
	Rects []Rect
	Polys []Poly
	Texts []Text
	// Desc is the text description of the chart (FR-GC-11), carried into the SVG.
	Desc string
}

// Design-system tokens (web/src/ds/tokens.css, light theme). Charts are always drawn on the light
// surface so a pasted image reads the same everywhere.
var (
	colSurface = color.RGBA{0xff, 0xff, 0xff, 0xff}
	colText    = color.RGBA{0x1b, 0x1a, 0x17, 0xff}
	colText2   = color.RGBA{0x4f, 0x4c, 0x45, 0xff}
	colText3   = color.RGBA{0x62, 0x5f, 0x57, 0xff}
	colLine    = color.RGBA{0xda, 0xd7, 0xce, 0xff}
	colSignal  = color.RGBA{0x0a, 0x5c, 0xb0, 0xff}
	// Categorical palette for slices. Every slice is also named and valued in the legend, so colour
	// is never the only carrier.
	palette = []color.RGBA{
		{0x0a, 0x5c, 0xb0, 0xff}, {0xb4, 0x53, 0x09, 0xff}, {0x17, 0x66, 0x3a, 0xff}, {0x7b, 0x3f, 0xa0, 0xff},
		{0xa1, 0x1d, 0x4a, 0xff}, {0x0f, 0x76, 0x7a, 0xff}, {0x6b, 0x5b, 0x00, 0xff}, {0x4f, 0x4c, 0x45, 0xff},
	}
	colOther = color.RGBA{0x85, 0x81, 0x7a, 0xff}
)
