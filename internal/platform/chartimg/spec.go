package chartimg

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind is a chart type of EB-5 §4.1 that an image can carry.
type Kind uint8

const (
	Bar    Kind = iota + 1 // horizontal bars
	Column                 // vertical columns
	Line
	Donut
)

func (k Kind) String() string {
	switch k {
	case Bar:
		return "bar"
	case Column:
		return "column"
	case Line:
		return "line"
	case Donut:
		return "donut"
	}
	return "unknown"
}

// Limits (ADR-0014 decision 8).
const (
	MaxWidth    = 2400
	MaxHeight   = 1600
	MaxPNGBytes = 4 << 20
	MaxGroups   = 1000 // the run's own cap (EB-5 FR-GC-05); a longer input is refused, not trimmed
	// MaxDrawn is how many categories a bar, column or donut draws; the rest are summed into one
	// "(other)" item and the caption says so. A line draws every point.
	MaxDrawn = 24
	// MaxLabelRunes bounds one label before it is cut to fit its slot.
	MaxLabelRunes = 200
)

// Defaults.
const (
	DefaultWidth  = 1200
	DefaultHeight = 640
)

var (
	ErrKind     = errors.New("chartimg: unknown chart kind")
	ErrSize     = errors.New("chartimg: image size outside limits")
	ErrData     = errors.New("chartimg: labels and values differ in length, or a value is negative")
	ErrTooMany  = errors.New("chartimg: more than 1,000 groups")
	ErrTooLarge = errors.New("chartimg: PNG exceeds 4 MiB")
)

// Spec is one chart. Labels are untrusted directory text; they are sanitised on the way in and only
// ever drawn as glyphs.
type Spec struct {
	Kind   Kind
	Title  string
	Labels []string
	Values []int64 // one measure, counts: never negative
	// Total is the number of groups in the run when the stored result was cut (">1,000 groups"); 0
	// means len(Labels). It only changes the caption.
	Total int
	// Width and Height are pixels; 0 takes the default.
	Width, Height int
	// Footer lines are drawn under the chart (PNG export: the About facts). PDF and mail pass none.
	Footer []string
}

func (s Spec) size() (int, int, error) {
	w, h := s.Width, s.Height
	if w == 0 {
		w = DefaultWidth
	}
	if h == 0 {
		h = DefaultHeight
	}
	if w < 320 || h < 200 || w > MaxWidth || h > MaxHeight {
		return 0, 0, ErrSize
	}
	return w, h, nil
}

// clean makes a label safe to draw and cheap to measure: control, format and line-separator
// characters, invalid UTF-8 and over-long text become the replacement character or an ellipsis.
func clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= MaxLabelRunes {
			b.WriteRune('…')
			break
		}
		switch {
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == ' ', r == ' ':
			r = '�'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func thousands(v int64) string {
	s := strconv.FormatInt(v, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

// describe is the text description of the chart (FR-GC-11).
func (s Spec) describe(labels []string, values []int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s chart %q.", s.Kind, clean(s.Title))
	for i := range labels {
		fmt.Fprintf(&b, " %s: %s.", labels[i], thousands(values[i]))
	}
	return b.String()
}
