// Package chartpng writes the PNG export of a chart: the chart image with a footer carrying the same
// facts as the About block of the other formats, so a pasted chart is traceable (reports-eb5 §6.3).
// All drawing is chartimg's; this package only turns About lines into footer lines.
package chartpng

import (
	"context"
	"io"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/chartimg"
	"github.com/skenzeriq/activediq/internal/platform/export"
)

// MaxFooterLines bounds the footer; a longer About block is cut and says so on the last line.
const MaxFooterLines = 12

// Footer renders About lines as "Label: Value", one line each.
func Footer(about []export.AboutLine) []string {
	n := min(len(about), MaxFooterLines)
	out := make([]string, 0, n+1)
	for i, a := range about {
		if i == MaxFooterLines-1 && len(about) > MaxFooterLines {
			out = append(out, "… "+strconv.Itoa(len(about)-i)+" more lines are in the other export formats")
			break
		}
		out = append(out, strings.TrimSpace(a.Label)+": "+strings.TrimSpace(a.Value))
	}
	return out
}

// Write renders spec with the About footer and writes the PNG to w. spec.Footer is replaced.
func Write(ctx context.Context, w io.Writer, spec chartimg.Spec, about []export.AboutLine) error {
	spec.Footer = Footer(about)
	b, err := chartimg.RenderPNG(ctx, spec)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
