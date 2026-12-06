package chartimg

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The cross-path check behind ADR-0014 CI3/CI4. Run the package twice and compare:
//
//	CHARTIMG_DUMP=dirA go test -run Dump .                    # default path (SSE4.1 assembly on amd64)
//	CHARTIMG_COMPARE=dirA go test -tags noasm -run Compare .  # generic path, as on arm64
//
// The Compare run applies the ADR's arm64 bound (Decision 9).
func caseFile(dir, name string) string {
	return filepath.Join(dir, strings.ReplaceAll(name, "/", "_")+".rgba")
}

func TestDump(t *testing.T) {
	dir := os.Getenv("CHARTIMG_DUMP")
	if dir == "" {
		t.Skip("CHARTIMG_DUMP not set")
	}
	for _, c := range corpus() {
		img, err := RenderRGBA(context.Background(), c.spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(caseFile(dir, c.name), img.Pix, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Bounds from ADR-0014 decision 9, linux/arm64 against linux/amd64.
const (
	armChannelTol  = 2
	armPixelFrac   = 0.001
	armHardChannel = 16
)

func TestCompare(t *testing.T) {
	dir := os.Getenv("CHARTIMG_COMPARE")
	if dir == "" {
		t.Skip("CHARTIMG_COMPARE not set")
	}
	for _, c := range corpus() {
		want, err := os.ReadFile(caseFile(dir, c.name))
		if err != nil {
			t.Fatal(err)
		}
		img, err := RenderRGBA(context.Background(), c.spec)
		if err != nil {
			t.Fatal(err)
		}
		if len(want) != len(img.Pix) {
			t.Fatalf("%s: size differs", c.name)
		}
		over, worst := 0, 0
		for i := 0; i < len(want); i += 4 {
			px := 0
			for k := 0; k < 4; k++ {
				d := int(want[i+k]) - int(img.Pix[i+k])
				if d < 0 {
					d = -d
				}
				px = max(px, d)
			}
			worst = max(worst, px)
			if px > armChannelTol {
				over++
			}
		}
		if worst > armHardChannel || float64(over) > armPixelFrac*float64(len(want)/4) {
			t.Errorf("%s: %d pixels over %d/255, worst %d", c.name, over, armChannelTol, worst)
		}
		if worst > 0 {
			t.Logf("%s: worst channel difference %d/255", c.name, worst)
		}
	}
}
