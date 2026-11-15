package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/draw"
	_ "image/png"
	"os"
	"path/filepath"
	"sort"
)

// Tolerances of ADR-0014 decision 9. They may be tightened, never loosened, without amending the ADR.
// The arm64 numbers are [PROPOSED] until calibrated (see the runbook): the first real run records the
// observed maximum next to them.
const (
	ModeExact = "exact" // windows/amd64 vs linux/amd64, and asm vs generic (CI4): byte-identical RGBA
	ModeArm64 = "arm64" // linux/arm64 vs linux/amd64

	Arm64ChannelTol    = 2    // per-channel difference up to this counts as an anti-aliasing rounding difference
	Arm64MaxPixelsPerM = 1000 // at most 0.1 % of pixels (1000 per million) may exceed Arm64ChannelTol
	Arm64HardMax       = 16   // no channel anywhere may differ by more than this
)

// Manifest is what the package's corpus test writes beside the PNGs when CHARTIMG_OUT is set.
type Manifest struct {
	Go    string          `json:"go"`
	GOOS  string          `json:"goos"`
	GOARC string          `json:"goarch"`
	Tags  string          `json:"tags,omitempty"`
	Cases map[string]Case `json:"cases"`
}

// Case is one corpus image: <case>.png is beside the manifest.
type Case struct {
	W      int    `json:"w"`
	H      int    `json:"h"`
	SHA256 string `json:"sha256"` // of the decoded RGBA pixels, row-major, 4 bytes per pixel
}

// Required corpus: every chart type x state (ADR-0014 CI2).
var (
	CorpusTypes  = []string{"bar", "column", "line", "pie", "donut"}
	CorpusStates = []string{"empty", "single-group", "all-none", "groups-1000", "long-label", "markup-label", "wide-glyph"}
)

func RequiredCases() []string {
	var out []string
	for _, t := range CorpusTypes {
		for _, s := range CorpusStates {
			out = append(out, t+"__"+s)
		}
	}
	return out
}

func LoadManifest(dir string) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s/manifest.json: %w", dir, err)
	}
	return &m, nil
}

// MissingCases lists required corpus cases a manifest lacks.
func MissingCases(m *Manifest) []string {
	var out []string
	for _, c := range RequiredCases() {
		if _, ok := m.Cases[c]; !ok {
			out = append(out, c)
		}
	}
	return out
}

func loadRGBA(path string) (*image.RGBA, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	img, _, err := image.Decode(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	r := image.NewRGBA(img.Bounds())
	draw.Draw(r, r.Bounds(), img, img.Bounds().Min, draw.Src)
	return r, nil
}

func pixelHash(r *image.RGBA) string {
	h := sha256.New()
	b := r.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		o := r.PixOffset(b.Min.X, y)
		h.Write(r.Pix[o : o+4*b.Dx()])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CaseStat is the per-case measurement the report records (the AC-GC-13 evidence and the calibration data).
type CaseStat struct {
	Case        string  `json:"case"`
	Pixels      int     `json:"pixels"`
	OverTol     int     `json:"over_tol_pixels"` // pixels with some channel diff > Arm64ChannelTol
	MaxDiff     int     `json:"max_channel_diff"`
	OverTolFrac float64 `json:"over_tol_fraction"`
	Identical   bool    `json:"identical"`
}

// Report is written by `compare -report`.
type Report struct {
	Mode  string     `json:"mode"`
	A     string     `json:"a"`
	B     string     `json:"b"`
	Go    string     `json:"go"`
	Stats []CaseStat `json:"cases"`
	// Worst values across the corpus: the calibration numbers.
	WorstMaxDiff     int     `json:"worst_max_channel_diff"`
	WorstOverTolFrac float64 `json:"worst_over_tol_fraction"`
}

// Compare judges dirA against dirB and returns the violations and the measurements.
func Compare(dirA, dirB, mode string) ([]string, *Report, error) {
	if mode != ModeExact && mode != ModeArm64 {
		return nil, nil, fmt.Errorf("unknown mode %q", mode)
	}
	ma, err := LoadManifest(dirA)
	if err != nil {
		return nil, nil, err
	}
	mb, err := LoadManifest(dirB)
	if err != nil {
		return nil, nil, err
	}
	var v []string
	if ma.Go != mb.Go {
		v = append(v, fmt.Sprintf("CI3 Go version differs (%s vs %s): the corpus pins one Go version", ma.Go, mb.Go))
	}
	for _, x := range MissingCases(ma) {
		v = append(v, "CI3 "+dirA+": corpus case missing: "+x)
	}
	for _, x := range MissingCases(mb) {
		v = append(v, "CI3 "+dirB+": corpus case missing: "+x)
	}
	rep := &Report{Mode: mode, A: ma.GOOS + "/" + ma.GOARC + " " + ma.Tags, B: mb.GOOS + "/" + mb.GOARC + " " + mb.Tags, Go: ma.Go}
	names := make([]string, 0, len(ma.Cases))
	for n := range ma.Cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, ok := mb.Cases[n]; !ok {
			v = append(v, "CI3 case only in "+dirA+": "+n)
			continue
		}
		a, err := loadRGBA(filepath.Join(dirA, n+".png"))
		if err != nil {
			return nil, nil, err
		}
		b, err := loadRGBA(filepath.Join(dirB, n+".png"))
		if err != nil {
			return nil, nil, err
		}
		if pixelHash(a) != ma.Cases[n].SHA256 || pixelHash(b) != mb.Cases[n].SHA256 {
			v = append(v, "CI3 "+n+": manifest sha256 does not match the PNG pixels (manifest not produced from these images)")
		}
		if a.Bounds().Size() != b.Bounds().Size() {
			v = append(v, fmt.Sprintf("CI3 %s: size differs %v vs %v", n, a.Bounds().Size(), b.Bounds().Size()))
			continue
		}
		st := CaseStat{Case: n, Pixels: a.Bounds().Dx() * a.Bounds().Dy()}
		for i := 0; i+3 < len(a.Pix); i += 4 {
			worst := 0
			for c := 0; c < 4; c++ {
				d := int(a.Pix[i+c]) - int(b.Pix[i+c])
				if d < 0 {
					d = -d
				}
				if d > worst {
					worst = d
				}
			}
			if worst > st.MaxDiff {
				st.MaxDiff = worst
			}
			if worst > Arm64ChannelTol {
				st.OverTol++
			}
		}
		st.Identical = pixelHash(a) == pixelHash(b)
		if st.Pixels > 0 {
			st.OverTolFrac = float64(st.OverTol) / float64(st.Pixels)
		}
		rep.Stats = append(rep.Stats, st)
		if st.MaxDiff > rep.WorstMaxDiff {
			rep.WorstMaxDiff = st.MaxDiff
		}
		if st.OverTolFrac > rep.WorstOverTolFrac {
			rep.WorstOverTolFrac = st.OverTolFrac
		}
		switch mode {
		case ModeExact:
			if !st.Identical {
				v = append(v, fmt.Sprintf("CI3 %s: pixels differ (max channel diff %d, %d px); %s must be byte-identical", n, st.MaxDiff, st.OverTol, mode))
			}
		case ModeArm64:
			if st.MaxDiff > Arm64HardMax {
				v = append(v, fmt.Sprintf("CI3 %s: a channel differs by %d > %d", n, st.MaxDiff, Arm64HardMax))
			}
			if st.OverTol*1_000_000 > Arm64MaxPixelsPerM*st.Pixels {
				v = append(v, fmt.Sprintf("CI3 %s: %d of %d pixels (%.4f%%) differ by more than %d/255; limit 0.1%%", n, st.OverTol, st.Pixels, 100*st.OverTolFrac, Arm64ChannelTol))
			}
		}
	}
	for n := range mb.Cases {
		if _, ok := ma.Cases[n]; !ok {
			v = append(v, "CI3 case only in "+dirB+": "+n)
		}
	}
	sort.Strings(v)
	return v, rep, nil
}
