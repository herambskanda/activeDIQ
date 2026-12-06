package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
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

// Dump is one directory written by DumpTo: meta.json and the package's <case>.rgba files, hashed here.
type Dump struct {
	Meta  Meta
	Cases map[string]DumpCase // by file name, e.g. bar_1000-groups.rgba
}

// DumpCase is one corpus image as raw RGBA, row-major, 4 bytes per pixel.
type DumpCase struct {
	Pix    []byte
	SHA256 string
}

func LoadDump(dir string) (*Dump, error) {
	b, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return nil, err
	}
	d := &Dump{Cases: map[string]DumpCase{}}
	if err := json.Unmarshal(b, &d.Meta); err != nil {
		return nil, fmt.Errorf("%s/meta.json: %w", dir, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".rgba") {
			continue
		}
		pix, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(pix)
		d.Cases[e.Name()] = DumpCase{Pix: pix, SHA256: hex.EncodeToString(h[:])}
	}
	if len(d.Cases) == 0 {
		return nil, fmt.Errorf("%s: no .rgba files", dir)
	}
	return d, nil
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
	da, err := LoadDump(dirA)
	if err != nil {
		return nil, nil, err
	}
	db, err := LoadDump(dirB)
	if err != nil {
		return nil, nil, err
	}
	var v []string
	if da.Meta.Go != db.Meta.Go {
		v = append(v, fmt.Sprintf("CI3 Go version differs (%s vs %s): the corpus pins one Go version", da.Meta.Go, db.Meta.Go))
	}
	rep := &Report{Mode: mode, A: da.Meta.GOOS + "/" + da.Meta.GOARCH + " " + da.Meta.Tags, B: db.Meta.GOOS + "/" + db.Meta.GOARCH + " " + db.Meta.Tags, Go: da.Meta.Go}
	names := make([]string, 0, len(da.Cases))
	for n := range da.Cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b, ok := db.Cases[n]
		if !ok {
			v = append(v, "CI3 case only in "+dirA+": "+n)
			continue
		}
		a := da.Cases[n]
		if len(a.Pix) != len(b.Pix) || len(a.Pix)%4 != 0 {
			v = append(v, fmt.Sprintf("CI3 %s: size differs (%d vs %d bytes)", n, len(a.Pix), len(b.Pix)))
			continue
		}
		st := CaseStat{Case: n, Pixels: len(a.Pix) / 4, Identical: a.SHA256 == b.SHA256}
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
	for n := range db.Cases {
		if _, ok := da.Cases[n]; !ok {
			v = append(v, "CI3 case only in "+dirB+": "+n)
		}
	}
	sort.Strings(v)
	return v, rep, nil
}
