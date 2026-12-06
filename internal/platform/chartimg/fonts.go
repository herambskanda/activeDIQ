package chartimg

import (
	"embed"
	"fmt"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/opentype"
)

// The Plex files are unmodified (SIL OFL 1.1; licence texts sit beside them). SHA-256 of each is in
// fonts_test.go, so a swapped file fails the test.
//
//go:embed fonts/IBMPlexSans-Regular.ttf fonts/IBMPlexSans-SemiBold.ttf fonts/IBMPlexMono-Regular.ttf
var fontFS embed.FS

var (
	fontOnce  sync.Once
	fontFiles [3]*opentype.Font
	fontErr   error
)

var fontPaths = [3]string{
	Sans:     "fonts/IBMPlexSans-Regular.ttf",
	SansBold: "fonts/IBMPlexSans-SemiBold.ttf",
	Mono:     "fonts/IBMPlexMono-Regular.ttf",
}

func loadFonts() error {
	fontOnce.Do(func() {
		for i, p := range fontPaths {
			b, err := fontFS.ReadFile(p)
			if err != nil {
				fontErr = err
				return
			}
			f, err := opentype.Parse(b)
			if err != nil {
				fontErr = fmt.Errorf("chartimg: parse %s: %w", p, err)
				return
			}
			fontFiles[i] = f
		}
	})
	return fontErr
}

type faceKey struct {
	f    Font
	size int
}

// faces is a per-render cache; faces are not shared across renders, so there is no lock.
type faces map[faceKey]font.Face

func (fs faces) get(f Font, size int) (font.Face, error) {
	k := faceKey{f, size}
	if fc, ok := fs[k]; ok {
		return fc, nil
	}
	if err := loadFonts(); err != nil {
		return nil, err
	}
	fc, err := opentype.NewFace(fontFiles[f], &opentype.FaceOptions{Size: float64(size), DPI: 72, Hinting: font.HintingNone})
	if err != nil {
		return nil, err
	}
	fs[k] = fc
	return fc, nil
}

func (fs faces) close() {
	for _, f := range fs {
		_ = f.Close()
	}
}
