// Package chartimg draws chart images in process (ADR-0014). It is the only place a chart image is
// produced: PDF, PNG export and scheduled mail all call it.
//
// The pipeline is Spec -> Scene -> pixels (or SVG). The Scene is a flat list of rectangles, filled
// polygons and text runs. Layout is integer maths (pixels, and 1/64 pixel for polygon vertices); the
// only floats are the float32 coordinates handed to the x/image rasteriser, each produced by one
// division by 64 (exact in binary), so no multiply-add exists for a compiler to fuse on arm64.
// Trigonometry is a fixed-point integer series (trig.go), never math.Sin.
//
// Fonts are IBM Plex TTF files compiled in (fonts/), hinting is off and no system font is read. The
// package opens no files, sockets or processes (fitness CI1).
package chartimg
