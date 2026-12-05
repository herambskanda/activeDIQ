---
title: "Runbook: fitness-chartimg (ADR-0014 CI1-CI5)"
date: 2026-11-15
updated: 2026-11-15
status: draft
owner: devops-engineer
ticket: T-2134
---

# Runbook: fitness-chartimg

Gate for [ADR-0014](../decisions/0014-chart-images-rendered-in-process-pure-go-no-browser.md). `make fitness-chartimg`
(part of `make fitness`, so of `make ci`) runs the tool's own tests and then `go run ./tools/fitness/chartimg`.
CI3 needs three operating systems and so runs in `.github/workflows/chartimg.yml`.

## What each check does

| Check | Where | Fails when |
| --- | --- | --- |
| CI1 | `chartimg check` | `internal/platform/chartimg` (non-test files) imports `os`, `os/exec`, `net*`, `syscall`, `unsafe`, `C`, `plugin`, `x/sys`, a browser driver or JS engine or an alternative renderer; has an OS/arch file suffix or any build constraint; names a system font directory; or any package outside chartimg imports a rasteriser (`x/image/vector`, `font`, `draw`, `math/fixed`, canvas, gg, svgo, go-chart); or the package directory is missing. |
| CI2 | `chartimg check` (amd64), workflow (all) | the package's `TestDump` output has other `sha256(RGBA)` than `internal/platform/chartimg/testdata/golden.json`, a golden case is not rendered, a rendered case has no golden, or `go_version` in the golden differs from `<go version> <arch>` of the run. Off amd64 CI2 is skipped (goldens are amd64 hashes); CI3 judges that profile. |
| CI3 | workflow `compare` job | windows/amd64 vs linux/amd64 pixels differ at all; linux/arm64 vs linux/amd64 has a channel off by more than 16/255, or more than 0.1 % of pixels off by more than 2/255; Go versions differ; a case is in one dump only. |
| CI4 | `chartimg check` (amd64) | the corpus rendered with `-tags noasm` (the generic path arm64 runs) is outside the arm64 bound of the default build. Observed on amd64: worst channel difference 1/255, 0 pixels over 2/255. |
| CI5 | `chartimg check` | one of the bound tests (`CI5Tests` in `tools/fitness/chartimg/run.go`: PDF image pixels equal the renderer's, no chart no image, PNG export footer, PNG equals RGBA, Plex files pinned with OFL texts, mail inline not attached, mail chart plus attachment) is missing, fails or skips. |

Every part is required; nothing prints pending. **ADR-0014 stays `ratified` until the workflow's compare job, including
the linux/arm64 job, has run green on main and the arm64 numbers are recorded below.**

## Contract with the package (T-2135), as it is

- `TestDump` (`diff_test.go`): with `CHARTIMG_DUMP=dir` writes `<type>_<state>.rgba` (raw RGBA, `/` becomes `_`) per corpus case.
  The tool adds `meta.json` (`go`, `goos`, `goarch`, `tags`). `go test -tags noasm` and `-exec` pass through.
- `testdata/golden.json`: `{"go_version":"go1.27.4 amd64","sha256_rgba":{"bar/1000-groups":...}}`. Regenerate with
  `go test ./internal/platform/chartimg -run '^TestGolden$' -update`, a deliberate reviewed change (a Go bump needs it even
  when the pixels do not change: only the version stamp moves).
- Fonts are pinned by `TestFontFilesPinned` (SHA-256 of the three TTFs, OFL texts present); CI5 runs it.
- The tool's own test `TestRealPackage*` runs against this real package, so a change of format on either side fails it.

## CI4 finding: which path x/image/vector honours

Read from `golang.org/x/image@v0.48.0/vector`: `acc_amd64.go` (`//go:build !appengine && gc && !noasm`) holds the assembly
accumulators; `acc_other.go` (`//go:build !amd64 || appengine || !gc || noasm`) is the generic Go path. So **`-tags noasm`
(or `appengine`) selects the generic path on amd64, and arm64 always runs the generic path** (there is no arm64 assembly).
CI4 therefore compares default vs `-tags noasm` on amd64 within the arm64 bound (the two paths are not byte-equal: 1/255 on a
few pixels). If they exceed the bound, pin `-tags noasm` in every release build; CI4 failing is the signal. Rasteriser
float-vs-fixed mode is picked by size (`floatingPointMathThreshold`), not by tag, so both appear in the corpus
(`groups-1000` is the large case).

## Calibrating the arm64 tolerance (`[PROPOSED]` in ADR-0014 decision 9)

1. Run the workflow on main (it needs hosted minutes; the arm64 job is emulated under qemu-user). Download `chartimg-compare-report`.
2. `chartimg-compare-arm64-vs-amd64.json` has `worst_max_channel_diff` and `worst_over_tol_fraction` across the corpus.
3. Record both numbers in ADR-0014 and note them on the ticket. The constants `Arm64ChannelTol`, `Arm64MaxPixelsPerM`,
   `Arm64HardMax` in `tools/fitness/chartimg/compare.go` may be **tightened** to the observed values plus headroom;
   loosening needs an ADR amendment.

## Plex Reserved Font Name

IBM's licence file begins `Copyright © 2017 IBM Corp. with Reserved Font Name "Plex"`
([LICENSE.txt](https://github.com/IBM/plex/blob/master/LICENSE.txt)). The OFL restricts use of a reserved name only for
*modified* versions. We embed the upstream TTF files unmodified, which the CI5 manifest enforces; do not subset,
rename or convert them. Subsetting would make a Modified Version that must not be called Plex.

## Running by hand

```
go run ./tools/fitness/chartimg                       # CI1, CI2, CI4, CI5 on this machine
go run ./tools/fitness/chartimg run -out /tmp/a       # render the corpus (what the jobs upload)
go run ./tools/fitness/chartimg run -out /tmp/b -tags noasm
go run ./tools/fitness/chartimg compare -mode exact -report r.json /tmp/a /tmp/b
```

## Costs

The Windows job uses a GitHub-hosted `windows-2022` runner (billed at a multiplier on private repositories), and the
arm64 job is emulated on `ubuntu-24.04` to avoid a paid native arm64 runner. Moving either to a different runner is a
CEO matter.
