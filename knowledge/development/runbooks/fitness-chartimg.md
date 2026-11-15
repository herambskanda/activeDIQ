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
| CI1 | `chartimg check` | `internal/platform/chartimg` (non-test files) imports `os`, `os/exec`, `net*`, `syscall`, `unsafe`, `C`, `plugin`, `x/sys`, a browser driver or JS engine or an alternative renderer; has an OS/arch file suffix or any build constraint; names a system font directory; or any package outside chartimg imports a rasteriser (`x/image/vector`, `font`, `draw`, `math/fixed`, canvas, gg, svgo, go-chart). The repo-wide half is active now. |
| CI2 | `chartimg check` (amd64), workflow (all) | the corpus (5 types x 7 states, names `<type>__<state>`, see `compare.go`) renders to other pixels than `internal/platform/chartimg/testdata/golden/`, or the golden manifest pins another Go version than the one running. Off amd64 the check compares to the goldens within the arm64 tolerance instead. |
| CI3 | workflow `compare` job | windows/amd64 vs linux/amd64 pixels differ at all; linux/arm64 vs linux/amd64 has a channel off by more than 16/255, or more than 0.1 % of pixels off by more than 2/255; Go versions differ; a manifest hash does not match its PNGs. |
| CI4 | `chartimg check` (amd64) | the corpus rendered with `-tags noasm` differs from the default build. |
| CI5 | `chartimg check` | one of `TestChartimgCI5_PDFEqualsPNG`, `_MailInlineEqualsPNG`, `_MailHasInlineImage` is absent from a partly-landed set, fails or skips; or `fonts/*.ttf` differ from `fonts/MANIFEST.sha256`, or no OFL text sits beside them. |

A part whose subject has not landed prints `pending`, which is not a pass. **ADR-0014 stays `ratified` until nothing
is pending and the workflow's compare job is green on main.**

## Contract the package (T-2135) must meet

- `internal/platform/chartimg` has a test `TestCorpus`. When `CHARTIMG_OUT` is set it writes there `<case>.png` for
  every case in `RequiredCases()` and `manifest.json`: `{"go":runtime.Version(),"goos","goarch","cases":{name:{"w","h","sha256"}}}`
  where sha256 is over the decoded RGBA rows (4 bytes/pixel, row-major). The goldens in `testdata/golden/` have the same shape.
- Regenerating goldens is a deliberate, reviewed change that records the Go version in the manifest.
- Fonts: `fonts/*.ttf` (Plex Sans 400/600, Plex Mono 400, unmodified), `fonts/MANIFEST.sha256` (`sha256  filename`), `fonts/OFL*.txt`.
- The three `TestChartimgCI5_*` tests live in the packages that own PDF export and mail encoding, anywhere under `internal/`.

## CI4 finding: which path x/image/vector honours

Read from `golang.org/x/image@v0.48.0/vector`: `acc_amd64.go` (`//go:build !appengine && gc && !noasm`) holds the assembly
accumulators; `acc_other.go` (`//go:build !amd64 || appengine || !gc || noasm`) is the generic Go path. So **`-tags noasm`
(or `appengine`) selects the generic path on amd64, and arm64 always runs the generic path** (there is no arm64 assembly).
CI4 therefore compares default vs `-tags noasm` on amd64. If they ever differ, the fix is to pin `-tags noasm` in every
release build (and the arm64-vs-amd64 gap then measures only float rounding); CI4 failing is the signal. Rasteriser
float-vs-fixed mode is picked by size (`floatingPointMathThreshold`), not by tag, so both appear in the corpus
(`groups-1000` is the large case).

## Calibrating the arm64 tolerance (`[PROPOSED]` in ADR-0014 decision 9)

1. After T-2135 lands, run the workflow on main. Download `chartimg-compare-report`.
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
