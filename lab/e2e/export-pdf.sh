#!/usr/bin/env bash
# Export out of the box, on a real lab server (M2a-F5 S2): boots the lab-built server with its DEFAULT blob directory,
# runs web/e2e/export-download.spec.ts (a real sign-in, a library report, CSV + XLSX + PDF downloaded through the
# Export menu), then parses the downloaded PDF with the product's own PDF reader (pdftest): it has pages, the report
# title and the text of the first data row of the CSV.
#
#   lab/e2e/export-pdf.sh [EVIDENCE_DIR]     needs the Samba lab of this worktree (make lab-up) for real rows
#
# The exports hold directory rows, so by default they go to a new temporary directory (printed at the end), never
# into the repository. Do not commit them or the server log.
#
# Docker rule on the shared host: run under `flock /home/khushi/AD/workflow/.docker.lock`.
# A run takes 9 to 13 minutes, most of it waiting for the first full read of the standard-tier lab.
# Env: ADIQ_E2E_REPORT (default usr-03), ADIQ_E2E_PDF_TITLE (the report's title as the PDF header shows it).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
die() { echo "export-pdf: $*" >&2; exit 1; }
[ -f "$root/lab/.lab.env" ] || die "no lab/.lab.env: run make lab-up"
# shellcheck disable=SC1091
set -a; . "$root/lab/.lab.env"; set +a
export LAB_CA="$root/lab/.lab-ca.pem"
out="${1:-$(mktemp -d "${TMPDIR:-/tmp}/export-pdf.XXXXXX")}"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
export ADIQ_E2E_DOWNLOAD_DIR="$out" ADIQ_E2E_REPORT="${ADIQ_E2E_REPORT:-usr-03}"
dir="$(mktemp -d)"
trap '"$root/lab/e2e/boot-lab-server.sh" down "$dir" >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
"$root/lab/e2e/boot-lab-server.sh" up "$dir" >/dev/null
# shellcheck disable=SC1091
. "$dir/env"
[ -d "$ACTIVEDIQ_BLOB_DIR" ] || die "the lab boot did not give the server a blob directory"
rc=0
(cd "$root/web" && npx playwright test export-download --retries=0 --reporter=list) || rc=$?
cp "$dir/server.log" "$out/export-server.log.txt" 2>/dev/null || true
[ "$rc" -eq 0 ] || die "the Playwright run failed (exit $rc)"
for f in csv xlsx pdf; do [ -s "$out/export-$ADIQ_E2E_REPORT.$f" ] || die "no $f file was downloaded"; done
# The first data row's logon name (second column): one word, so the PDF's cell wrapping cannot split it.
row="$(python3 -I - "$out/export-$ADIQ_E2E_REPORT.csv" <<'PY'
import csv, sys
rows = list(csv.reader(open(sys.argv[1], encoding="utf-8-sig", newline="")))
print(rows[1][1].strip())
PY
)"
export ADIQ_E2E_PDF="$out/export-$ADIQ_E2E_REPORT.pdf" ADIQ_E2E_PDF_ROW="$row"
export ADIQ_E2E_PDF_TITLE="${ADIQ_E2E_PDF_TITLE:-Logon activity}"
(cd "$root" && go test ./internal/platform/export/pdf/ -run TestRealExportedPDF -count=1 -v)
echo "export-pdf: ok, files in $out" >&2
