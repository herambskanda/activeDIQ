#!/usr/bin/env bash
# Parses an exported PDF with the product's own PDF reader (pdftest): it has pages, the report title and the
# text of the first data row of the CSV exported beside it (M2a-F5 S2, S7).
#
#   lab/e2e/check-pdf.sh DIR REPORT_ID     DIR holds export-REPORT_ID.csv and .pdf
# Env: ADIQ_E2E_PDF_TITLE (the report's title as the PDF header shows it).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${1:?usage: check-pdf.sh DIR REPORT_ID}"; report="${2:?usage: check-pdf.sh DIR REPORT_ID}"
for f in csv xlsx pdf; do
  [ -s "$out/export-$report.$f" ] || { echo "check-pdf: no $f file was downloaded" >&2; exit 1; }
done
# The first data row's logon name (second column): one word, so the PDF's cell wrapping cannot split it.
row="$(python3 -I - "$out/export-$report.csv" <<'PY'
import csv, sys
rows = list(csv.reader(open(sys.argv[1], encoding="utf-8-sig", newline="")))
print(rows[1][1].strip())
PY
)"
export ADIQ_E2E_PDF="$out/export-$report.pdf" ADIQ_E2E_PDF_ROW="$row"
export ADIQ_E2E_PDF_TITLE="${ADIQ_E2E_PDF_TITLE:-Logon activity}"
cd "$root" && go test ./internal/platform/export/pdf/ -run TestRealExportedPDF -count=1 -v
