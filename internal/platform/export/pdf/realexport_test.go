package pdf_test

import (
	"os"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/export/pdf/pdftest"
)

// A PDF the real server produced for a real report (M2a-F5 S2, lab/e2e/export-pdf.sh), read with the product's
// own PDF reader: at least one page, the report title and the text of the first data row are on the pages. It is
// a check of a lab run's output, so it only runs when the script names the file; the corpus tests above cover the
// writer with fixed input.
func TestRealExportedPDF(t *testing.T) {
	path := os.Getenv("ADIQ_E2E_PDF")
	if path == "" {
		t.Skip("set ADIQ_E2E_PDF (lab/e2e/export-pdf.sh) to check a PDF downloaded from a lab server")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	title, row := os.Getenv("ADIQ_E2E_PDF_TITLE"), os.Getenv("ADIQ_E2E_PDF_ROW")
	if title == "" || row == "" {
		t.Fatal("set ADIQ_E2E_PDF_TITLE and ADIQ_E2E_PDF_ROW with the report title and a cell of its first row")
	}
	d := pdftest.Parse(t, raw)
	if n := len(d.Pages(t)); n < 1 {
		t.Fatalf("%d pages", n)
	}
	all := strings.Join(pdftest.Text(t, raw), "\n")
	for _, want := range []string{title, row} {
		if !strings.Contains(all, want) {
			t.Errorf("the PDF text does not contain %q:\n%s", want, all)
		}
	}
}
