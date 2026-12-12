package reports

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/reports/export"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

// With no blob store the export answers 503 and the text names the setting the operator must set, so a
// fresh install is told what to do rather than "not available" (M2a-F5 acceptance 1).
func TestExport_NoBlobDir503Text(t *testing.T) {
	err := (&Handlers{}).problem(export.ErrExportUnavailable)
	var p *apitypes.Problem
	if !errors.As(err, &p) {
		t.Fatalf("want a problem, got %T %v", err, err)
	}
	if p.Status != http.StatusServiceUnavailable {
		t.Fatalf("status %d", p.Status)
	}
	if p.Detail == nil || !strings.Contains(*p.Detail, "ACTIVEDIQ_BLOB_DIR") {
		t.Fatalf("detail %v does not name ACTIVEDIQ_BLOB_DIR", p.Detail)
	}
}
