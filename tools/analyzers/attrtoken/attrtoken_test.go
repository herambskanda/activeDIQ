package attrtoken_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/skenzeriq/activediq/tools/analyzers/attrtoken"
)

// TS2(e): the fixtures under testdata are the committed failing cases; the compliant lines must stay quiet.
func TestAttrToken(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), attrtoken.Analyzer,
		"internal/connector/write", "internal/connector/psx")
}
