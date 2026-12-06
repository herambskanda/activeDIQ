// Package analyzers lists the type-aware FF-SP2 passes of the safe-primitives fitness set. The same
// list backs `go vet -vettool` (tools/vettool) and the in-process run of tools/fitness/safeprim.
package analyzers

import (
	"golang.org/x/tools/go/analysis"

	"github.com/skenzeriq/activediq/tools/analyzers/attrtoken"
	"github.com/skenzeriq/activediq/tools/analyzers/constdisp"
	"github.com/skenzeriq/activediq/tools/analyzers/dnstring"
	"github.com/skenzeriq/activediq/tools/analyzers/graphurl"
	"github.com/skenzeriq/activediq/tools/analyzers/nestedtx"
	"github.com/skenzeriq/activediq/tools/analyzers/odataname"
	"github.com/skenzeriq/activediq/tools/analyzers/secretjson"
	"github.com/skenzeriq/activediq/tools/analyzers/showdeleted"
	"github.com/skenzeriq/activediq/tools/analyzers/sqlconst"
	"github.com/skenzeriq/activediq/tools/analyzers/tmplconst"
)

// All returns dnstring, sqlconst, secretjson, tmplconst, constdisp, odataname, graphurl, nestedtx, showdeleted and attrtoken.
func All() []*analysis.Analyzer {
	return []*analysis.Analyzer{dnstring.Analyzer, sqlconst.Analyzer, secretjson.Analyzer, tmplconst.Analyzer, constdisp.Analyzer, odataname.Analyzer, graphurl.Analyzer, nestedtx.Analyzer, showdeleted.Analyzer, attrtoken.Analyzer}
}
