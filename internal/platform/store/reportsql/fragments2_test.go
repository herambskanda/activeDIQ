package reportsql_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

// derivedCase returns the dup fixture with one derived column's fragment replaced, and the arg
// declarations the case needs.
func fragDataset(sql string, args ...report.Arg) report.Dataset {
	ds := dupDataset()
	ds.Args = args
	ds.Columns = append(ds.Columns, report.Column{ID: "probe", Label: "Probe", Type: report.TypeInt, Source: report.Derived{SQL: report.SQL(sql)}})
	return ds
}

var (
	argHours = report.Arg{Name: "hours", Kind: report.ParamHourMask}
	argDays  = report.Arg{Name: "days", Kind: report.ParamDays}
)

// RP16 (T-1124 §3.3a, F-1 and F-2): the fragment allowlist accepts the F-1 and F-2 words and nothing
// more. Table-driven; every refusal names the word.
func Test_fragcheck_second_slice_allowlist(t *testing.T) {
	accept := []struct {
		name, sql string
		args      []report.Arg
	}{
		{"F-2 bit(168) cast with &", `CASE WHEN ({t}.logon_hours & CAST({t}.logon_hours AS bit(168))) = {t}.logon_hours THEN 1 ELSE 0 END`, nil},
		{"F-2 bit(168) :: cast", `CASE WHEN {t}.logon_hours::bit(168) = {t}.logon_hours THEN 1 ELSE 0 END`, nil},
		{"F-2 CAST(0 AS bit(168))", `CASE WHEN {t}.logon_hours <> CAST(0 AS bit(168)) THEN 1 ELSE 0 END`, nil},
		{"F-2 && overlap", `(SELECT COUNT(*) FROM {rel.peers} WHERE {rel.peers}.spn_norm && {t}.spn_norm)`, nil},
		{"F-2 <@ contained by", `(SELECT COUNT(*) FROM {rel.peers} WHERE ARRAY[{rel.peers}.object_guid] <@ {t}.ancestry)`, nil},
		{"F-2 @> contains", `(SELECT COUNT(*) FROM {rel.peers} WHERE {t}.ancestry @> ARRAY[{rel.peers}.object_guid])`, nil},
		{"F-2 text[] cast", `CARDINALITY(CAST({t}.spn_norm AS text[]))`, nil},
		{"F-2 text[] :: cast", `CARDINALITY({t}.spn_norm::text[])`, nil},
		{"F-2 smallint[] cast", `CARDINALITY(CAST(ARRAY[1, 2] AS smallint[]))`, nil},
		// factory-director's T-1124 review nit: the ARRAY(SELECT …) subselect form is accepted.
		{"ARRAY(SELECT …) subselect", `CASE WHEN ARRAY[1]::smallint[] <@ ARRAY(SELECT {rel.peers}.object_guid FROM {rel.peers}) THEN 1 ELSE 0 END`, nil},
		{"ARRAY(SELECT …) subselect of a Rel", `CARDINALITY(ARRAY(SELECT attr_id FROM {rel.noise}))`, nil},
		{"F-1 {arg} days bound", `LENGTH({t}.sam) * {arg.days}`, []report.Arg{argDays}},
		{"F-1 {arg} days in an interval product", `CASE WHEN {now} - ({arg.days} * CAST('1 day' AS interval)) < {now} THEN 1 END`, []report.Arg{argDays}},
		{"F-1 {arg} hours mask", `CASE WHEN ({t}.logon_hours & {arg.hours}) = {arg.hours} THEN 1 END`, []report.Arg{argHours}},
		{"F-1 {arg} inside a subselect", `(SELECT COUNT(*) FROM {rel.peers} WHERE {t}.logon_hours & {arg.hours} <> CAST(0 AS bit(168)))`, []report.Arg{argHours}},
	}
	for _, c := range accept {
		t.Run("accept/"+c.name, func(t *testing.T) {
			ds := fragDataset(c.sql, c.args...)
			ds.Rels = append(ds.Rels, report.Rel{ID: "noise", Kind: report.RelInput, Table: "noise2", Project: []report.Ident{"attr_id"}})
			ds.Tables = append(ds.Tables, "noise2")
			if _, err := reportsql.NewRegistry(opts2(), ds); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
	refuse := []struct {
		name, sql, word string
		args            []report.Arg
	}{
		// T-1033 stays: the set-returning and byte functions.
		{"unnest", `(SELECT COUNT(*) FROM {rel.peers} WHERE {rel.peers}.object_guid = ANY (unnest({t}.spn_norm)))`, "unnest", nil},
		{"unnest as a column", `CARDINALITY(ARRAY(SELECT unnest({t}.spn_norm)))`, "unnest", nil},
		{"generate_series", `generate_series(1, 168)`, "generate_series", nil},
		{"string_agg", `string_agg({t}.sam, ',')`, "string_agg", nil},
		{"get_byte", `get_byte({t}.logon_hours, 0)`, "get_byte", nil},
		{"get_bit", `get_bit({t}.logon_hours, 0)`, "get_bit", nil},
		{"set_bit", `set_bit({t}.logon_hours, 0, 1)`, "set_bit", nil},
		// F-2 is narrow: bit(168) only, two array types only.
		{"bit without a length", `{t}.logon_hours::bit`, "bit", nil},
		{"bit(8)", `CAST({t}.logon_hours AS bit(8))`, "bit(168)", nil},
		{"bit(169)", `{t}.logon_hours::bit(169)`, "bit(168)", nil},
		{"varbit", `{t}.logon_hours::varbit`, "varbit", nil},
		{"bit varying", `{t}.logon_hours::bit varying`, "bit", nil},
		{"int[]", `CARDINALITY({t}.ancestry::int[])`, "array", nil},
		{"uuid[]", `CARDINALITY({t}.ancestry::uuid[])`, "array", nil},
		{"text[][]", `CARDINALITY({t}.ancestry::text[][])`, "array", nil},
		{"regclass[]", `CARDINALITY({t}.ancestry::regclass[])`, "regclass", nil},
		{"xml", `{t}.sam::xml`, "xml", nil},
		// F-1: a declared arg, outside a literal, of kind Days or HourMask only.
		{"undeclared {arg.x}", `LENGTH({t}.sam) * {arg.x}`, "{arg.x}", []report.Arg{argDays}},
		{"no args declared at all", `LENGTH({t}.sam) * {arg.days}`, "{arg.days}", nil},
		{"{arg} inside a string literal", `CASE WHEN {t}.sam = '{arg.days}' THEN 1 END`, "literal", []report.Arg{argDays}},
		{"{arg} straddling a literal", `CASE WHEN {t}.sam = 'a{arg.days}b' THEN 1 END`, "literal", []report.Arg{argDays}},
		{"{arg} with a dollar sign", `LENGTH({t}.sam) * $1`, "$", nil},
		{"{arg} with a bad name", `LENGTH({t}.sam) * {arg.Days}`, "unknown slot", []report.Arg{argDays}},
		{"{arg} with a dotted name", `LENGTH({t}.sam) * {arg.days.x}`, "unknown slot", []report.Arg{argDays}},
		{"{arg} without a name", `LENGTH({t}.sam) * {arg.}`, "unknown slot", nil},
	}
	for _, c := range refuse {
		t.Run("refuse/"+c.name, func(t *testing.T) {
			ds := fragDataset(c.sql, c.args...)
			_, err := reportsql.NewRegistry(opts2(), ds)
			if err == nil {
				t.Fatalf("accepted %q", c.sql)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(c.word)) {
				t.Fatalf("error %q does not name %q", err, c.word)
			}
		})
	}
	// An arg of a kind outside Days and HourMask is refused when the dataset declares it.
	for _, k := range []report.ParamKind{report.ParamGUIDList, report.ParamEnum} {
		ds := fragDataset(`1`, report.Arg{Name: "x", Kind: k})
		if _, err := reportsql.NewRegistry(opts2(), ds); err == nil {
			t.Fatalf("a %s arg was accepted", k)
		}
	}
	if _, err := reportsql.NewRegistry(opts2(), fragDataset(`1`, argDays, argDays)); err == nil {
		t.Fatal("a duplicated arg was accepted")
	}
}

// An arg is a bound parameter: the compiled text holds `$n::type`, the value is only in the arguments,
// and nothing about it (a mask, a day count) appears in the SQL text.
func Test_fragcheck_arg_is_bound_never_text(t *testing.T) {
	now := time.Date(2026, 1, 14, 12, 0, 0, 0, time.UTC)
	mask, err := report.HourMask("Europe/Berlin", []time.Weekday{time.Monday}, 9, 17, now)
	if err != nil {
		t.Fatal(err)
	}
	r, err := reportsql.NewRegistry(opts2(), logonDataset(), changesDataset(false))
	if err != nil {
		t.Fatal(err)
	}
	ds, _ := r.Dataset("second.logon")
	def := logonDef()
	rp := report.RunParams{Params: map[string]report.ParamValue{"hours": report.MaskP(mask)}}
	q, err := report.Resolve(def, "all", rp, logonDataset())
	if err != nil {
		t.Fatal(err)
	}
	args, err := report.ResolveArgs(def, rp)
	if err != nil {
		t.Fatal(err)
	}
	c, err := reportsql.Compile(q, ds, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10)})), reportsql.Inputs{Now: now, Args: args})
	if err != nil {
		t.Fatal(err)
	}
	sql := reportsql.SQL(c)
	if !strings.Contains(sql, "::bit(168)") || strings.Contains(sql, mask.String()) {
		t.Fatalf("the mask must be a bound bit(168) placeholder: %s", sql)
	}
	var bound int
	for _, a := range reportsql.Args(c) {
		if reflect.TypeOf(a).Name() == "Bits" {
			bound++
		}
	}
	if bound == 0 {
		t.Fatal("no bit argument was bound")
	}
	// A compile without the value fails closed.
	if _, err := reportsql.Compile(q, ds, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10)})), reportsql.Inputs{Now: now}); err == nil {
		t.Fatal("compiled without the declared arg")
	}
	// A value of the wrong kind fails closed too.
	_, err = reportsql.Compile(q, ds, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10)})), reportsql.Inputs{Now: now, Args: map[string]report.ParamValue{"hours": report.DaysP(3)}})
	if err == nil {
		t.Fatal("compiled with a Days value for a mask")
	}
	// Days: bound as bigint, the number never in the text.
	dr, _ := r.Dataset("second.changes")
	dp := report.RunParams{Params: map[string]report.ParamValue{"days": report.DaysP(77)}}
	dq, err := report.Resolve(changesDef(false), "all", dp, changesDataset(false))
	if err != nil {
		t.Fatal(err)
	}
	dargs, _ := report.ResolveArgs(changesDef(false), dp)
	dc, err := reportsql.Compile(dq, dr, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10)})), reportsql.Inputs{Now: now, Args: dargs})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(reportsql.SQL(dc), "77") || !slices.Contains(reportsql.Args(dc), any(int64(77))) {
		t.Fatalf("days must be bound, not written: %s", reportsql.SQL(dc))
	}
}

// RP16, "no AST node": the second slice adds nothing to the AST of §3.2. This pins the shape that T-1124
// committed to: the implementers of the sealed Expr interface, the exported fields of Query, and the Op
// list. A change to any of them fails here and needs the ADR amendment of §3.2.
func Test_fragcheck_no_new_AST_node(t *testing.T) {
	// 1. Expr implementers: every type with an expr() method in package report.
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, "../../report", func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	var impl []string
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv != nil && fd.Name.Name == "expr" && len(fd.Type.Params.List) == 0 {
					switch rt := fd.Recv.List[0].Type.(type) {
					case *ast.Ident:
						impl = append(impl, rt.Name)
					case *ast.StarExpr:
						impl = append(impl, rt.X.(*ast.Ident).Name)
					}
				}
			}
		}
	}
	slices.Sort(impl)
	if want := []string{"And", "Cmp", "Not", "Or"}; !slices.Equal(impl, want) {
		t.Fatalf("Expr implementers = %v, want %v: the second slice adds no AST node (§3.3a)", impl, want)
	}
	// 2. Query: this slice added no exported field (Group is the §3.2 node from T-2130, EB-5).
	var fields []string
	qt := reflect.TypeOf(report.Query{})
	for i := 0; i < qt.NumField(); i++ {
		if qt.Field(i).IsExported() {
			fields = append(fields, qt.Field(i).Name)
		}
	}
	if want := []string{"Dataset", "Columns", "Where", "PerDCWhere", "Hidden", "Sort", "Top", "Narrowing", "Subjects", "Group"}; !slices.Equal(fields, want) {
		t.Fatalf("Query exported fields = %v, want %v", fields, want)
	}
	// 3. The Op list of §3.2 is unchanged and closed.
	var ops []string
	for i := 1; ; i++ {
		o := report.Op(i)
		if !o.Valid() {
			break
		}
		ops = append(ops, o.String())
	}
	want := []string{"eq", "ne", "lt", "le", "gt", "ge", "in", "present", "absent", "contains", "prefix", "within_last_days", "older_than_days", "within_next_days"}
	if !slices.Equal(ops, want) {
		t.Fatalf("Op list = %v, want %v", ops, want)
	}
}
