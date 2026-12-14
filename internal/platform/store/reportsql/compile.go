package reportsql

import (
	"slices"

	"github.com/jackc/pgx/v5/pgtype"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// CompiledSQL is SQL text only this package produces (RP1). It never holds a value: every value is
// a numbered placeholder bound through Query's arguments.
type CompiledSQL string

// Inputs are the run's bound inputs. Now is bound once and is the only time any column sees.
type Inputs struct {
	Now time.Time
	// Limit, when positive, caps the rows read (the run path passes its row cap plus one). The
	// smaller of Limit and the preset's Top applies.
	Limit int
	// ServiceAccountPatterns are the tenant's logon-name patterns for the probable-service-account
	// signal (spec 6.7). They are LikePatterns, already escaped, and travel as one text[] bind: never
	// SQL text. Empty means the pattern leg never fires.
	ServiceAccountPatterns []store.LikePattern
	// Args are the run's resolved Days and HourMask parameters (report.ResolveArgs), by parameter name.
	// A fragment's {arg.<name>} is bound from here as a numbered parameter, never written as text; a
	// declared arg with no value fails the compile (ErrNoArg).
	Args map[string]report.ParamValue
}

type outCol struct {
	col     *column
	unknown int // index in cells of the state column that makes this cell unknown, or -1
}

// Query is a compiled query. Its fields are unexported: only Compile and CompileCount build one.
type Query struct {
	sql     CompiledSQL
	args    []any
	out     []outCol // requested columns, then auxiliary state columns
	nReq    int
	nHidden int
	reasons []string
	// grouped is set on a Query built from a report.Query with a Group; Exec then reads group_total.
	grouped *groupMeta
	// search is set on a Query built by CompileSearch: it is run by ExecSearch, not Exec.
	search *searchMeta
	// tree is set on a Query built by CompileTree: it is run by ExecTree.
	tree *treeMeta
}

// ScopeReasons says why the scope renders narrower than the assignments suggest: the reasons the
// producer recorded in the ReadScope, then the compiler's own ("scope_empty", "scope_term_invalid",
// "scope_term_unsupported:<kind>"). A scope that renders FALSE is not an error (contract §4.3).
func (q Query) ScopeReasons() []string { return append([]string(nil), q.reasons...) }

// Statement returns the statement text and the bound arguments, so a dataset's test can assert that a
// predicate is in the SQL and its values are bound (T-0958, AC-49). The arguments hold GUIDs and
// filter values: callers must not log them. Nothing on the run path calls it.
func (q Query) Statement() (sql string, args []any) {
	return string(q.sql), append([]any(nil), q.args...)
}

type argKey struct {
	cast string
	v    any
}

type builder struct {
	d       *dataset
	args    []any
	idx     map[argKey]int
	now     time.Time
	nowSQL  string
	plan    *scopePlan
	relSQL  map[report.AnchorID]string
	rolled  []report.AnchorID // rollups a fragment read, in first-use order: the FROM joins them
	reasons []string
	svcPats []string
	svcSQL  string
	args0   map[string]report.ParamValue
	// tenantWide: the runner holds the dataset's permission tenant-wide (store and tenant rows).
	tenantWide bool
}

func (b *builder) bind(cast string, v any) string {
	k := argKey{cast, v}
	if i, ok := b.idx[k]; ok {
		return "$" + strconv.Itoa(i) + "::" + cast
	}
	b.args = append(b.args, v)
	i := len(b.args)
	b.idx[k] = i
	return "$" + strconv.Itoa(i) + "::" + cast
}

// bindList binds a slice (not comparable, so never shared).
func (b *builder) bindList(cast string, v any) string {
	b.args = append(b.args, v)
	return "$" + strconv.Itoa(len(b.args)) + "::" + cast
}

// svcParam binds the service-account patterns once, as text[]. An empty list binds an empty array.
func (b *builder) svcParam() string {
	if b.svcSQL == "" {
		b.svcSQL = b.bindList("text[]", b.svcPats)
	}
	return b.svcSQL
}

func (b *builder) nowParam() string {
	if b.nowSQL == "" {
		b.nowSQL = b.bind("timestamptz", b.now)
	}
	return b.nowSQL
}

func newBuilder(ds Dataset, scope authz.ReadScope, in Inputs) (*builder, error) {
	if ds.d == nil {
		return nil, ErrInvalidQuery
	}
	if in.Now.IsZero() {
		return nil, ErrNoNow
	}
	if need := ds.d.src.RequiresPermission; need != "" && scope.Permission() != need {
		return nil, ErrPermissionRequired // fail closed: a scope for another permission says nothing about this one
	}
	b := &builder{d: ds.d, idx: map[argKey]int{}, now: in.Now.UTC(), relSQL: map[report.AnchorID]string{}, args0: in.Args}
	b.svcPats = make([]string, 0, len(in.ServiceAccountPatterns))
	for _, p := range in.ServiceAccountPatterns {
		v, err := p.Value()
		if err != nil {
			return nil, ErrInvalidQuery
		}
		b.svcPats = append(b.svcPats, v.(string))
	}
	var err error
	if b.plan, err = b.planScope(scope); err != nil {
		return nil, err
	}
	var produced []string
	for _, r := range scope.Reasons() {
		produced = append(produced, string(r))
	}
	b.reasons = append(produced, b.reasons...)
	b.tenantWide = scope.TenantWide()
	return b, nil
}

// Compile turns a resolved report.Query and the runner's read scope into one parameterised query.
func Compile(q report.Query, ds Dataset, scope authz.ReadScope, in Inputs) (Query, error) {
	return compile(q, ds, scope, in, false)
}

// CompileCount is Compile's count(*) over the same FROM and WHERE (contract §5).
func CompileCount(q report.Query, ds Dataset, scope authz.ReadScope, in Inputs) (Query, error) {
	return compile(q, ds, scope, in, true)
}

func compile(q report.Query, ds Dataset, scope authz.ReadScope, in Inputs, count bool) (Query, error) {
	b, err := newBuilder(ds, scope, in)
	if err != nil {
		return Query{}, err
	}
	d := b.d
	if err := q.Validate(d.src); err != nil {
		return Query{}, err
	}
	if err := checkNarrowing(q.Narrowing); err != nil {
		return Query{}, err
	}
	out := Query{}
	var sel []string
	if !count && q.Group == nil {
		rk, err := b.expand(d.rowKey)
		if err != nil {
			return Query{}, err
		}
		sel = append(sel, "("+rk+")::text")
		pos := map[report.ColumnID]int{}
		for _, id := range q.Columns {
			c, ok := d.cols[id]
			if !ok {
				return Query{}, ErrUnknownColumn
			}
			e, err := b.outExpr(c)
			if err != nil {
				return Query{}, err
			}
			pos[id] = len(out.out)
			out.out = append(out.out, outCol{col: c, unknown: -1})
			sel = append(sel, e)
		}
		out.nReq = len(out.out)
		for i := range out.out {
			w := out.out[i].col.src.UnknownWhen
			if w == "" {
				continue
			}
			p, ok := pos[w]
			if !ok {
				st := d.cols[w]
				e, err := b.outExpr(st)
				if err != nil {
					return Query{}, err
				}
				p = len(out.out)
				pos[w] = p
				out.out = append(out.out, outCol{col: st, unknown: -1})
				sel = append(sel, e)
			}
			out.out[i].unknown = p
		}
		for _, h := range q.Hidden {
			p, err := b.expr(h.Where, 0)
			if err != nil {
				return Query{}, err
			}
			sel = append(sel, "COALESCE(("+p+"), false)")
			out.nHidden++
		}
	}

	var from strings.Builder
	from.WriteString(" FROM " + d.base + ` AS "t"`)
	for _, j := range d.joins {
		on, err := b.expand(j.on)
		if err != nil {
			return Query{}, err
		}
		from.WriteString(" JOIN " + j.a.table + ` AS "` + string(j.a.src.ID) + `" ON (` + on + ")")
	}

	var where []string
	if d.baseWhere != nil {
		w, err := b.expand(d.baseWhere)
		if err != nil {
			return Query{}, err
		}
		where = append(where, "("+w+")")
	}
	for _, a := range d.src.Anchors {
		if a.Mode != report.RowAnchor {
			continue
		}
		ca, alias := d.anchors[a.ID], `"`+string(a.ID)+`"`
		where = append(where, "("+b.rowScopeSQL(a.ID, ca, alias)+")")
		if n := b.narrowSQL(q.Narrowing, ca, alias); n != "" {
			where = append(where, "("+n+")")
		}
	}
	if len(q.Subjects) > 0 {
		ta, ok := d.anchors["t"]
		if !ok {
			return Query{}, ErrNoSubjects
		}
		ids := make([]string, 0, len(q.Subjects))
		for _, s := range q.Subjects {
			ids = append(ids, report.GUIDString(s))
		}
		where = append(where, `("t".`+ta.obj+" = ANY("+b.bindList("uuid[]", ids)+"))")
	}
	if q.Where != nil {
		w, err := b.expr(q.Where, 0)
		if err != nil {
			return Query{}, err
		}
		where = append(where, "("+w+")")
	}
	if q.PerDCWhere != nil {
		return Query{}, ErrPerDCInSQL
	}

	if q.Group != nil {
		return b.compileGrouped(q, in, count, from.String(), where)
	}
	ord := ""
	if !count {
		// Before the FROM is written: a sort key may read a rollup, which the FROM must then join.
		if ord, err = b.orderBy(q.Sort); err != nil {
			return Query{}, err
		}
	}
	var sb strings.Builder
	if count {
		sb.WriteString("SELECT count(*)")
	} else {
		sb.WriteString("SELECT " + strings.Join(sel, ", "))
	}
	sb.WriteString(from.String())
	sb.WriteString(b.rollupJoins())
	sb.WriteString(" WHERE " + strings.Join(where, " AND "))
	if !count {
		sb.WriteString(" ORDER BY " + ord)
		limit := int64(in.Limit)
		if q.Top > 0 && (limit <= 0 || int64(q.Top) < limit) {
			limit = int64(q.Top)
		}
		if limit > 0 {
			sb.WriteString(" LIMIT " + b.bind("bigint", limit))
		}
	}
	out.sql = CompiledSQL(sb.String())
	out.args = b.args
	out.reasons = b.reasons
	return out, nil
}

// ---- fragments ----------------------------------------------------------------------------------

func (b *builder) expand(f *frag) (string, error) {
	var sb strings.Builder
	for _, p := range f.parts {
		switch p.Kind {
		case report.SlotLiteral:
			sb.WriteString(p.Text)
		case report.SlotBase:
			sb.WriteString(`"t"`)
		case report.SlotNow:
			sb.WriteString(b.nowParam())
		case report.SlotRel:
			if !afterFromOrJoin(sb.String()) {
				// A column reference ({rel.x}.col, or a bare {rel.x}): the alias of the subselect that
				// the FROM or JOIN of the same fragment wrote (fragcheck requires one).
				if _, ok := b.d.anchors[p.ID]; !ok {
					if _, ok := b.d.rels[p.ID]; !ok {
						return "", ErrInvalidQuery
					}
				}
				sb.WriteString(`"` + string(p.ID) + `"`)
				continue
			}
			s, err := b.relation(p.ID)
			if err != nil {
				return "", err
			}
			sb.WriteString(s)
		case report.SlotSvcPatterns:
			sb.WriteString(b.svcParam())
		case report.SlotInScope:
			sb.WriteString(`"` + string(p.ID) + `".in_scope`)
		case report.SlotDomainWide:
			a, ok := b.d.anchors[p.ID]
			if !ok {
				return "", ErrInvalidQuery
			}
			sb.WriteString("(" + b.domainWideSQL(a, `"`+string(p.ID)+`"`) + ")")
		case report.SlotRoll:
			if _, ok := b.d.rolls[p.ID]; !ok {
				return "", ErrInvalidQuery
			}
			if !slices.Contains(b.rolled, p.ID) {
				b.rolled = append(b.rolled, p.ID)
			}
			sb.WriteString(`COALESCE("roll_` + string(p.ID) + `"."` + string(p.Name) + `", 0)`)
		case report.SlotArg:
			s, err := b.argParam(p.Arg)
			if err != nil {
				return "", err
			}
			sb.WriteString(s)
		}
	}
	return sb.String(), nil
}

// afterFromOrJoin says whether the SQL written so far ends in the keyword FROM or JOIN, which is where
// {rel.<id>} stands for the subselect the compiler builds; anywhere else it names that subselect's alias.
func afterFromOrJoin(written string) bool {
	w := strings.TrimRight(written, " \t\r\n")
	for _, kw := range []string{"from", "join"} {
		if len(w) >= len(kw) && strings.EqualFold(w[len(w)-len(kw):], kw) {
			if len(w) == len(kw) {
				return true
			}
			c := w[len(w)-len(kw)-1]
			return !(c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.')
		}
	}
	return false
}

// argParam binds the run's value for {arg.<name>}. The registry already refused an undeclared name and a
// kind other than Days or HourMask; the value's kind is checked again here against the declaration.
func (b *builder) argParam(name string) (string, error) {
	var kind report.ParamKind
	found := false
	for _, a := range b.d.src.Args {
		if a.Name == name {
			kind, found = a.Kind, true
		}
	}
	v, ok := b.args0[name]
	if !found || !ok || v.Kind() != kind {
		return "", ErrNoArg
	}
	switch kind {
	case report.ParamDays:
		return b.bind("bigint", v.Days()), nil
	case report.ParamHourMask:
		m := v.Mask()
		return b.bindList("bit(168)", pgtype.Bits{Bytes: m.Bytes(), Len: report.HoursPerWeek, Valid: true}), nil
	}
	return "", ErrNoArg
}

// relation builds {rel.<id>}: a subselect the compiler writes itself (contract §3.3).
func (b *builder) relation(id report.AnchorID) (string, error) {
	if s, ok := b.relSQL[id]; ok {
		return s, nil
	}
	alias := `"` + string(id) + `"`
	var s string
	if a, ok := b.d.anchors[id]; ok {
		if a.src.Mode == report.RowAnchor {
			// A joined RowAnchor is already in FROM, with its scope in WHERE: the slot is its alias.
			return alias, nil
		}
		scope := b.scopeSQL(a, alias)
		switch a.src.Mode {
		case report.FilterAnchor:
			s = "(SELECT " + a.project + " FROM " + a.table + " AS " + alias + " WHERE " + b.scopePredicate(a, alias) + ") AS " + alias
		case report.MaskAnchor:
			cols := append([]string{}, a.projectCols...)
			for _, c := range a.identityCols {
				cols = append(cols, "CASE WHEN "+scope+" THEN "+alias+"."+c+" END AS "+c)
			}
			cols = append(cols, scope+" AS in_scope")
			s = "(SELECT " + strings.Join(cols, ", ") + " FROM " + a.table + " AS " + alias + ") AS " + alias
		default:
			return "", ErrInvalidQuery
		}
	} else if r, ok := b.d.rels[id]; ok {
		s = "(SELECT " + strings.Join(r.project, ", ") + " FROM " + r.table + " AS " + alias
		if r.where != nil {
			w, err := b.expand(r.where)
			if err != nil {
				return "", err
			}
			s += " WHERE (" + w + ")"
		}
		s += ") AS " + alias
	} else {
		return "", ErrInvalidQuery
	}
	b.relSQL[id] = s
	return s, nil
}

// ---- columns ------------------------------------------------------------------------------------

func sqlType(t report.ValueType) string {
	switch t {
	case report.TypeInt:
		return "bigint"
	case report.TypeBool:
		return "boolean"
	case report.TypeTime:
		return "timestamptz"
	case report.TypeGUID:
		return "uuid"
	case report.TypeTextList:
		return "text[]"
	}
	return "text"
}

// rawExpr is a column's value expression, cast to its type.
func (b *builder) rawExpr(c *column) (string, error) {
	t := sqlType(c.src.Type)
	switch s := c.src.Source.(type) {
	case report.Attr:
		return `("t".` + c.attr + ")::" + t, nil
	case report.JSONAttr:
		doc := `"t".` + c.attr
		key := b.bind("text", s.Key)
		switch s.As {
		case report.TypeInt:
			return "(CASE WHEN jsonb_typeof(" + doc + " -> " + key + ") = 'number' AND (" + doc + " ->> " + key + ") ~ '^-?[0-9]{1,18}$' THEN (" + doc + " ->> " + key + ")::bigint END)", nil
		case report.TypeBool:
			return "(CASE WHEN jsonb_typeof(" + doc + " -> " + key + ") = 'boolean' THEN (" + doc + " ->> " + key + ")::boolean END)", nil
		}
		return "(" + doc + " ->> " + key + ")::text", nil
	case report.Derived:
		e, err := b.expand(c.frag)
		if err != nil {
			return "", err
		}
		return "(" + e + ")::" + t, nil
	case report.PerDC:
		return "NULL::" + t, nil
	}
	return "", ErrUnknownColumn
}

// outExpr is the select-list form: GUIDs come back as text.
func (b *builder) outExpr(c *column) (string, error) {
	e, err := b.rawExpr(c)
	if err != nil {
		return "", err
	}
	if c.src.Type == report.TypeGUID {
		return "(" + e + ")::text", nil
	}
	return e, nil
}

// ---- filters ------------------------------------------------------------------------------------

func (b *builder) expr(e report.Expr, depth int) (string, error) {
	if depth > report.MaxExprDepth {
		return "", ErrInvalidQuery
	}
	join := func(ts []report.Expr, op string) (string, error) {
		if len(ts) == 0 || len(ts) > report.MaxExprTerms {
			return "", ErrInvalidQuery
		}
		parts := make([]string, 0, len(ts))
		for _, t := range ts {
			s, err := b.expr(t, depth+1)
			if err != nil {
				return "", err
			}
			parts = append(parts, "("+s+")")
		}
		return strings.Join(parts, " "+op+" "), nil
	}
	switch x := e.(type) {
	case report.And:
		return join(x.Terms, "AND")
	case report.Or:
		return join(x.Terms, "OR")
	case report.Not:
		s, err := b.expr(x.Term, depth+1)
		return "NOT (" + s + ")", err
	case report.Cmp:
		return b.cmp(x)
	}
	return "", ErrInvalidQuery
}

func (b *builder) value(c report.Column, v report.Value) (any, string, error) {
	if v.Type() != c.Type {
		return nil, "", ErrBadValue
	}
	switch c.Type {
	case report.TypeText, report.TypeEnum:
		s := v.Text()
		if strings.IndexByte(s, 0) >= 0 {
			return nil, "", ErrNulInText
		}
		if !utf8.ValidString(s) {
			return nil, "", ErrInvalidUTF8
		}
		if len(s) > report.MaxTextValue || (c.Type == report.TypeEnum && !c.HasEnum(s)) {
			return nil, "", ErrBadValue
		}
		return s, "text", nil
	case report.TypeInt:
		return v.Int(), "bigint", nil
	case report.TypeBool:
		return v.Bool(), "boolean", nil
	case report.TypeTime:
		return v.Time().UTC(), "timestamptz", nil
	case report.TypeGUID:
		if v.GUID().IsZero() {
			return nil, "", ErrBadValue
		}
		return report.GUIDString(v.GUID()), "uuid", nil
	}
	return nil, "", ErrBadValue
}

func (b *builder) cmp(c report.Cmp) (string, error) {
	col, ok := b.d.cols[c.Column]
	if !ok {
		return "", ErrUnknownColumn
	}
	if col.src.IsPerDC() {
		return "", ErrPerDCInSQL
	}
	if !c.Op.Valid() || !col.src.Accepts(c.Op) {
		return "", ErrBadOperator
	}
	if c.Param != "" {
		return "", ErrInvalidQuery
	}
	if c.FloorColumn != "" && c.Op != report.OpWithinLastDays && c.Op != report.OpOlderThanDays && c.Op != report.OpWithinNextDays {
		return "", ErrBadOperator
	}
	e, err := b.rawExpr(col)
	if err != nil {
		return "", err
	}
	var pred string
	switch c.Op {
	case report.OpPresent:
		pred = "(" + e + " IS NOT NULL)"
	case report.OpAbsent:
		pred = "(" + e + " IS NULL)"
	case report.OpIn:
		if len(c.Values) == 0 {
			return "", ErrBadValue
		}
		if len(c.Values) > report.MaxInValues {
			return "", ErrTooManyValues
		}
		arr, cast, err := b.valueList(col.src, c.Values)
		if err != nil {
			return "", err
		}
		pred = "COALESCE(" + e + " = ANY(" + b.bindList(cast+"[]", arr) + "), false)"
	case report.OpContains, report.OpPrefix:
		if c.Value.Type() != report.TypeText {
			return "", ErrBadValue
		}
		var p store.LikePattern
		if c.Op == report.OpContains {
			p, err = store.LikePattern{}.Contains(c.Value.Text())
		} else {
			p, err = store.LikePattern{}.Prefix(c.Value.Text())
		}
		if err != nil {
			return "", err
		}
		if len(c.Value.Text()) > report.MaxTextValue {
			return "", ErrBadValue
		}
		if col.src.Type == report.TypeTextList {
			pred = "COALESCE(" + b.bind("text", c.Value.Text()) + " = ANY(" + e + "), false)"
		} else {
			pred = "COALESCE(" + e + ` ILIKE ` + b.bind("text", p) + ` ESCAPE '\', false)`
		}
	case report.OpWithinLastDays, report.OpOlderThanDays, report.OpWithinNextDays:
		if c.Value.Type() != report.TypeInt || c.Value.Int() < 0 || c.Value.Int() > 3660 {
			return "", ErrBadValue
		}
		days := b.bind("bigint", c.Value.Int())
		if c.FloorColumn != "" {
			fcol, ok := b.d.cols[c.FloorColumn]
			if !ok || fcol.src.Type != report.TypeInt || fcol.src.IsPerDC() {
				return "", ErrBadValue
			}
			fe, err := b.rawExpr(fcol)
			if err != nil {
				return "", err
			}
			// The per-row floor raises the bound day count; a NULL floor raises nothing.
			days = "GREATEST(" + days + ", COALESCE(" + fe + ", 0))"
		}
		span := "(" + days + " * interval '24 hours')"
		now := b.nowParam()
		switch c.Op {
		case report.OpWithinLastDays:
			pred = "COALESCE(" + e + " > " + now + " - " + span + " AND " + e + " <= " + now + ", false)"
		case report.OpOlderThanDays:
			pred = "COALESCE(" + e + " <= " + now + " - " + span + ", false)"
		default:
			pred = "COALESCE(" + e + " > " + now + " AND " + e + " <= " + now + " + " + span + ", false)"
		}
	default:
		v, cast, err := b.value(col.src, c.Value)
		if err != nil {
			return "", err
		}
		p := b.bind(cast, v)
		switch c.Op {
		case report.OpEq:
			pred = "COALESCE(" + e + " = " + p + ", false)"
		case report.OpNe:
			pred = "(" + e + " IS DISTINCT FROM " + p + ")"
		case report.OpLt:
			pred = "COALESCE(" + e + " < " + p + ", false)"
		case report.OpLe:
			pred = "COALESCE(" + e + " <= " + p + ", false)"
		case report.OpGt:
			pred = "COALESCE(" + e + " > " + p + ", false)"
		case report.OpGe:
			pred = "COALESCE(" + e + " >= " + p + ", false)"
		default:
			return "", ErrBadOperator
		}
	}
	if w := col.src.UnknownWhen; w != "" {
		st := b.d.cols[w]
		se, err := b.rawExpr(st)
		if err != nil {
			return "", err
		}
		return "CASE WHEN " + se + " = " + b.bind("text", report.UnknownInputMissing) + " THEN NULL ELSE (" + pred + ") END", nil
	}
	return pred, nil
}

func (b *builder) valueList(c report.Column, vs []report.Value) (any, string, error) {
	var cast string
	var strs []string
	var ints []int64
	var bools []bool
	var times []time.Time
	for _, v := range vs {
		x, ct, err := b.value(c, v)
		if err != nil {
			return nil, "", err
		}
		cast = ct
		switch t := x.(type) {
		case string:
			strs = append(strs, t)
		case int64:
			ints = append(ints, t)
		case bool:
			bools = append(bools, t)
		case time.Time:
			times = append(times, t)
		}
	}
	switch {
	case strs != nil:
		return strs, cast, nil
	case ints != nil:
		return ints, cast, nil
	case bools != nil:
		return bools, cast, nil
	}
	return times, cast, nil
}

// ---- order --------------------------------------------------------------------------------------

// orderBy renders the sort keys and the row key (ordinal 1) as the final tie-break. NULLs sort last
// in both directions so a page boundary never depends on the direction.
func (b *builder) orderBy(keys []report.SortKey) (string, error) {
	var parts []string
	for _, k := range keys {
		if !k.Dir.Valid() {
			return "", ErrBadSortDirection
		}
		c, ok := b.d.cols[k.Column]
		if !ok {
			return "", ErrUnknownColumn
		}
		if c.src.IsPerDC() {
			return "", ErrPerDCInSQL
		}
		if !c.src.Sortable {
			return "", ErrBadOperator
		}
		e, err := b.rawExpr(c)
		if err != nil {
			return "", err
		}
		e = b.enumRank(c, e)
		dir := "ASC"
		if k.Dir == report.Desc {
			dir = "DESC"
		}
		parts = append(parts, e+" "+dir+" NULLS LAST")
	}
	parts = append(parts, "1")
	return strings.Join(parts, ", "), nil
}

// rollupJoins is the LEFT JOIN of each rollup a fragment read. Each is one grouped pass over the
// anchor's scoped rows, credited to every ancestor (or to the parent) and keyed like the base row, so
// the planner hashes it once instead of scanning the anchor for every row. Kinds are bound lists.
func (b *builder) rollupJoins() string {
	var sb strings.Builder
	for _, id := range b.rolled {
		ro := b.d.rolls[id]
		a, alias := ro.anchor, `"sub"`
		var key string
		from := `(SELECT ` + a.project + ` FROM ` + a.table + ` AS ` + alias + ` WHERE ` + b.scopeSQL(a, alias) + `) AS ` + alias
		if ro.src.Axis == report.RollupAncestors {
			key = `"anc"."g"`
			from += ` CROSS JOIN LATERAL unnest(` + alias + `.` + a.anc + `) AS "anc"("g")`
		} else {
			key = alias + `.` + a.parent
		}
		cols := []string{alias + "." + a.conn + ` AS "connection_id"`, key + ` AS "object_guid"`}
		for _, c := range ro.src.Counts {
			f := ""
			if len(c.Kinds) > 0 {
				op := "= ANY("
				if c.Except {
					op = "<> ALL("
				}
				f = " FILTER (WHERE " + alias + "." + ro.kind + " " + op + b.bindList("text[]", c.Kinds) + "))"
			}
			cols = append(cols, "count(*)"+f+` AS "`+string(c.ID)+`"`)
		}
		sb.WriteString(" LEFT JOIN (SELECT " + strings.Join(cols, ", ") + " FROM " + from +
			" WHERE " + alias + "." + ro.state + " = " + b.bind("text", ro.src.Live) +
			" GROUP BY " + alias + "." + a.conn + ", " + key + `) AS "roll_` + string(id) + `"` +
			` ON ("roll_` + string(id) + `"."connection_id" = "t".` + b.d.anchors["t"].conn +
			` AND "roll_` + string(id) + `"."object_guid" = "t".` + b.d.anchors["t"].obj + ")")
	}
	return sb.String()
}

// enumRank orders an enum expression by its declared SortRank; any other column is unchanged.
func (b *builder) enumRank(c *column, e string) string {
	if c.src.Type != report.TypeEnum {
		return e
	}
	var sb strings.Builder
	sb.WriteString("CASE " + e)
	for _, ev := range c.src.Enum {
		sb.WriteString(" WHEN " + b.bind("text", ev.ID) + " THEN " + strconv.Itoa(ev.SortRank))
	}
	sb.WriteString(" END")
	return sb.String()
}
