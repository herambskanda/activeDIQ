package reportsql

import (
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/report"
)

// groupMeta says a compiled Query is grouped: its first nKeys cells are the keys.
type groupMeta struct{ nKeys int }

// compileGrouped renders the closed Group node (reports.md §3.2). The inner select groups by ordinal
// over the dataset's FROM and WHERE (scope, narrowing and filters are already in where), the outer
// select adds the window count of groups, orders, and cuts off at the group limit. No identifier or
// keyword comes from request text: columns are registry columns, the bucket is a fixed enum keyword.
func (b *builder) compileGrouped(q report.Query, in Inputs, count bool, from string, where []string) (Query, error) {
	g := *q.Group
	d := b.d
	out := Query{grouped: &groupMeta{nKeys: len(g.Keys)}}

	var inner, outer []string // inner select items, outer select items (after the key text)
	var keyRaw []string       // outer references to the keys, for the tie-break and the md5 key
	keyCols := map[report.ColumnID]int{}
	for i, k := range g.Keys {
		c, ok := d.cols[k.Column]
		if !ok {
			return Query{}, ErrUnknownColumn
		}
		if c.src.IsPerDC() {
			return Query{}, ErrPerDCInSQL
		}
		e, err := b.rawExpr(c)
		if err != nil {
			return Query{}, err
		}
		if k.Bucket != report.BucketNone {
			if c.src.Type != report.TypeTime || k.Bucket.Keyword() == "" {
				return Query{}, ErrBadValue
			}
			// The keyword is a constant of the Bucket enum; the zone is the run's UTC.
			e = "date_trunc('" + k.Bucket.Keyword() + "', " + e + ", 'UTC')"
		}
		name := "g" + strconv.Itoa(i+1)
		inner = append(inner, e+" AS "+name)
		ref := `"g".` + name
		keyRaw = append(keyRaw, ref)
		keyCols[k.Column] = i
		if c.src.Type == report.TypeGUID {
			outer = append(outer, "("+ref+")::text")
		} else {
			outer = append(outer, ref)
		}
		out.out = append(out.out, outCol{col: c, unknown: -1})
	}
	inner = append(inner, "count(*) AS n")

	measRef := map[string]string{} // measure ID -> sortable outer expression
	for i, m := range g.Measures {
		name := "m" + strconv.Itoa(i+1)
		var agg string
		var typ report.ValueType
		if m.Fn == report.FnCount {
			agg, typ = "count(*)", report.TypeInt
		} else {
			c, ok := d.cols[m.Column]
			if !ok {
				return Query{}, ErrUnknownColumn
			}
			if c.src.IsPerDC() {
				return Query{}, ErrPerDCInSQL
			}
			e, err := b.rawExpr(c)
			if err != nil {
				return Query{}, err
			}
			switch m.Fn {
			case report.FnCountDistinct:
				agg, typ = "count(DISTINCT "+e+")", report.TypeInt
			case report.FnMin:
				agg, typ = "min("+e+")", c.src.Type
			case report.FnMax:
				agg, typ = "max("+e+")", c.src.Type
			case report.FnSum:
				agg, typ = "(sum("+e+"))::bigint", report.TypeInt
			case report.FnAvg:
				agg, typ = "avg("+e+")", report.TypeText // a decimal, shown to two places
			default:
				return Query{}, ErrBadOperator
			}
		}
		inner = append(inner, agg+" AS "+name)
		ref := `"g".` + name
		measRef[m.ID] = ref
		if m.Fn == report.FnAvg {
			outer = append(outer, "(round("+ref+", 2))::text")
		} else {
			outer = append(outer, ref)
		}
		out.out = append(out.out, outCol{col: &column{src: report.Column{ID: report.ColumnID(m.ID), Type: typ}}, unknown: -1})
	}
	outer = append(outer, `"g".n`)
	out.out = append(out.out, outCol{col: &column{src: report.Column{ID: report.GroupSizeColumn, Type: report.TypeInt}}, unknown: -1})
	out.nReq = len(out.out)

	var sb strings.Builder
	sb.WriteString("SELECT " + strings.Join(inner, ", ") + from + b.rollupJoins()) // after the inner list: a grouped column may read a rollup
	sb.WriteString(" WHERE " + strings.Join(where, " AND "))
	if len(g.Keys) > 0 {
		ords := make([]string, len(g.Keys))
		for i := range ords {
			ords[i] = strconv.Itoa(i + 1)
		}
		sb.WriteString(" GROUP BY " + strings.Join(ords, ", "))
	}
	if h := g.Having; h != nil {
		hv, err := b.having(g, *h)
		if err != nil {
			return Query{}, err
		}
		sb.WriteString(" HAVING " + hv)
	}
	innerSQL := sb.String()

	if count {
		out.sql = CompiledSQL(`SELECT count(*) FROM (` + innerSQL + `) AS "g"`)
		out.out, out.grouped = nil, nil
		out.args, out.reasons = b.args, b.reasons
		return out, nil
	}

	var o strings.Builder
	o.WriteString("SELECT (md5(ROW(" + strings.Join(keyRaw, ", ") + ")::text))")
	for _, e := range outer {
		o.WriteString(", " + e)
	}
	o.WriteString(", count(*) OVER () AS group_total")
	o.WriteString(` FROM (` + innerSQL + `) AS "g" ORDER BY `)
	var ord []string
	switch t := g.Sort.Column; {
	case t == "" && g.Sort.Dir == 0:
		ord = append(ord, `"g".n DESC`)
	default:
		dir := "ASC"
		if g.Sort.Dir == report.Desc {
			dir = "DESC"
		}
		var e string
		if i, ok := keyCols[t]; ok {
			e = b.enumRank(d.cols[t], keyRaw[i])
		} else if t == report.GroupSizeColumn {
			e = `"g".n`
		} else if r, ok := measRef[string(t)]; ok {
			e = r
		} else {
			return Query{}, ErrBadOperator
		}
		ord = append(ord, e+" "+dir+" NULLS LAST")
	}
	for _, k := range keyRaw {
		ord = append(ord, k+" ASC NULLS LAST")
	}
	o.WriteString(strings.Join(ord, ", "))

	limit := int64(report.MaxGroups)
	if in.Limit > 0 && int64(in.Limit) < limit {
		limit = int64(in.Limit)
	}
	if q.Top > 0 && int64(q.Top) < limit {
		limit = int64(q.Top)
	}
	o.WriteString(" LIMIT " + b.bind("bigint", limit))
	out.sql = CompiledSQL(o.String())
	out.args, out.reasons = b.args, b.reasons
	return out, nil
}

// having renders the HAVING over the aggregate itself (a select alias is not visible there).
func (b *builder) having(g report.Group, h report.GroupFilter) (string, error) {
	var agg string
	var typ report.ValueType
	if h.Measure == string(report.GroupSizeColumn) {
		agg, typ = "count(*)", report.TypeInt
	} else {
		var m *report.Measure
		for i := range g.Measures {
			if g.Measures[i].ID == h.Measure {
				m = &g.Measures[i]
			}
		}
		if m == nil {
			return "", ErrBadValue
		}
		if m.Fn == report.FnCount {
			agg, typ = "count(*)", report.TypeInt
		} else {
			c := b.d.cols[m.Column]
			e, err := b.rawExpr(c)
			if err != nil {
				return "", err
			}
			switch m.Fn {
			case report.FnCountDistinct:
				agg, typ = "count(DISTINCT "+e+")", report.TypeInt
			case report.FnMin:
				agg, typ = "min("+e+")", c.src.Type
			case report.FnMax:
				agg, typ = "max("+e+")", c.src.Type
			case report.FnSum:
				agg, typ = "(sum("+e+"))::bigint", report.TypeInt
			default:
				return "", ErrBadValue // avg is a decimal; no typed Value compares with it
			}
		}
	}
	if h.Value.Type() != typ {
		return "", ErrBadValue
	}
	v, cast, err := b.value(report.Column{Type: typ}, h.Value)
	if err != nil {
		return "", err
	}
	var op string
	switch h.Op {
	case report.OpEq:
		op = "="
	case report.OpNe:
		op = "<>"
	case report.OpLt:
		op = "<"
	case report.OpLe:
		op = "<="
	case report.OpGt:
		op = ">"
	case report.OpGe:
		op = ">="
	default:
		return "", ErrBadOperator
	}
	return agg + " " + op + " " + b.bind(cast, v), nil
}
