package report

import (
	"fmt"
	"slices"
	"time"
)

// Limits of the closed Group node (reports.md §3.2).
const (
	MaxGroupKeys = 2
	MaxMeasures  = 4
	// MaxGroups is the cut-off: a grouped run shows at most this many groups, and says so.
	MaxGroups = 1000
	// GroupSizeColumn is the sort target and output name of the implicit count of a group's rows.
	GroupSizeColumn ColumnID = "_group_size"
)

// Bucket truncates a time key. BucketNone is the zero value and the only one for a non-time key.
type Bucket uint8

const (
	BucketNone Bucket = iota
	BucketDay
	BucketWeek
	BucketMonth
	BucketQuarter
	BucketYear
	bucketEnd
)

// Valid reports whether b is a defined bucket.
func (b Bucket) Valid() bool { return b < bucketEnd }

// Keyword is the fixed date_trunc field of the bucket. It is chosen from this enum and never from text.
func (b Bucket) Keyword() string {
	switch b {
	case BucketDay:
		return "day"
	case BucketWeek:
		return "week"
	case BucketMonth:
		return "month"
	case BucketQuarter:
		return "quarter"
	case BucketYear:
		return "year"
	}
	return ""
}

// End returns the first instant after the bucket that starts at start (UTC).
func (b Bucket) End(start time.Time) time.Time {
	s := start.UTC()
	switch b {
	case BucketDay:
		return s.AddDate(0, 0, 1)
	case BucketWeek:
		return s.AddDate(0, 0, 7)
	case BucketMonth:
		return s.AddDate(0, 1, 0)
	case BucketQuarter:
		return s.AddDate(0, 3, 0)
	case BucketYear:
		return s.AddDate(1, 0, 0)
	}
	return s
}

// MeasureFn is the closed list of aggregate functions.
type MeasureFn uint8

const (
	fnInvalid MeasureFn = iota
	FnCount
	FnCountDistinct
	FnMin
	FnMax
	FnSum
	FnAvg
	fnEnd
)

// Valid reports whether f is a defined function.
func (f MeasureFn) Valid() bool { return f > fnInvalid && f < fnEnd }

// GroupKey is one grouping column. Bucket applies to a TypeTime column only.
type GroupKey struct {
	Column ColumnID
	Bucket Bucket
}

// Measure is one aggregate. ID is generated (m1..m4), never admin text; FnCount has no Column.
type Measure struct {
	ID     string
	Fn     MeasureFn
	Column ColumnID
}

// GroupFilter keeps the groups whose measure compares true (a HAVING). Op is one of Eq, Ne, Lt, Le, Gt, Ge.
type GroupFilter struct {
	Measure string // a Measure ID, or "_group_size"
	Op      Op
	Value   Value
}

// Group is the closed grouping node of a Query. Everything in it is a registered ID or a typed constant.
type Group struct {
	Keys     []GroupKey
	Measures []Measure
	Having   *GroupFilter
	// Sort names a key column, a measure ID or GroupSizeColumn. The compiler appends the key tuple.
	Sort SortKey
}

// MeasureID returns the generated ID of the i-th measure (0-based).
func MeasureID(i int) string { return fmt.Sprintf("m%d", i+1) }

func (c Column) checkGrouping(path string) error {
	bad := func(format string, a ...any) error { return verrf(CodeInvalidDataset, path, format, a...) }
	_, perDC := c.Source.(PerDC)
	if c.Multi && c.Type != TypeTextList {
		return bad("column %q: Multi is for a text-list column", c.ID)
	}
	if c.Numeric && c.Type != TypeInt {
		return bad("column %q: Numeric is for an int column", c.ID)
	}
	if c.Numeric && c.UnknownWhen != "" {
		return bad("column %q: a Numeric column with UnknownWhen would sum cells that read Unknown", c.ID)
	}
	if !c.Groupable {
		return nil
	}
	switch {
	case c.Multi || c.Type == TypeTextList:
		return bad("column %q: a multi-valued column cannot be Groupable", c.ID)
	case perDC:
		return bad("column %q: a per-DC column cannot be Groupable (it is filled after the query)", c.ID)
	case c.UnknownWhen != "":
		return bad("column %q: a column with UnknownWhen cannot be Groupable (an unknown cell is not a group value)", c.ID)
	case c.Count:
		return bad("column %q: a Count column cannot be Groupable", c.ID)
	case c.Type == TypeInt:
		return bad("column %q: an int column is Numeric, not Groupable", c.ID)
	}
	// Drill-through (spec §3.4) filters the column by the group's value, or by absent for (none).
	need := []Op{OpEq, OpAbsent}
	if c.Type == TypeTime {
		need = []Op{OpAbsent, OpGe, OpLt} // a time key is always bucketed, so a group is a range
	}
	for _, op := range need {
		if !c.Accepts(op) {
			return bad("column %q: a Groupable column must accept %s so a group can be drilled into", c.ID, op)
		}
	}
	return nil
}

// Validate checks the node against the dataset. perDCWhere says the query filters on per-DC columns,
// which are filled after the query and so cannot be grouped. Errors name a place, never a value.
func (g Group) Validate(ds Dataset, perDCWhere bool) error {
	if perDCWhere {
		return verr(CodeGroupPerDC, "group")
	}
	if len(g.Keys) == 0 || len(g.Keys) > MaxGroupKeys {
		return verr(CodeTooManyGroupKeys, "group.keys")
	}
	if len(g.Measures) > MaxMeasures {
		return verr(CodeTooManyMeasures, "group.measures")
	}
	for i, k := range g.Keys {
		p := fmt.Sprintf("group.keys[%d]", i)
		c, ok := ds.Column(k.Column)
		if !ok {
			return verr(CodeUnknownColumn, p)
		}
		if !c.Groupable || c.IsPerDC() || c.Multi {
			return verr(CodeBadGroupKey, p)
		}
		if !k.Bucket.Valid() || (k.Bucket != BucketNone) != (c.Type == TypeTime) {
			return verr(CodeBadGroupBucket, p)
		}
		for _, o := range g.Keys[:i] {
			if o.Column == k.Column {
				return verr(CodeBadGroupKey, p)
			}
		}
	}
	for i, m := range g.Measures {
		p := fmt.Sprintf("group.measures[%d]", i)
		if m.ID != MeasureID(i) || !m.Fn.Valid() {
			return verr(CodeBadMeasure, p)
		}
		if m.Fn == FnCount {
			if m.Column != "" {
				return verr(CodeBadMeasure, p)
			}
			continue
		}
		c, ok := ds.Column(m.Column)
		if !ok {
			return verr(CodeUnknownColumn, p)
		}
		okFn := false
		switch m.Fn {
		case FnCountDistinct:
			okFn = c.Groupable
		case FnMin, FnMax:
			okFn = c.Numeric || c.Type == TypeTime
		case FnSum, FnAvg:
			okFn = c.Numeric
		}
		if !okFn || c.IsPerDC() {
			return verr(CodeBadMeasure, p)
		}
	}
	if h := g.Having; h != nil {
		p := "group.having"
		if h.Measure != string(GroupSizeColumn) && !slices.ContainsFunc(g.Measures, func(m Measure) bool { return m.ID == h.Measure }) {
			return verr(CodeBadGroupHaving, p)
		}
		switch h.Op {
		case OpEq, OpNe, OpLt, OpLe, OpGt, OpGe:
		default:
			return verr(CodeBadGroupHaving, p)
		}
		if err := h.Value.check(p + ".value"); err != nil {
			return err
		}
		if h.Value.Type() != g.measureType(h.Measure, ds) {
			return verr(CodeBadGroupHaving, p+".value")
		}
	}
	if g.Sort.Column != "" || g.Sort.Dir != 0 {
		if !g.Sort.Dir.Valid() {
			return verr(CodeBadSort, "group.sort")
		}
		if !g.SortTargetOK() {
			return verr(CodeBadSort, "group.sort")
		}
	}
	return nil
}

// SortTargetOK reports whether Sort names a key column, a measure ID or the group size.
func (g Group) SortTargetOK() bool {
	t := g.Sort.Column
	return t == GroupSizeColumn || slices.ContainsFunc(g.Keys, func(k GroupKey) bool { return k.Column == t }) ||
		slices.ContainsFunc(g.Measures, func(m Measure) bool { return m.ID == string(t) })
}

// measureType is the value type a HAVING on the measure compares with. avg is a decimal, which no
// Value holds, so it compares as TypeInvalid and is refused: filter a decimal by sum or count instead.
func (g Group) measureType(id string, ds Dataset) ValueType {
	if id == string(GroupSizeColumn) {
		return TypeInt
	}
	for _, m := range g.Measures {
		if m.ID != id {
			continue
		}
		switch m.Fn {
		case FnCount, FnCountDistinct, FnSum:
			return TypeInt
		case FnMin, FnMax:
			c, _ := ds.Column(m.Column)
			return c.Type
		}
	}
	return TypeInvalid
}

// KeyValue is one key of a shown group: None for the (none) group, else the key's value. For a bucketed
// time key it is the bucket start.
type KeyValue struct {
	None  bool
	Value Value
}

// DrillFilter returns the Where extension that selects the rows behind one group. It is an Expr, never
// text: a non-NULL key is Cmp{Eq} (a bucketed time key is a Ge/Lt pair over the bucket), and a (none) key
// is Cmp{Absent}, which compiles to IS NULL. The caller ANDs it to the definition's filter (RunParams.Filters)
// and runs it as an ungrouped run under the same scope.
func DrillFilter(g Group, keys []KeyValue) (Expr, error) {
	if len(keys) != len(g.Keys) {
		return nil, verr(CodeBadGroupKey, "group.keys")
	}
	var terms []Expr
	for i, k := range g.Keys {
		kv := keys[i]
		switch {
		case kv.None:
			terms = append(terms, Cmp{Column: k.Column, Op: OpAbsent})
		case k.Bucket != BucketNone:
			if kv.Value.Type() != TypeTime {
				return nil, verr(CodeBadValue, fmt.Sprintf("group.keys[%d]", i))
			}
			start := kv.Value.Time()
			terms = append(terms,
				Cmp{Column: k.Column, Op: OpGe, Value: TimeV(start)},
				Cmp{Column: k.Column, Op: OpLt, Value: TimeV(k.Bucket.End(start))})
		default:
			terms = append(terms, Cmp{Column: k.Column, Op: OpEq, Value: kv.Value})
		}
	}
	return And{Terms: terms}, nil
}
