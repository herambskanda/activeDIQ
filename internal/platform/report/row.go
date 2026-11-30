package report

// Row is one result row as the compiler's cursor yields it: the row key, one Cell per requested
// column in Query.Columns order, and one flag per Query.Hidden group (true: the row belongs to that
// hidden group, so the run counts it and does not store it, contract §5).
type Row struct {
	Key    string
	Cells  []Cell
	Hidden []bool
	// KeyNone and GroupTotal are set on the rows of a grouped run only. KeyNone[i] is true when the i-th key
	// is NULL (the (none) group; its Cell is Absent). GroupTotal is N, the number of groups before the
	// cut-off, read from the window count of the row (reports.md §3.2).
	KeyNone    []bool
	GroupTotal int64
}
