package reportsql_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

var now2 = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

// d2 is one dir2 row.
type d2 struct {
	conn, guid, nc, parent byte
	anc                    []byte
	kind, state, sam       string
	attrs                  map[string]string
	hours                  string // '0'/'1' x168, "" = NULL
	hoursState             string
}

func (o d2) insert(ctx context.Context, c *pgx.Conn) error {
	if o.state == "" {
		o.state = "live"
	}
	if o.hoursState == "" {
		o.hoursState = "unrestricted"
	}
	if o.attrs == nil {
		o.attrs = map[string]string{}
	}
	js, _ := json.Marshal(o.attrs)
	var hours, parent any
	if o.hours != "" {
		hours = o.hours
	}
	if o.parent != 0 {
		parent = gs(o.parent)
	}
	_, err := c.Exec(ctx, `INSERT INTO dir2 (connection_id, object_guid, nc_guid, parent_guid, ancestry, kind, state, sam, attributes, logon_hours, logon_hours_state)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid[], $6, $7, $8, $9::jsonb, $10::text::bit(168), $11)`,
		gs(o.conn), gs(o.guid), gs(o.nc), parent, ancText(o.anc), o.kind, o.state, o.sam, string(js), hours, o.hoursState)
	return err
}

// withSecond runs fn in a runtime-role transaction on a database holding the second-slice tables, after
// seed has filled them as the owner.
func withSecond(t *testing.T, s *storetest.Server, seed func(ctx context.Context, owner *pgx.Conn), fn func(ctx context.Context, tx pgx.Tx)) {
	t.Helper()
	ctx := context.Background()
	d := s.NewDatabase(t)
	if err := d.ExecOwner(ctx, secondSliceDDL()); err != nil {
		t.Fatal(err)
	}
	owner, err := d.Owner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	seed(ctx, owner)
	app, err := d.App(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close(ctx)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	fn(ctx, tx)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ou builds the three structural objects of the world: NC head 0x10, OU_A 0x11, OU_B 0x12 (connection 1).
func ouWorld(ctx context.Context, t *testing.T, c *pgx.Conn) {
	for _, o := range []d2{
		{conn: 1, guid: 0x10, nc: 0x10, kind: "domain", sam: "root"},
		{conn: 1, guid: 0x11, nc: 0x10, parent: 0x10, anc: []byte{0x10}, kind: "ou", sam: "OU_A"},
		{conn: 1, guid: 0x12, nc: 0x10, parent: 0x10, anc: []byte{0x10}, kind: "ou", sam: "OU_B"},
	} {
		must(t, o.insert(ctx, c))
	}
}

type runner struct {
	t     *testing.T
	ctx   context.Context
	tx    pgx.Tx
	reg   *reportsql.Registry
	scope authz.ReadScope
}

func newRunner(t *testing.T, ctx context.Context, tx pgx.Tx, scope authz.ReadScope, ds ...report.Dataset) *runner {
	r, err := reportsql.NewRegistry(opts2(), ds...)
	must(t, err)
	return &runner{t: t, ctx: ctx, tx: tx, reg: r, scope: scope}
}

// run resolves def's preset over ds, compiles it for the runner's scope with the run's args and returns the
// rows and the count; the two must agree (a count equals the rows behind it).
func (r *runner) run(ds report.Dataset, def report.Definition, preset string, rp report.RunParams) []report.Row {
	r.t.Helper()
	q, err := report.Resolve(def, preset, rp, ds)
	must(r.t, err)
	args, err := report.ResolveArgs(def, rp)
	must(r.t, err)
	rd, _ := r.reg.Dataset(ds.ID)
	in := reportsql.Inputs{Now: now2, Args: args}
	c, err := reportsql.Compile(q, rd, r.scope, in)
	must(r.t, err)
	rows := runAll(r.t, r.ctx, r.tx, c, 1000)
	cc, err := reportsql.CompileCount(q, rd, r.scope, in)
	must(r.t, err)
	n, err := reportsql.Count(r.ctx, r.tx, cc)
	must(r.t, err)
	if n != int64(len(rows)) {
		r.t.Fatalf("%s/%s: count %d != rows %d: a count must equal the rows behind it", ds.ID, preset, n, len(rows))
	}
	return rows
}

func bySAM(rows []report.Row, def report.Definition) map[string]report.Row {
	out := map[string]report.Row{}
	for _, r := range rows {
		out[r.Cells[0].Text()] = r
	}
	return out
}

func colIdx(def report.Definition, id string) int {
	return slices.Index(def.Columns, report.ColumnID(id))
}

// RP12 (§3.3a a, LF-39): scope-only duplicate counts. For every duplicate column of the closed list an
// out-of-scope twin is neither counted nor shown, a unique value is 1, an absent value is NULL, case and
// spacing differences collapse, and 200,000 rows stay inside the timing bound.
func Test_scope_only_duplicates(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		attrsFor := func(suffix string, spaced bool) map[string]string {
			m := map[string]string{}
			for _, a := range dupAttrs {
				if a.kind != "user" {
					continue
				}
				v := "Value-" + a.id + "-" + suffix
				if spaced {
					v = "  " + strings.ToUpper(v) + " "
				}
				m[a.key] = v
			}
			return m
		}
		withSecond(t, s, func(ctx context.Context, c *pgx.Conn) {
			ouWorld(ctx, t, c)
			user := func(g byte, parent byte, sam string, attrs map[string]string) d2 {
				anc := []byte{parent, 0x10}
				return d2{conn: 1, guid: g, nc: 0x10, parent: parent, anc: anc, kind: "user", sam: sam, attrs: attrs}
			}
			comp := func(g byte, parent byte, sam string, attrs map[string]string) d2 {
				o := user(g, parent, sam, attrs)
				o.kind = "computer"
				return o
			}
			for _, o := range []d2{
				user(0x21, 0x11, "u1", attrsFor("pair", false)),
				user(0x22, 0x11, "u2", attrsFor("pair", true)), // same values, other case and spacing
				user(0x23, 0x11, "u3", attrsFor("solo", false)),
				user(0x24, 0x11, "u4", nil), // every attribute absent
				user(0x25, 0x11, "u5", attrsFor("twin", false)),
				user(0x31, 0x12, "twin", attrsFor("twin", true)), // out-of-scope twin of u5 (OU_B)
				comp(0x41, 0x11, "c1", map[string]string{"dNSHostName": "HOST1.x", "servicePrincipalName": "HTTP/a,http/b"}),
				comp(0x42, 0x11, "c2", map[string]string{"dNSHostName": "host1.X", "servicePrincipalName": "http/B,ldap/c"}),
				comp(0x43, 0x11, "c3", map[string]string{"dNSHostName": "host3.x", "servicePrincipalName": "x/y"}),
				comp(0x44, 0x11, "c4", nil),
				comp(0x45, 0x12, "c5", map[string]string{"dNSHostName": "host3.x", "servicePrincipalName": "X/Y"}), // out-of-scope twin of c3
			} {
				must(t, o.insert(ctx, c))
			}
		}, func(ctx context.Context, tx pgx.Tx) {
			def, ds := dupDef(), dupDataset()
			inA := newRunner(t, ctx, tx, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x11)})), ds)
			full := newRunner(t, ctx, tx, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10)})), ds)
			a := bySAM(inA.run(ds, def, "all", report.RunParams{}), def)
			f := bySAM(full.run(ds, def, "all", report.RunParams{}), def)
			if _, ok := a["twin"]; ok {
				t.Fatal("an out-of-scope twin is shown")
			}
			if _, ok := a["c5"]; ok {
				t.Fatal("an out-of-scope computer is shown")
			}
			wantInt := func(name string, rows map[string]report.Row, sam, col string, want int64, null bool) {
				t.Helper()
				cell := rows[sam].Cells[colIdx(def, col)]
				if null {
					if cell.Kind() != report.CellAbsent {
						t.Errorf("%s %s %s: %s, want NULL (absent)", name, sam, col, cell.Tag())
					}
					return
				}
				if cell.Kind() != report.CellInt || cell.Int() != want {
					t.Errorf("%s %s %s: tag %s int %d, want %d", name, sam, col, cell.Tag(), cell.Int(), want)
				}
			}
			for _, at := range dupAttrs {
				col := "dup_" + at.id
				if at.kind == "user" {
					wantInt("scope", a, "u1", col, 2, false)  // a pair: counts itself and its twin
					wantInt("scope", a, "u2", col, 2, false)  // case and spacing collapse
					wantInt("scope", a, "u3", col, 1, false)  // a unique value is 1
					wantInt("scope", a, "u4", col, 0, true)   // an absent value is NULL
					wantInt("scope", a, "u5", col, 1, false)  // the out-of-scope twin is not counted
					wantInt("full", f, "u5", col, 2, false)   // the same twin, once readable
					wantInt("full", f, "twin", col, 2, false) // and shown
				} else {
					wantInt("scope", a, "c1", col, 2, false)
					wantInt("scope", a, "c2", col, 2, false)
					wantInt("scope", a, "c3", col, 1, false)
					wantInt("scope", a, "c4", col, 0, true)
					wantInt("full", f, "c3", col, 2, false)
				}
			}
			// SPN: the count is other in-scope computers sharing at least one SPN; unique is 0, absent NULL.
			wantInt("scope", a, "c1", "dup_spn", 1, false)
			wantInt("scope", a, "c2", "dup_spn", 1, false)
			wantInt("scope", a, "c3", "dup_spn", 0, false)
			wantInt("scope", a, "c4", "dup_spn", 0, true)
			wantInt("full", f, "c3", "dup_spn", 1, false)
			wantInt("full", f, "c5", "dup_spn", 1, false)
			// Presets: the picker is the preset list; "dup_mail" shows exactly the in-scope pair.
			got := func(r *runner, preset string) []string {
				var out []string
				for _, row := range r.run(ds, def, preset, report.RunParams{}) {
					out = append(out, row.Cells[0].Text())
				}
				slices.Sort(out)
				return out
			}
			if g := got(inA, "dup_mail"); !slices.Equal(g, []string{"u1", "u2"}) {
				t.Errorf("dup-mail in OU_A = %v", g)
			}
			if g := got(full, "dup_mail"); !slices.Equal(g, []string{"twin", "u1", "u2", "u5"}) {
				t.Errorf("dup-mail in full scope = %v", g)
			}
			if g := got(inA, "dup_spn"); !slices.Equal(g, []string{"c1", "c2"}) {
				t.Errorf("dup-spn in OU_A = %v", g)
			}
			if g := got(inA, "dup_dnshostname"); !slices.Equal(g, []string{"c1", "c2"}) {
				t.Errorf("dup-dnshostname in OU_A = %v", g)
			}
		})
	})
	t.Run("200000 rows", func(t *testing.T) {
		if testing.Short() {
			t.Skip("200,000-row timing bound")
		}
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			withSecond(t, s, func(ctx context.Context, c *pgx.Conn) {
				ouWorld(ctx, t, c)
				// i/2 pairs i=2k with 2k+1; i=1 (value 0) and i=200000 (value 100000) are alone,
				// so 199,998 users are duplicates.
				_, err := c.Exec(ctx, `INSERT INTO dir2 (connection_id, object_guid, nc_guid, parent_guid, ancestry, kind, sam, attributes)
					SELECT $1::uuid, md5('u' || i)::uuid, $2::uuid, $3::uuid, ARRAY[$3::uuid, $2::uuid], 'user', 'user' || i,
					       jsonb_build_object('mail', 'Person' || (i / 2) || '@Big.test')
					FROM generate_series(1, 200000) AS i`, gs(1), gs(0x10), gs(0x11))
				must(t, err)
				_, err = c.Exec(ctx, `ANALYZE dir2`)
				must(t, err)
			}, func(ctx context.Context, tx pgx.Tx) {
				def, ds := dupDef(), dupDataset()
				r := newRunner(t, ctx, tx, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x11)})), ds)
				const bound = 5 * time.Second // [PROPOSED] row B13
				q, err := report.Resolve(def, "dup_mail", report.RunParams{}, ds)
				must(t, err)
				rd, _ := r.reg.Dataset(ds.ID)
				first := time.Now()
				c, err := reportsql.Compile(q, rd, r.scope, reportsql.Inputs{Now: now2, Limit: 50})
				must(t, err)
				page := runAll(t, ctx, tx, c, 50)
				firstPage := time.Since(first)
				cc, err := reportsql.CompileCount(q, rd, r.scope, reportsql.Inputs{Now: now2})
				must(t, err)
				cs := time.Now()
				n, err := reportsql.Count(ctx, tx, cc)
				must(t, err)
				count := time.Since(cs)
				t.Logf("200,000 users: first page %v, count of all duplicates %v (bound %v)", firstPage, count, bound)
				if len(page) != 50 || n != 199998 {
					t.Fatalf("page %d rows, count %d; want 50 and 199998", len(page), n)
				}
				if firstPage > bound || count > bound {
					t.Fatalf("over the bound: first page %v, count %v", firstPage, count)
				}
			})
		})
	})
}

func bitsString(rng *rand.Rand, density float64) string {
	b := make([]byte, 168)
	for i := range b {
		b[i] = '0'
		if rng.Float64() < density {
			b[i] = '1'
		}
	}
	return string(b)
}

// RP13 (§3.3a c, FR-09), the SQL half: the compiled permitted_* columns equal the Go reference over random
// logon_hours for several windows, and unknown_input_missing yields "u", never true or false. (HourMask's
// own reference test is Test_hour_mask_and_logon_columns_HourMask in package report.)
func Test_hour_mask_and_logon_columns(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		rng := rand.New(rand.NewSource(13))
		type user struct {
			sam, hours, state string
		}
		var users []user
		for i := 0; i < 300; i++ {
			users = append(users, user{fmt.Sprintf("r%03d", i), bitsString(rng, []float64{0.1, 0.5, 0.9, 0.97}[i%4]), "restricted"})
		}
		users = append(users,
			user{"zeros", strings.Repeat("0", 168), "restricted"},
			user{"ones", strings.Repeat("1", 168), "restricted"},
			user{"free", "", "unrestricted"},             // attribute absent: no restriction
			user{"unknown", "", "unknown_input_missing"}, // not read
			// A row that carries bits but whose state says "not read": still unknown, never a verdict.
			user{"unknown_with_bits", strings.Repeat("1", 168), "unknown_input_missing"})
		withSecond(t, s, func(ctx context.Context, c *pgx.Conn) {
			ouWorld(ctx, t, c)
			for i, u := range users {
				o := d2{conn: 1, guid: byte(0x80 + i%100), nc: 0x10, parent: 0x11, anc: []byte{0x11, 0x10}, kind: "user", sam: u.sam, hours: u.hours, hoursState: u.state}
				// object GUIDs: 8 bytes distinct per row
				_, err := c.Exec(ctx, `INSERT INTO dir2 (connection_id, object_guid, nc_guid, parent_guid, ancestry, kind, sam, logon_hours, logon_hours_state)
					VALUES ($1::uuid, md5($2)::uuid, $3::uuid, $4::uuid, $5::uuid[], 'user', $2, NULLIF($6::text, '')::bit(168), $7)`,
					gs(o.conn), u.sam, gs(o.nc), gs(o.parent), ancText(o.anc), u.hours, u.state)
				must(t, err)
			}
		}, func(ctx context.Context, tx pgx.Tx) {
			ds, def := logonDataset(), logonDef()
			r := newRunner(t, ctx, tx, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10)})), ds)
			windows := []struct {
				zone       string
				days       []time.Weekday
				start, end int
			}{
				{"UTC", weekdays(), 8, 18},
				{"America/New_York", weekdays(), 9, 17},
				{"Australia/Sydney", weekdays(), 8, 18},
				{"UTC", []time.Weekday{time.Friday}, 22, 6}, // wraps midnight
			}
			for _, w := range windows {
				mask, err := report.HourMask(w.zone, w.days, w.start, w.end, now2)
				must(t, err)
				rows := bySAM(r.run(ds, def, "all", report.RunParams{Params: map[string]report.ParamValue{"hours": report.MaskP(mask)}}), def)
				if len(rows) != len(users) {
					t.Fatalf("%d rows, want %d", len(rows), len(users))
				}
				for _, u := range users {
					all, anyIn := rows[u.sam].Cells[2], rows[u.sam].Cells[3]
					if u.state == "unknown_input_missing" {
						if all.Tag() != "u" || anyIn.Tag() != "u" {
							t.Fatalf("%s %s: tags %s %s, want u u (unknown, never true or false)", w.zone, u.sam, all.Tag(), anyIn.Tag())
						}
						continue
					}
					wantAll, wantAny := true, true
					if u.hours != "" {
						inter, win := 0, mask.Count()
						for i := 0; i < report.HoursPerWeek; i++ {
							if mask.Has(i) && u.hours[i] == '1' {
								inter++
							}
						}
						wantAll, wantAny = inter == win, inter != 0
					}
					if all.Tag() != "b" || all.Bool() != wantAll || anyIn.Tag() != "b" || anyIn.Bool() != wantAny {
						t.Fatalf("%s %s: all %s/%v any %s/%v, want %v %v", w.zone, u.sam, all.Tag(), all.Bool(), anyIn.Tag(), anyIn.Bool(), wantAll, wantAny)
					}
				}
			}
			// The run is parameterised: the window that changes the answer changes only the bound value.
			var seen map[bool]int = map[bool]int{}
			mask, _ := report.HourMask("UTC", weekdays(), 8, 18, now2)
			for _, row := range r.run(ds, def, "all", report.RunParams{Params: map[string]report.ParamValue{"hours": report.MaskP(mask)}}) {
				if row.Cells[2].Tag() == "b" {
					seen[row.Cells[2].Bool()]++
				}
			}
			if seen[true] == 0 || seen[false] == 0 {
				t.Fatalf("the random world must hold both outcomes, got %v", seen)
			}
		})
	})
}

func weekdays() []time.Weekday {
	return []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}
}

// chgRow inserts one chg2 row: the change's own recorded ancestry (as at the change) is anc.
func chgRow(ctx context.Context, t *testing.T, c *pgx.Conn, obj byte, anc []byte, class string, attrs []int16, ago time.Duration) {
	t.Helper()
	if attrs == nil {
		attrs = []int16{}
	}
	names := make([]string, len(attrs))
	for i, a := range attrs {
		names[i] = fmt.Sprintf("a%d", a)
	}
	at := now2.Add(-ago)
	_, err := c.Exec(ctx, `INSERT INTO chg2 (connection_id, object_guid, nc_guid, parent_guid, ancestry, class, attr_ids, attr_names, origin_at, observed_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid[], $6, $7::smallint[], $8::text[], $9, $9)`,
		gs(1), gs(obj), gs(0x10), gs(anc[0]), ancText(anc), class, attrs, names, at)
	must(t, err)
}

// RP14 (§3.3a d): one row per object; a change touching one non-noise attribute is an edit; adding
// noise_v2 leaves every _v1 column unchanged; deleted and purged objects appear in this dataset only; a
// change recorded out of scope is not counted.
func Test_object_changes_grain_noise_and_versions(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		inA, inB := []byte{0x11, 0x10}, []byte{0x12, 0x10}
		day := 24 * time.Hour
		withSecond(t, s, func(ctx context.Context, c *pgx.Conn) {
			ouWorld(ctx, t, c)
			u := func(g byte, sam, state string, anc []byte) {
				must(t, d2{conn: 1, guid: g, nc: 0x10, parent: anc[0], anc: anc, kind: "user", state: state, sam: sam}.insert(ctx, c))
			}
			u(0x21, "e1", "live", inA)
			u(0x22, "e2", "live", inA)
			u(0x23, "e3", "live", inA)
			u(0x24, "e4", "live", inA)
			u(0x25, "e5", "live", inA)
			u(0x26, "e6", "deleted", inA)
			u(0x27, "e7", "purged", inA)
			u(0x28, "e8", "deleted", inB) // last-known OU is out of scope for an OU_A runner
			u(0x29, "e9", "live", inA)
			u(0x2a, "e10", "live", inA)
			_, err := c.Exec(ctx, `INSERT INTO noise2 VALUES (10, 1), (11, 1), (12, 2)`)
			must(t, err)
			chgRow(ctx, t, c, 0x21, inA, "edited", []int16{10}, 5*day)     // noise
			chgRow(ctx, t, c, 0x21, inA, "edited", []int16{10, 11}, 4*day) // noise: every attribute is in the set
			chgRow(ctx, t, c, 0x21, inA, "edited", []int16{10, 20}, 3*day) // one non-noise attribute: an edit
			chgRow(ctx, t, c, 0x22, inA, "edited", []int16{11}, 2*day)
			chgRow(ctx, t, c, 0x23, inA, "credential", []int16{30}, 2*day)
			chgRow(ctx, t, c, 0x24, inA, "edited", []int16{20}, 60*day) // before the 30-day period
			chgRow(ctx, t, c, 0x25, inA, "edited", []int16{20}, 6*day)
			chgRow(ctx, t, c, 0x25, inB, "edited", []int16{21}, 1*day) // recorded while it lived in OU_B
			chgRow(ctx, t, c, 0x26, inA, "deleted", nil, 3*day)
			chgRow(ctx, t, c, 0x28, inB, "deleted", nil, 3*day)
			chgRow(ctx, t, c, 0x2a, inA, "edited", []int16{12}, 1*day)
		}, func(ctx context.Context, tx pgx.Tx) {
			ds1, def1 := changesDataset(false), changesDef(false)
			scopeA := authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x11)}))
			scopeAll := authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10)}))
			live, liveD := liveDataset(), liveDef()
			rA := newRunner(t, ctx, tx, scopeA, ds1, live)
			rAll := newRunner(t, ctx, tx, scopeAll, ds1, live)
			rows := rA.run(ds1, def1, "all", report.RunParams{})
			if len(rows) != 9 { // e1..e7, e9, e10; e8 is out of scope
				t.Fatalf("%d rows, want 9 (one per in-scope object): %v", len(rows), keys(rows))
			}
			seen := map[string]bool{}
			for _, r := range rows {
				if seen[r.Key] {
					t.Fatalf("object %s appears twice: the grain is one row per object", r.Key)
				}
				seen[r.Key] = true
			}
			got := bySAM(rows, def1)
			num := func(sam, col string) int64 {
				c := got[sam].Cells[colIdx(def1, col)]
				if c.Kind() != report.CellInt {
					t.Fatalf("%s %s: tag %s", sam, col, c.Tag())
				}
				return c.Int()
			}
			for _, w := range []struct {
				sam         string
				edit, noise int64
			}{{"e1", 1, 2}, {"e2", 0, 1}, {"e3", 0, 0}, {"e4", 0, 0}, {"e5", 1, 0}, {"e9", 0, 0}, {"e10", 1, 0}} {
				if g := num(w.sam, "edit_changes_in_period_v1"); g != w.edit {
					t.Errorf("%s edits = %d, want %d", w.sam, g, w.edit)
				}
				if g := num(w.sam, "noise_changes_in_period_v1"); g != w.noise {
					t.Errorf("%s noise = %d, want %d", w.sam, g, w.noise)
				}
			}
			if num("e3", "credential_changes_in_period") != 1 {
				t.Error("e3 credential change not counted")
			}
			if c := got["e1"].Cells[colIdx(def1, "attrs_changed_v1")]; c.Kind() != report.CellTextList || !slices.Equal(c.List(), []string{"a10", "a20"}) {
				t.Errorf("e1 attrs_changed = %v", c.List())
			}
			if c := got["e1"].Cells[colIdx(def1, "last_change_at_v1")]; !c.Time().Equal(now2.Add(-3 * 24 * time.Hour)) {
				t.Errorf("e1 last change = %v", c.Time())
			}
			if c := got["e4"].Cells[colIdx(def1, "last_change_at_v1")]; c.Kind() != report.CellAbsent {
				t.Errorf("e4 last change = %s, want NULL: its only change is before the period", c.Tag())
			}
			// Deleted and purged objects appear in this dataset, with when the deletion was seen.
			if got["e6"].Cells[1].Tag() != "e" || got["e6"].Cells[1].Text() != "deleted" || got["e7"].Cells[1].Text() != "purged" {
				t.Errorf("e6/e7 states = %v/%v", got["e6"].Cells[1], got["e7"].Cells[1])
			}
			if c := got["e6"].Cells[colIdx(def1, "deleted_observed_at")]; !c.Time().Equal(now2.Add(-3 * 24 * time.Hour)) {
				t.Errorf("e6 deleted_observed_at = %v", c.Time())
			}
			// ... and in no other dataset: the 2a rule.
			for _, r := range rAll.run(live, liveD, "all", report.RunParams{}) {
				if s := r.Cells[0].Text(); s == "e6" || s == "e7" || s == "e8" {
					t.Errorf("%s (deleted or purged) appears in a live-only dataset", s)
				}
			}
			// An out-of-scope change is not counted: e5 has two edits, one recorded in OU_B.
			full := bySAM(rAll.run(ds1, def1, "all", report.RunParams{}), def1)
			if g := full["e5"].Cells[colIdx(def1, "edit_changes_in_period_v1")].Int(); g != 2 {
				t.Errorf("e5 edits for a runner who reads both places = %d, want 2", g)
			}
			if _, ok := got["e8"]; ok {
				t.Error("e8 (deleted, last-known OU out of scope) is shown")
			}
			if _, ok := full["e8"]; !ok {
				t.Error("e8 is missing for a runner who can read OU_B")
			}
			// Version isolation: a new noise set is a new Rel and new _v2 columns; every _v1 column stays.
			before := rows
			ds2, def2 := changesDataset(true), changesDef(true)
			after := newRunner(t, ctx, tx, scopeA, ds2).run(ds2, def2, "all", report.RunParams{})
			if len(after) != len(before) {
				t.Fatalf("rows changed from %d to %d", len(before), len(after))
			}
			for i := range before {
				if before[i].Key != after[i].Key {
					t.Fatalf("row order changed at %d", i)
				}
				for c := 0; c < len(def1.Columns); c++ {
					if !cellEq(before[i].Cells[c], after[i].Cells[c]) {
						t.Fatalf("adding noise_v2 changed %s of %s: %v -> %v", def1.Columns[c], before[i].Key, before[i].Cells[c], after[i].Cells[c])
					}
				}
			}
			a2 := bySAM(after, def2) // the new set changes only the new columns: e10 touched attribute 12
			if a2["e10"].Cells[colIdx(def2, "edit_changes_in_period_v1")].Int() != 1 || a2["e10"].Cells[colIdx(def2, "edit_changes_in_period_v2")].Int() != 0 ||
				a2["e10"].Cells[colIdx(def2, "noise_changes_in_period_v2")].Int() != 1 {
				t.Errorf("e10: v1 edit, v2 edit, v2 noise = %v %v %v", a2["e10"].Cells[colIdx(def2, "edit_changes_in_period_v1")],
					a2["e10"].Cells[colIdx(def2, "edit_changes_in_period_v2")], a2["e10"].Cells[colIdx(def2, "noise_changes_in_period_v2")])
			}
		})
	})
}

func cellEq(a, b report.Cell) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// RP15 (§3.3a e): an OU-scoped runner sees no policy rows; targets and counts are in-scope only; an
// unreadable container yields the pso_unreadable row and never a clean empty list; the deltas equal the
// Go reference.
func Test_policy_rows_scope_and_unreadable(t *testing.T) {
	type pol struct {
		g, nc          byte
		kind, reason   string
		minLen, maxAge *int
	}
	i := func(n int) *int { return &n }
	pols := []pol{
		{0x51, 0x10, "domain", "", i(8), i(90)},
		{0x52, 0x10, "pso", "", i(12), i(60)}, // stricter on both
		{0x53, 0x10, "pso", "", i(8), i(90)},  // same
		{0x54, 0x10, "pso", "", i(6), nil},    // weaker length; max age not read
		{0x61, 0x60, "domain", "", i(10), i(30)},
		{0x62, 0x60, "pso_unreadable", "permission_denied", nil, nil},
		{0x71, 0x70, "domain", "", i(7), i(45)}, // a readable domain with no PSOs: no synthetic row
	}
	// Go reference of §3.3a e: stricter means a longer minimum length, a shorter maximum age.
	ref := func(v, dom *int, lowerIsStricter bool) string {
		switch {
		case v == nil || dom == nil:
			return report.UnknownInputMissing
		case *v == *dom:
			return "same"
		case (*v < *dom) == lowerIsStricter:
			return "stricter"
		}
		return "weaker"
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		withSecond(t, s, func(ctx context.Context, c *pgx.Conn) {
			ouWorld(ctx, t, c)
			for _, o := range []d2{
				{conn: 1, guid: 0x60, nc: 0x60, kind: "domain", sam: "root2"},
				{conn: 1, guid: 0x70, nc: 0x70, kind: "domain", sam: "root3"},
				{conn: 1, guid: 0x21, nc: 0x10, parent: 0x11, anc: []byte{0x11, 0x10}, kind: "user", sam: "ann"},
				{conn: 1, guid: 0x22, nc: 0x10, parent: 0x11, anc: []byte{0x11, 0x10}, kind: "user", sam: "bob"},
				{conn: 1, guid: 0x23, nc: 0x10, parent: 0x12, anc: []byte{0x12, 0x10}, kind: "user", sam: "cat"},
			} {
				must(t, o.insert(ctx, c))
			}
			for _, p := range pols {
				var reason any
				if p.reason != "" {
					reason = p.reason
				}
				_, err := c.Exec(ctx, `INSERT INTO pol2 VALUES ($1::uuid, $2::uuid, $3::uuid, $3::uuid, $4, $5, $6, $7)`, gs(p.g), gs(1), gs(p.nc), p.kind, reason, p.minLen, p.maxAge)
				must(t, err)
			}
			for _, tg := range [][2]byte{{0x52, 0x21}, {0x52, 0x22}, {0x52, 0x23}, {0x53, 0x23}, {0x54, 0x21}} {
				_, err := c.Exec(ctx, `INSERT INTO pso_targets2 VALUES ($1::uuid, $2::uuid)`, gs(tg[0]), gs(tg[1]))
				must(t, err)
			}
		}, func(ctx context.Context, tx pgx.Tx) {
			ds, def := policyDataset(), policyDef()
			byKey := func(rows []report.Row) map[string]report.Row {
				m := map[string]report.Row{}
				for _, r := range rows {
					m[r.Key] = r
				}
				return m
			}
			// An OU-scoped administrator: a domain-wide setting is not owned by an OU.
			ouRunner := newRunner(t, ctx, tx, authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x11)})), ds)
			if rows := ouRunner.run(ds, def, "all", report.RunParams{}); len(rows) != 0 {
				t.Fatalf("an OU-scoped runner sees %d policy rows, want none", len(rows))
			}
			// A domain-scoped runner who may not read OU_B: rows exist, targets and counts are in-scope only.
			scope := authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x10), sub(1, 0x60), sub(1, 0x70)}, sub(1, 0x12)))
			r := newRunner(t, ctx, tx, scope, ds)
			rows := byKey(r.run(ds, def, "all", report.RunParams{}))
			if len(rows) != len(pols) {
				t.Fatalf("%d policy rows, want %d", len(rows), len(pols))
			}
			count := func(g byte) int64 { return rows[gs(g)].Cells[colIdx(def, "applies_to_count")].Int() }
			if count(0x52) != 2 || count(0x53) != 0 || count(0x54) != 1 {
				t.Errorf("applies-to counts = %d %d %d, want 2 0 1 (cat in OU_B is out of scope)", count(0x52), count(0x53), count(0x54))
			}
			// The unreadable container is a row, with its reason; a readable empty one has no such row.
			un := rows[gs(0x62)]
			if un.Cells[colIdx(def, "kind")].Text() != "pso_unreadable" || un.Cells[colIdx(def, "reason")].Text() != "permission_denied" {
				t.Errorf("unreadable row = %v %v", un.Cells[colIdx(def, "kind")], un.Cells[colIdx(def, "reason")])
			}
			for g, row := range rows {
				if row.Cells[colIdx(def, "kind")].Text() == "pso_unreadable" && g != gs(0x62) {
					t.Errorf("a synthetic pso_unreadable row %s for a readable container", g)
				}
			}
			// Deltas equal the reference.
			dom := map[byte]pol{0x10: pols[0], 0x60: pols[4], 0x70: pols[6]}
			for _, p := range pols {
				d := dom[p.nc]
				wantLen, wantAge := ref(p.minLen, d.minLen, false), ref(p.maxAge, d.maxAge, true)
				if p.kind == "pso_unreadable" {
					wantLen, wantAge = report.UnknownInputMissing, report.UnknownInputMissing
				}
				for _, c := range []struct{ col, want string }{{"min_length_vs_domain", wantLen}, {"max_age_vs_domain", wantAge}} {
					cell := rows[gs(p.g)].Cells[colIdx(def, c.col)]
					if c.want == report.UnknownInputMissing {
						if cell.Tag() != "u" {
							t.Errorf("%x %s: tag %s, want u", p.g, c.col, cell.Tag())
						}
					} else if cell.Text() != c.want {
						t.Errorf("%x %s = %q, want %q", p.g, c.col, cell.Text(), c.want)
					}
				}
			}
		})
	})
}
