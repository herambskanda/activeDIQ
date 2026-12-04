package write

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/tier0"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Conformance cases CC-WK-01..31 of connector-contract §9.8 (T-1627).
//
// Rules of this file:
//   - Every case in the spec table is registered below with its kinds and lab column. A test parses the
//     spec table and fails when an ID, its kinds or its lab column drift from this registry.
//   - A case is skipped only with a named gate (wkSkip validates the name): `kind-wired:<KIND>` while the
//     kind's row is absent from the operation table, `samba-lab`, `windows-lab`, `fault-proxy`. Once the
//     kinds a case needs are wired, a case with no body FAILS ("wired kind, no conformance body"): a
//     kind ticket cannot land without its cases, and nothing passes by being skipped.
//   - A case with a body runs against the real operation table row where the kind is wired and against
//     a recording stand-in where it is not, so the guard's behaviour (step 1..9 of §8.1) is pinned for all
//     ten kinds today and for the real code as each kind lands.

type wkCase struct {
	id    string
	kinds []connectorv1.WriteKind
	labs  []string           // S, W, FI, unit as written in the spec's Lab column
	body  func(t *testing.T) // nil: needs the kind's own code
}

const (
	wkCreate  = connectorv1.WriteKind_WRITE_KIND_OBJECT_CREATE
	wkUpdate  = connectorv1.WriteKind_WRITE_KIND_OBJECT_UPDATE
	wkDelete  = connectorv1.WriteKind_WRITE_KIND_OBJECT_DELETE
	wkMove    = connectorv1.WriteKind_WRITE_KIND_OBJECT_MOVE
	wkRename  = connectorv1.WriteKind_WRITE_KIND_OBJECT_RENAME
	wkRestore = connectorv1.WriteKind_WRITE_KIND_OBJECT_RESTORE
	wkReset   = connectorv1.WriteKind_WRITE_KIND_USER_PASSWORD_RESET
	wkUnlock  = connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK
	wkEnable  = connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE
	wkDisable = connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE
)

var allTenKinds = []connectorv1.WriteKind{wkCreate, wkUpdate, wkDelete, wkMove, wkRename, wkRestore, wkReset, wkUnlock, wkEnable, wkDisable}

// wkCases is the registry. Lab letters follow the spec: S Samba, W Windows lab, FI fault-injection proxy.
var wkCases = []wkCase{
	{"CC-WK-01", []connectorv1.WriteKind{wkCreate}, []string{"S", "W"}, nil},
	{"CC-WK-02", []connectorv1.WriteKind{wkCreate}, []string{"S"}, nil},
	{"CC-WK-03", []connectorv1.WriteKind{wkCreate}, []string{"S", "W"}, nil},
	{"CC-WK-04", []connectorv1.WriteKind{wkCreate}, []string{"S"}, nil},
	{"CC-WK-05", []connectorv1.WriteKind{wkUpdate}, []string{"S", "FI"}, nil},
	{"CC-WK-06", []connectorv1.WriteKind{wkUpdate}, []string{"S", "FI"}, nil},
	{"CC-WK-07", []connectorv1.WriteKind{wkUpdate}, []string{"S"}, nil},
	{"CC-WK-08", []connectorv1.WriteKind{wkUpdate}, []string{"S"}, nil},
	{"CC-WK-09", []connectorv1.WriteKind{wkDelete}, []string{"S", "W"}, nil},
	{"CC-WK-10", []connectorv1.WriteKind{wkDelete}, []string{"S", "W"}, nil},
	{"CC-WK-11", []connectorv1.WriteKind{wkDelete}, []string{"W"}, nil},
	{"CC-WK-12", []connectorv1.WriteKind{wkMove}, []string{"S", "W"}, nil},
	{"CC-WK-13", []connectorv1.WriteKind{wkMove}, []string{"S"}, nil},
	{"CC-WK-14", []connectorv1.WriteKind{wkRename}, []string{"S", "W"}, nil},
	{"CC-WK-15", []connectorv1.WriteKind{wkRename}, []string{"S"}, nil},
	{"CC-WK-16", []connectorv1.WriteKind{wkRestore}, []string{"W"}, nil},
	{"CC-WK-17", []connectorv1.WriteKind{wkRestore}, []string{"W", "S"}, nil},
	{"CC-WK-18", []connectorv1.WriteKind{wkRestore}, []string{"W", "S"}, nil},
	{"CC-WK-19", []connectorv1.WriteKind{wkReset}, []string{"W", "S"}, nil},
	{"CC-WK-20", []connectorv1.WriteKind{wkReset}, []string{"S"}, nil},
	{"CC-WK-21", []connectorv1.WriteKind{wkReset}, []string{"S", "FI"}, nil},
	{"CC-WK-22", []connectorv1.WriteKind{wkReset}, []string{"S"}, nil},
	{"CC-WK-23", []connectorv1.WriteKind{wkReset}, []string{"S"}, nil},
	{"CC-WK-24", []connectorv1.WriteKind{wkUnlock}, []string{"W", "S"}, nil},
	{"CC-WK-25", []connectorv1.WriteKind{wkUnlock}, []string{"S"}, nil},
	{"CC-WK-26", []connectorv1.WriteKind{wkEnable}, []string{"S", "W"}, nil},
	{"CC-WK-27", []connectorv1.WriteKind{wkDisable}, []string{"S"}, nil},
	{"CC-WK-28", allTenKinds, []string{"FI"}, wk28},
	{"CC-WK-29", allTenKinds, []string{"S"}, nil},
	{"CC-WK-30", nil, []string{"S"}, wk30},
	{"CC-WK-31", nil, []string{"unit"}, nil}, // lives in internal/directory/client (the kindTable is there)
}

// wkKnownGaps: a wired kind whose cases its ticket did not land. Each entry names the ticket that closes
// it; the case skips visibly (never passes) and FAILS once the case is covered, so the entry is deleted.
var wkKnownGaps = map[string]string{
	"CC-WK-19": "T-2554", "CC-WK-20": "T-2554", "CC-WK-21": "T-2554", "CC-WK-22": "T-2554", "CC-WK-23": "T-2554",
}

var wkGates = regexp.MustCompile(`^(kind-wired:[A-Z_]+|samba-lab|windows-lab|fault-proxy)$`)

// wkSkip is the only way a conformance case is skipped. The gate is named, so a skip is a visible,
// greppable debt and never a pass.
func wkSkip(t *testing.T, gate string) {
	t.Helper()
	if !wkGates.MatchString(gate) {
		t.Fatalf("skip gate %q is not a named lab or kind gate", gate)
	}
	t.Skipf("gate:%s", gate)
}

func wired(k connectorv1.WriteKind) bool { _, ok := operations[adKey(k)]; return ok }

func TestConformanceWK(t *testing.T) {
	for _, c := range wkCases {
		t.Run(c.id, func(t *testing.T) {
			if c.id == "CC-WK-31" {
				t.Skip("runs in internal/directory/client (TestCCWK31UnknownKinds), every merge")
			}
			if c.body != nil {
				c.body(t)
				return
			}
			for _, k := range c.kinds {
				if !wired(k) {
					wkSkip(t, "kind-wired:"+strings.TrimPrefix(k.String(), "WRITE_KIND_"))
				}
			}
			// every needed kind is wired: its ticket must have landed this case in a test file of the
			// package (unit or lab-tagged); a lab-tagged body is skipped here under its named gate.
			file := wkCoveredBy(t, c.id)
			if tk, gap := wkKnownGaps[c.id]; gap {
				if file != "" {
					t.Fatalf("%s is covered by %s: remove it from wkKnownGaps (%s)", c.id, file, tk)
				}
				t.Skipf("gate:known-gap:%s", tk)
			}
			if file == "" {
				t.Fatalf("%s: kind(s) %v are wired but no test in this package names the case (the kind ticket must land its cases)", c.id, c.kinds)
			}
			t.Logf("covered by %s", file)
			if strings.Contains(file, "_lab_test.go") {
				wkSkip(t, "samba-lab")
			}
		})
	}
}

// wkCoveredBy returns a test file (other than this one) that names the case ID, directly or inside a
// range such as "CC-WK-45..62" or a list such as "CC-WK-24/25" or "CC-WK-12 and 13". Unit files win over lab files.
func wkCoveredBy(t *testing.T, id string) string {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(id, "CC-WK-"))
	re := regexp.MustCompile(`CC-WK-(\d+)((?:\s*(?:\.\.|/|,|and|to)\s*\d+)*)`)
	num := regexp.MustCompile(`\d+`)
	rng := regexp.MustCompile(`\.\.|\bto\b`)
	var lab string
	for _, f := range files {
		if f == "conformance_wk_test.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		hit := false
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			first, _ := strconv.Atoi(m[1])
			nums := []int{first}
			for _, x := range num.FindAllString(m[2], -1) {
				v, _ := strconv.Atoi(x)
				nums = append(nums, v)
			}
			if rng.MatchString(m[2]) && len(nums) == 2 && nums[0] <= n && n <= nums[1] {
				hit = true
			}
			for _, v := range nums {
				if v == n {
					hit = true
				}
			}
		}
		if !hit {
			continue
		}
		if !strings.Contains(f, "_lab_test.go") {
			return f
		}
		lab = f
	}
	return lab
}

// TestWKRegistryMatchesSpec parses §9.8 and fails on any drift of ID, count or Lab column.
func TestWKRegistryMatchesSpec(t *testing.T) {
	b, err := os.ReadFile("../../../knowledge/development/architecture/connector-contract.md")
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string][]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "| CC-WK-") {
			continue
		}
		id := strings.TrimSpace(strings.Split(l, "|")[1])
		if !regexp.MustCompile(`^CC-WK-\d\d$`).MatchString(id) {
			continue // other tables cite cases as "CC-WK-01 (W)"; only §9.8 rows are bare IDs
		}
		if n, _ := strconv.Atoi(strings.TrimPrefix(id, "CC-WK-")); n > 31 {
			continue // CC-WK-32.. belong to later tickets (restore W, group kinds, computer reset)
		}
		cells := strings.Split(l, "|")
		lab := strings.TrimSpace(cells[len(cells)-2])
		spec[strings.TrimSpace(cells[1])] = splitLab(lab)
	}
	if len(spec) != 31 {
		t.Fatalf("spec lists %d CC-WK rows, want 31", len(spec))
	}
	if len(wkCases) != 31 {
		t.Fatalf("registry has %d cases, want 31", len(wkCases))
	}
	for _, c := range wkCases {
		want, ok := spec[c.id]
		if !ok {
			t.Errorf("%s is not in the spec", c.id)
			continue
		}
		got := append([]string(nil), c.labs...)
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: lab column %v, spec says %v", c.id, got, want)
		}
	}
	// every kind in §8.10.1 maps to the case range of its row.
	for _, k := range allTenKinds {
		if !strings.Contains(string(b), "`"+strings.TrimPrefix(k.String(), "WRITE_KIND_")+"` / `") {
			t.Errorf("kind %s not in §8.10.1", k)
		}
	}
}

func splitLab(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range regexp.MustCompile(`unit|FI|[SW]\b`).FindAllString(s, -1) {
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// stand-in operation table: a recording op for every kind that is not wired yet, the real row otherwise.
type wkRec struct{ plan, apply int }

func wkOps(rec *wkRec) map[opKey]WriteOp {
	ops := map[opKey]WriteOp{}
	for _, k := range allTenKinds {
		if real, ok := operations[adKey(k)]; ok {
			ops[adKey(k)] = real
			continue
		}
		ops[adKey(k)] = WriteOp{
			PropertyWrite: declare(adUpdateTitle, nil),
			Touched:       func(target guidT, _ *connectorv1.WriteChange) ([]guidT, error) { return []guidT{target}, nil },
			Digest:        func(*connectorv1.ApplyRequest) ([]byte, error) { return []byte("digest"), nil },
			Plan: func(context.Context, Authorised, *connectorv1.PlanRequest) (*connectorv1.PlanResponse, error) {
				rec.plan++
				return &connectorv1.PlanResponse{}, nil
			},
			Apply: func(context.Context, Authorised, *connectorv1.ApplyRequest) (*connectorv1.ApplyResponse, error) {
				rec.apply++
				return &connectorv1.ApplyResponse{Outcome: connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED}, nil
			},
		}
	}
	return ops
}

// armFor is the empty change arm of kind k: step 1 refuses a kind whose arm disagrees (CC-WK-29), so
// every guard case sends the arm the kind owns.
func armFor(k connectorv1.WriteKind) *connectorv1.WriteChange {
	switch k {
	case wkCreate:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectCreate{ObjectCreate: &connectorv1.ObjectCreate{}}}
	case wkUpdate:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectUpdate{ObjectUpdate: &connectorv1.ObjectUpdate{}}}
	case wkDelete:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectDelete{ObjectDelete: &connectorv1.ObjectDelete{}}}
	case wkMove:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectMove{ObjectMove: &connectorv1.ObjectMove{}}}
	case wkRename:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectRename{ObjectRename: &connectorv1.ObjectRename{}}}
	case wkRestore:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectRestore{ObjectRestore: &connectorv1.ObjectRestore{}}}
	case wkReset:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_UserPasswordReset{UserPasswordReset: &connectorv1.UserPasswordReset{}}}
	case wkUnlock:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_UserUnlock{UserUnlock: &connectorv1.UserUnlock{}}}
	case wkEnable:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_AccountEnable{AccountEnable: &connectorv1.AccountEnable{}}}
	}
	return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_AccountDisable{AccountDisable: &connectorv1.AccountDisable{}}}
}

// wk28: for each of the ten kinds a Tier-0 target (a Domain Admins member, a DC computer object), with
// the server guard off (the request carries a fresh, valid context that says nothing about it), is
// TIER0_REFUSED stage CONNECTOR_SET on Plan and Apply, over both transports, before the kind's code
// and with no directory call at all.
func wk28(t *testing.T) {
	targets := []struct {
		name string
		id   byte
		b    Basis
	}{{"domain-admins-member", 61, tier0.C2}, {"dc-computer", 62, tier0.C5}}
	set := map[string][]Basis{}
	for _, tg := range targets {
		set[mk(tg.id).String()] = []Basis{tg.b}
	}
	run := passRun(set)
	r := newRig(t, &run)
	rec := &wkRec{}
	r.h.ops = wkOps(rec)
	for tname, tr := range transports(t, r.h) {
		for _, k := range allTenKinds {
			for _, tg := range targets {
				id := mk(tg.id)
				pq := planReq(id, ctxFor(id))
				pq.Kind, pq.Change = k, armFor(k)
				_, err := tr.Plan(context.Background(), pq)
				d := wantTier0(t, err, connectorv1.Tier0RefusalStage_TIER0_REFUSAL_STAGE_CONNECTOR_SET)
				if len(d.GetBasis()) != 1 || d.GetBasis()[0] != tg.b {
					t.Errorf("%s %s %s plan: basis %v", tname, k, tg.name, d.GetBasis())
				}
				aq := applyReq(id, ctxFor(id))
				aq.Kind, aq.Change = k, armFor(k)
				if k == wkReset {
					aq.SecretInput = &connectorv1.SecretValue{Material: []byte("Passw0rd!")}
				}
				_, err = tr.Apply(context.Background(), aq)
				wantTier0(t, err, connectorv1.Tier0RefusalStage_TIER0_REFUSAL_STAGE_CONNECTOR_SET)
			}
		}
	}
	if rec.plan != 0 || rec.apply != 0 {
		t.Fatalf("a kind's code ran on a Tier-0 target: plan=%d apply=%d", rec.plan, rec.apply)
	}
	if n := r.prov.n(); n != 0 {
		t.Fatalf("directory called %d times for a Tier-0 target already in the connector's set", n)
	}
}

// wk30: Describe before any kind is wired and after the first; kinds not wired answer
// CAPABILITY_UNSUPPORTED (the guard passes, the table has no row).
func wk30(t *testing.T) {
	saved := operations
	t.Cleanup(func() { operations = saved })

	state := func() []connectorv1.SupportState {
		var s []connectorv1.SupportState
		for _, c := range Capabilities() {
			s = append(s, c.GetState())
		}
		return s
	}
	operations = map[opKey]WriteOp{}
	for _, s := range state() {
		if s != connectorv1.SupportState_SUPPORT_STATE_UNSUPPORTED {
			t.Fatalf("empty table: %v", s)
		}
	}
	rec := &wkRec{}
	operations = map[opKey]WriteOp{adKey(wkDisable): wkOps(rec)[adKey(wkDisable)]}
	got := state()
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
	for _, s := range got {
		if s != connectorv1.SupportState_SUPPORT_STATE_SUPPORTED {
			t.Fatalf("after the first kind: %v", got)
		}
	}
	// a non-Tier-0 target, open gate: the wired kind runs, the others are CAPABILITY_UNSUPPORTED.
	run := passRun(nil)
	r := newRig(t, &run)
	r.prov.guard = &stubGuard{}
	id := mk(63)
	for _, k := range allTenKinds {
		pq := planReq(id, ctxFor(id))
		pq.Kind, pq.Change = k, armFor(k)
		_, err := r.h.Plan(context.Background(), pq)
		if k == wkDisable {
			if err != nil {
				t.Errorf("wired kind %s: %v", k, err)
			}
			continue
		}
		if c := connErr(t, err).GetCode(); c != connectorv1.ErrorCode_ERROR_CODE_CAPABILITY_UNSUPPORTED {
			t.Errorf("unwired kind %s: %s", k, c)
		}
	}
}
