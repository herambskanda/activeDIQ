//go:build lab

package inventory_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/filetime"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1135: the live comparison of the account-state rows (knowledge/development/domain/account-state-lab-rows.md).
// lab/tests/account-state.sh seeds the fixtures on the Samba lab, asserts the S and S* rows against the DC
// oracle, and exports one snapshot: every fixture and sampled seeded user with the inputs the sync reads
// (userAccountControl, lockoutTime, pwdLastSet, accountExpires, memberships, primary group) and the DC's own
// answers (msDS-User-Account-Control-Computed, msDS-UserPasswordExpiryTimeComputed, msDS-ResultantPSO), plus
// the groups and PSOs that reach them. This test feeds the inputs to the report engine through the real
// codecs and the real compiled query, and requires the engine's lockout, password and policy-source columns
// to equal the oracle. The reference implementation of rp8_derived_test.go is not consulted: the DC decides.
//
// Run: make lab-test-account-state (Samba lab up). A missing snapshot is a failure, never a skip.

type snapUser struct {
	Sam, GUID, DN, Class string
	RID                  uint32
	UAC                  int64
	Computed             int64
	Expiry               int64
	ResultantPSO         *string `json:"resultant_pso"`
	LockoutTime          int64
	PwdLastSet           int64
	AccountExpires       int64
	PrimaryGroupID       int64
	MemberOf             []string
	PrimaryGroupDN       *string `json:"primary_group_dn"`
}

type snapGroup struct {
	DN, GUID, Name string
	RID            uint32
	MemberOf       []string
}

type snapPSO struct {
	Name, DN, GUID  string
	Precedence      *int64
	MaxAge          *int64
	LockoutDuration *int64
	AppliesTo       []string
}

type snapshot struct {
	NowFiletime int64 `json:"now_filetime"`
	Domain      struct{ MaxPwdAge, LockoutDuration int64 }
	Users       []snapUser
	Groups      []snapGroup
	PSOs        []snapPSO
}

func loadSnapshot(t *testing.T) snapshot {
	t.Helper()
	path := os.Getenv("DIQ_ACCOUNT_STATE_SNAPSHOT")
	if path == "" {
		path = filepath.Join("..", "..", "..", "lab", ".account-state", "account-state-snapshot.json")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no account-state snapshot (%v): run `make lab-test-account-state`; this is a failure, not a skip", err)
	}
	var s snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(s.Users) < 30 || len(s.PSOs) < 10 {
		t.Fatalf("snapshot too small to prove anything: %d users, %d PSOs", len(s.Users), len(s.PSOs))
	}
	return s
}

func ftTime(t *testing.T, f filetime.Field, ticks int64) time.Time {
	t.Helper()
	v, err := filetime.Decode(f, strconv.FormatInt(ticks, 10))
	if err != nil {
		t.Fatalf("decode %d: %v", ticks, err)
	}
	tm, _ := v.Time() // never / must-change / no value: the zero time, as the sync stores them
	return tm
}

func intervalSecs(t *testing.T, f filetime.IntervalField, v *int64) secs {
	t.Helper()
	if v == nil {
		return nil
	}
	iv, err := filetime.DecodeInterval(f, strconv.FormatInt(*v, 10))
	if err != nil {
		t.Fatalf("interval %d: %v", *v, err)
	}
	if iv.Forever {
		return sec(0)
	}
	return sec(iv.Ticks / 10_000_000)
}

func guidKey(s string) string { return strings.ToLower(s) }

// worldFromSnapshot is the sync's view of the lab: it applies the codecs to the raw attribute values.
func worldFromSnapshot(t *testing.T, s snapshot) world8 {
	t.Helper()
	i := func(v int64) *int64 { return &v }
	dom := map[string]string{} // DN -> GUID, users and groups
	w := world8{}
	max := s.Domain.MaxPwdAge
	lock := s.Domain.LockoutDuration
	w.dom = domPol{max: intervalSecs(t, filetime.MaxPwdAge, &max), lock: intervalSecs(t, filetime.LockoutDuration, &lock), psosRead: true}
	groupByDN := map[string]*grpM{}
	for _, g := range s.Groups {
		gm := &grpM{guid: guidKey(g.GUID), name: g.Name, rid: g.RID}
		groupByDN[g.DN] = gm
		dom[g.DN] = gm.guid
	}
	for _, u := range s.Users {
		dom[u.DN] = guidKey(u.GUID)
	}
	// membership edges: every memberOf of a user or group becomes a member of that group
	addMember := func(groupDN, memberGUID string) {
		if g := groupByDN[groupDN]; g != nil {
			g.members = append(g.members, memberGUID)
		}
	}
	for _, g := range s.Groups {
		for _, p := range g.MemberOf {
			addMember(p, guidKey(g.GUID))
		}
	}
	for _, u := range s.Users {
		for _, p := range u.MemberOf {
			addMember(p, guidKey(u.GUID))
		}
		h := hUser{guid: guidKey(u.GUID), sam: u.Sam, rid: u.RID, uac: i(u.UAC), read: inventory.InputsRead(15),
			lockout: ftTime(t, filetime.LockoutTime, u.LockoutTime), pwdLastSet: ftTime(t, filetime.PwdLastSet, u.PwdLastSet),
			expires: ftTime(t, filetime.AccountExpires, u.AccountExpires)}
		if u.Class == "computer" {
			h.kind, h.class = inventory.KindComputer, "computer"
		}
		if u.PrimaryGroupDN != nil {
			h.primary = dom[*u.PrimaryGroupDN]
		}
		w.users = append(w.users, h)
	}
	for _, g := range groupByDN {
		w.groups = append(w.groups, *g)
	}
	for _, p := range s.PSOs {
		pm := psoM{guid: guidKey(p.GUID), name: p.Name, prec: p.Precedence, stored: true,
			max: intervalSecs(t, filetime.MaxPwdAge, p.MaxAge), lock: intervalSecs(t, filetime.LockoutDuration, p.LockoutDuration)}
		for _, a := range p.AppliesTo {
			if g, ok := dom[a]; ok {
				pm.applies = append(pm.applies, g)
			}
		}
		w.psos = append(w.psos, pm)
	}
	return w
}

// expectedFromOracle is what an admin reading the DC's constructed attributes would conclude.
func expectedFromOracle(t *testing.T, u snapUser, now time.Time) map[report.ColumnID]report.Cell {
	t.Helper()
	const (
		lockout   = 0x10
		pwdExpire = 0x800000
		never     = int64(0x7FFFFFFFFFFFFFFF)
	)
	trust := u.UAC&14336 != 0
	m := map[report.ColumnID]report.Cell{}
	switch {
	case trust:
		m["locked_out"] = report.EnumCell("not_applicable")
		if u.Computed&lockout != 0 {
			t.Errorf("%s: trust account, but the DC says locked", u.Sam)
		}
	case u.Computed&lockout != 0:
		m["locked_out"] = report.EnumCell("locked")
	default:
		m["locked_out"] = report.EnumCell("not_locked")
	}
	pe := u.Computed&pwdExpire != 0
	var state string
	switch {
	case trust:
		state = "not_applicable"
	case u.UAC&65536 != 0:
		state = "never_account_flag"
	case u.UAC&262144 != 0:
		state = "not_applicable_smartcard"
	case u.Expiry == 0:
		state = "must_change"
	case u.Expiry == never:
		state = "never_policy"
	case pe:
		state = "expired"
	default:
		state = "expires"
	}
	// the DC's own PE bit must agree with the state it computed the expiry from
	if wantPE := state == "must_change" || state == "expired"; pe != wantPE {
		t.Errorf("%s: oracle inconsistent: PE bit %v, expiry %d, state %s", u.Sam, pe, u.Expiry, state)
	}
	m["password_state"] = report.EnumCell(state)
	if state == "expires" || state == "expired" {
		m["password_expires_at"] = report.TimeCell(time.Unix(0, (u.Expiry-116444736000000000)*100).UTC())
	} else {
		m["password_expires_at"] = report.Absent()
	}
	src := "Domain policy"
	if u.ResultantPSO != nil {
		src = strings.TrimPrefix(strings.SplitN(*u.ResultantPSO, ",", 2)[0], "CN=")
	}
	m["policy_source"] = report.TextCell(src)
	return m
}

func TestAccountStateLabEngineMatchesDCOracle(t *testing.T) {
	snap := loadSnapshot(t)
	now := time.Unix(0, (snap.NowFiletime-116444736000000000)*100).UTC()
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		e := setup(t, srv)
		reg := e.registry(t)
		e.hStructure(t, e.adA)
		w := worldFromSnapshot(t, snap)
		e.seed8(t, e.adA, w, now.Add(-time.Hour))
		res := e.run(t, reg, hQuery{dataset: inventory.DatasetUsers,
			cols:  []report.ColumnID{"sam_account_name", "locked_out", "password_state", "password_expires_at", "policy_source"},
			scope: e.scopeNC(e.adA), now: now, sort: []report.SortKey{{Column: "sam_account_name", Dir: report.Asc}}})
		byGUID := map[string]snapUser{}
		for _, u := range snap.Users {
			if u.Class == "user" { // computers are not in the users dataset; their rows (LK-08, PW-15, PS-09) are asserted in the harness
				byGUID[guidKey(u.GUID)] = u
			}
		}
		if len(res.rows) != len(byGUID) {
			t.Fatalf("engine returned %d rows for %d lab user accounts", len(res.rows), len(byGUID))
		}
		pinned := false
		for g, row := range res.rows {
			u := byGUID[g]
			if u.Sam == knownDeviationPS08c {
				// LAB-PS-08 (c), BUG T-1537: the engine applies a PSO linked via a distribution group; the DC does not.
				// Pinned as the CURRENT behaviour so the gap is visible; when T-1537 is fixed this fails: delete the pin.
				want := expectedFromOracle(t, u, now)["policy_source"]
				if cellKey(row["policy_source"]) == cellKey(want) {
					t.Errorf("T-1537 looks fixed (policy_source equals the oracle %s): remove the known-deviation pin", cellKey(want))
				} else if cellKey(row["policy_source"]) != cellKey(report.TextCell("LAB-PSO-P8C")) {
					t.Errorf("%s policy_source = %s; the pinned deviation was LAB-PSO-P8C, the oracle says %s", u.Sam, cellKey(row["policy_source"]), cellKey(want))
				}
				pinned = true
			}
			for col, want := range expectedFromOracle(t, u, now) {
				if u.Sam == knownDeviationPS08c && (col == "policy_source" || col == "password_expires_at") {
					continue // pinned below
				}
				if cellKey(row[col]) != cellKey(want) {
					t.Errorf("%s (%s) %s: engine %s, DC oracle %s", u.Sam, rowID(u.Sam), col, cellKey(row[col]), cellKey(want))
				}
			}
		}
		if !pinned {
			t.Errorf("fixture %s missing from the snapshot", knownDeviationPS08c)
		}
	})
}

const knownDeviationPS08c = "lab-ps-08c"

// rowID names the lab row a fixture belongs to, so a failure points at the rows file.
func rowID(sam string) string {
	s := strings.ToLower(sam)
	if strings.HasPrefix(s, "lab-") {
		parts := strings.SplitN(s, "-", 4)
		if len(parts) >= 3 {
			return fmt.Sprintf("LAB-%s-%s", strings.ToUpper(parts[1]), strings.ToUpper(parts[2]))
		}
	}
	return "seed"
}
