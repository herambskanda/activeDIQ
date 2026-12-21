//go:build lab

package server

// M2b-F11 S4: the managed-roots proof against the Samba lab. The composition is the product's: the
// connections module's own HTTP route and Actions, the operation runner, the connector-backed root probe
// (client.NewRootProbe) and the in-process connector's real VerifyConnection. Nothing here stands in for
// the rights evaluation or for the roots store. Delegations are applied to fresh OUs through samba-tool
// with SDDL that is static except for the lab service account's SID, which is matched by sidRE.
//
// The proofs the Samba lab cannot give (Reanimate-Tombstones on the domain head, R9) are not asserted
// here: registryScope never asks R9, and the dc1 steps stay planned (plan section 9).

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"

	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/rightstate"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const (
	rootsLabWho = "c0000000-0000-4000-8000-0000000011a1"
	// The lab seed puts the connector's own account here (lab/seed/generate.py): a root over it must fail V7e.
	rootsLabSvcOU = "OU=ServiceAccounts," + labDom
)

var rootsLabKeys atomic.Int64

// rootsDoor is the report tests' door with the real session the lab made, so the module's own step-up check
// reads a genuinely fresh session.
type rootsDoor struct {
	rptDoor
	sid string
}

func (d rootsDoor) Authenticate(r *http.Request) (apihost.Principal, error) {
	p, err := d.rptDoor.Authenticate(r)
	p.SessionID = d.sid
	return p, err
}

// rootsLab is one booted lab with the connections module's route over it.
type rootsLab struct {
	l      *labDirectory
	id     connection.ID
	api    http.Handler
	svcSID string
}

func newRootsLab(t *testing.T, s *storetest.Server) *rootsLab {
	t.Helper()
	l := newLabDirectory(t, s)
	if err := l.seed(l.started); err != nil {
		t.Fatalf("lab seed: %v", err)
	}
	all, err := l.conns.List(l.started, l.tid, false)
	if err != nil {
		t.Fatal(err)
	}
	var id connection.ID
	for _, c := range all {
		if c.State == connection.StateActive && c.Kind == connection.KindADForest {
			id = c.ID
		}
	}
	if id == "" {
		t.Fatal("the lab seed left no active AD connection")
	}

	rt, err := client.NewGRPCReadTransport(l.src)
	if err != nil {
		t.Fatal(err)
	}
	reads, err := client.NewConnectorReads(l.conns, rt)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := client.NewRootProbe(reads)
	if err != nil {
		t.Fatal(err)
	}
	areg, err := operation.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	// Permission and step-up are not under test: every actor passes the runner's authorizer (the
	// activation-grant tests do the same). The route's own checks run through the door below.
	jreg := jobs.NewRegistry()
	// The lab already installed the chainer's commit hook on this store, which happens once, so the runner is
	// built over l.ch with the server's own operationConfig instead of through buildOperation.
	runner, err := operation.NewRunner(operationConfig(l.db, l.ch, directoryFacts(nil), overrideOnly{}, areg, nil, nil, jreg, fixedKeys{}))
	if err != nil {
		t.Fatal(err)
	}
	// The route needs a real fresh step-up (the module reads it from the session store): one active local
	// account with a session whose MFA time is now. Nothing in the module is stubbed.
	sess, err := authn.New(authn.Config{DB: l.db, Audit: l.ch})
	if err != nil {
		t.Fatal(err)
	}
	accts, err := authn.NewAccounts(l.db, sess, rbac.Owners{})
	if err != nil {
		t.Fatal(err)
	}
	acct, err := accts.Create(l.started, authn.NewAccount{Tenant: l.tid, Kind: authn.KindLocal, DisplayName: "roots-lab", CreatedBy: "system"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accts.SetState(l.started, l.tid, acct.ID, authn.AccountActive, authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}}); err != nil {
		t.Fatal(err)
	}
	ep, err := sess.Epoch(l.started, l.tid, acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	mfa := time.Now()
	made, err := sess.Create(l.started, authn.CreateInput{Tenant: l.tid, Account: acct.ID, Methods: []string{"password", "totp"},
		MFAAt: &mfa, AuthorityFactorAt: &mfa, ClientIP: netip.MustParseAddr("192.0.2.7"), Epoch: ep})
	if err != nil {
		t.Fatal(err)
	}
	late := &connection.LateService{}
	late.Bind(l.svc)
	contrib, _, err := bootModules(l.started, platform.Deps{DB: l.db, Jobs: jreg, Audit: l.ch, Authz: overrideOnly{}, StepUp: &authn.StepUp{Sessions: sess},
		ReadScopes: &rbac.LateReadScopes{}, Runner: runner}, capability.NewSet(capability.DirectoryAD),
		directory.Services{Connection: l.conns, Lifecycle: late, Roots: probe, Inventory: inventory.NewReader(l.db, nil)}, owners.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	if err := bindActions(areg, contrib); err != nil {
		t.Fatal(err)
	}
	var tags []apihost.TagHandlers
	for _, tg := range contrib.API() {
		if tg.Tag() == "connections" {
			tags = append(tags, tg)
		}
	}
	if len(tags) == 0 {
		t.Fatal("the connections module mounted no route")
	}
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	door := rootsDoor{rptDoor{}, made.Session.ID}
	api, err := apihost.Build(doc, tags, pol, apitest.Catalogue(doc), apihost.Ports{Authn: door, Authz: door, Limits: door, StepUp: door})
	if err != nil {
		t.Fatal(err)
	}
	sid := sidRE.FindString(dockerExec(t, l.le.Container, "samba-tool", "user", "show", "svc-activediq", "--attributes=objectSid"))
	if sid == "" {
		t.Fatal("service account SID not found")
	}
	return &rootsLab{l: l, id: id, api: api, svcSID: sid}
}

// ou makes a fresh OU under the domain head and returns its DN and canonical GUID text.
func (r *rootsLab) ou(t *testing.T, name string) (dn, g string) {
	t.Helper()
	dn = r.l.admin.CreateOU(fmt.Sprintf("%s-%d", name, time.Now().UnixNano()%1_000_000), labDom)
	return dn, r.guidOf(t, dn)
}

func (r *rootsLab) guidOf(t *testing.T, dn string) string {
	t.Helper()
	g, err := guid.FromBytes(r.l.admin.ObjectGUID(dn))
	if err != nil {
		t.Fatal(err)
	}
	return uuidText(provider.GUIDToWire(g).GetValue())
}

// delegate grants the service account the given SDDL ACEs on dn. Each ace is a static constant of this
// file with the SID slot closed by the one SID read from the lab (matched by sidRE).
func (r *rootsLab) delegate(t *testing.T, dn string, aces ...string) {
	t.Helper()
	for _, a := range aces {
		dockerExec(t, r.l.le.Container, "samba-tool", "dsacl", "set", "--objectdn="+dn, "--sddl="+a+r.svcSID+")")
	}
}

// Static ACE prefixes: the SID and the closing parenthesis follow. Class GUID bf967aba-... is the user
// class (the same constant lab/seed/post-start.sh uses).
const (
	aceReadAll   = "(A;CI;LCLORPRC;;;"
	aceWriteAll  = "(A;CI;CCDCWPCR;;;"
	aceUserWrite = "(OA;CIIO;WP;;bf967aba-0de6-11d0-a285-00aa003049e2;"
)

// put sets the roots through the connections route and returns the status and body.
func (r *rootsLab) put(roots ...string) (int, string) {
	var b strings.Builder
	b.WriteString(`{"roots":[`)
	for i, g := range roots {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + g + `"`)
	}
	b.WriteString(`]}`)
	req := httptest.NewRequest("PUT", "/api/v1/connections/"+string(r.id)+"/managed-roots", strings.NewReader(b.String()))
	req.RemoteAddr = "203.0.113.7:4444"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", fmt.Sprintf("roots-lab-%d", rootsLabKeys.Add(1)))
	req.Header.Set("X-Who", rootsLabWho)
	req.Header.Set("X-Tenant", r.l.tid.String())
	w := httptest.NewRecorder()
	r.api.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// verify runs one manual verification now, after the roots were set, and returns Health.
func (r *rootsLab) verify(t *testing.T) connection.Health {
	t.Helper()
	ctx := r.l.started
	actor := person(rootsLabWho)
	if _, err := r.l.svc.Verify(ctx, r.l.tid, r.id, connection.KindManual, actor); err != nil {
		t.Fatalf("verify: %v", err)
	}
	h, err := r.l.conns.Health(ctx, r.l.tid, r.id, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (r *rootsLab) stored(t *testing.T) []string {
	t.Helper()
	m, err := r.l.conns.ManagedRoots(r.l.started, r.l.tid, r.id)
	if err != nil {
		t.Fatal(err)
	}
	return m.Roots
}

func wantFamilies(t *testing.T, h connection.Health, want map[connectorv1.RightsFamily]rightstate.State) {
	t.Helper()
	for _, f := range writechange.WriteFamilies() {
		w, ok := want[f]
		if !ok {
			t.Fatalf("no expectation for family %v", f)
		}
		if got := h.Family(f); got != w {
			t.Errorf("family %v = %q, want %q", f, got, w)
		}
	}
}

func allFamilies(s rightstate.State) map[connectorv1.RightsFamily]rightstate.State {
	m := map[connectorv1.RightsFamily]rightstate.State{}
	for _, f := range writechange.WriteFamilies() {
		m[f] = s
	}
	return m
}

// Plan section 9, cases 1 to 5, on one lab so the OU set changes through the product's own route. The
// cases run in order: each replaces the roots of the one connection.
func TestLabManagedRootsFamilies(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRootsLab(t, s)

		t.Run("case4_no_roots_is_not_checked", func(t *testing.T) {
			if code, body := r.put(); code != http.StatusOK {
				t.Fatalf("empty set: %d %s", code, body)
			}
			h := r.verify(t)
			wantFamilies(t, h, allFamilies(rightstate.NotChecked))
			if h.ReportsRead != rightstate.NotChecked {
				t.Errorf("reports_read = %q with no roots, want not_checked", h.ReportsRead)
			}
		})

		t.Run("case1_delegated_ou_verifies_r3_to_r8", func(t *testing.T) {
			dn, g := r.ou(t, "f11-full")
			r.delegate(t, dn, aceReadAll, aceWriteAll)
			if code, body := r.put(g); code != http.StatusOK {
				t.Fatalf("set root: %d %s", code, body)
			}
			if got := r.stored(t); len(got) != 1 || got[0] != g {
				t.Fatalf("stored roots = %v, want [%s]", got, g)
			}
			h := r.verify(t)
			wantFamilies(t, h, allFamilies(rightstate.Verified))
			if !h.WriteGateOpen {
				t.Error("the write gate is closed after a clean delegated run")
			}
		})

		t.Run("case2_partly_delegated_ou_verifies_only_r4", func(t *testing.T) {
			dn, g := r.ou(t, "f11-r4")
			r.delegate(t, dn, aceReadAll, aceUserWrite)
			if code, body := r.put(g); code != http.StatusOK {
				t.Fatalf("set root: %d %s", code, body)
			}
			h := r.verify(t)
			want := allFamilies(rightstate.Missing)
			want[connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R4_ACCOUNT_STATE] = rightstate.Verified
			wantFamilies(t, h, want)
		})

		t.Run("case3_undelegated_ou_is_missing_not_unchecked", func(t *testing.T) {
			_, g := r.ou(t, "f11-none")
			if code, body := r.put(g); code != http.StatusOK {
				t.Fatalf("set root: %d %s", code, body)
			}
			wantFamilies(t, r.verify(t), allFamilies(rightstate.Missing))
		})

		t.Run("case5_tier0_root_is_refused_and_stores_nothing", func(t *testing.T) {
			before := r.stored(t)
			code, body := r.put(r.guidOf(t, labDom))
			if code != http.StatusUnprocessableEntity || !strings.Contains(body, "managed-root-tier0") {
				t.Fatalf("domain head as root: %d %s, want 422 managed-root-tier0", code, body)
			}
			if after := r.stored(t); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refused set changed the stored roots: %v -> %v", before, after)
			}
		})

		t.Run("case5b_root_over_the_connector_identity_never_verifies", func(t *testing.T) {
			g := r.guidOf(t, rootsLabSvcOU)
			if code, body := r.put(g); code != http.StatusOK {
				t.Fatalf("set root: %d %s", code, body)
			}
			h := r.verify(t)
			for _, f := range writechange.WriteFamilies() {
				if got := h.Family(f); got == rightstate.Verified {
					t.Errorf("family %v verified with the connector identity inside the root (V7e)", f)
				}
			}
			if h.WriteGateOpen {
				t.Error("the write gate is open with the connector identity inside a managed root")
			}
		})
	})
}
