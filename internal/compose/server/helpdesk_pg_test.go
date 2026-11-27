package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/helpdesk"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/httpx/authnhttp"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/limiter"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	hdConn = "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a"
	hdUser = "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b"
	hdOU   = "0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c"
)

type fakeAttrs struct {
	attrs map[string]string
	tier0 bool
	calls int
}

func (f *fakeAttrs) Attributes(context.Context, authority.TargetRef, string, []string) (client.ObjectRead, error) {
	f.calls++
	return client.ObjectRead{Exists: true, Tier0: f.tier0, Attrs: f.attrs}, nil
}

type fakeContacts struct{ facts inventory.ContactFacts }

func (f fakeContacts) ContactFacts(context.Context, tenant.ID, inventory.ConnectionID, inventory.GUID, []string, time.Time) (inventory.ContactFacts, error) {
	return f.facts, nil
}

// fakeFacts serves the live read of the directory: the user sits in the OU, the OU heads its tree.
type fakeFacts struct{ f authority.Facts }

func (f fakeFacts) Facts(_ context.Context, _ authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	if q.Target.GUID == hdOU {
		return authority.Facts{Exists: true, AncestorsComplete: true}, nil
	}
	return f.f, nil
}

type fakeRelay struct{ s settings.Settings }

func (f fakeRelay) Get(context.Context, store.Tx) (settings.Settings, error) { return f.s, nil }

type fixedRef struct{ ref *authn.DirectoryRef }

func (f fixedRef) RefOf(context.Context, tenant.ID, string) (*authn.DirectoryRef, error) {
	return f.ref, nil
}

var traceRe = regexp.MustCompile(`"traceId":"[0-9a-f]+",?`)

var codeRe = regexp.MustCompile(`Your code is (\d{6})`)

// T-2147 AC1: the routes are mounted behind the real chain (session cookie, CSRF, RBAC on the route's
// permission) and an issue-then-verify round trip passes through the four real adapters over PostgreSQL:
// the OU-scoped reset permission, the live destination read with the inventory hygiene rule, the tenant-derived
// MAC key and a real SMTP exchange. Refusals are one answer whatever the cause.
func TestHelpdeskCallerVerificationRoundTrip(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		e := chainSetup(t, s)
		ks := keys.NewStore(keystest.New("kek-1"))
		if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error { return ks.Provision(ctx, tx, e.ten) }); err != nil {
			t.Fatal(err)
		}
		smtp := mailtest.Start(t, mailtest.Plain)
		eg, err := egress.New(egress.Config{Allow: mailtest.Loopback()})
		if err != nil {
			t.Fatal(err)
		}
		relay := settings.Settings{Relay: &settings.Relay{Host: smtp.Host(), Port: smtp.Port(), Security: settings.Plaintext, PlaintextOptIn: true, From: "helpdesk@example.test"}}

		attrs := &fakeAttrs{attrs: map[string]string{"mail": "ann.a@example.test", "useraccountcontrol": "512"}}
		contacts := fakeContacts{facts: inventory.ContactFacts{Observed: true, Synced: map[string]string{"mail": "ann.a@example.test"}, ChangedSince: map[string]bool{}}}
		facts := fakeFacts{f: authority.Facts{Exists: true, Ancestors: []string{hdOU}, AncestorsComplete: true}}
		own := fixedRef{}

		build := func(t *testing.T, as ...rbac.Assignment) http.Handler {
			t.Helper()
			idx, err := authn.NewAccountIndex(e.db)
			if err != nil {
				t.Fatal(err)
			}
			backing, err := rbac.NewBacking(accountAdapter{idx}, peerAdapter{inventory.NewReader(e.db, nil)})
			if err != nil {
				t.Fatal(err)
			}
			roots, err := rbac.NewRootResolver(facts)
			if err != nil {
				t.Fatal(err)
			}
			az, err := rbac.New(memSrc{as}, rbac.WithBackingGuard(backing, roots))
			if err != nil {
				t.Fatal(err)
			}
			macKey, err := helpdesk.NewTenantMACKey(e.db, ks.KeySource())
			if err != nil {
				t.Fatal(err)
			}
			v := &helpdesk.Verifier{DB: e.db, Audit: nopSink{},
				Destinations: helpdeskDestinations{reads: attrs, inv: contacts},
				Authorizer:   helpdeskAuthorizer{az: az, facts: facts, accounts: own},
				Sender:       helpdeskSender{db: e.db, settings: fakeRelay{relay}, mail: &mail.Sender{Dialer: eg}},
				Keys:         macKey,
			}
			tag := helpdesk.Handlers{Service: v, Throttle: limiter.NewMemoryStore(nil), Sleep: func(context.Context, time.Duration) {}}.Bind()
			cfg := config.Config{APIBodyBudget: config.DefaultAPIBodyBudget, PublicURL: chainOrigin}
			h, err := buildAPIPorts(cfg, bootedCatalogue(), e.console.ports(testLimiter(t), az, bootedCatalogue()), tag, e.console.Tags())
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		post := func(h http.Handler, tok authn.Token, path, key, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", key)
			r.AddCookie(authnhttp.SessionCookie(tok, time.Hour))
			r.Header.Set(authnhttp.CSRFHeader, authnhttp.CSRFValue(tok))
			r.RemoteAddr = "203.0.113.7:1"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
		grant := rbac.Assignment{Permissions: []authz.Permission{helpdesk.VerifyPermission}, Roots: []rbac.Root{{Kind: rbac.TenantStore, Connection: e.ten.String(), GUID: e.ten.String()}}}
		reset := rbac.Assignment{Permissions: []authz.Permission{"objects.user.reset_password"}, Roots: []rbac.Root{{Kind: rbac.OUSubtree, Connection: hdConn, GUID: hdOU}}}
		now := time.Now().UTC()
		issue := `{"connectionId":"` + hdConn + `","objectGuid":"` + hdUser + `","factor":"email_otp"}`

		t.Run("round trip", func(t *testing.T) {
			h := build(t, grant, reset)
			tok := e.signIn(t, &now)
			w := post(h, tok, "/api/v1/helpdesk/caller-verifications", "issue-key-0001", issue)
			if w.Code != http.StatusOK {
				t.Fatalf("issue: %d %s", w.Code, w.Body)
			}
			var ch struct {
				ChallengeID       string `json:"challengeId"`
				DestinationMasked string `json:"destinationMasked"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &ch); err != nil {
				t.Fatal(err)
			}
			if ch.DestinationMasked != "a***@example.test" || strings.Contains(w.Body.String(), "ann.a@") {
				t.Fatalf("the technician must see only the masked destination: %s", w.Body)
			}
			msgs := smtp.Messages()
			if len(msgs) != 1 || msgs[0].To[0] != "<ann.a@example.test>" && msgs[0].To[0] != "ann.a@example.test" {
				t.Fatalf("messages %+v", msgs)
			}
			_, body, _ := bytes.Cut(bytes.ReplaceAll(msgs[0].Data, []byte("\r\n"), []byte("\n")), []byte("\n\n"))
			plain, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
			if err != nil {
				t.Fatal(err)
			}
			m := codeRe.FindSubmatch(plain)
			if m == nil {
				t.Fatalf("no code in the message: %s", msgs[0].Data)
			}
			bad := post(h, tok, "/api/v1/helpdesk/caller-verifications/"+ch.ChallengeID+"/verify", "verify-key-bad1", `{"code":"000000"}`)
			if bad.Code == http.StatusOK {
				t.Fatalf("a wrong code verified: %s", bad.Body)
			}
			ok := post(h, tok, "/api/v1/helpdesk/caller-verifications/"+ch.ChallengeID+"/verify", "verify-key-good", `{"code":"`+string(m[1])+`"}`)
			if ok.Code != http.StatusOK || !strings.Contains(ok.Body.String(), "authorisedUntil") {
				t.Fatalf("verify: %d %s", ok.Code, ok.Body)
			}
		})

		t.Run("one refusal for every ineligible target and nothing is sent", func(t *testing.T) {
			sent := len(smtp.Messages())
			tok := e.signIn(t, &now)
			var bodies []string
			for name, mod := range map[string]func(){
				"disabled": func() { attrs.attrs = map[string]string{"mail": "ann.a@example.test", "useraccountcontrol": "514"} },
				"protected": func() {
					attrs.attrs = map[string]string{"mail": "ann.a@example.test", "useraccountcontrol": "512", "admincount": "1"}
				},
				"no mail": func() { attrs.attrs = map[string]string{"useraccountcontrol": "512"} },
				"changed in the last 24 h": func() {
					attrs.attrs = map[string]string{"mail": "ann.a@example.test", "useraccountcontrol": "512"}
					contacts.facts.ChangedSince = map[string]bool{"mail": true}
				},
				"differs from the synced value": func() {
					attrs.attrs = map[string]string{"mail": "evil@example.test", "useraccountcontrol": "512"}
					contacts.facts.ChangedSince = map[string]bool{}
				},
			} {
				attrs.attrs = map[string]string{"mail": "ann.a@example.test", "useraccountcontrol": "512"}
				contacts.facts.ChangedSince = map[string]bool{}
				mod()
				w := post(build(t, grant, reset), tok, "/api/v1/helpdesk/caller-verifications", "issue-"+strings.ReplaceAll(name, " ", "-")+"-1", issue)
				if w.Code == http.StatusOK {
					t.Fatalf("%s: issued", name)
				}
				bodies = append(bodies, traceRe.ReplaceAllString(w.Body.String(), ""))
			}
			for _, b := range bodies[1:] {
				if b != bodies[0] {
					t.Fatalf("refusals differ:\n%s\n%s", bodies[0], b)
				}
			}
			if len(smtp.Messages()) != sent {
				t.Fatal("a message was sent for an ineligible target")
			}
		})

		t.Run("no reset permission over the target's OU, or a technician verifying themselves", func(t *testing.T) {
			attrs.attrs = map[string]string{"mail": "ann.a@example.test", "useraccountcontrol": "512"}
			contacts.facts.ChangedSince = map[string]bool{}
			tok := e.signIn(t, &now)
			other := rbac.Assignment{Permissions: []authz.Permission{"objects.user.reset_password"}, Roots: []rbac.Root{{Kind: rbac.OUSubtree, Connection: hdConn, GUID: "0d0d0d0d-0d0d-4d0d-8d0d-0d0d0d0d0d0d"}}}
			if w := post(build(t, grant, other), tok, "/api/v1/helpdesk/caller-verifications", "issue-other-ou-1", issue); w.Code == http.StatusOK {
				t.Fatal("issued outside the technician's OU")
			}
			own = fixedRef{ref: &authn.DirectoryRef{ConnectionID: hdConn, ObjectGUID: hdUser}}
			defer func() { own = fixedRef{} }()
			if w := post(build(t, grant, reset), tok, "/api/v1/helpdesk/caller-verifications", "issue-self-key1", issue); w.Code == http.StatusOK {
				t.Fatal("a technician verified themselves")
			}
		})

		t.Run("the route needs its own permission", func(t *testing.T) {
			tok := e.signIn(t, &now)
			if w := post(build(t, reset), tok, "/api/v1/helpdesk/caller-verifications", "issue-noperm-1", issue); w.Code != http.StatusForbidden {
				t.Fatalf("without helpdesk.caller.verify: %d %s", w.Code, w.Body)
			}
		})
	})
}
