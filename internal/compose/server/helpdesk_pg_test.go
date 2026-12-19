package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/httpx/authnhttp"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/limiter"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/rbac/rbactest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const (
	hdOU = "0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c"
	// Names of the two contributed permissions, as the console catalogue spells them.
	hdVerifyPerm = authz.Permission("helpdesk.caller.verify")
	hdResetPerm  = authz.Permission("objects.user.reset_password")
)

// fakeReads is the connector's live read: the attributes of the one object the test has set up.
type fakeReads struct {
	client.Reads
	attrs map[string]string
	tier0 bool
}

func (f *fakeReads) Attributes(context.Context, authority.TargetRef, string, []string) (client.ObjectRead, error) {
	return client.ObjectRead{Exists: true, Tier0: f.tier0, Attrs: f.attrs}, nil
}

// fakeFacts serves the live read of the directory: the user sits in the OU, the OU heads its tree.
type fakeFacts struct{}

func (fakeFacts) Facts(_ context.Context, _ authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	if q.Target.GUID == hdOU {
		return authority.Facts{Exists: true, AncestorsComplete: true}, nil
	}
	return authority.Facts{Exists: true, Ancestors: []string{hdOU}, AncestorsComplete: true}, nil
}

var (
	traceRe = regexp.MustCompile(`"traceId":"[0-9a-f]+",?`)
	codeRe  = regexp.MustCompile(`Your code is (\d{6})`)
)

// T-2147 AC1: booted through the generated module list with kernel services, the routes are mounted behind
// the real chain (session cookie, CSRF, RBAC on the route's permission) and an issue-then-verify round trip
// passes over PostgreSQL: the OU-scoped reset permission, the live destination read with the inventory's
// 24-hour rule, the tenant-derived MAC key and a real STARTTLS SMTP exchange. Refusals are one answer.
func TestHelpdeskCallerVerificationRoundTrip(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		e := chainSetup(t, s)
		ks := keys.NewStore(keystest.New("kek-1"))
		if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error { return ks.Provision(ctx, tx, e.ten) }); err != nil {
			t.Fatal(err)
		}
		smtp := mailtest.Start(t, mailtest.STARTTLS)
		eg, err := egress.New(egress.Config{Allow: mailtest.Loopback(), RootCAs: smtp.CA()})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO public.notify_settings (tenant_id, allowed_domains, smtp_host, smtp_port, smtp_security, smtp_from, plaintext_opt_in, version, updated_at)
VALUES ($1::uuid, '{}', $2, $3, 'starttls', 'helpdesk@example.test', false, 1, now())`, e.ten.String(), smtp.Host(), int32(smtp.Port()))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		conn := string(e.conn.ID)
		// The app role writes objects; change records are the collector's, so those go in as the owner,
		// on a connection whose tenant is a start-up parameter, for row-level security.
		asTenant := func(t *testing.T, sql string, args ...any) {
			t.Helper()
			c, err := e.dbs.OwnerForTenant(ctx, e.ten.String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			if _, err := c.Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		// Every scenario gets its own user, so no change record has to be cleaned up.
		next := 0
		newUser := func() string {
			next++
			return fmt.Sprintf("0b0b0b0b-0b0b-4b0b-8b0b-%012d", next)
		}
		// seed records the user as the last sync saw it; changedAt, if set, is the sync's last edit of its mail.
		seed := func(t *testing.T, guid, mailAddr string, changedAt *time.Time) {
			t.Helper()
			asTenant(t, `INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, kind, object_class, attributes, observed_at, state)
SELECT $1::uuid, $2::uuid, $3::uuid, 'user', 'user', jsonb_build_object('mail', $4::text), now(), 'live'`, e.ten.String(), conn, guid, mailAddr)
			if changedAt != nil {
				asTenant(t, `INSERT INTO public.directory_object_changes (tenant_id, connection_id, object_guid, change_kind, object_kind, attributes_changed, observed_at)
SELECT $1::uuid, $2::uuid, $3::uuid, 'edited', 'user', ARRAY['mail'], $4::timestamptz`, e.ten.String(), conn, guid, *changedAt)
			}
		}
		issueFor := func(guid string) string {
			return `{"connectionId":"` + conn + `","objectGuid":"` + guid + `","factor":"email_otp"}`
		}
		reads := &fakeReads{}
		live := func(m string, uac string) {
			reads.tier0 = false
			reads.attrs = map[string]string{"useraccountcontrol": uac}
			if m != "" {
				reads.attrs["mail"] = m
			}
		}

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
			roots, err := rbac.NewRootResolver(fakeFacts{})
			if err != nil {
				t.Fatal(err)
			}
			az, err := rbac.New(memSrc{as}, rbac.WithBackingGuard(backing, roots), rbac.WithAccountStatus(rbactest.ActiveAccounts{}))
			if err != nil {
				t.Fatal(err)
			}
			deps := platform.Deps{DB: e.db, Audit: nopSink{}, Authz: az, Facts: fakeFacts{}, Keys: ks.KeySource(),
				Throttle: limiter.NewMemoryStore(nil), Jobs: jobs.NewRegistry(), ReadScopes: &rbac.LateReadScopes{}, Mail: &mail.Sender{Dialer: eg}}
			dir := directory.Services{Inventory: inventory.NewReader(e.db, nil), Reads: reads}
			contrib, _, err := bootModules(ctx, deps, capability.NewSet(), dir, owners.Lookup)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Config{APIBodyBudget: config.DefaultAPIBodyBudget, PublicURL: chainOrigin}
			h, err := buildAPIPorts(cfg, permissionCatalogue(contrib), e.console.ports(testLimiter(t), az, permissionCatalogue(contrib)),
				append(contrib.API(), e.console.Tags())...)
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
		grant := rbac.Assignment{Permissions: []authz.Permission{hdVerifyPerm}, Roots: []rbac.Root{{Kind: rbac.TenantStore, Connection: e.ten.String(), GUID: e.ten.String()}}}
		reset := rbac.Assignment{Permissions: []authz.Permission{hdResetPerm}, Roots: []rbac.Root{{Kind: rbac.OUSubtree, Connection: conn, GUID: hdOU}}}
		now := time.Now().UTC()

		t.Run("round trip", func(t *testing.T) {
			user := newUser()
			seed(t, user, "ann.a@example.test", nil)
			live("ann.a@example.test", "512")
			h := build(t, grant, reset)
			tok := e.signIn(t, &now)
			w := post(h, tok, "/api/v1/helpdesk/caller-verifications", "issue-key-0001", issueFor(user))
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
			if ch.DestinationMasked == "" || strings.Contains(w.Body.String(), "ann.a@") {
				t.Fatalf("the technician must see only the masked destination: %s", w.Body)
			}
			msgs := smtp.Messages()
			if len(msgs) != 1 || !msgs[0].TLS {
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
			recent := now.Add(-time.Hour)
			var bodies []string
			for name, mod := range map[string]func(*string){
				"disabled":                      func(*string) { live("ann.a@example.test", "514") },
				"protected":                     func(*string) { live("ann.a@example.test", "512"); reads.attrs["admincount"] = "1" },
				"tier-0":                        func(*string) { live("ann.a@example.test", "512"); reads.tier0 = true },
				"no mail":                       func(*string) { live("", "512") },
				"changed in the last 24 h":      func(u *string) { *u = newUser(); seed(t, *u, "ann.a@example.test", &recent) },
				"differs from the synced value": func(*string) { live("evil@example.test", "512") },
				"never synced":                  func(u *string) { *u = newUser() },
			} {
				user := newUser()
				seed(t, user, "ann.a@example.test", nil)
				live("ann.a@example.test", "512")
				mod(&user)
				w := post(build(t, grant, reset), tok, "/api/v1/helpdesk/caller-verifications", "issue-"+strings.ReplaceAll(name, " ", "-")+"-1", issueFor(user))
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

		t.Run("no reset permission over the target's OU", func(t *testing.T) {
			user := newUser()
			seed(t, user, "ann.a@example.test", nil)
			live("ann.a@example.test", "512")
			tok := e.signIn(t, &now)
			other := rbac.Assignment{Permissions: []authz.Permission{hdResetPerm}, Roots: []rbac.Root{{Kind: rbac.OUSubtree, Connection: conn, GUID: "0d0d0d0d-0d0d-4d0d-8d0d-0d0d0d0d0d0d"}}}
			if w := post(build(t, grant, other), tok, "/api/v1/helpdesk/caller-verifications", "issue-other-ou-1", issueFor(user)); w.Code == http.StatusOK {
				t.Fatal("issued outside the technician's OU")
			}
		})

		t.Run("the route needs its own permission", func(t *testing.T) {
			tok := e.signIn(t, &now)
			if w := post(build(t, reset), tok, "/api/v1/helpdesk/caller-verifications", "issue-noperm-1", issueFor(newUser())); w.Code != http.StatusForbidden {
				t.Fatalf("without helpdesk.caller.verify: %d %s", w.Code, w.Body)
			}
		})
	})
}
