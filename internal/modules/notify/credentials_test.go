package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/notify"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	nm "github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const relayPassword = "Sup3r-Secret-relay-pw-91c4"

// credEnv is setup plus the credentials Action and a tenant data key.
func credEnv(t *testing.T, s *storetest.Server) (*env, settings.Store) {
	t.Helper()
	e := setup(t, s)
	ks := keys.NewStore(keystest.New("kek-1"))
	if err := e.db.WithTenant(context.Background(), e.tid, func(ctx context.Context, tx store.Tx) error { return ks.Provision(ctx, tx, e.tid) }); err != nil {
		t.Fatal(err)
	}
	src := ks.KeySource()
	upd, err := notify.UpdateSettings()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := notify.SetCredentials(src)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := operation.NewRegistry(upd, cred)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: e.db, Audit: e.rec, Facts: facts{}, Registry: reg, Now: time.Now,
		Authz: roles{"olga": "owner", "helen": "helpdesk-operator"}})
	if err != nil {
		t.Fatal(err)
	}
	e.runner = runner
	return e, settings.Store{Keys: src}
}

func (e *env) setCreds(user, pw string) (operation.Result, error) {
	e.seq++
	raw, _ := json.Marshal(notify.CredentialsInput{Username: user})
	sec := secret.FromBytes([]byte(pw))
	defer sec.Destroy()
	return e.runner.RunStore(context.Background(), operation.Request{Tenant: e.tid,
		Actor:  authority.Chain{Requester: authority.Principal{ID: "olga", Kind: authority.Human}},
		Action: notify.SetCredentialsActionID, Input: raw, Operation: step.OperationID(fmt.Sprintf("op-cred-%d", e.seq)),
		FreshStepUp: true, Secrets: map[int]secret.Secret{0: sec}})
}

func relayIn(host string, sec string) notify.SettingsInput {
	return notify.SettingsInput{AllowedDomains: []string{"ok.example"}, Relay: &notify.RelayInput{Host: host, Security: sec, From: "noreply@ok.example", PlaintextOptIn: sec == "none"}}
}

// AC1: after the password is set, no read path and no audit event carries it; it is stored sealed, and
// the sender's door returns it.
func TestPasswordIsSealedNeverReturnedNeverAudited(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, st := credEnv(t, s)
		ctx := context.Background()
		if _, err := e.runner.RunStore(ctx, e.req("olga", authority.Human, true, relayIn("smtp.ok.example", "starttls"))); err != nil {
			t.Fatal(err)
		}
		if _, err := e.setCreds("relay-user", relayPassword); err != nil {
			t.Fatal(err)
		}

		got := e.get(t)
		if got.Relay == nil || got.Relay.Username != "relay-user" || !got.Relay.PasswordSet {
			t.Fatalf("settings %+v", got.Relay)
		}
		for name, v := range map[string]string{"%+v": fmt.Sprintf("%+v", got), "%#v": fmt.Sprintf("%#v", got), "json": mustJSON(t, got)} {
			if strings.Contains(v, relayPassword) {
				t.Errorf("password in settings (%s)", name)
			}
		}

		e.rec.mu.Lock()
		evs := append([]string(nil), mustJSON(t, e.rec.evs))
		e.rec.mu.Unlock()
		if strings.Contains(evs[0], relayPassword) {
			t.Fatal("password in an audit event")
		}
		ev := e.rec.last()
		if ev.Kind != notify.AuditCredentialsSet || ev.Actor.Requester.ID != "olga" {
			t.Fatalf("event %+v", ev)
		}
		var sawPw, sawUser bool
		for _, c := range ev.Changes {
			switch c.Attribute {
			case "smtp_password":
				sawPw = true
				// The runner blanks the values of a Secret change: only the fact of the change is audited.
				if len(c.Before) != 0 || len(c.After) != 0 || !c.Secret {
					t.Fatalf("password change %+v", c)
				}
			case "smtp_username":
				sawUser = c.After[0] == "relay-user"
			}
		}
		if !sawPw || !sawUser {
			t.Fatalf("changes %+v", ev.Changes)
		}

		// Rotating the password under the same user name is still an audited password change.
		if _, err := e.setCreds("relay-user", "rotated-"+relayPassword); err != nil {
			t.Fatal(err)
		}
		rot := e.rec.last()
		if len(rot.Changes) != 1 || rot.Changes[0].Attribute != "smtp_password" || !rot.Changes[0].Secret ||
			len(rot.Changes[0].Before) != 0 || len(rot.Changes[0].After) != 0 {
			t.Fatalf("rotation changes %+v", rot.Changes)
		}
		if _, err := e.setCreds("relay-user", relayPassword); err != nil {
			t.Fatal(err)
		}

		// At rest: sealed, not the plaintext, and bound to the DEK version.
		var blob []byte
		if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT sealed_smtp_password FROM public.notify_settings`).Scan(&blob)
		}); err != nil {
			t.Fatal(err)
		}
		if len(blob) == 0 || bytes.Contains(blob, []byte(relayPassword)) {
			t.Fatal("password is not sealed at rest")
		}

		// The sender's door opens it.
		var sent settings.Settings
		var pw secret.Secret
		if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) (err error) {
			sent, pw, err = st.ForSend(ctx, e.tid, tx)
			return
		}); err != nil {
			t.Fatal(err)
		}
		defer pw.Destroy()
		pw.Expose(func(b []byte) {
			if sent.Relay == nil || sent.Relay.Username != "relay-user" || string(b) != relayPassword {
				t.Error("credentials did not round-trip")
			}
		})

	})
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The credentials belong to the endpoint: moving the relay clears them, an allowed-domain edit keeps
// them, ClearCredentials removes them.
func TestCredentialsFollowTheEndpoint(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, _ := credEnv(t, s)
		ctx := context.Background()
		run := func(in notify.SettingsInput) {
			t.Helper()
			if _, err := e.runner.RunStore(ctx, e.req("olga", authority.Human, true, in)); err != nil {
				t.Fatal(err)
			}
		}
		run(relayIn("smtp.ok.example", "starttls"))
		if _, err := e.setCreds("u", relayPassword); err != nil {
			t.Fatal(err)
		}

		same := relayIn("smtp.ok.example", "starttls")
		same.AllowedDomains = []string{"ok.example", "more.example"}
		run(same)
		if r := e.get(t).Relay; r.Username != "u" || !r.PasswordSet {
			t.Fatalf("credentials lost on a domain edit: %+v", r)
		}

		moved := relayIn("evil-relay.example", "starttls")
		run(moved)
		if r := e.get(t).Relay; r.Username != "" || r.PasswordSet {
			t.Fatalf("credentials survived a change of host: %+v", r)
		}
		ev := e.rec.last()
		var cleared bool
		for _, c := range ev.Changes {
			cleared = cleared || (c.Attribute == "smtp_password" && c.Secret && len(c.After) == 0)
		}
		if !cleared {
			t.Fatalf("clearing not audited: %+v", ev.Changes)
		}

		// The port and the security are part of the endpoint too. Each case changes only one of them
		// (the port is explicit, so a change of security does not move it).
		endpoint := func(sec string, port int) notify.SettingsInput {
			in := relayIn("evil-relay.example", sec)
			in.Relay.Port = port
			return in
		}
		for _, c := range []struct {
			name     string
			from, to notify.SettingsInput
		}{
			{"port", endpoint("starttls", 2525), endpoint("starttls", 2526)},
			{"starttls to tls", endpoint("starttls", 2525), endpoint("tls", 2525)},
			{"tls to starttls", endpoint("tls", 2525), endpoint("starttls", 2525)},
		} {
			run(c.from)
			if _, err := e.setCreds("u", relayPassword); err != nil {
				t.Fatal(err)
			}
			run(c.to)
			if r := e.get(t).Relay; r.Username != "" || r.PasswordSet {
				t.Fatalf("credentials survived a change of %s: %+v", c.name, r)
			}
		}

		run(relayIn("evil-relay.example", "starttls"))
		if _, err := e.setCreds("u", relayPassword); err != nil {
			t.Fatal(err)
		}
		clr := relayIn("evil-relay.example", "starttls")
		clr.ClearCredentials = true
		run(clr)
		if r := e.get(t).Relay; r.Username != "" || r.PasswordSet {
			t.Fatalf("ClearCredentials ignored: %+v", r)
		}

		// Removing the relay drops them too; a plaintext relay cannot take them.
		run(relayIn("evil-relay.example", "starttls"))
		if _, err := e.setCreds("u", relayPassword); err != nil {
			t.Fatal(err)
		}
		run(notify.SettingsInput{AllowedDomains: []string{"ok.example"}})
		if e.get(t).Relay != nil {
			t.Fatal("relay not removed")
		}
		var n int
		if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.notify_settings WHERE sealed_smtp_password IS NOT NULL OR smtp_username IS NOT NULL`).Scan(&n)
		}); err != nil || n != 0 {
			t.Fatalf("credential columns remain: %d %v", n, err)
		}
	})
}

func TestCredentialsRefusals(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, _ := credEnv(t, s)
		ctx := context.Background()
		if _, err := e.setCreds("u", relayPassword); !errors.Is(err, operation.ErrInvalid) {
			t.Fatalf("no relay: %v", err)
		}
		if _, err := e.runner.RunStore(ctx, e.req("olga", authority.Human, true, relayIn("127.0.0.1", "none"))); err != nil {
			t.Fatal(err)
		}
		if _, err := e.setCreds("u", relayPassword); !errors.Is(err, operation.ErrInvalid) {
			t.Fatalf("plaintext relay must not take credentials: %v", err)
		}
		if _, err := e.runner.RunStore(ctx, e.req("olga", authority.Human, true, relayIn("smtp.ok.example", "tls"))); err != nil {
			t.Fatal(err)
		}
		if _, err := e.setCreds("bad\nuser", relayPassword); !errors.Is(err, operation.ErrInvalid) {
			t.Fatalf("control character in user name: %v", err)
		}
		if _, err := e.setCreds("u", ""); !errors.Is(err, operation.ErrInvalid) {
			t.Fatalf("empty password: %v", err)
		}
		// A holder without the permission is denied, and a secret on the settings Action is refused.
		e.seq++
		raw, _ := json.Marshal(notify.CredentialsInput{Username: "u"})
		sec := secret.FromBytes([]byte(relayPassword))
		defer sec.Destroy()
		_, err := e.runner.RunStore(ctx, operation.Request{Tenant: e.tid,
			Actor:  authority.Chain{Requester: authority.Principal{ID: "helen", Kind: authority.Human}},
			Action: notify.SetCredentialsActionID, Input: raw, Operation: step.OperationID(fmt.Sprintf("op-cred-h%d", e.seq)),
			FreshStepUp: true, Secrets: map[int]secret.Secret{0: sec}})
		if !errors.Is(err, operation.ErrDenied) {
			t.Fatalf("helpdesk operator: %v", err)
		}
		req := e.req("olga", authority.Human, true, relayIn("smtp.ok.example", "tls"))
		req.Secrets = map[int]secret.Secret{0: sec}
		if _, err := e.runner.RunStore(ctx, req); !errors.Is(err, operation.ErrInvalid) {
			t.Fatalf("secret on a non-secret action: %v", err)
		}
		if e.get(t).Relay.PasswordSet {
			t.Fatal("a refused request stored a password")
		}
	})
}

type mailRenderer struct{}

func (mailRenderer) Render(context.Context, store.Tx, delivery.Delivery) (delivery.Content, error) {
	return delivery.Content{Subject: "Report", Text: "body"}, nil
}

// The dispatcher unseals the stored password and authenticates after TLS: the relay sees the
// credentials only on the encrypted connection, and a wrong password ends the delivery with a reason.
func TestDispatcherAuthenticatesWithTheSealedPassword(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, st := credEnv(t, s)
		ctx := context.Background()
		srv := mailtest.Start(t, mailtest.AuthBeforeSTARTTLS)
		srv.RequireAuth("relay-user", relayPassword)
		in := relayIn(srv.Host(), "starttls")
		in.Relay.Port = srv.Port()
		if _, err := e.runner.RunStore(ctx, e.req("olga", authority.Human, true, in)); err != nil {
			t.Fatal(err)
		}
		eg, err := egress.New(egress.Config{Allow: mailtest.Loopback(), RootCAs: srv.CA()})
		if err != nil {
			t.Fatal(err)
		}
		dl, err := delivery.New(e.rec)
		if err != nil {
			t.Fatal(err)
		}
		disp := &delivery.Dispatcher{DB: e.db, Deliveries: dl, Sender: &nm.Sender{Dialer: eg}, Keys: st.Keys,
			Renderers: map[string]delivery.Renderer{"test.report": mailRenderer{}}, Backoff: func(int) time.Duration { return 0 }}
		enqueue := func(key string) delivery.Delivery {
			var d delivery.Delivery
			if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) (err error) {
				d, err = dl.Enqueue(ctx, tx, delivery.NewDelivery{DedupKey: key, Purpose: "test.report", TemplateVersion: 1,
					Recipient: delivery.Recipient{Address: "alice@ok.example"}, Source: delivery.SourceRef{Kind: "report_export", ID: key}, MaxAttempts: 3},
					authority.Chain{Requester: authority.Principal{ID: "olga", Kind: authority.Human}})
				return
			}); err != nil {
				t.Fatal(err)
			}
			return d
		}
		state := func(id string) delivery.Delivery {
			var d delivery.Delivery
			if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) (err error) { d, err = dl.Get(ctx, tx, id); return }); err != nil {
				t.Fatal(err)
			}
			return d
		}

		// Right password.
		if _, err := e.setCreds("relay-user", relayPassword); err != nil {
			t.Fatal(err)
		}
		d := enqueue("k1")
		if _, err := disp.DispatchDue(ctx, e.tid, 10); err != nil {
			t.Fatal(err)
		}
		if got := state(d.ID); got.State != delivery.Sent {
			t.Fatalf("delivery %+v", got)
		}
		if m := srv.Messages(); len(m) != 1 || !m[0].TLS || m[0].AuthUser != "relay-user" {
			t.Fatalf("messages %+v", m)
		}
		for _, a := range srv.AuthAttempts() {
			if !a.Secure {
				t.Fatal("AUTH before TLS")
			}
		}
		if srv.SawInClear(relayPassword) {
			t.Fatal("password in clear")
		}

		// Wrong password: permanent, with a reason, no retry against the relay.
		if _, err := e.setCreds("relay-user", "not-the-password"); err != nil {
			t.Fatal(err)
		}
		d = enqueue("k2")
		if _, err := disp.DispatchDue(ctx, e.tid, 10); err != nil {
			t.Fatal(err)
		}
		if got := state(d.ID); got.State != delivery.GivenUp || got.LastErrorCode != nm.CodeAuthFailed {
			t.Fatalf("delivery %+v", got)
		}
		if n := len(srv.Messages()); n != 1 {
			t.Fatalf("%d messages", n)
		}
		// Two attempts remain and the backoff is zero, yet nothing is tried again.
		attempts := len(srv.AuthAttempts())
		if _, err := disp.DispatchDue(ctx, e.tid, 10); err != nil {
			t.Fatal(err)
		}
		if got := state(d.ID); got.State != delivery.GivenUp || got.Attempts != 1 || len(srv.AuthAttempts()) != attempts {
			t.Fatalf("retried after a refused login: %+v, AUTH attempts %d, want %d", got, len(srv.AuthAttempts()), attempts)
		}
	})
}

// failingKeys is a key provider that is down.
type failingKeys struct{}

func (failingKeys) DEK(context.Context, store.Tx, tenant.ID, uint32) (keys.DEK, error) {
	return keys.DEK{}, errors.New("key provider down")
}

// A stored password that cannot be opened fails the attempt, to be retried, before anything connects to
// the relay: the message never goes out without the login.
func TestDispatcherDoesNotConnectWhenThePasswordCannotBeOpened(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, st := credEnv(t, s)
		ctx := context.Background()
		srv := mailtest.Start(t, mailtest.STARTTLS)
		in := relayIn(srv.Host(), "starttls")
		in.Relay.Port = srv.Port()
		if _, err := e.runner.RunStore(ctx, e.req("olga", authority.Human, true, in)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.setCreds("relay-user", relayPassword); err != nil {
			t.Fatal(err)
		}
		eg, err := egress.New(egress.Config{Allow: mailtest.Loopback(), RootCAs: srv.CA()})
		if err != nil {
			t.Fatal(err)
		}
		dl, err := delivery.New(e.rec)
		if err != nil {
			t.Fatal(err)
		}
		fails := func(key string, src settings.DEKSource) {
			t.Helper()
			disp := &delivery.Dispatcher{DB: e.db, Deliveries: dl, Sender: &nm.Sender{Dialer: eg}, Keys: src,
				Renderers: map[string]delivery.Renderer{"test.report": mailRenderer{}}, Backoff: func(int) time.Duration { return time.Hour }}
			var d delivery.Delivery
			if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) (err error) {
				d, err = dl.Enqueue(ctx, tx, delivery.NewDelivery{DedupKey: key, Purpose: "test.report", TemplateVersion: 1,
					Recipient: delivery.Recipient{Address: "alice@ok.example"}, Source: delivery.SourceRef{Kind: "report_export", ID: key}, MaxAttempts: 3},
					authority.Chain{Requester: authority.Principal{ID: "olga", Kind: authority.Human}})
				return
			}); err != nil {
				t.Fatal(err)
			}
			sum, err := disp.DispatchDue(ctx, e.tid, 10)
			if err != nil || sum != (delivery.Summary{Retrying: 1}) {
				t.Fatalf("%s: %+v %v", key, sum, err)
			}
			if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) (err error) { d, err = dl.Get(ctx, tx, d.ID); return }); err != nil {
				t.Fatal(err)
			}
			if d.State != delivery.Failed || d.LastErrorCode != delivery.CodeCredentials {
				t.Fatalf("%s: delivery %+v", key, d)
			}
			if n := srv.Connections(); n != 0 {
				t.Fatalf("%s: %d connections to the relay", key, n)
			}
		}

		fails("key-source-down", failingKeys{})
		if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE public.notify_settings SET sealed_smtp_password = $1`, []byte("not a sealed blob"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		fails("blob-unopenable", st.Keys)
	})
}
