package server

// Composition tests of the mail path (M2a-F5 S3): buildNotify + Jobs.Schedule, as server.go calls
// them, over a real PostgreSQL and the loopback mail catcher.

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authn/alertjob"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/module/jobcontrib"
	"github.com/skenzeriq/activediq/internal/platform/module/mailcontrib"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/dispatchjob"
	"github.com/skenzeriq/activediq/internal/platform/notify/mailtest"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

const (
	nmOrigin   = "https://diq.ok.example"
	nmOwner    = "e0000000-0000-4000-8000-000000000001"
	nmReader   = "e0000000-0000-4000-8000-000000000002"
	nmDisabled = "e0000000-0000-4000-8000-000000000003"
	nmNoMail   = "e0000000-0000-4000-8000-000000000004"
	nmOwnerB   = "e0000000-0000-4000-8000-0000000000b1"
	nmSched    = "e1000000-0000-4000-8000-000000000001"

	// What the reports module stores and registers. Only modules.gen.go may import a module (ADR-0015 D3),
	// so they are spelled here; a drift leaves a delivery with no renderer and fails these tests.
	nmPurposeDelivery = "reports.schedule.delivery"
	nmPurposePaused   = "reports.schedule.paused"
	nmSourceSchedule  = "report_schedule"

	// The workflow alert purposes (internal/modules/workflow/alerts/mail.go), spelled for the same reason.
	nmPurposeFailed  = "workflow.request.failed"
	nmPurposeReduced = "workflow.alert_settings.reduced"
	nmPurposeDigest  = "workflow.request.failed.digest"
)

type allowAll struct{}

func (allowAll) FactsQuery(_ authority.Chain, _ authz.Permission, t authority.TargetRef) authority.FactsQuery {
	return authority.FactsQuery{Target: t}
}
func (allowAll) Authorize(context.Context, authority.Chain, authz.Permission, authority.TargetRef, authority.Facts) error {
	return nil
}

type nmRig struct {
	ctx  context.Context
	d    *storetest.Database
	db   *store.DB
	a, b tenant.ID
	relA *mailtest.Server
	eg   *egress.Client
	dl   *delivery.Deliveries
	reg  *jobs.Registry
	// scopes is what the modules' read scopes resolve through; unbound until a test binds it.
	scopes *rbac.LateReadScopes
}

func nmExec(t *testing.T, r *nmRig, tn tenant.ID, q string, args ...any) {
	t.Helper()
	if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	}); err != nil {
		t.Fatalf("fixture: %v", err)
	}
}

func (r *nmRig) account(t *testing.T, tn tenant.ID, id, state, name string, email any) {
	t.Helper()
	nmExec(t, r, tn, `INSERT INTO public.authn_accounts (tenant_id, id, kind, display_name, email, state, created_by)
		VALUES ($1::uuid, $2::uuid, 'local', $3, $4, $5, 'system')`, tn.String(), id, name, email, state)
}

// nmSetup makes tenants A and B, accounts in both, and A's relay on a catcher (B gets none until a test
// gives it one).
func nmSetup(t *testing.T, s *storetest.Server) *nmRig {
	t.Helper()
	ctx := context.Background()
	d := s.NewMigratedDatabase(t)
	db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	r := &nmRig{ctx: ctx, d: d, db: db, a: tenanttest.Seed(t, d.ExecOwner, "A"), b: tenanttest.Seed(t, d.ExecOwner, "B"),
		relA: mailtest.Start(t, mailtest.STARTTLS), reg: jobs.NewRegistry(), scopes: &rbac.LateReadScopes{}}
	if r.eg, err = egress.New(egress.Config{RootCAs: r.relA.CA(), Allow: mailtest.Loopback()}); err != nil {
		t.Fatal(err)
	}
	if r.dl, err = delivery.New(notifySink{}); err != nil {
		t.Fatal(err)
	}
	r.account(t, r.a, nmOwner, "active", "Owner", "owner@ok.example")
	r.account(t, r.a, nmReader, "active", "Reader", "reader@ok.example")
	r.account(t, r.a, nmDisabled, "disabled", "Gone", "gone@ok.example")
	r.account(t, r.a, nmNoMail, "active", "Mute", nil)
	r.account(t, r.b, nmOwnerB, "active", "Owner B", "owner@b.example")
	nmExec(t, r, r.a, `INSERT INTO public.notify_settings (tenant_id, allowed_domains, smtp_host, smtp_port, smtp_security, smtp_from, plaintext_opt_in)
		VALUES ($1::uuid, '{ok.example}', $2, $3, 'starttls', 'noreply@ok.example', false)`, r.a.String(), r.relA.Host(), r.relA.Port())
	return r
}

func (r *nmRig) schedule(t *testing.T, name string) {
	t.Helper()
	nmExec(t, r, r.a, `INSERT INTO public.report_schedules (tenant_id, id, name, definition_id, definition_version, params, recurrence, time_zone,
		owner_account, state, next_run_at, version, created_by)
		VALUES ($1::uuid, $2::uuid, $3, 'usr-01', 1, '{}', '{"kind":"daily","time":"08:00"}', 'UTC', $4::uuid, 'active', now() - interval '1 minute', 1, $4::uuid)`,
		r.a.String(), nmSched, name, nmOwner)
}

// moduleMail boots the modules and returns the mail renderers they contribute with this blob directory
// and public origin.
func (r *nmRig) moduleMail(t *testing.T, blobDir, origin string) map[string]delivery.Renderer {
	t.Helper()
	deps := platform.Deps{DB: r.db, Jobs: jobs.NewRegistry(), Audit: notifySink{}, Authz: allowAll{}, ReadScopes: r.scopes, BlobDir: blobDir,
		PublicOrigin: origin, Runner: new(operation.Runner), OwnerStatus: accountOwnerStatus{}, Deliveries: r.dl, Accounts: accountMail{}}
	contrib, _, err := bootModules(r.ctx, deps, capability.NewSet(), directoryServices(r.db), owners.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	m, err := mailcontrib.All(contrib)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// start composes the mail path for tn as server.go does and runs one worker until the test ends.
func (r *nmRig) start(t *testing.T, tn tenant.ID, blobDir, origin string) {
	t.Helper()
	j, err := buildNotify(r.ctx, r.db, notifySink{}, r.reg, r.eg, r.moduleMail(t, blobDir, origin), origin, tn, nil, dispatchjob.Config{Every: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error { return j.Schedule(ctx, tx, tn) }); err != nil {
		t.Fatal(err)
	}
	w, err := jobs.NewWorker(r.db, r.reg, jobs.WorkerConfig{Holder: "n1", PollMin: 10 * time.Millisecond, PollMax: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithCancel(r.ctx)
	done := make(chan error, 1)
	go func() { done <- w.Run(wctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (r *nmRig) enqueue(t *testing.T, tn tenant.ID, key, purpose string, to delivery.Recipient, vars map[string]string) (id string) {
	t.Helper()
	if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error {
		d, err := r.dl.Enqueue(ctx, tx, delivery.NewDelivery{DedupKey: key, Purpose: purpose, TemplateVersion: 1, Variables: vars,
			Recipient: to, Source: delivery.SourceRef{Kind: nmSourceSchedule, ID: nmSched}, MaxAttempts: 1},
			authority.Chain{Requester: authority.Principal{ID: "system:test", Kind: authority.System}})
		id = d.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func (r *nmRig) get(t *testing.T, tn tenant.ID, id string) (d delivery.Delivery) {
	t.Helper()
	if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) (err error) {
		d, err = r.dl.Get(ctx, tx, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return d
}

func nmWait(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// nmMail is one decoded message: the subject, the plain text and the attachments by file name.
type nmMail struct {
	to, subject, text string
	files             map[string]string
}

func nmDecode(t *testing.T, m mailtest.Received) nmMail {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(string(m.Data)))
	if err != nil {
		t.Fatal(err)
	}
	subj, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	out := nmMail{to: strings.Join(m.To, ","), subject: subj, files: map[string]string{}}
	var walk func(ctype, enc, disp string, body io.Reader)
	walk = func(ctype, enc, disp string, body io.Reader) {
		mt, params, _ := mime.ParseMediaType(ctype)
		if strings.HasPrefix(mt, "multipart/") {
			mr := multipart.NewReader(body, params["boundary"])
			for {
				p, err := mr.NextRawPart()
				if err != nil {
					return
				}
				walk(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p.Header.Get("Content-Disposition"), p)
			}
		}
		switch strings.ToLower(enc) {
		case "base64":
			body = base64.NewDecoder(base64.StdEncoding, body)
		case "quoted-printable":
			body = quotedprintable.NewReader(body)
		}
		b, err := io.ReadAll(body)
		if err != nil {
			t.Fatal(err)
		}
		if d, dp, _ := mime.ParseMediaType(disp); d == "attachment" {
			out.files[dp["filename"]] = string(b)
		} else if mt == "text/plain" {
			out.text += string(b)
		}
	}
	walk(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), "", msg.Body)
	return out
}

func (r *nmRig) inbox(t *testing.T) map[string][]nmMail {
	t.Helper()
	m := map[string][]nmMail{}
	for _, x := range r.relA.Messages() {
		if !x.TLS {
			t.Errorf("a message to %v arrived without TLS", x.To)
		}
		d := nmDecode(t, x)
		m[d.to] = append(m[d.to], d)
	}
	return m
}

// A schedule fires through the shipped reports wiring (run, export, delivery) and the mail reaches the
// relay: the attachment to one account, the link on the canonical origin to another. Then the fail-closed
// cases over the same succeeded export (no blob store, no public origin).
func TestScheduleDelivery_SendsThroughRelay(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		conn, err := connection.NewRegistry(r.db).Create(r.ctx, r.a,
			connection.New{Kind: connection.KindADForest, DisplayName: "corp", CredentialID: rptCred, Transport: connection.TransportLDAPS})
		if err != nil {
			t.Fatal(err)
		}
		at := time.Now().UTC().Add(-time.Hour)
		en := true
		obs := []inventory.Observation{
			{Object: inventory.GUID(rptDom), NC: inventory.GUID(rptDom), Kind: inventory.KindOther, Class: "domainDNS", State: inventory.ObjLive},
			{Object: "aa000000-0000-4000-8000-000000000001", NC: inventory.GUID(rptDom), Kind: inventory.KindUser, Class: "user", State: inventory.ObjLive,
				Parent: inventory.GUID(rptDom), Ancestry: []inventory.GUID{inventory.GUID(rptDom)}, DN: "CN=zed,DC=example,DC=test", RDN: "CN=zed",
				SAMAccountName: "zed-sam", DisplayName: "Zed", Enabled: &en, WhenCreated: at},
		}
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error {
			_, err := inventory.Populator{}.Populate(ctx, tx, inventory.ConnectionID(conn.ID), at, obs)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		connID, err := authz.ParseObjectID(string(conn.ID))
		if err != nil {
			t.Fatal(err)
		}
		domID, err := authz.ParseObjectID(rptDom)
		if err != nil {
			t.Fatal(err)
		}
		scopes := r.scopes
		if err := scopes.Bind(rptScopes{authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: connID, Root: domID}}})}); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		deps := platform.Deps{DB: r.db, Jobs: r.reg, Audit: notifySink{}, Authz: allowAll{}, ReadScopes: scopes, BlobDir: dir,
			Runner: new(operation.Runner), OwnerStatus: accountOwnerStatus{}, Deliveries: r.dl, Accounts: accountMail{}}
		contrib, _, err := bootModules(r.ctx, deps, capability.NewSet(), directoryServices(r.db), owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		cjobs, err := jobcontrib.All(contrib)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range cjobs {
			if err := r.reg.Register(j.Kind); err != nil {
				t.Fatal(err)
			}
		}
		r.schedule(t, "Weekly accounts")
		for i, rc := range []struct{ acct, mode string }{{nmOwner, "attachment"}, {nmReader, "link"}} {
			nmExec(t, r, r.a, `INSERT INTO public.report_schedule_recipients (tenant_id, schedule_id, ordinal, kind, account, formats, delivery)
				VALUES ($1::uuid, $2::uuid, $3, 'account', $4::uuid, '{csv}', $5)`, r.a.String(), nmSched, i, rc.acct, rc.mode)
		}
		if err := seedModuleJobs(r.ctx, r.db, contrib, r.a); err != nil {
			t.Fatal(err)
		}
		r.start(t, r.a, dir, nmOrigin)
		nmWait(t, 90*time.Second, "two schedule mails", func() bool { return len(r.relA.Messages()) >= 2 })

		got := r.inbox(t)
		att, link := got["owner@ok.example"], got["reader@ok.example"]
		if len(att) != 1 || len(link) != 1 {
			t.Fatalf("inbox = %+v", got)
		}
		if att[0].subject != "activeDIQ report: Weekly accounts" || len(att[0].files) != 1 {
			t.Fatalf("attachment mail = %+v", att[0])
		}
		for name, body := range att[0].files {
			if !strings.HasSuffix(name, ".csv") || !strings.Contains(body, "zed-sam") {
				t.Errorf("attachment %q does not hold the report row: %q", name, body)
			}
		}
		if !strings.Contains(link[0].text, nmOrigin+"/api/v1/reports/exports/") || len(link[0].files) != 0 {
			t.Errorf("link mail = %+v", link[0])
		}

		var eid string
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT id::text FROM public.report_exports WHERE state = 'succeeded' LIMIT 1`).Scan(&eid)
		}); err != nil {
			t.Fatal(err)
		}
		render := func(tn tenant.ID, rd delivery.Renderer, mode string) (c delivery.Content, err error) {
			to := nmOwner // the attachment recipient
			if mode == "link" {
				to = nmReader
			}
			err = r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) (e error) {
				c, e = rd.Render(ctx, tx, delivery.Delivery{Purpose: nmPurposeDelivery, RequestedBy: nmOwner,
					Recipient: delivery.Recipient{Account: to},
					Variables: map[string]string{"schedule": nmSched, "mode": mode, "exports": eid}})
				return e
			})
			return c, err
		}
		// No blob store: link mode still renders, an attachment fails without a panic.
		noBlob := r.moduleMail(t, "", nmOrigin)[nmPurposeDelivery]
		if noBlob == nil {
			t.Fatal("no schedule delivery renderer without a blob store")
		}
		if c, err := render(r.a, noBlob, "link"); err != nil || !strings.Contains(c.Text, eid) {
			t.Errorf("link without a blob store: %v %q", err, c.Text)
		}
		if c, err := render(r.a, noBlob, "attachment"); err == nil || len(c.Attachments) != 0 {
			t.Errorf("attachment without a blob store rendered: %v", err)
		}
		// Tenant B cannot render from A's schedule or export, whatever ids it holds.
		for _, mode := range []string{"link", "attachment"} {
			if c, err := render(r.b, noBlob, mode); err == nil {
				t.Errorf("tenant B rendered A's %s delivery: %q", mode, c.Text)
			}
		}
		// A retry checks the schedule, its owner and the recipient again: each change gives the delivery up.
		full := r.moduleMail(t, dir, nmOrigin)[nmPurposeDelivery]
		refused := func(what, code, mode string) {
			t.Helper()
			var ref delivery.Refused
			if c, err := render(r.a, full, mode); !errors.As(err, &ref) || ref.Code != code {
				t.Errorf("%s: got %v %q, want refused %s", what, err, c.Text, code)
			}
		}
		if _, err := render(r.a, full, "attachment"); err != nil {
			t.Fatalf("a still valid delivery: %v", err)
		}
		nmExec(t, r, r.a, `UPDATE public.report_schedules SET state = 'paused', pause_reason = 'paused_by_owner', next_run_at = NULL WHERE id = $1::uuid`, nmSched)
		refused("paused schedule", "schedule_not_active", "link")
		nmExec(t, r, r.a, `UPDATE public.report_schedules SET state = 'active', pause_reason = NULL, owner_account = $2::uuid WHERE id = $1::uuid`, nmSched, nmReader)
		refused("another owner", "owner_changed", "link")
		nmExec(t, r, r.a, `UPDATE public.report_schedules SET owner_account = $2::uuid WHERE id = $1::uuid`, nmSched, nmOwner)
		nmExec(t, r, r.a, `UPDATE public.authn_accounts SET state = 'disabled' WHERE id = $1::uuid`, nmReader)
		refused("disabled recipient", "recipient_not_active", "link")
		nmExec(t, r, r.a, `DELETE FROM public.report_schedule_recipients WHERE schedule_id = $1::uuid AND account = $2::uuid`, nmSched, nmReader)
		refused("removed recipient", "recipient_removed", "link")
		nmExec(t, r, r.a, `UPDATE public.authn_accounts SET state = 'disabled' WHERE id = $1::uuid`, nmOwner)
		refused("disabled owner", "owner_disabled", "attachment")
	})
}

// The paused notice needs no blob store; account recipients resolve to active accounts of the delivery's
// own tenant only.
func TestSchedulePausedNotice_Sends(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		r.schedule(t, "Weekly accounts")
		nmExec(t, r, r.a, `UPDATE public.report_schedules SET state = 'paused', pause_reason = 'owner_disabled', next_run_at = NULL WHERE id = $1::uuid`, nmSched)
		if err := r.db.WithTenant(r.ctx, r.a, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, r.a) }); err != nil {
			t.Fatal(err)
		}
		nmExec(t, r, r.a, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by, assignment_state)
			SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'test', 'active' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3`,
			r.a.String(), nmOwner, rbac.TenantOwnerRole)
		ids := map[string]string{}
		for _, acct := range []string{nmOwner, nmReader, nmDisabled, nmNoMail, nmOwnerB} {
			ids[acct] = r.enqueue(t, r.a, "p:"+acct, nmPurposePaused, delivery.Recipient{Account: acct},
				map[string]string{"schedule": nmSched, "reason": "owner_disabled"})
		}
		r.start(t, r.a, "", nmOrigin)
		nmWait(t, 30*time.Second, "every notice to settle", func() bool {
			for _, id := range ids {
				if st := r.get(t, r.a, id).State; st != delivery.Sent && st != delivery.GivenUp {
					return false
				}
			}
			return true
		})
		if d := r.get(t, r.a, ids[nmOwner]); d.State != delivery.Sent {
			t.Errorf("active account: %+v", d)
		}
		for name, acct := range map[string]string{"disabled": nmDisabled, "no address": nmNoMail, "other tenant's account": nmOwnerB} {
			if d := r.get(t, r.a, ids[acct]); d.State != delivery.GivenUp || d.LastErrorCode != delivery.CodeNoAddress {
				t.Errorf("%s: %s/%s, want given up %s", name, d.State, d.LastErrorCode, delivery.CodeNoAddress)
			}
		}
		if d := r.get(t, r.a, ids[nmReader]); d.State != delivery.GivenUp || d.LastErrorCode != "recipient_removed" {
			t.Errorf("an account that is no longer a tenant owner: %s/%s", d.State, d.LastErrorCode)
		}
		got := r.inbox(t)
		if len(got) != 1 || len(got["owner@ok.example"]) != 1 {
			t.Fatalf("recipients = %+v, want the active owner of tenant A only", got)
		}
		if m := got["owner@ok.example"][0]; m.subject != "activeDIQ: report schedule paused" || !strings.Contains(m.text, "Weekly accounts") {
			t.Errorf("notice = %+v", m)
		}
	})
}

// With no public origin a schedule delivery has no renderer: given up, nothing mailed.
func TestNotifyRenderers_FailClosed(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		m := notifyRenderers(r.moduleMail(t, "", ""), alertjob.Renderer{}, nil)
		want := []string{alertjob.Purpose, nmPurposeFailed, nmPurposeReduced, nmPurposeDigest}
		slices.Sort(want)
		if !slices.Equal(slices.Sorted(maps.Keys(m)), want) {
			t.Errorf("renderers without an origin = %v, want the AN-8 alert and the workflow alerts only", m)
		}
		r.schedule(t, "Weekly accounts")
		id := r.enqueue(t, r.a, "p", nmPurposePaused, delivery.Recipient{Account: nmOwner},
			map[string]string{"schedule": nmSched, "reason": "owner_disabled"})
		r.start(t, r.a, "", "")
		nmWait(t, 30*time.Second, "the delivery to be given up", func() bool { return r.get(t, r.a, id).State == delivery.GivenUp })
		if d := r.get(t, r.a, id); d.LastErrorCode != delivery.CodeNoRenderer || len(r.relA.Messages()) != 0 {
			t.Errorf("delivery %+v, %d messages", d, len(r.relA.Messages()))
		}
	})
}

// The wired AN-8 path: outbox row, drain, delivery, renderer, relay. Each tenant-owner gets one mail with
// the event facts only; an owner of another tenant gets none.
func TestAN8Alert_MailsOwners(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		for tn, accts := range map[tenant.ID][]string{r.a: {nmOwner, nmReader}, r.b: {nmOwnerB}} {
			if err := r.db.WithTenant(r.ctx, tn, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, tn) }); err != nil {
				t.Fatal(err)
			}
			for _, a := range accts {
				nmExec(t, r, tn, `INSERT INTO public.authz_assignments (tenant_id, account_id, role_id, valid_from, granted_by, assignment_state)
					SELECT $1::uuid, $2::uuid, r.id, now() - interval '1 hour', 'test', 'active' FROM public.authz_roles r WHERE r.tenant_id = $1::uuid AND r.role_name = $3`,
					tn.String(), a, rbac.TenantOwnerRole)
			}
		}
		nmExec(t, r, r.a, `INSERT INTO public.authn_authority_notices (tenant_id, subject_id, event, source_ip, created_at)
			VALUES ($1::uuid, $2::uuid, 'break_glass_used', '203.0.113.9', now())`, r.a.String(), nmNoMail)
		r.start(t, r.a, "", "")
		nmWait(t, 30*time.Second, "both owners' alerts", func() bool { return len(r.relA.Messages()) >= 2 })
		time.Sleep(2 * time.Second) // two more dispatch runs: no repeat
		got := r.inbox(t)
		if len(got) != 2 || len(got["owner@ok.example"]) != 1 || len(got["reader@ok.example"]) != 1 {
			t.Fatalf("recipients = %+v, want each owner of tenant A once", got)
		}
		for to, ms := range got {
			m := ms[0]
			if m.subject != "activeDIQ: break-glass password accepted" || !strings.Contains(m.text, "203.0.113.9") || !strings.Contains(m.text, "Account: Mute") {
				t.Errorf("%s: %+v", to, m)
			}
			for _, leak := range []string{r.a.String(), nmNoMail, nmOwner, "owner@", "reader@"} {
				if strings.Contains(m.text, leak) {
					t.Errorf("%s: the body holds %q", to, leak)
				}
			}
		}
	})
}

// The dispatcher of tenant B neither sends nor changes tenant A's delivery.
func TestNotify_TenantIsolation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := nmSetup(t, s)
		r.schedule(t, "Weekly accounts")
		relB := mailtest.Start(t, mailtest.Plain)
		nmExec(t, r, r.b, `INSERT INTO public.notify_settings (tenant_id, allowed_domains, smtp_host, smtp_port, smtp_security, smtp_from, plaintext_opt_in)
			VALUES ($1::uuid, '{b.example}', $2, $3, 'none', 'noreply@b.example', true)`, r.b.String(), relB.Host(), relB.Port())
		vars := map[string]string{"schedule": nmSched, "reason": "owner_disabled"}
		inA := r.enqueue(t, r.a, "a", nmPurposePaused, delivery.Recipient{Account: nmOwner}, vars)
		// B holds A's schedule id: row-level security hides the schedule, so nothing renders.
		inB := r.enqueue(t, r.b, "b", nmPurposePaused, delivery.Recipient{Account: nmOwnerB}, vars)
		r.start(t, r.b, "", nmOrigin)
		nmWait(t, 30*time.Second, "B's delivery to settle", func() bool { return r.get(t, r.b, inB).State == delivery.GivenUp })
		if d := r.get(t, r.b, inB); d.LastErrorCode != "schedule_gone" {
			t.Errorf("B's delivery of A's schedule: %+v", d)
		}
		if d := r.get(t, r.a, inA); d.State != delivery.Queued || d.Attempts != 0 {
			t.Errorf("A's delivery was touched by B's dispatcher: %+v", d)
		}
		if n, m := len(r.relA.Messages()), len(relB.Messages()); n != 0 || m != 0 {
			t.Errorf("relay A got %d, relay B got %d, want none", n, m)
		}
	})
}
