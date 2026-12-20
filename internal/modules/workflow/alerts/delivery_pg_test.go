package alerts

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

type fixedHolders struct{ admins, owners []string }

func (h fixedHolders) PermissionHolders(context.Context, dbstore.Tx, tenant.ID, string) ([]string, error) {
	return h.admins, nil
}

func (h fixedHolders) Holders(context.Context, dbstore.Tx, tenant.ID) ([]string, error) {
	return h.owners, nil
}

type wideScope struct{}

func (wideScope) For(context.Context, dbstore.Tx, tenant.ID, authority.Chain, authz.Permission) (authz.ReadScope, error) {
	return authz.NewReadScope(nil, nil, nil, nil, "").Granting(searchkey.DirectoryRead, true), nil
}

// The reduction notice, the e-mail switch, the hourly budget, mail not configured and the tenant-wide
// mail (FR-36, FR-39, FR-40, AC-64).
func TestAlertMail(t *testing.T) {
	storetest.EachVersion(t, alertMail)
}

func alertMail(t *testing.T, server *storetest.Server) {
	ctx := context.Background()
	d := server.NewMigratedDatabase(t)
	a := tenanttest.Seed(t, d.ExecOwner, "A")
	db, err := dbstore.Open(ctx, dbstore.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	must := func(f func(context.Context, dbstore.Tx) error) {
		t.Helper()
		if err := db.WithTenant(ctx, a, f); err != nil {
			t.Fatal(err)
		}
	}
	id := func() string { return tenanttest.NewID(t).String() }
	actor, admin, owner := id(), id(), id()
	must(func(ctx context.Context, tx dbstore.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO public.authn_accounts (tenant_id, id, kind, display_name, created_by) VALUES ($1::uuid, $2::uuid, 'local', 'x', 'system')`, a.String(), actor); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO public.workflow_settings (tenant_id, workflow_enabled) VALUES ($1::uuid, true)`, a.String())
		return err
	})
	log, mails := &sink{}, &queued{}
	configured := true
	mail := Mail{Deliveries: mails, Configured: func(context.Context, dbstore.Tx) (bool, error) { return configured, nil }}
	holders := fixedHolders{admins: []string{actor, admin}, owners: []string{actor, owner}}
	notice := Notice{Mail: mail, Holders: holders, AdminPermission: "workflow.admin"}
	raiser := Raiser{Holders: fixedHolders{}, Audit: log, AdminPermission: "workflow.admin", Mail: mail, NewID: id}
	set := func(next Settings) {
		t.Helper()
		must(func(ctx context.Context, tx dbstore.Tx) error {
			return SetSettings(ctx, tx, log, notice, id(), a.String(), actor, next, true)
		})
	}
	// raise ends a new failed Request of actor and returns its id.
	raise := func() string {
		t.Helper()
		request, op := id(), id()
		must(func(ctx context.Context, tx dbstore.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, 'test.action', 1, 'workflow', $3, 'human', 'awaiting_approval')`, a.String(), op, actor); err != nil {
				return err
			}
			if _, _, err := store.Create(ctx, tx, a.String(), store.NewRequest{ID: request, OperationID: op, ActionID: "test.action",
				RequesterID: actor, DefinitionID: "builtin", DefinitionVersion: 1}); err != nil {
				return err
			}
			return raiser.OnClosed(ctx, tx, a, Closed{RequestID: request, Operation: operation.OpFailed, Approved: true,
				Items: Counts{Failed: 2, Total: 2}})
		})
		return request
	}
	reset := func() { mails.got, mails.to, mails.notSent, mails.code = nil, nil, nil, "" }
	others := []string{admin, owner}
	slices.Sort(others)

	// Turning e-mail off tells every other admin and owner, never the actor.
	on := Settings{AlertsEnabled: true, NotifyAdmins: true, EmailEnabled: true}
	noEmail := on
	noEmail.EmailEnabled = false
	set(noEmail)
	if len(mails.got) != 1 || mails.got[0].Purpose != PurposeReduced || !slices.Equal(mails.to, others) {
		t.Fatalf("notice of e-mail off: %+v to %v", mails.got, mails.to)
	}
	// While e-mail is off a failure sends no mail, and a further reduction is still told.
	reset()
	raise()
	if len(mails.got) != 0 || len(mails.notSent) != 0 || log.count(KindRaised) != 1 {
		t.Fatalf("e-mail off: %+v, %v", mails.got, mails.notSent)
	}
	noAdmins := noEmail
	noAdmins.NotifyAdmins = false
	set(noAdmins)
	if len(mails.got) != 1 || mails.got[0].Purpose != PurposeReduced || !slices.Equal(mails.to, others) {
		t.Fatalf("notice with e-mail off: %+v to %v", mails.got, mails.to)
	}

	// Someone who no longer holds a role still gets the notice fixed for them.
	renderer := MailRenderer{Origin: "https://iq.example.test", Holders: fixedHolders{}, AdminPermission: "workflow.admin", Scopes: wideScope{}}
	notified := mails.got[0]
	must(func(ctx context.Context, tx dbstore.Tx) error {
		c, err := renderer.Render(ctx, tx, delivery.Delivery{Purpose: PurposeReduced, Variables: notified.Variables,
			Recipient: delivery.Recipient{Account: admin}})
		if err != nil || c.Subject != subjectReduced {
			t.Errorf("notice after revocation: %+v %v", c, err)
		}
		return nil
	})

	// Mail not configured: recorded as not sent, nothing queued.
	set(on)
	configured = false
	reset()
	raise()
	if len(mails.got) != 0 || !slices.Equal(mails.notSent, []string{actor}) || mails.code != delivery.CodeMailNotConfigured {
		t.Fatalf("not configured: %+v, %v %q", mails.got, mails.notSent, mails.code)
	}

	// The tenant-wide mail carries the counts.
	configured = true
	reset()
	request := raise() // the third alert of this hour
	must(func(ctx context.Context, tx dbstore.Tx) error {
		c, err := renderer.Render(ctx, tx, delivery.Delivery{Purpose: PurposeFailed, Variables: map[string]string{"request": request},
			Recipient: delivery.Recipient{Account: actor}})
		if err != nil || !strings.Contains(c.Text, "Items: 2 failed") {
			t.Errorf("tenant-wide mail: %q %v", c.Text, err)
		}
		return nil
	})

	// Alerts four to ten are mailed one by one; the eleventh goes into the digest.
	for range 7 {
		raise()
	}
	reset()
	raise()
	if len(mails.got) != 1 || mails.got[0].Purpose != PurposeDigest || !slices.Equal(mails.to, []string{actor}) || log.count(KindDigested) != 1 {
		t.Fatalf("eleventh: %+v to %v, %d digested", mails.got, mails.to, log.count(KindDigested))
	}
}
