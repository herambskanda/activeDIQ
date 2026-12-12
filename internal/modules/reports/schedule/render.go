package schedule

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/modules/reports/export"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/blob"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// Renderer renders the two purposes a schedule makes: the delivery of a fire and the notice that a schedule
// was paused. A Delivery row holds ids only; the file is read here, at send time, so a retry renders anew
// and the row never carries data (DM-84).
type Renderer struct {
	// Blob is the store the exports were written to. Nil while no blob directory is configured: the paused
	// notice and link mode still render; an attachment fails (exports are off, so there is none to attach).
	Blob blob.Store
	// Origin is the canonical https origin the links are built on (no trailing slash).
	Origin string
	// Env re-checks at every attempt that the message may still be sent. Required: nil renders nothing.
	Env *Env
}

// Renderers is the map a delivery.Dispatcher takes.
func (r Renderer) Renderers() map[string]delivery.Renderer {
	return map[string]delivery.Renderer{PurposeDelivery: r, PurposePaused: r}
}

var errRender = errors.New("schedule: cannot render the delivery")

func (r Renderer) Render(ctx context.Context, tx store.Tx, d delivery.Delivery) (delivery.Content, error) {
	if r.Env == nil || (d.Purpose != PurposeDelivery && d.Purpose != PurposePaused) {
		return delivery.Content{}, errRender
	}
	// The tenant is the transaction's, never the Delivery's: its variables are not trusted to name one.
	var raw string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(current_setting('app.tenant_id', true), '')`).Scan(&raw); err != nil {
		return delivery.Content{}, err
	}
	tid, err := tenantref.TenantFromText(raw)
	if err != nil {
		return delivery.Content{}, errRender
	}
	s, err := r.Env.Store.Get(ctx, tx, d.Variables["schedule"], false)
	if errors.Is(err, ErrNotFound) {
		return delivery.Content{}, giveUp(CodeScheduleGone)
	}
	if err != nil {
		return delivery.Content{}, err
	}
	if d.Purpose == PurposePaused {
		if err := checkNotice(ctx, tx, tid, s, d); err != nil {
			return delivery.Content{}, err
		}
		return delivery.Content{Subject: "activeDIQ: report schedule paused",
			Text: fmt.Sprintf("The report schedule %q was paused by the system (reason: %s). Nothing was sent. Resume it after the cause is fixed.\n", s.Name, d.Variables["reason"])}, nil
	}
	rcpt, err := r.Env.checkDelivery(ctx, tx, tid, s, d)
	if err != nil {
		return delivery.Content{}, err
	}
	c := delivery.Content{Subject: subject("activeDIQ report: " + s.Name)}
	var text strings.Builder
	fmt.Fprintf(&text, "Scheduled report %q.\n", s.Name)
	for _, id := range strings.Split(d.Variables["exports"], ",") {
		eid, err := export.ParseID(id)
		if err != nil {
			return delivery.Content{}, errRender
		}
		e, err := export.Peek(ctx, tx, eid)
		if err != nil || e.State != export.StateSucceeded {
			return delivery.Content{}, fmt.Errorf("%w: export", errRender)
		}
		if !slices.Contains(rcpt.Formats, string(e.Format)) {
			return delivery.Content{}, giveUp(ReasonFormatUnavailable)
		}
		if d.Variables["mode"] == "link" {
			fmt.Fprintf(&text, "Open (sign in required): %s/api/v1/reports/exports/%s/file\n", r.Origin, id)
			continue
		}
		if r.Blob == nil {
			return delivery.Content{}, fmt.Errorf("%w: no blob store", errRender)
		}
		rc, _, err := r.Blob.Get(ctx, tid, e.BlobKey)
		if err != nil {
			return delivery.Content{}, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, MaxAttachmentBytes+1))
		_ = rc.Close()
		if err != nil {
			return delivery.Content{}, err
		}
		if len(data) > MaxAttachmentBytes {
			return delivery.Content{}, fmt.Errorf("%w: attachment too large", errRender)
		}
		name := "report"
		if e.FileName != nil {
			name = strings.TrimSuffix(*e.FileName, "."+e.Format.Ext())
		}
		c.Attachments = append(c.Attachments, mail.Attachment{Filename: name, Format: e.Format.HTTPX(), Data: data})
		fmt.Fprintf(&text, "Attached: %s (%s).\n", name, strings.ToUpper(e.Format.Ext()))
	}
	c.Text = text.String()
	return c, nil
}

// subject makes one line the mail sender accepts. A schedule name may be longer in bytes than a subject
// may be (the sender refuses it, and the mail would never leave), so it is cut at a rune boundary; control
// characters, which the sender refuses too, become spaces.
func subject(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) <= mail.MaxSubject {
		return s
	}
	cut := mail.MaxSubject - len("...")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
