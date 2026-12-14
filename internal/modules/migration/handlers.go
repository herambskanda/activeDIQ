package migration

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
	"github.com/skenzeriq/activediq/internal/modules/migration/api"
	"github.com/skenzeriq/activediq/internal/modules/migration/parserhost"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// handlers implements api.Handlers. The permission migration.import is the route's; the Service asks it
// again.
type handlers struct{ svc *Service }

const defaultFidelityPage = 200

// maxUploadBytes is the contract's maxBodyBytes of createMigrationImport; apihost enforces it.
const maxUploadBytes = 10 << 20

// uploadBody remembers whether reading the request body failed, and how far it got.
type uploadBody struct {
	r      io.Reader
	n      int64
	failed bool
}

func (b *uploadBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		b.failed = true
	}
	return n, err
}

// caller derives the tenant and actor from the session principal, never from the request. Tokens are
// refused: the contract offers the session only.
func (h *handlers) caller(ctx context.Context) (tenant.ID, authority.Chain, error) {
	var none tenant.ID
	if h.svc == nil {
		return none, authority.Chain{}, problem(ctx, ErrImporterDisabled)
	}
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" || p.Kind == apihost.KindToken {
		return none, authority.Chain{}, apitypes.Forbidden("")
	}
	t, err := tenantref.TenantFromText(p.Tenant)
	if err != nil {
		return none, authority.Chain{}, apitypes.Forbidden("")
	}
	c := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(p.ID), Kind: authority.Human}}
	if err := c.Validate(); err != nil {
		return none, authority.Chain{}, apitypes.Forbidden("")
	}
	return t, c, nil
}

// CreateMigrationImport implements api.Handlers.
func (h *handlers) CreateMigrationImport(ctx context.Context, in api.CreateMigrationImportInput) (api.CreateMigrationImportOutput, error) {
	t, actor, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	body := &uploadBody{r: in.Upload}
	res, err := h.svc.ImportCSV(ctx, t, actor, body)
	switch {
	case err != nil && body.failed && body.n >= maxUploadBytes:
		return nil, apitypes.PayloadTooLarge("")
	case err != nil && body.failed:
		return nil, apitypes.MalformedRequest("the request body could not be read")
	case err != nil:
		return nil, problem(ctx, err)
	}
	id, err := apitypes.ParseUUID(res.JobID)
	if err != nil {
		return nil, problem(ctx, err)
	}
	return api.CreateMigrationImport201{Body: api.MigrationImport{
		JobID: id, Columns: int64(res.Outcome.Items), Counts: classCounts(res.Outcome.ByClass),
	}}, nil
}

// ListMigrationFidelity implements api.Handlers.
func (h *handlers) ListMigrationFidelity(ctx context.Context, in api.ListMigrationFidelityInput) (api.ListMigrationFidelityOutput, error) {
	t, actor, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	after, limit := -1, defaultFidelityPage
	if in.Limit != nil {
		limit = int(*in.Limit)
	}
	if in.Cursor != nil {
		if after, err = decodeFidelityCursor(string(*in.Cursor)); err != nil {
			return nil, coded(apitypes.Validation("the cursor is not one this list returned"), apitypes.InQuery, "cursor", "bad_cursor")
		}
	}
	p, err := h.svc.ListFidelity(ctx, t, actor, in.JobID.String(), after, limit)
	if err != nil {
		return nil, problem(ctx, err)
	}
	out := api.MigrationFidelityList{Items: make([]api.MigrationFidelityItem, 0, len(p.Rows)), Counts: classCounts(p.ByClass)}
	for _, r := range p.Rows {
		reason := r.Reason
		if Class(r.Class) == ClassChanged && len(r.Diff) > 0 && r.Kind == wire.KindColumn {
			reason = r.Diff[0].Ours
		}
		out.Items = append(out.Items, api.MigrationFidelityItem{Kind: r.Kind, Name: r.Name, Class: api.MigrationClass(r.Class), Reason: reason})
	}
	if p.More {
		c := encodeFidelityCursor(p.Rows[len(p.Rows)-1].Seq)
		out.Page.NextCursor = &c
	}
	return api.ListMigrationFidelity200{Body: out}, nil
}

func classCounts(by map[string]int) api.MigrationClassCounts {
	return api.MigrationClassCounts{
		Exact: int64(by[string(ClassExact)]), Changed: int64(by[string(ClassChanged)]),
		Manual: int64(by[string(ClassManual)]), NotSupported: int64(by[string(ClassNotSupported)]),
	}
}

const fidelityCursorPrefix = "mig1:"

func encodeFidelityCursor(seq int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fidelityCursorPrefix + strconv.Itoa(seq)))
}

func decodeFidelityCursor(c string) (int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, ErrInvalid
	}
	s, ok := strings.CutPrefix(string(raw), fidelityCursorPrefix)
	n, err := strconv.Atoi(s)
	if !ok || err != nil || n < 0 {
		return 0, ErrInvalid
	}
	return n, nil
}

func coded(p *apitypes.Problem, in, pointer, code string) *apitypes.Problem {
	var e apitypes.Errors
	e.Add(in, jsontext.Pointer(pointer), code, "")
	return p.WithErrors(&e)
}

// problem maps a service error to its Problem. No message carries file content.
func problem(ctx context.Context, err error) error {
	var secret *SecretColumnError
	var breach *parserhost.Breach
	switch {
	case errors.As(err, &secret):
		return coded(apitypes.Validation("the file has a password or other secret column: remove it and upload again"), apitypes.InBody, "", "secret_column")
	case errors.Is(err, ErrNotUserCSV):
		return coded(apitypes.Validation("the header row is not a recognised ADManager Plus CSV header"), apitypes.InBody, "", "unrecognised_header")
	case errors.As(err, &breach):
		return coded(apitypes.Validation("the file could not be read as CSV"), apitypes.InBody, "", "unreadable_file")
	case errors.Is(err, ErrSizeLimit):
		return coded(apitypes.Validation("the file is over the size limit"), apitypes.InBody, "", "size_limit")
	case errors.Is(err, ErrInvalid):
		return coded(apitypes.Validation("the file could not be read as CSV"), apitypes.InBody, "", "unreadable_file")
	case errors.Is(err, ErrImporterDisabled):
		return apitypes.Conflict("the importer is not enabled for this tenant")
	case errors.Is(err, ErrQuotaUser), errors.Is(err, ErrQuotaTenant), errors.Is(err, ErrRejectedBudget):
		return apitypes.Conflict("too many imports are active or were refused recently: try again later")
	case errors.Is(err, ErrNoSuchJob):
		return apitypes.NotFound("no such import")
	case errors.Is(err, ErrJobNotActive):
		return apitypes.Conflict("the import ended before its report was saved")
	case errors.Is(err, operation.ErrDenied):
		return apitypes.Forbidden("")
	}
	slog.ErrorContext(ctx, "migration: request failed", "error", err)
	return apitypes.Internal("")
}
