package connections

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/modules/connections/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

const (
	defaultConnectionPage = 100
	connectionCursor      = "conns1:"
)

// ListConnections implements api.Handlers: the tenant's connections in every state but discarded, drafts
// included (listConnectionHealth covers only those in service). The route's x-permission is
// connections.read; the tenant is the authenticated principal's, never a request value.
func (h *AttestHandlers) ListConnections(ctx context.Context, in api.ListConnectionsInput) (api.ListConnectionsOutput, error) {
	tid, _, _, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	if h.Registry == nil {
		return nil, h.fail("list", errors.New("no registry wired"))
	}
	var after connection.Connection // the zero value sorts before every row
	if in.Cursor != nil {
		if after, err = decodeConnectionCursor(string(*in.Cursor)); err != nil {
			return nil, apitypes.Validation("the cursor is not valid")
		}
	}
	limit := defaultConnectionPage
	if in.Limit != nil {
		limit = int(*in.Limit)
	}
	cs, err := h.Registry.List(ctx, tid, false) // ordered by created_at, id
	if err != nil {
		return nil, h.fail("list", err)
	}
	// A keyset, not an offset: both parts never change, so a row added or discarded between two pages
	// repeats and skips nothing.
	cs = slices.DeleteFunc(cs, func(c connection.Connection) bool {
		if n := c.CreatedAt.Compare(after.CreatedAt); n != 0 {
			return n < 0
		}
		return c.ID <= after.ID
	})
	out := api.ConnectionList{Items: []api.ConnectionListItem{}}
	if len(cs) > limit {
		cs = cs[:limit]
		next := encodeConnectionCursor(cs[limit-1])
		out.Page.NextCursor = &next
	}
	for _, c := range cs {
		id, err := apitypes.ParseUUID(string(c.ID))
		if err != nil {
			return nil, h.fail("list", err)
		}
		out.Items = append(out.Items, api.ConnectionListItem{ID: id, Kind: api.ConnectionKind(c.Kind), DisplayName: c.DisplayName,
			State: api.ConnectionLifecycleState(c.State), CreatedAt: apitypes.NewTimestamp(c.CreatedAt)})
	}
	return api.ListConnections200{Body: out}, nil
}

func encodeConnectionCursor(c connection.Connection) string {
	return base64.RawURLEncoding.EncodeToString([]byte(connectionCursor + strconv.FormatInt(c.CreatedAt.UnixMicro(), 10) + ":" + string(c.ID)))
}

// decodeConnectionCursor reads the position only: the cursor names no tenant and grants nothing.
func decodeConnectionCursor(s string) (connection.Connection, error) {
	var c connection.Connection
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return c, err
	}
	rest, ok := strings.CutPrefix(string(raw), connectionCursor)
	at, id, ok2 := strings.Cut(rest, ":")
	if !ok || !ok2 {
		return c, errors.New("not a connection cursor")
	}
	micros, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return c, err
	}
	c.CreatedAt = time.UnixMicro(micros)
	c.ID, err = connection.ParseID(id)
	return c, err
}
