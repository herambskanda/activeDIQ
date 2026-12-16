package workflow

import (
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"strings"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
)

// Cursors are opaque positions only: they name no tenant and grant nothing, because every page is read
// again under the caller's party predicate.
type listCursor struct {
	Field  requests.SortField `json:"f"`
	Desc   bool               `json:"d"`
	Key    string             `json:"k"`
	Number int64              `json:"n"`
}

type itemCursor struct {
	After *int `json:"a"`
}

var errCursor = errors.New("workflow: not a cursor of this list")

func encodeCursor(v any) (string, error) {
	raw, err := jsonv2.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodeCursor(s string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errCursor
	}
	if err := jsonv2.Unmarshal(raw, v, jsonv2.RejectUnknownMembers(true)); err != nil {
		return errCursor
	}
	return nil
}

func decodeListCursor(s string) (*store.Cursor, error) {
	var c listCursor
	if err := decodeCursor(s, &c); err != nil {
		return nil, err
	}
	// PostgreSQL text holds no NUL: the query would fail, so the cursor is refused here.
	if strings.ContainsRune(c.Key, 0) {
		return nil, errCursor
	}
	return &store.Cursor{Sort: requests.Sort{Field: c.Field, Desc: c.Desc}, Key: c.Key, Number: c.Number}, nil
}

func decodeItemCursor(s string) (int, error) {
	var c itemCursor
	if err := decodeCursor(s, &c); err != nil || c.After == nil || *c.After < 0 || *c.After > math.MaxInt32 { // item_no is int4
		return 0, errCursor
	}
	return *c.After, nil
}
