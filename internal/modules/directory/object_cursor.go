package directory

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
)

// ErrHistoryCursorInvalid: the cursor is malformed, has a bad MAC, or was made for another tenant, object,
// connection, filter, kind or scope. It carries nothing of the cursor.
var ErrHistoryCursorInvalid = errors.New("directory: history cursor invalid")

// historyCursorPurpose is the purpose label under which the history cursor is signed. It is distinct from the
// search cursor's, so one never verifies as the other (M2a-F4 decision 6).
const historyCursorPurpose = "activediq/directory.object-history/v1\x00"

// maxHistoryCursorLen is the contract's bound on the cursor query parameter.
const maxHistoryCursorLen = 512

// HistoryBinding is everything a history cursor's MAC covers besides its position: the caller's tenant, the
// request's kind, object and connection as asked, the type facet and the filter text, and the fingerprint of the
// caller's read scope.
type HistoryBinding struct {
	Tenant, Kind, Object, Connection string
	ChangeKinds                      []string
	Text                             string
	Scope                            [32]byte
}

type historyCursorBody struct {
	V      int    `json:"v"`
	Micros int64  `json:"t"`
	Change string `json:"c"`
}

// HistoryCursors signs and verifies history cursors with a server key (HMAC-SHA256).
type HistoryCursors struct{ key []byte }

// NewHistoryCursors uses key, which must be at least 32 bytes.
func NewHistoryCursors(key []byte) (HistoryCursors, error) {
	if len(key) < 32 {
		return HistoryCursors{}, errors.New("directory: cursor key is shorter than 32 bytes")
	}
	return HistoryCursors{key: append([]byte(nil), key...)}, nil
}

func (c HistoryCursors) mac(body []byte, b HistoryBinding) []byte {
	h := hmac.New(sha256.New, c.key)
	h.Write([]byte(historyCursorPurpose))
	put := func(s string) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	put(string(body))
	put(b.Tenant)
	put(b.Kind)
	put(b.Object)
	put(b.Connection)
	kinds := slices.Sorted(slices.Values(b.ChangeKinds))
	put(strings.Join(kinds, ","))
	put(b.Text)
	h.Write(b.Scope[:])
	return h.Sum(nil)
}

// Sign returns the opaque cursor for the position after the last row of a page.
func (c HistoryCursors) Sign(after inventory.ObjectChangesAfter, b HistoryBinding) (string, error) {
	body, err := jsonv2.Marshal(historyCursorBody{V: 1, Micros: after.ObservedAt.UTC().UnixMicro(), Change: after.Change})
	if err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(c.mac(body, b))
	if len(s) > maxHistoryCursorLen {
		return "", errors.New("directory: history cursor too long")
	}
	return s, nil
}

// Verify checks the MAC before it decodes anything and returns the position.
func (c HistoryCursors) Verify(cursor string, b HistoryBinding) (inventory.ObjectChangesAfter, error) {
	bad := inventory.ObjectChangesAfter{}
	if len(cursor) == 0 || len(cursor) > maxHistoryCursorLen {
		return bad, ErrHistoryCursorInvalid
	}
	bs, ms, ok := strings.Cut(cursor, ".")
	if !ok {
		return bad, ErrHistoryCursorInvalid
	}
	body, err1 := base64.RawURLEncoding.DecodeString(bs)
	got, err2 := base64.RawURLEncoding.DecodeString(ms)
	if err1 != nil || err2 != nil || !hmac.Equal(got, c.mac(body, b)) {
		return bad, ErrHistoryCursorInvalid
	}
	var cb historyCursorBody
	if err := jsonv2.Unmarshal(body, &cb); err != nil || cb.V != 1 || len(cb.Change) != 36 {
		return bad, ErrHistoryCursorInvalid
	}
	return inventory.ObjectChangesAfter{ObservedAt: time.UnixMicro(cb.Micros).UTC(), Change: cb.Change}, nil
}
