package directory_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory"
)

// M2a-F4 S3, decision 6 and acceptance 7 and 24: the history cursor is signed, and bound to the tenant, the
// object, the connection, the filters and the caller's scope, under a purpose of its own.

var cursorKey = []byte("0123456789abcdef0123456789abcdef")

func histBinding() directory.HistoryBinding {
	return directory.HistoryBinding{Tenant: "t1", Kind: "users", Object: objGUID, Connection: objConn, ChangeKinds: []string{"edited", "moved"}, Text: "title", Scope: [32]byte{1, 2, 3}}
}

func TestHistoryCursor_RoundTrip(t *testing.T) {
	c, err := directory.NewHistoryCursors(cursorKey)
	if err != nil {
		t.Fatal(err)
	}
	after := inventory.ObjectChangesAfter{ObservedAt: time.Date(2026, 12, 1, 10, 0, 0, 123456000, time.UTC), Change: "cccccccc-0000-4000-8000-000000000001"}
	s, err := c.Sign(after, histBinding())
	if err != nil {
		t.Fatal(err)
	}
	if len(s) > 512 {
		t.Errorf("cursor of %d bytes exceeds the contract's 512", len(s))
	}
	got, err := c.Verify(s, histBinding())
	if err != nil || !got.ObservedAt.Equal(after.ObservedAt) || got.Change != after.Change {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	// The filter lists compare as sets in a fixed order: the request order does not matter.
	b := histBinding()
	b.ChangeKinds = []string{"moved", "edited"}
	if _, err := c.Verify(s, b); err != nil {
		t.Errorf("reordered kinds: %v", err)
	}
}

func TestHistoryCursor_BoundToEverything(t *testing.T) {
	c, _ := directory.NewHistoryCursors(cursorKey)
	after := inventory.ObjectChangesAfter{ObservedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Change: "cccccccc-0000-4000-8000-000000000001"}
	s, _ := c.Sign(after, histBinding())
	for name, mod := range map[string]func(*directory.HistoryBinding){
		"tenant":      func(b *directory.HistoryBinding) { b.Tenant = "t2" },
		"kind":        func(b *directory.HistoryBinding) { b.Kind = "groups" },
		"object":      func(b *directory.HistoryBinding) { b.Object = "00000000-0000-4000-8000-000000000099" },
		"connection":  func(b *directory.HistoryBinding) { b.Connection = "" },
		"change kind": func(b *directory.HistoryBinding) { b.ChangeKinds = []string{"edited"} },
		"text":        func(b *directory.HistoryBinding) { b.Text = "mail" },
		"scope":       func(b *directory.HistoryBinding) { b.Scope = [32]byte{9} },
	} {
		b := histBinding()
		mod(&b)
		if _, err := c.Verify(s, b); !errors.Is(err, directory.ErrHistoryCursorInvalid) {
			t.Errorf("%s: err = %v, want ErrHistoryCursorInvalid", name, err)
		}
	}
	// Another key, and a tampered body, never verify.
	other, _ := directory.NewHistoryCursors([]byte("ffffffffffffffffffffffffffffffff"))
	if _, err := other.Verify(s, histBinding()); !errors.Is(err, directory.ErrHistoryCursorInvalid) {
		t.Errorf("other key: %v", err)
	}
	body, mac, _ := strings.Cut(s, ".")
	for _, bad := range []string{"", ".", "x", body, body + ".", "." + mac, "A" + body + "." + mac, body + "." + mac + "A", strings.Repeat("a", 600)} {
		if _, err := c.Verify(bad, histBinding()); !errors.Is(err, directory.ErrHistoryCursorInvalid) {
			t.Errorf("%.20q: %v", bad, err)
		}
	}
}

// Acceptance 24: a cursor made for universal search (same key, the search purpose) is not a history cursor.
func TestHistoryCursor_SearchCursorIsRefused(t *testing.T) {
	c, _ := directory.NewHistoryCursors(cursorKey)
	body := `{"v":1,"t":1764583200000000,"c":"cccccccc-0000-4000-8000-000000000001"}`
	h := hmac.New(sha256.New, cursorKey)
	h.Write([]byte("activediq/search-cursor/v1\x00"))
	h.Write([]byte(body))
	forged := base64.RawURLEncoding.EncodeToString([]byte(body)) + "." + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	if _, err := c.Verify(forged, histBinding()); !errors.Is(err, directory.ErrHistoryCursorInvalid) {
		t.Errorf("a cursor under the search purpose verified: %v", err)
	}
	if _, err := directory.NewHistoryCursors([]byte("short")); err == nil {
		t.Error("a short key must be refused")
	}
}
