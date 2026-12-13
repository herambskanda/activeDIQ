package directory

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
)

// ErrExplorerCursorInvalid: the cursor is malformed, forged, or was made for another tenant, principal,
// node, connection, view or scope. It carries nothing of the cursor.
var ErrExplorerCursorInvalid = errors.New("directory: explorer cursor invalid")

// The Explorer cursor is encrypted, not only signed: a page that stopped at the examination ceiling resumes
// from a row the scope may hide, whose name and GUID the client must not read. The plaintext has one fixed
// size, so the cursor's length says nothing about that name either. The key is derived from the tenant's
// cursor key (the key custody search and history use) under its own label.
const (
	explorerCursorPurpose = "activediq/directory.explorer-children/v1\x00"
	// explorerCursorNameMax is the longest sort name a cursor carries; a longer one is read again from
	// its row. Any 64-character CN or OU fits.
	explorerCursorNameMax = 300
	// version, flags, object GUID, name length, padded name.
	explorerCursorBodyLen = 1 + 1 + 16 + 2 + explorerCursorNameMax
	// maxExplorerCursorLen is the contract's bound on the cursor query parameter.
	maxExplorerCursorLen = 512

	explorerCursorLeaf     = 1
	explorerCursorNameLeft = 2
)

// ExplorerBinding is what a cursor is valid for: the caller's tenant and principal, the node and connection
// as asked, the view and the fingerprint of the caller's read scope.
type ExplorerBinding struct {
	Tenant, Principal, Object, Connection string
	ContainersOnly                        bool
	Scope                                 [32]byte
}

func (b ExplorerBinding) aad() []byte {
	out := []byte(explorerCursorPurpose)
	for _, s := range []string{b.Tenant, b.Principal, b.Object, b.Connection} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(s)))
		out = append(out, s...)
	}
	view := byte(0)
	if b.ContainersOnly {
		view = 1
	}
	return append(append(out, view), b.Scope[:]...)
}

// ExplorerCursors seals and opens children cursors (AES-256-GCM).
type ExplorerCursors struct{ aead cipher.AEAD }

// NewExplorerCursors derives the sealing key from key, which must be at least 32 bytes.
func NewExplorerCursors(key []byte) (ExplorerCursors, error) {
	if len(key) < 32 {
		return ExplorerCursors{}, errors.New("directory: cursor key is shorter than 32 bytes")
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte(explorerCursorPurpose))
	block, err := aes.NewCipher(h.Sum(nil))
	if err != nil {
		return ExplorerCursors{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ExplorerCursors{}, err
	}
	return ExplorerCursors{aead: aead}, nil
}

// Seal returns the opaque cursor for a position.
func (c ExplorerCursors) Seal(p inventory.ExplorerPosition, b ExplorerBinding) (string, error) {
	oid, err := authz.ParseObjectID(p.Object)
	if err != nil {
		return "", errors.New("directory: explorer position is not a GUID")
	}
	body := make([]byte, explorerCursorBodyLen)
	body[0] = 1
	if p.Leaf {
		body[1] |= explorerCursorLeaf
	}
	copy(body[2:18], oid[:])
	if len(p.SortName) > explorerCursorNameMax {
		body[1] |= explorerCursorNameLeft
	} else {
		binary.BigEndian.PutUint16(body[18:20], uint16(len(p.SortName)))
		copy(body[20:], p.SortName)
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(c.aead.Seal(nonce, nonce, body, b.aad()))
	if len(s) > maxExplorerCursorLen {
		return "", errors.New("directory: explorer cursor too long")
	}
	return s, nil
}

// Open authenticates cursor for b and returns the position. nameLeftOut says the sort name did not fit and
// must be read from the row.
func (c ExplorerCursors) Open(cursor string, b ExplorerBinding) (p inventory.ExplorerPosition, nameLeftOut bool, err error) {
	bad := func() (inventory.ExplorerPosition, bool, error) {
		return inventory.ExplorerPosition{}, false, ErrExplorerCursorInvalid
	}
	if len(cursor) > maxExplorerCursorLen {
		return bad()
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || len(raw) != c.aead.NonceSize()+explorerCursorBodyLen+c.aead.Overhead() {
		return bad()
	}
	body, err := c.aead.Open(nil, raw[:c.aead.NonceSize()], raw[c.aead.NonceSize():], b.aad())
	if err != nil || body[0] != 1 {
		return bad()
	}
	n := int(binary.BigEndian.Uint16(body[18:20]))
	if n > explorerCursorNameMax {
		return bad()
	}
	var oid authz.ObjectID
	copy(oid[:], body[2:18])
	return inventory.ExplorerPosition{Leaf: body[1]&explorerCursorLeaf != 0, SortName: string(body[20 : 20+n]), Object: report.GUIDString(oid)},
		body[1]&explorerCursorNameLeft != 0, nil
}
