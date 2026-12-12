package connector

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/service"
)

const (
	// unlistedLatchAfter is how many consecutive unlisted KDC failures with one fingerprint latch the
	// Guard: each is a bind that may count towards lockout, and a code outside the table is not known to
	// be harmless.
	unlistedLatchAfter = 3
	// recheckEvery bounds how often a latched Guard re-reads the credential files.
	recheckEvery = time.Second
)

// Guard is the one latch of "the DC refused the credential" for the connector: the Redialer's opens and
// the per-DC reads share it (service.Guard), so one refusal stops every bind and nothing is counted
// twice. It holds the latch, the fingerprint of the credential files taken before the refused open, and
// the count of consecutive unlisted KDC failures. Only the opener records into it.
//
// Clear on change: while latched, Latched re-reads the fingerprint (at most once a second, no timer, no
// goroutine, no bind) and clears the latch only when it differs from the stored one. A fingerprint that
// cannot be read changes nothing: the latch stays, which is the safe side for an account lockout. The
// same holds for a latch recorded with an empty fingerprint (the opener could not read the files before
// the open): that is "unknown", there is nothing to compare against, so it clears only on restart.
//
// Threat note: a KRB-ERROR is unauthenticated, so an attacker who can answer in place of the KDC (on
// path, or a rogue KDC address in a config the attacker already controls) can make us record a refusal
// and latch the connector. That costs availability, never a credential, and it is by design: the latch
// clears when the keytab or config changes, and on restart. Binding on against a KDC that may be
// refusing us would risk the account's lockout, which is the worse failure.
type Guard struct {
	fingerprint func() (string, error)
	now         func() time.Time

	mu          sync.Mutex
	latched     bool
	reason      string
	stored      string // fingerprint taken before the refused open
	checkedAt   time.Time
	unlistedFP  string
	unlistedRun int
}

var _ service.Guard = (*Guard)(nil)

// NewGuard returns a Guard that takes its fingerprint from fingerprint (see FileFingerprint).
func NewGuard(fingerprint func() (string, error)) *Guard {
	return &Guard{fingerprint: fingerprint, now: time.Now}
}

// Fingerprint is the value the opener takes BEFORE an open and passes to Record: the one owner of how
// the credential files are fingerprinted.
func (g *Guard) Fingerprint() (string, error) { return g.fingerprint() }

// FileFingerprint returns a fingerprint func: SHA-256 over the bytes of each file, in order, each framed
// by its length so a byte moved from one file to the next changes the result. An unreadable file is an
// error, never an empty hash.
func FileFingerprint(paths ...string) func() (string, error) {
	return func() (string, error) {
		h := sha256.New()
		for _, p := range paths {
			b, err := readLimited(p, maxKeytabBytes) // runs under the Guard's lock: regular files only
			if err != nil {
				return "", fmt.Errorf("connector: fingerprint: %w", err)
			}
			var n [8]byte
			binary.BigEndian.PutUint64(n[:], uint64(len(b)))
			h.Write(n[:])
			h.Write(b)
			clear(b)
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
}

// Record notes the outcome of one open, made with the files that had the given fingerprint.
func (g *Guard) Record(class service.FailureClass, fingerprint string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch class {
	case service.CredentialRefused:
		g.latch(fingerprint, "credential refused: fix the keytab or account; if only the account was fixed, delete DataDir/refused.mark and restart")
	case service.CredentialUnclassified:
		if g.unlistedFP != fingerprint {
			g.unlistedFP, g.unlistedRun = fingerprint, 0
		}
		g.unlistedRun++
		if g.unlistedRun >= unlistedLatchAfter {
			g.latch(fingerprint, "credential not accepted after repeated unclassified KDC errors: fix the keytab or config")
		}
	default: // service.OpenOK
		g.unlistedFP, g.unlistedRun = "", 0
	}
}

// latch is called with g.mu held.
func (g *Guard) latch(fingerprint, reason string) {
	g.latched, g.reason, g.stored = true, reason, fingerprint
	g.checkedAt = g.now()
}

// Latched reports whether binds are held off, and why.
func (g *Guard) Latched() (bool, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.latched {
		return false, ""
	}
	if g.stored == "" {
		return true, g.reason
	}
	if now := g.now(); now.Sub(g.checkedAt) >= recheckEvery {
		g.checkedAt = now
		if fp, err := g.fingerprint(); err == nil && fp != g.stored {
			g.latched, g.reason, g.stored = false, "", ""
			g.unlistedFP, g.unlistedRun = "", 0
			return false, ""
		}
	}
	return true, g.reason
}
