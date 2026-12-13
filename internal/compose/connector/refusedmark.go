package connector

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"

	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/platform/ownerfile"
)

// refusedMarkFile is the mark a refused first open leaves in DataDir (M2a-F1 decision 4). It holds the
// fingerprint of the credential files the refused open was made with, and nothing else: no key bytes,
// no password, no principal.
const refusedMarkFile = "refused.mark"

const refusedMarkPrefix = "refused-v1 "

// Errors a supervisor can tell apart from a crash (cmd/connector exits 78 for both).
var (
	// ErrCredentialRefused: the DC refused the connector's credential at start, or an earlier start did
	// and neither the keytab nor the configuration has changed since. Nothing was bound on the second
	// case. Fix the keytab or account; if only the account was fixed, delete DataDir/refused.mark.
	ErrCredentialRefused = service.ErrCredentialRefused
	// ErrRefusedMarkUnsafe: DataDir/refused.mark exists but is not a mark this process can trust (wrong
	// owner or permissions, a link, or content it did not write). The start is refused, never guessed.
	ErrRefusedMarkUnsafe = errors.New("connector: refused.mark in the state directory is not trustworthy; remove it and restart")
)

// markState is what the mark says about the current credential files.
type markState int

const (
	markNone  markState = iota // no mark, or an emptied one
	markStale                  // a mark for other credential files
	markHolds                  // a mark for exactly these credential files
)

// checkRefusedMark reads the mark through ownerfile (parent, owner and mode checked) and compares it
// with fp. Every failure but "no such file" refuses the start: a mark that cannot be verified is not
// trusted, and not ignored either, because ignoring it could resume a bind loop.
func checkRefusedMark(dataDir, fp string) (markState, error) {
	d, err := ownerfile.OpenDir(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return markNone, nil // a first start: the directory is created (and verified) later, and holds no mark yet
	}
	if err != nil {
		return markNone, fmt.Errorf("%w: %q: %w; refusing to start", ErrStateDirUnsafe, dataDir, err)
	}
	defer d.Close()
	b, err := d.ReadFile(refusedMarkFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return markNone, nil
	case err != nil:
		return markNone, fmt.Errorf("%w: %w", ErrRefusedMarkUnsafe, err)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return markNone, nil
	}
	got, ok := bytes.CutPrefix(b, []byte(refusedMarkPrefix))
	if !ok || len(got) != len(fp) {
		return markNone, fmt.Errorf("%w: unexpected content", ErrRefusedMarkUnsafe)
	}
	if string(got) == fp {
		return markHolds, nil
	}
	return markStale, nil
}

// writeRefusedMark records the refused fingerprint durably, owner-only, replacing any older mark.
func writeRefusedMark(dataDir, fp string) error {
	return replaceMark(dataDir, []byte(refusedMarkPrefix+fp+"\n"))
}

// clearRefusedMark empties a stale mark (ownerfile has no delete): an empty mark is no mark.
func clearRefusedMark(dataDir string) error { return replaceMark(dataDir, nil) }

func replaceMark(dataDir string, content []byte) error {
	d, err := ownerfile.OpenDir(dataDir)
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrStateDirUnsafe, dataDir, err)
	}
	defer d.Close()
	return d.WriteFile(refusedMarkFile, content)
}

// Refusal reports the fingerprint the Guard latched with, when it is latched with one.
func (g *Guard) Refusal() (fingerprint string, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stored, g.latched && g.stored != ""
}
