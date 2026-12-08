package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/go-ldap/ldap/v3"
	"github.com/skenzeriq/activediq/internal/platform/corpus"
)

// labExpectFile sits beside the ldapfilter corpus. It records, per platform and per record id, the exact
// LDAP result code a DC of that platform must return for the rendered filter when that code is not
// success/noSuchObject. Shape: {"samba": {"LF-51": 18}, "windows": {}}. An entry is exact: the check
// fails if the DC returns anything else, including success. A record without an entry keeps the default
// (success or noSuchObject only).
const labExpectFile = "ldapfilter.lab-expect.json"

// loadLabExpect reads the expectations of one platform. Unknown platform keys, unknown fields and an id
// that is not a record of the checked cases are errors, so a stale or mistyped entry cannot linger.
func loadLabExpect(root, platform string, cases []Case) (map[string]uint16, error) {
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(corpus.Dir), labExpectFile))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]uint16{}, nil
	}
	if err != nil {
		return nil, err
	}
	var all struct {
		Samba   map[string]uint16 `json:"samba"`
		Windows map[string]uint16 `json:"windows"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&all); err != nil {
		return nil, fmt.Errorf("%s: %w", labExpectFile, err)
	}
	var m map[string]uint16
	switch platform {
	case "samba":
		m = all.Samba
	case "windows":
		m = all.Windows
	default:
		return nil, fmt.Errorf("%s: unknown platform %q", labExpectFile, platform)
	}
	known := map[string]bool{}
	for _, c := range cases {
		known[c.Record.ID] = true
	}
	for id, code := range m {
		if !known[id] {
			return nil, fmt.Errorf("%s: %s is not an ldapfilter record with a rendered output", labExpectFile, id)
		}
		if code == ldap.LDAPResultSuccess {
			return nil, fmt.Errorf("%s: %s expects success; omit the entry instead", labExpectFile, id)
		}
		if code != ldap.LDAPResultInappropriateMatching {
			return nil, fmt.Errorf("%s: %s expects result %d; only result 18 (inappropriateMatching) may be an expected code", labExpectFile, id, code)
		}
	}
	if m == nil {
		m = map[string]uint16{}
	}
	return m, nil
}

// labVerdict judges the DC's answer for one record. With an expectation the answer must be exactly that
// result code; without one it must be success or noSuchObject.
func labVerdict(expect map[string]uint16, id string, serr error) (bool, string) {
	var le *ldap.Error
	code := uint16(ldap.LDAPResultSuccess)
	if serr != nil {
		if !errors.As(serr, &le) {
			return false, fmt.Sprintf("not an LDAP result: %v", serr)
		}
		code = le.ResultCode
	}
	if want, ok := expect[id]; ok {
		if code == want {
			return true, ""
		}
		return false, fmt.Sprintf("expected result %d from this platform, got %d (%v)", want, code, serr)
	}
	if code == ldap.LDAPResultSuccess || code == ldap.LDAPResultNoSuchObject {
		return true, ""
	}
	return false, fmt.Sprintf("%v", serr)
}
