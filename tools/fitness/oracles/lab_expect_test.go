package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/skenzeriq/activediq/internal/platform/corpus"
)

func ldapErr(code uint16) error { return &ldap.Error{ResultCode: code, Err: ldap.NewError(code, nil)} }

func TestLabVerdictExpectedResult(t *testing.T) {
	expect := map[string]uint16{"LF-51": ldap.LDAPResultInappropriateMatching}
	cases := []struct {
		name string
		id   string
		serr error
		want bool
	}{
		{"expected 18 passes on 18", "LF-51", ldapErr(18), true},
		{"expected 18 fails when the DC accepts the filter", "LF-51", nil, false},
		{"expected 18 fails when the DC says noSuchObject", "LF-51", ldapErr(ldap.LDAPResultNoSuchObject), false},
		{"expected 18 fails on another code", "LF-51", ldapErr(ldap.LDAPResultOperationsError), false},
		{"no expectation: 18 still fails", "LF-52", ldapErr(18), false},
		{"no expectation: success passes", "LF-52", nil, true},
		{"no expectation: noSuchObject passes", "LF-52", ldapErr(ldap.LDAPResultNoSuchObject), true},
		{"no expectation: another code fails", "LF-52", ldapErr(ldap.LDAPResultOperationsError), false},
	}
	for _, c := range cases {
		if ok, why := labVerdict(expect, c.id, c.serr); ok != c.want {
			t.Errorf("%s: got %v (%s), want %v", c.name, ok, why, c.want)
		}
	}
}

func TestLoadLabExpectIsStrict(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "testdata", "safe-primitives")
	_ = os.MkdirAll(dir, 0o755)
	write := func(s string) { _ = os.WriteFile(filepath.Join(dir, "ldapfilter.lab-expect.json"), []byte(s), 0o644) }
	write(`{"samba":{"LF-51":18},"windows":{}}`)
	m, err := loadLabExpect(root, "samba", []Case{{Record: recordID("LF-51")}})
	if err != nil || m["LF-51"] != 18 {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := loadLabExpect(root, "samba", []Case{{Record: recordID("LF-01")}}); err == nil || !strings.Contains(err.Error(), "LF-51") {
		t.Fatalf("an expectation for a record not in the corpus must be refused: %v", err)
	}
	write(`{"samba":{"LF-51":18},"typo":{}}`)
	if _, err := loadLabExpect(root, "samba", []Case{{Record: recordID("LF-51")}}); err == nil {
		t.Fatal("an unknown platform key must be refused")
	}
}

func recordID(id string) corpus.Record { return corpus.Record{ID: id} }

func TestLoadLabExpectAllowsOnlyInappropriateMatching(t *testing.T) {
	for _, code := range []string{"1", "2", "53", "87"} {
		root := t.TempDir()
		dir := filepath.Join(root, "testdata", "safe-primitives")
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "ldapfilter.lab-expect.json"), []byte(`{"samba":{"LF-01":`+code+`}}`), 0o644)
		if _, err := loadLabExpect(root, "samba", []Case{{Record: recordID("LF-01")}}); err == nil || !strings.Contains(err.Error(), "only result 18") {
			t.Errorf("code %s must be refused with a clear error, got %v", code, err)
		}
	}
}

func TestClassifyLabKeepsExpectedRefusalsOutOfVerified(t *testing.T) {
	expect := map[string]uint16{"LF-51": ldap.LDAPResultInappropriateMatching}
	cases := []Case{
		{Record: recordID("LF-01"), Output: "(cn=a)"},
		{Record: recordID("LF-51"), Output: "(cn~=sm)"},
		{Record: recordID("LF-52"), Output: "(cn=b)"},
	}
	passed, expected, failures := classifyLab(expect, cases, func(c Case) error {
		if c.Record.ID == "LF-51" {
			return ldapErr(18)
		}
		return nil
	})
	if len(failures) != 0 || strings.Join(passed, ",") != "LF-01,LF-52" || strings.Join(expected, ",") != "LF-51" {
		t.Fatalf("passed=%v expected=%v failures=%v", passed, expected, failures)
	}
	_, _, failures = classifyLab(expect, cases, func(Case) error { return nil })
	if len(failures) != 1 || strings.Contains(failures[0], "refuses the rendered filter") || !strings.HasPrefix(failures[0], "LF-51: ") {
		t.Fatalf("expected-code mismatch message: %v", failures)
	}
}
