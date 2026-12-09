package step

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

const (
	conn = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8"
	guid = "11111111-2222-4333-8444-555555555555"
)

func tkey(b byte) []byte { return bytes.Repeat([]byte{b}, MinSubjectKey) }

func TestSubjectRoundTrip(t *testing.T) {
	obj, err := SubjectOfObject(conn, guid)
	if err != nil || obj.String() != "dir:"+conn+":"+guid {
		t.Fatalf("object: %v %q", err, obj)
	}
	req, err := SubjectOfKey(tkey(1), "binding-42")
	if err != nil || !reqSubjectRe.MatchString(req.String()) {
		t.Fatalf("key: %v %q", err, req)
	}
	for _, s := range []Subject{obj, req} {
		b, err := s.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Subject
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Fatalf("round trip %q: %v %q", b, err, back)
		}
	}
	again, _ := SubjectOfKey(tkey(1), "binding-42")
	if again != req {
		t.Fatal("same input must give the same Subject (a re-plan keeps its approvals)")
	}
	if other, _ := SubjectOfKey(tkey(1), "binding-43"); other == req {
		t.Fatal("different inputs gave one Subject")
	}
	if !(Subject{}).IsZero() || req.IsZero() {
		t.Fatal("IsZero")
	}
}

func TestSubjectMalformedRefused(t *testing.T) {
	up := strings.ToUpper(conn)
	for name, in := range map[string]string{
		"empty":         "",
		"acct kind":     "acct:" + guid,
		"dir one part":  "dir:" + guid,
		"dir three":     "dir:" + conn + ":" + guid + ":" + guid,
		"dir upper":     "dir:" + up + ":" + guid,
		"dir not uuid":  "dir:abc:def",
		"dir newline":   "dir:" + conn + ":" + guid + "\n",
		"dir prefix":    " dir:" + conn + ":" + guid,
		"req short":     "req:" + strings.Repeat("a", 63),
		"req long":      "req:" + strings.Repeat("a", 65),
		"req upper":     "req:" + strings.Repeat("A", 64),
		"req non hex":   "req:" + strings.Repeat("g", 64),
		"req trailing":  "req:" + strings.Repeat("a", 64) + "x",
		"other kind":    "usr:" + strings.Repeat("a", 64),
		"req no prefix": strings.Repeat("a", 64),
	} {
		s := Subject{text: "sentinel"}
		if err := s.UnmarshalText([]byte(in)); !errors.Is(err, ErrSubject) || !s.IsZero() {
			t.Errorf("%s: err=%v subject=%q", name, err, s)
		}
	}
	if _, err := SubjectOfObject(conn, "not-a-guid"); !errors.Is(err, ErrSubject) {
		t.Errorf("object bad guid: %v", err)
	}
	if _, err := SubjectOfObject("", guid); !errors.Is(err, ErrSubject) {
		t.Errorf("object empty connection: %v", err)
	}
	if _, err := SubjectOfObject(conn+":x", guid); !errors.Is(err, ErrSubject) {
		t.Errorf("object injected separator: %v", err)
	}
	for name, c := range map[string]struct {
		k []byte
		i string
	}{"short key": {tkey(1)[:31], "x"}, "nil key": {nil, "x"}, "empty input": {tkey(1), ""}, "huge input": {tkey(1), strings.Repeat("a", MaxSubjectInput+1)}} {
		if _, err := SubjectOfKey(c.k, c.i); !errors.Is(err, ErrSubject) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSubjectKeyIsKeyedAndHidesInput(t *testing.T) {
	const input = "hr-source-4711"
	a, _ := SubjectOfKey(tkey(1), input)
	b, _ := SubjectOfKey(tkey(2), input)
	if a == b {
		t.Fatal("two tenant keys gave the same Subject")
	}
	if strings.Contains(a.String(), input) || strings.Contains(a.String(), hex.EncodeToString([]byte(input))) {
		t.Fatal("subject contains its input")
	}
	plain := sha256.Sum256([]byte(input))
	if strings.Contains(a.String(), hex.EncodeToString(plain[:])) {
		t.Fatal("subject is the unkeyed SHA-256 of its input (enumerable)")
	}
	// the length prefix separates inputs that differ only by where they end
	x, _ := SubjectOfKey(tkey(1), "ab")
	y, _ := SubjectOfKey(tkey(1), "a")
	if x == y {
		t.Fatal("length not bound")
	}
	// a refusal never echoes the input
	_, err := SubjectOfKey(tkey(1)[:3], input)
	if err == nil || strings.Contains(err.Error(), input) {
		t.Fatalf("error echoes input: %v", err)
	}
}

func TestSubjectUse(t *testing.T) {
	v, err := UseValue("member")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []SubjectUse{UseTarget(), v} {
		b, _ := u.MarshalText()
		var back SubjectUse
		if err := back.UnmarshalText(b); err != nil || back != u {
			t.Fatalf("round trip %q: %v", b, err)
		}
	}
	if a, ok := v.Attribute(); !ok || a != "member" || v.IsTarget() || !UseTarget().IsTarget() || !(SubjectUse{}).IsZero() {
		t.Fatal("accessors")
	}
	for _, in := range []string{"", "Target", "target ", "value:", "value:a b", "value:1x", "value:a;b", "value:" + strings.Repeat("a", 65), "values:x", "x"} {
		u := UseTarget()
		if err := u.UnmarshalText([]byte(in)); !errors.Is(err, ErrSubject) || !u.IsZero() {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestMintCarriesMemberAndSubjectAndClearanceReplayAcrossSubjectsRefused(t *testing.T) {
	d := Compute("modify", authority.TargetRef{GUID: "g"}, nil)
	sa, _ := SubjectOfObject(conn, guid)
	sb, _ := SubjectOfKey(tkey(1), "other")
	key := Key{Operation: "op1"}
	m := testMinter()
	mk := func(member string, sub Subject) Step {
		s, _, err := m.Mint(Spec{Key: key, Attempt: 1, Actor: chain(), Digest: d, Recheck: ok, Member: member, Subject: sub})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a := mk("x.add", sa)
	if a.Member() != "x.add" || a.Subject() != sa || (Step{}).Subject() != (Subject{}) || (Step{}).Member() != "" {
		t.Fatal("accessors")
	}
	c, err := a.Recheck(context.Background(), authority.Facts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(key, d, a.Binding()); err != nil {
		t.Fatalf("own binding: %v", err)
	}
	if err := c.Check(key, d, mk("x.add", sb).Binding()); !errors.Is(err, ErrNoClearance) {
		t.Fatalf("other Subject = %v", err)
	}
	if err := c.Check(key, d, mk("y.add", sa).Binding()); !errors.Is(err, ErrNoClearance) {
		t.Fatalf("other member = %v", err)
	}
	if err := c.Check(key, d, Binding{}); !errors.Is(err, ErrNoClearance) {
		t.Fatalf("no binding = %v", err)
	}
}
