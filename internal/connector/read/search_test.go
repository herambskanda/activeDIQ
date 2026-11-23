package read_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/read"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// ssrc adds the search half to the Read fake.
type ssrc struct {
	*src
	entries []*ad.Entry
	err     error
	got     ad.ScopedRequest
	filtErr error
	// parentless names the DNs reported as naming-context heads.
	parentless map[string]bool
	unreadable int // reported in ScopedResult.Unreadable
}

func (s *ssrc) ParseFilter(f *connectorv1.Filter) (ldapfilter.Filter, error) {
	if s.filtErr != nil {
		return nil, s.filtErr
	}
	return ldapfilter.ParseFilterAST(f, ldapfilter.NewSchema(ldapfilter.AttrInfo{Name: "cn", Syntax: ldapfilter.SynString}), nil, ldapfilter.Limits{})
}

func (s *ssrc) ScopedSearch(_ context.Context, r ad.ScopedRequest, fn func(*ad.Entry) error) (ad.ScopedResult, error) {
	s.got = r
	for _, e := range s.entries {
		if r.ResolveParents && s.parentless[e.DN] {
			e.WithParent(guid.GUID{}, false)
		} else if r.ResolveParents {
			e.WithParent(g(parGUID), true)
		}
		if err := fn(e); err != nil {
			return ad.ScopedResult{}, err
		}
	}
	return ad.ScopedResult{Returned: len(s.entries), Unreadable: s.unreadable}, s.err
}

func sreq() *connectorv1.ScopedSearchRequest {
	return &connectorv1.ScopedSearchRequest{
		Connection: &connectorv1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: ident},
		Roots:      []*connectorv1.SearchRoot{{Guid: provider.GUIDToWire(g(parGUID))}},
		Depth:      connectorv1.SearchDepth_SEARCH_DEPTH_SUBTREE,
		Filter: &connectorv1.Filter{Node: &connectorv1.Filter_Equal{Equal: &connectorv1.Comparison{Attribute: "cn",
			Value: &connectorv1.FilterValue{Value: &connectorv1.FilterValue_Text{Text: "a*)(b"}}}}},
		Attributes: []string{"cn"},
	}
}

func searchAll(c connectorv1.ConnectorClient, r *connectorv1.ScopedSearchRequest) ([]*connectorv1.ScopedSearchResponse, error) {
	st, err := c.ScopedSearch(context.Background(), r)
	if err != nil {
		return nil, err
	}
	var out []*connectorv1.ScopedSearchResponse
	for {
		m, err := st.Recv()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, m)
	}
}

func mk(i int) *ad.Entry {
	id := g(objGUID)
	id[15] = byte(i)
	return ad.NewEntry("CN=u"+strconv.Itoa(i)+",DC=lab", map[string][][]byte{"objectGUID": {id[:]}, "cn": {[]byte("u" + strconv.Itoa(i))}})
}

func TestScopedSearchStreamsBatchesThenCompleted(t *testing.T) {
	s := &ssrc{src: &src{dsa: dsaA}}
	for i := 0; i < 450; i++ {
		s.entries = append(s.entries, mk(i%250))
	}
	ms, err := searchAll(start(t, s), sreq())
	if err != nil {
		t.Fatal(err)
	}
	n, batches := 0, 0
	for _, m := range ms[:len(ms)-1] {
		b := m.GetBatch()
		if b == nil {
			t.Fatalf("event before completion is not a batch: %v", m)
		}
		batches++
		n += len(b.GetEntries())
		if b.GetObserved().GetDc() == nil {
			t.Fatal("batch has no observation")
		}
	}
	if n != 450 || batches != 3 || ms[len(ms)-1].GetCompleted() == nil {
		t.Fatalf("entries=%d batches=%d last=%v", n, batches, ms[len(ms)-1])
	}
	if s.got.Depth != ad.ScopeSubtree || len(s.got.Roots) != 1 || s.got.Attributes[0] != "cn" {
		t.Fatalf("request not carried: %+v", s.got)
	}
}

func TestScopedSearchLongAttributeIsFirstRangeIncomplete(t *testing.T) {
	var vals [][]byte
	for i := 0; i < 1600; i++ {
		vals = append(vals, []byte("CN=m"+strconv.Itoa(i)+",DC=lab"))
	}
	id := g(objGUID)
	e := ad.NewEntry("CN=grp,DC=lab", map[string][][]byte{"objectGUID": {id[:]}, "member": vals})
	r := sreq()
	r.Attributes = []string{"member"}
	ms, err := searchAll(start(t, &ssrc{src: &src{dsa: dsaA}, entries: []*ad.Entry{e}}), r)
	if err != nil {
		t.Fatal(err)
	}
	a := ms[0].GetBatch().GetEntries()[0].GetAttributes()[0]
	if a.GetComplete() || len(a.GetValues()) != 1500 || a.GetRange().GetEnd() != 1499 {
		t.Fatalf("attr %v complete=%v n=%d", a.GetName(), a.GetComplete(), len(a.GetValues()))
	}
}

func TestScopedSearchRefusals(t *testing.T) {
	bad := func(f func(*connectorv1.ScopedSearchRequest)) *connectorv1.ScopedSearchRequest {
		r := sreq()
		f(r)
		return r
	}
	other := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: &connectorv1.Guid{Value: []byte("fedcba9876543210")}}}}
	for name, c := range map[string]struct {
		r    *connectorv1.ScopedSearchRequest
		want connectorv1.ErrorCode
	}{
		"no connection":   {bad(func(r *connectorv1.ScopedSearchRequest) { r.Connection = nil }), connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"wrong directory": {bad(func(r *connectorv1.ScopedSearchRequest) { r.Connection.DirectoryIdentity = other }), connectorv1.ErrorCode_ERROR_CODE_DIRECTORY_IDENTITY_MISMATCH},
		"no roots":        {bad(func(r *connectorv1.ScopedSearchRequest) { r.Roots = nil }), connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"65 roots": {bad(func(r *connectorv1.ScopedSearchRequest) {
			for len(r.Roots) < 65 {
				r.Roots = append(r.Roots, r.Roots[0])
			}
		}), connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"bad root guid": {bad(func(r *connectorv1.ScopedSearchRequest) { r.Roots[0].Guid = &connectorv1.Guid{Value: []byte{1}} }), connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"no depth":      {bad(func(r *connectorv1.ScopedSearchRequest) { r.Depth = 0 }), connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"no filter":     {bad(func(r *connectorv1.ScopedSearchRequest) { r.Filter = nil }), connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"no attributes": {bad(func(r *connectorv1.ScopedSearchRequest) { r.Attributes = nil }), connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"sd attribute":  {bad(func(r *connectorv1.ScopedSearchRequest) { r.Attributes = []string{"nTSecurityDescriptor"} }), connectorv1.ErrorCode_ERROR_CODE_ATTRIBUTE_NOT_ALLOWED},
		"pinned elsewhere": {bad(func(r *connectorv1.ScopedSearchRequest) {
			r.Dc = &connectorv1.DcSelection{PinnedDsaGuid: provider.GUIDToWire(g(dsaB))}
		}), connectorv1.ErrorCode_ERROR_CODE_DC_PIN_MISMATCH},
	} {
		s := &ssrc{src: &src{dsa: dsaA}, entries: []*ad.Entry{mk(1)}}
		ms, err := searchAll(start(t, s), c.r)
		if code(err) != c.want || len(ms) != 0 || s.got.Filter != nil {
			t.Errorf("%s: code=%v (%v) msgs=%d searched=%v", name, code(err), err, len(ms), s.got.Filter != nil)
		}
	}
}

func TestScopedSearchFilterRejectedCarriesRuleNotValue(t *testing.T) {
	r := sreq()
	r.Filter.GetEqual().Attribute = "notInSchema"
	_, err := searchAll(start(t, &ssrc{src: &src{dsa: dsaA}}), r)
	if code(err) != connectorv1.ErrorCode_ERROR_CODE_FILTER_REJECTED {
		t.Fatalf("code=%v err=%v", code(err), err)
	}
	if got := err.Error(); len(got) > 0 && (contains(got, "a*)(b") || contains(got, "notInSchema")) {
		t.Fatalf("rejection echoes input: %q", got)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func TestScopedSearchRootGoneAndMidStreamFailureAreErrorsNotCompletion(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want connectorv1.ErrorCode
	}{
		"root gone": {ad.NewError(ad.CodeDelegationRootGone), connectorv1.ErrorCode_ERROR_CODE_DELEGATION_ROOT_GONE},
		"referral":  {ad.NewError(ad.CodeUnexpectedReferral), connectorv1.ErrorCode_ERROR_CODE_UNEXPECTED_REFERRAL},
		"dc down":   {ad.NewError(ad.CodeUnreachable), connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC},
		"cancelled": {ad.NewError(ad.CodeCanceled), connectorv1.ErrorCode_ERROR_CODE_CANCELLED},
	} {
		ms, err := searchAll(start(t, &ssrc{src: &src{dsa: dsaA}, entries: []*ad.Entry{mk(1)}, err: c.err}), sreq())
		if code(err) != c.want {
			t.Errorf("%s: code=%v", name, code(err))
		}
		for _, m := range ms {
			if m.GetCompleted() != nil {
				t.Errorf("%s: failed search ended with SearchCompleted", name)
			}
		}
	}
}

func TestScopedSearchDCSwitchDuringSearchIsRefused(t *testing.T) {
	s := &ssrc{src: &src{dsa: dsaA, dcAfter: dsaB}, entries: []*ad.Entry{mk(1)}}
	ms, err := searchAll(start(t, s), sreq())
	if code(err) != connectorv1.ErrorCode_ERROR_CODE_DC_PIN_MISMATCH {
		t.Fatalf("code=%v", code(err))
	}
	for _, m := range ms {
		if m.GetCompleted() != nil {
			t.Fatal("completed on another DC")
		}
	}
}

func TestScopedSearchWithoutSearcherIsUnsupported(t *testing.T) {
	_, err := searchAll(start(t, &src{dsa: dsaA}), sreq())
	if code(err) != connectorv1.ErrorCode_ERROR_CODE_CAPABILITY_UNSUPPORTED {
		t.Fatalf("code=%v", code(err))
	}
}

var _ = guid.GUID{}
var _ provider.Searcher = (*ssrc)(nil)

// T-0694: parent_guid is set on every entry that has a parent, and absent on a naming-context head;
// the connector asks the search layer to resolve parents.
func TestScopedSearchSetsParentGUIDExceptNCHead(t *testing.T) {
	head := mk(1)
	s := &ssrc{src: &src{dsa: dsaA}, entries: []*ad.Entry{head, mk(2)}, parentless: map[string]bool{head.DN: true}}
	ms, err := searchAll(start(t, s), sreq())
	if err != nil {
		t.Fatal(err)
	}
	if !s.got.ResolveParents {
		t.Fatal("ScopedSearch did not ask for parents to be resolved")
	}
	es := ms[0].GetBatch().GetEntries()
	if len(es) != 2 || es[0].GetParentGuid() != nil {
		t.Fatalf("NC head must carry no parent_guid: %v", es)
	}
	want := provider.GUIDToWire(g(parGUID))
	if es[1].GetParentGuid().String() != want.String() {
		t.Fatalf("parent_guid = %v, want %v", es[1].GetParentGuid(), want)
	}
}

// An entry the search layer did not resolve is a failure, never "no parent" (ancestry feeds authorisation).
func TestScopedSearchUnresolvedParentIsFailure(t *testing.T) {
	st := &unresolvedSrc{ssrc: &ssrc{src: &src{dsa: dsaA}, entries: []*ad.Entry{mk(1)}}}
	if _, err := searchAll(start(t, st), sreq()); err == nil {
		t.Fatal("stream with an unresolved parent completed")
	}
}

type unresolvedSrc struct{ *ssrc }

func (u *unresolvedSrc) ScopedSearch(_ context.Context, _ ad.ScopedRequest, fn func(*ad.Entry) error) (ad.ScopedResult, error) {
	for _, e := range u.entries {
		if err := fn(e); err != nil {
			return ad.ScopedResult{}, err
		}
	}
	return ad.ScopedResult{}, nil
}

func TestScopedSearchEmitsEmptyAttributeForAbsentReadableOnly(t *testing.T) {
	r := sreq()
	r.Attributes = []string{"cn", "lockoutTime", "member", "servicePrincipalName", "sIDHistory", "msDS-AllowedToDelegateTo", "memberOf", "unicodePwd"}
	s := &ssrc{src: &src{dsa: dsaA}, entries: []*ad.Entry{mk(1)}}
	ms, err := searchAll(start(t, s), r)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*connectorv1.Attribute{}
	for _, a := range ms[0].GetBatch().GetEntries()[0].GetAttributes() {
		got[a.GetName()] = a
	}
	if a := got["lockouttime"]; a == nil || !a.GetComplete() || len(a.GetValues()) != 0 {
		t.Fatalf("lockouttime: want read-and-empty, got %v", a)
	}
	for _, n := range []string{"member", "memberof", "serviceprincipalname", "sidhistory", "msds-allowedtodelegateto"} {
		if got[n] != nil {
			t.Fatalf("%s: a deny-able security attribute must stay not-read, got %v", n, got[n])
		}
	}
	if got["unicodepwd"] != nil {
		t.Fatal("an attribute outside the read-empty allow-list must stay not-read")
	}
	if a := got["cn"]; a == nil || len(a.GetValues()) != 1 {
		t.Fatalf("present attribute altered: %v", a)
	}
}

// A Windows DC answers a search for a 1500+ member group with "member;range=0-1499". That is a
// slice, never an empty or a complete attribute (security-architect F1).
func TestScopedSearchRangedReplyIsIncompleteNeverEmpty(t *testing.T) {
	for _, tc := range []struct {
		key      string
		complete bool
	}{{"member;range=0-1499", false}, {"member;range=0-*", true}, {"member;range=1500-*", false}} {
		vals := make([][]byte, 1500)
		for i := range vals {
			vals[i] = []byte("CN=m" + strconv.Itoa(i) + ",DC=lab")
		}
		id := g(objGUID)
		e := ad.NewEntry("CN=grp,DC=lab", map[string][][]byte{"objectGUID": {id[:]}, tc.key: vals})
		r := sreq()
		r.Attributes = []string{"member"}
		ms, err := searchAll(start(t, &ssrc{src: &src{dsa: dsaA}, entries: []*ad.Entry{e}}), r)
		if err != nil {
			t.Fatal(err)
		}
		var m *connectorv1.Attribute
		for _, a := range ms[0].GetBatch().GetEntries()[0].GetAttributes() {
			if a.GetName() == "member" {
				m = a
			}
		}
		if m == nil || len(m.GetValues()) != 1500 || m.GetComplete() != tc.complete || (!tc.complete && m.GetRange() == nil) {
			t.Fatalf("%s: got %v", tc.key, m)
		}
	}
}

// Entries the connector withheld are never silent: the completed search logs the fixed count (the
// proto cannot carry it yet), and a clean search logs nothing.
func TestScopedSearchLogsWithheldCount(t *testing.T) {
	for _, tc := range []struct {
		unreadable int
		want       bool
	}{{0, false}, {3, true}} {
		var buf bytes.Buffer
		lg := slog.New(slog.NewTextHandler(&buf, nil))
		s := &ssrc{src: &src{dsa: dsaA}, unreadable: tc.unreadable}
		s.entries = append(s.entries, mk(1))
		if _, err := searchAll(start(t, s, read.WithLog(lg)), sreq()); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if got := strings.Contains(out, "withheld=3"); got != tc.want {
			t.Fatalf("unreadable=%d log=%q", tc.unreadable, out)
		}
		if strings.Contains(out, "CN=") {
			t.Fatalf("log carries a directory value: %q", out)
		}
	}
}
