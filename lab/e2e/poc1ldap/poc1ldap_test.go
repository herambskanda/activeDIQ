package poc1ldap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/labadmin"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
)

const ou = "OU=Poc1,DC=lab,DC=activediq,DC=test"

// The lab adapter satisfies the port.
var _ Directory = (*labadmin.Admin)(nil)

type fakeDir struct {
	filters []string
	bases   []string
	ret     []string
	delErr  map[string]error
	deleted []string
}

func (f *fakeDir) SearchDNs(_ context.Context, base string, filter ldapfilter.FilterString) ([]string, error) {
	f.bases = append(f.bases, base)
	f.filters = append(f.filters, filter.String())
	return f.ret, nil
}

func (f *fakeDir) DeleteDN(_ context.Context, dn string) error {
	if e := f.delErr[dn]; e != nil {
		return e
	}
	f.deleted = append(f.deleted, dn)
	return nil
}

func schema() *ldapfilter.Schema {
	return ldapfilter.NewSchema(
		ldapfilter.AttrInfo{Name: "sAMAccountName", Syntax: ldapfilter.SynString},
		ldapfilter.AttrInfo{Name: "objectClass", Syntax: ldapfilter.SynString},
	)
}

func helper(t *testing.T, d Directory) *Helper {
	t.Helper()
	h, err := New(d, schema(), ou)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestFindRendersFilterThroughBuilder(t *testing.T) {
	f := &fakeDir{}
	_, err := helper(t, f).Find(context.Background(), []string{"r1anwosu", "r1)(cn=*"})
	if err != nil {
		t.Fatal(err)
	}
	want := `(&(objectClass=user)(|(sAMAccountName=r1anwosu)(sAMAccountName=r1\29\28cn=\2a)))`
	if len(f.filters) != 1 || f.filters[0] != want {
		t.Fatalf("filter = %v, want %s", f.filters, want)
	}
	if f.bases[0] != ou {
		t.Fatalf("base = %q, want the target OU", f.bases[0])
	}
}

func TestFindKeepsOnlyDirectChildren(t *testing.T) {
	f := &fakeDir{ret: []string{
		"CN=Amara Nwosu," + ou,
		"CN=Deep,OU=Sub," + ou,                              // below the OU, not directly
		"CN=Elsewhere,OU=Other,DC=lab,DC=activediq,DC=test", // outside the OU
		"not a dn",
	}}
	got, err := helper(t, f).Find(context.Background(), []string{"r1a"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.DNs, []string{"CN=Amara Nwosu," + ou}) || got.Outside != 3 {
		t.Fatalf("found = %+v", got)
	}
}

func TestCleanupDeletesOnlyDirectChildren(t *testing.T) {
	boom := errors.New("insufficient access")
	f := &fakeDir{
		ret:    []string{"CN=A," + ou, "CN=B," + ou, "CN=Sub,OU=Sub," + ou, "CN=Out,OU=Other,DC=lab,DC=activediq,DC=test"},
		delErr: map[string]error{"CN=B," + ou: boom},
	}
	deleted, err := helper(t, f).Cleanup(context.Background(), []string{"r1a", "r1b"})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the delete error", err)
	}
	if !slices.Equal(deleted, []string{"CN=A," + ou}) || !slices.Equal(f.deleted, deleted) {
		t.Fatalf("deleted %v / %v", deleted, f.deleted)
	}
}

func TestChunksLargeNameLists(t *testing.T) {
	var sams []string
	for i := range 250 {
		sams = append(sams, "r1u"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+strings.Repeat("y", i/26))
	}
	f := &fakeDir{}
	if _, err := helper(t, f).Find(context.Background(), sams); err != nil {
		t.Fatal(err)
	}
	if len(f.filters) != 3 {
		t.Fatalf("searches = %d, want 3", len(f.filters))
	}
}

func TestRefusals(t *testing.T) {
	d := &fakeDir{}
	for _, bad := range []string{"", "DC=test", "not a dn", "OU=A,DC=x,DC=y+OU=B"} {
		if _, err := New(d, schema(), bad); !errors.Is(err, ErrTargetOU) {
			t.Errorf("New(%q) = %v, want ErrTargetOU", bad, err)
		}
	}
	h := helper(t, d)
	for _, names := range [][]string{nil, {""}, {"a", "A"}, {strings.Repeat("a", 21)}} {
		if _, err := h.Find(context.Background(), names); !errors.Is(err, ErrNames) {
			t.Errorf("Find(%v) = %v, want ErrNames", names, err)
		}
		if _, err := h.Cleanup(context.Background(), names); !errors.Is(err, ErrNames) {
			t.Errorf("Cleanup(%v) = %v, want ErrNames", names, err)
		}
	}
	if len(d.filters) != 0 || len(d.deleted) != 0 {
		t.Fatal("a refused call reached the directory")
	}
}
