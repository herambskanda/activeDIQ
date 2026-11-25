package authn

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

func TestParseSourceAllowRefusesMalformed(t *testing.T) {
	for _, bad := range []string{"", "10.0.0.1", "10.0.0.0/33", "10.0.0.1/8", "0.0.0.0/0", "::/0", "fe80::1%eth0/64", "::ffff:10.0.0.0/104", "garbage", "10.0.0.0/8,10.1.0.0/16"} {
		if got, err := ParseSourceAllow([]string{"192.0.2.0/24", bad}); !errors.Is(err, ErrBadSourceCIDR) || got != nil {
			t.Errorf("%q: got %v, %v; want ErrBadSourceCIDR and no list", bad, got, err)
		}
	}
	if _, err := ParseSourceAllow(make([]string, MaxSourceAllowEntries+1)); !errors.Is(err, ErrBadSourceCIDR) {
		t.Errorf("an oversized list was accepted: %v", err)
	}
	got, err := ParseSourceAllow([]string{" 10.0.0.0/8 ", "2001:db8::/32"})
	if err != nil || len(got) != 2 {
		t.Fatalf("good list: %v, %v", got, err)
	}
}

func TestSourceAllowed(t *testing.T) {
	list, _ := ParseSourceAllow([]string{"10.0.0.0/8", "2001:db8::/32"})
	cases := map[string]bool{"10.1.2.3": true, "::ffff:10.1.2.3": true, "2001:db8::5": true, "192.0.2.1": false, "2001:db9::1": false}
	for ip, want := range cases {
		if got := SourceAllowed(list, netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: got %v want %v", ip, got, want)
		}
	}
	if SourceAllowed(list, netip.Addr{}) {
		t.Error("an invalid address passed a non-empty list")
	}
	for _, empty := range [][]netip.Prefix{nil, {}} {
		if !SourceAllowed(empty, netip.MustParseAddr("192.0.2.1")) || !SourceAllowed(empty, netip.Addr{}) {
			t.Error("an empty list must restrict nothing")
		}
	}
}

// AC 1-4 against the real handler: outside the list, inside it, cleared, and a refused save.
func TestAN8SourceAllowList(t *testing.T) {
	tg := newRealTarget(t)
	r := tg.(*realAN8)
	ctx := context.Background()
	by := authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}}
	set := func(entries ...string) error {
		return r.db.WithTenant(ctx, r.ten, func(ctx context.Context, tx store.Tx) error {
			return SourceAllow{Audit: r.snk, Clock: r.l.Clock}.Set(ctx, tx, r.ten, entries, by)
		})
	}
	if err := set("198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	// AC 4 / AC 1: existing and unknown names, outside the list, answer identically, evaluate nothing.
	known := r.Do(an8Seeds.Known, an8Seeds.Password, "192.0.2.9") // the right password, still refused
	unknown := r.Do("nobody", "x", "192.0.2.9")
	if known.Status != 401 || known.Status != unknown.Status || known.Body != unknown.Body ||
		strings.Join(known.Headers["Content-Length"], "") != strings.Join(unknown.Headers["Content-Length"], "") {
		t.Fatalf("refused source answers differ: %+v vs %+v", known, unknown)
	}
	if n := r.HashVerifications(); n != 0 {
		t.Errorf("a refused source ran %d verifications", n)
	}
	if n := len(r.Keys()); n != 0 {
		t.Errorf("a refused source left %d throttle rows", n)
	}
	if n := r.Pending(); n != 0 {
		t.Errorf("a refused source made %d pending sign-ins", n)
	}
	var found bool
	for _, ev := range r.snk.evs {
		if ev.Kind == KindSignInSourceNotAllowed {
			found = ev.Reason == "source_not_allowed"
			var ip, name bool
			for _, d := range ev.Details {
				ip = ip || (d.Key == "client_ip" && d.Value == "192.0.2.9")
				name = name || strings.Contains(d.Value, "nobody") || d.Key == "account"
			}
			if !ip || name {
				t.Errorf("audit details wrong: %+v", ev.Details)
			}
		}
	}
	if !found {
		t.Error("no source_not_allowed audit event")
	}
	// AC 2: inside the list it succeeds as before.
	if got := r.Do(an8Seeds.Known, an8Seeds.Password, "198.51.100.7"); got.Status != 204 {
		t.Errorf("inside the list: %d", got.Status)
	}
	// AC 3: a malformed save is refused and changes nothing; an empty list restricts nothing.
	if err := set("198.51.100.0/24", "not-a-cidr"); !errors.Is(err, ErrBadSourceCIDR) {
		t.Fatalf("malformed save: %v", err)
	}
	if got := r.Do(an8Seeds.Known, an8Seeds.Password, "192.0.2.9"); got.Status != 401 {
		t.Errorf("the refused save widened the list: %d", got.Status)
	}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	if got := r.Do(an8Seeds.Known, an8Seeds.Password, "192.0.2.9"); got.Status != 204 {
		t.Errorf("empty list: %d", got.Status)
	}
}
