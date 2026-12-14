package directory_test

import (
	"context"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
)

type fakeMembers struct {
	calls int
	got   directory.MembersCall
	view  directory.MembersView
	err   error
}

func (f *fakeMembers) Members(_ context.Context, c directory.MembersCall) (directory.MembersView, error) {
	f.calls++
	f.got = c
	return f.view, f.err
}

func TestListDirectoryGroupMembers(t *testing.T) {
	path := "/directory/objects/groups/" + objGUID + "/members"
	listed := inventory.GroupMembers{Connection: objConn, Listed: true, DirectCount: 1, EffectiveCount: 2, More: true, EffectivePartial: true,
		Items: []inventory.GroupMember{{Object: objGUID, Kind: "user", Name: "pexample"}}}
	for name, c := range map[string]struct {
		view   inventory.GroupMembers
		err    error
		authn  apihost.Authenticator
		query  string
		status int
		want   []string
	}{
		"listed":    {listed, nil, ports{}, "?view=effective", 200, []string{`"directCount":1`, `"effectiveCount":2`, `"more":true`, `"viaPath":[]`, `"enabled":null`, `"effectivePartial":true`}},
		"too large": {inventory.GroupMembers{Connection: objConn}, nil, ports{}, "", 200, []string{`"directCount":null`, `"effectiveCount":null`, `"items":[]`}},
		"a miss":    {inventory.GroupMembers{}, inventory.ErrObjectNotFound, ports{}, "", 404, []string{"/problems/not-found"}},
		"token":     {listed, nil, tokenPorts{}, "", 403, []string{"/problems/forbidden"}},
		"bad view":  {listed, nil, ports{}, "?view=all", 400, []string{"view"}},
	} {
		f := &fakeMembers{view: directory.MembersView{Members: c.view}, err: c.err}
		w := getObject(t, directory.Handlers{Members: f}, c.authn, ports{}, path+c.query)
		if w.Code != c.status {
			t.Errorf("%s: status %d, body %s", name, w.Code, w.Body)
		}
		for _, s := range c.want {
			if !strings.Contains(w.Body.String(), s) {
				t.Errorf("%s: body lacks %s: %s", name, s, w.Body)
			}
		}
		if name == "listed" && (!f.got.Effective || f.got.Object != objGUID) {
			t.Errorf("call = %+v", f.got)
		}
		if (c.status == 403 || c.status == 400) && f.calls != 0 {
			t.Errorf("%s: the service was reached", name)
		}
	}
}
