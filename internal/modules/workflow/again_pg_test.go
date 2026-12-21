package workflow

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// Only the requester replays a Request: an assignee who may read it, and an admin, are told there is no
// such request, and nothing is created.
func TestAgainByANonRequesterIsNotFound(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newWriteRig(t, s)
		r.h.Kernel = &fakeKernel{} // the replay calls need the decision kernel present; the refusal comes before it is used
		count := func() string { return r.text(`SELECT count(*)::text FROM public.workflow_requests`) }
		before := count()
		for _, user := range []string{bob, admin} {
			for _, call := range []string{"/retry-failed-items", "/resubmit"} {
				w := send(r.srv, user, "POST", "/requests/"+r.mine+call, "", "Idempotency-Key", "key-0000001")
				if w.Code != 404 {
					t.Errorf("%s POST %s: %d %s, want 404", user, call, w.Code, w.Body)
				}
			}
		}
		if after := count(); after != before {
			t.Errorf("Requests %s -> %s after refused calls", before, after)
		}
	})
}
