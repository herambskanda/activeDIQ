package inventory_test

import (
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-2018: when the sync set grows, the resync that follows adds the new keys to every object's bag. That
// first appearance is not an edit; a real edit in the same pass still is, and so is a later change of the
// new key.
func Test_object_changes_ignore_keys_newly_requested_by_the_sync_set(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		e := setup(t, srv)
		c := e.adA
		e.hStructure(t, c)
		uG, vG := hGUID(1, 1), hGUID(1, 2)
		user := func(g, sam string, rid uint32, attrs map[string]any) inventory.Observation {
			o := hUser{guid: g, sam: sam, rid: rid, uac: i64(uacNormal), read: 15}.obs()
			o.Attributes = attrs
			return o
		}
		if _, err := e.populate(t, c, hBase.Add(time.Hour), user(uG, "alice", 1101, map[string]any{"description": "d"}), user(vG, "bob", 1102, map[string]any{"description": "d"})); err != nil {
			t.Fatal(err)
		}
		if err := e.pass(t, c, hDom, hBase.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}

		defer inventory.GrowSyncSet(2, "hasThumbnailPhoto")()
		t1 := hBase.Add(3 * time.Hour)
		// alice only gains the new key; bob gains it and has a real edit.
		if _, err := e.populate(t, c, t1, user(uG, "alice", 1101, map[string]any{"description": "d", "hasThumbnailPhoto": true}),
			user(vG, "bob", 1102, map[string]any{"description": "d2", "hasThumbnailPhoto": true})); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, `SELECT count(*) FROM public.directory_object_changes WHERE object_guid = '`+uG+`'`); n != 0 {
			t.Fatalf("alice gained only a newly requested key and has %d change rows, want 0", n)
		}
		if n := e.count(t, `SELECT count(*) FROM public.directory_object_changes WHERE object_guid = '`+vG+`' AND attributes_changed = ARRAY['description']`); n != 1 {
			t.Fatalf("bob's real edit must be recorded without the new key, got %d rows", n)
		}
		// The pass completes at the new version; from now on the key is an ordinary attribute.
		if err := e.pass(t, c, hDom, t1); err != nil {
			t.Fatal(err)
		}
		if _, err := e.populate(t, c, t1.Add(time.Hour), user(uG, "alice", 1101, map[string]any{"description": "d", "hasThumbnailPhoto": false})); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, `SELECT count(*) FROM public.directory_object_changes WHERE object_guid = '`+uG+`' AND attributes_changed = ARRAY['hasThumbnailPhoto']`); n != 1 {
			t.Fatalf("a later change of the new key must be recorded, got %d rows", n)
		}
	})
}
