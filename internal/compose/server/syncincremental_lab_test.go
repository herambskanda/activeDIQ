//go:build lab

package server

// T-1199 acceptance 1 on the Samba lab: after the first full sync, a change made in the directory reaches
// inventory and a shipped report with nobody restarting anything — the supervisor queues sync.incremental on
// the cadence and the worker runs it. The cadence is shortened to seconds through the supervisor's cadence
// hook (the tenant setting itself is bounded to 1 minute..1 hour).
//
// Samba's DirSync shows a deletion only to an administrator and the lab service account must not be one (V7),
// so a delete reaches inventory by the resync/reconcile of the first cycle after the full sync, not by a
// later feed cycle (T-1198). The delete is therefore made before the first cycle; the create and the disable
// are made after it and travel on the feed. Windows DirSync is T-1282.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/labadmin"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func TestLabIncrementalOnCadence(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newReportsRig(t, s)
		admin := labadmin.Dial(t, r.le.Port, r.le.Pool, "Administrator@"+labUPNSuffix, r.le.Values["LAB_ADMIN_PASSWORD"])
		users := "CN=Users," + labDom
		tag := fmt.Sprintf("t1199-%d", time.Now().UnixNano()%1_000_000)
		pw := randomPassword(t)
		guidOf := func(dn string) string {
			g, err := guid.FromBytes(admin.ObjectGUID(dn))
			if err != nil {
				t.Fatal(err)
			}
			return g.String()
		}

		keepDN := admin.CreateLoginUser(tag+"-keep", users, labUPNSuffix, pw)
		disDN := admin.CreateLoginUser(tag+"-dis", users, labUPNSuffix, pw)
		delDN := admin.CreateLoginUser(tag+"-del", users, labUPNSuffix, pw)
		keepG, disG, delG := guidOf(keepDN), guidOf(disDN), guidOf(delDN)

		cid := r.activateAndSync() // the first full sync (the job also queues the first incremental pass)
		state := func(g string) (enabled, found bool) {
			err := r.db.WithTenant(r.ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
				var st string
				var en *bool
				err := tx.QueryRow(ctx, `SELECT state, enabled FROM public.directory_objects WHERE connection_id = $1::uuid AND object_guid = $2::uuid`,
					string(cid), g).Scan(&st, &en)
				if store.IsNoRows(err) {
					return nil
				}
				if err != nil {
					return err
				}
				found = st == "live"
				enabled = en != nil && *en
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		if _, ok := state(delG); !ok {
			t.Fatal("the user to delete is not in inventory after the first sync")
		}

		// Changes before the first cycle: a deletion (reaches inventory by the cycle's reconcile) and a new user.
		admin.Delete(delDN)
		new1DN := admin.CreateLoginUser(tag+"-new1", users, labUPNSuffix, pw)
		new1G := guidOf(new1DN)

		// The supervisor on a 2 s cadence and a worker loop standing in for the server's worker.
		const cadence = 2 * time.Second
		r.sync.Supervisor.cadence = func(context.Context, tenant.ID) (time.Duration, error) { return cadence, nil }
		ctx, cancel := context.WithCancel(r.ctx)
		stopped := make(chan struct{})
		go func() { defer close(stopped); r.sync.Supervisor.runIncremental(ctx, r.tid) }()
		t.Cleanup(func() { cancel(); <-stopped })

		started := time.Now()
		waitFor := func(what string, within time.Duration, ok func() bool) time.Duration {
			t.Helper()
			for time.Since(started) < within {
				r.runKinds(dsync.JobIncremental)
				if ok() {
					return time.Since(started)
				}
				time.Sleep(300 * time.Millisecond)
			}
			t.Fatalf("%s did not happen within %s", what, within)
			return 0
		}
		// Two cadence intervals, plus what one resync of the lab domain takes.
		slack := 20 * time.Second
		took := waitFor("the first cycle (new user in, deleted user out)", 2*cadence+slack, func() bool {
			_, newOK := state(new1G)
			_, delOK := state(delG)
			return newOK && !delOK
		})
		t.Logf("first cycle: new user live and deleted user gone after %s", took.Round(time.Millisecond))

		// Changes after it travel on the feed.
		new2DN := admin.CreateLoginUser(tag+"-new2", users, labUPNSuffix, pw)
		new2G := guidOf(new2DN)
		admin.SetUserAccountControl(disDN, 514)
		started = time.Now()
		took = waitFor("the feed cycle (second new user in, user disabled)", 2*cadence+slack, func() bool {
			_, new2OK := state(new2G)
			en, disOK := state(disG)
			return new2OK && disOK && !en
		})
		t.Logf("feed cycle: second new user live and the user shown disabled after %s", took.Round(time.Millisecond))
		if en, ok := state(keepG); !ok || !en {
			t.Fatalf("the untouched user changed: found=%v enabled=%v", ok, en)
		}

		// A shipped user report returns the new set.
		run := r.reportBody(`{"definitionId":"usr-01","parameters":{"connectionIds":["` + string(cid) + `"]}}`)
		got := r.runRowGUIDs(run)
		for g, want := range map[string]bool{keepG: true, disG: true, new1G: true, new2G: true, delG: false} {
			if _, in := got[strings.ToLower(g)]; in != want {
				t.Errorf("report row for %s: present=%v, want %v", g, in, want)
			}
		}
		live := map[string]struct{}{}
		if err := r.db.WithTenant(r.ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
			rows, err := tx.Query(ctx, `SELECT object_guid::text FROM public.directory_objects WHERE connection_id = $1::uuid AND kind = 'user' AND state = 'live'`, string(cid))
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var g string
				if err := rows.Scan(&g); err != nil {
					return err
				}
				live[strings.ToLower(g)] = struct{}{}
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		if len(live) != len(got) {
			t.Errorf("the report has %d rows, inventory has %d live users", len(got), len(live))
		}
		for g := range live {
			if _, in := got[g]; !in {
				t.Errorf("live user %s is not in the report", g)
			}
		}
		t.Logf("report usr-01: id=%v rowCount=%v freshness=%v", run["id"], run["rowCount"], run["freshness"])
	})
}
