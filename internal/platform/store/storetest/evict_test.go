package storetest

import (
	"context"
	"testing"
	"time"
)

// A session left on the template when it is closed to connections would make CREATE DATABASE ... TEMPLATE
// fail with SQLSTATE 55006. evictSessions ends such sessions and returns only when none is left.
func TestEvictSessionsEndsEveryBackendOfADatabase(t *testing.T) {
	EachVersion(t, func(t *testing.T, s *Server) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		d := s.NewDatabase(t)
		var held []interface{ Close(context.Context) error }
		for i := 0; i < 3; i++ {
			c, err := d.Admin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, c)
		}
		if err := s.evictSessions(ctx, d.Name); err != nil {
			t.Fatal(err)
		}
		c, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		var n int
		if err := c.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = $1`, d.Name).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%d sessions left on %s: %v", n, d.Name, err)
		}
		for _, h := range held {
			_ = h.Close(ctx)
		}
	})
}
