package opalert

import "testing"

// Only an alert whose every Delivery was accepted by the relay is done with: queued is not delivered.
func TestSettledNeedsEveryDeliverySent(t *testing.T) {
	for _, c := range []struct {
		total, open, givenUp int
		want                 bool
	}{{2, 0, 0, true}, {0, 0, 0, false}, {2, 2, 0, false}, {2, 1, 0, false}, {2, 0, 1, false}} {
		if got := settled(c.total, c.open, c.givenUp); got != c.want {
			t.Errorf("settled(%d, %d, %d) = %v, want %v", c.total, c.open, c.givenUp, got, c.want)
		}
	}
}
