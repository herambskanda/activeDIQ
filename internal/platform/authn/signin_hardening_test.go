package authn

// E2.13 FR-30 and FR-36 over the real AN-8 handler (realAN8Target, PostgreSQL).

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Every refusal is the same status, body and headers, costs one hash verification and takes at least the
// latency floor.
func TestRefusalUniformBodyStatusTiming(t *testing.T) {
	e := newAN8Env(t, own1)
	e.l.LatencyFloor = 0 // the product floor
	const throttledIP = "198.51.100.80"
	for i := 0; i < ThrottleBurst; i++ {
		e.Do(an8Seeds.Known, an8Wrong, throttledIP)
	}
	base := an8Baseline(e)
	for _, c := range []struct{ what, name, password, ip string }{
		{"wrong password", an8Seeds.Known, an8Wrong, "198.51.100.81"},
		{"unknown name", "no-such-account", an8Wrong, "198.51.100.82"},
		{"disabled account", an8Seeds.Disabled, an8Seeds.Password, "198.51.100.83"},
		{"non-local account", an8Seeds.NonLocal, an8Seeds.Password, "198.51.100.84"},
		{"throttled, right password", an8Seeds.Known, an8Seeds.Password, throttledIP},
	} {
		hashes, start := e.HashVerifications(), time.Now()
		r := e.Do(c.name, c.password, c.ip)
		if took := time.Since(start); took < DefaultLatencyFloor {
			t.Errorf("%s answered in %s, under the floor %s", c.what, took, DefaultLatencyFloor)
		}
		if got := e.HashVerifications() - hashes; got != 1 {
			t.Errorf("%s ran %d hash verifications, want 1", c.what, got)
		}
		assertSameAnswer(t, c.what+" vs untried baseline", r, base)
	}
}

// FR-30: every success is one owner alert, delivered to every tenant-owner.
func TestBreakGlassAlertsOwners(t *testing.T) {
	e := newAN8Env(t, own1, own2)
	for i := 1; i <= 2; i++ {
		if r := e.Do(an8Seeds.Known, an8Seeds.Password, "198.51.100.90"); r.Status != 204 {
			t.Fatalf("sign-in %d answered %d", i, r.Status)
		}
		if n := e.notices(EventBreakGlassUsed); n != i {
			t.Fatalf("after %d successes there are %d alerts", i, n)
		}
	}
	sum, err := e.drain.Drain(context.Background(), e.ten)
	if err != nil || sum.Enqueued != 4 {
		t.Fatalf("drain = %+v, %v; want both alerts to both owners", sum, err)
	}
}

// FR-36: failures spread over many sources never delay the owner, and pass 100 in 24 h raises one alert.
func TestNameFailuresAcrossSourcesAlertOwners(t *testing.T) {
	e := newAN8Env(t, own1)
	e.l.MaxKeys = 1000 // one key per source: the small cap of the target would send them to the overflow
	fail := func(i int) { e.Do(an8Seeds.Known, an8Wrong, fmt.Sprintf("198.51.100.%d", i)) }
	for i := 1; i <= NameFailureThreshold; i++ {
		fail(i)
	}
	if n := e.notices(EventBreakGlassNameFailures); n != 0 {
		t.Fatalf("%d failures raised %d name alerts", NameFailureThreshold, n)
	}
	fail(NameFailureThreshold + 1)
	fail(NameFailureThreshold + 2)
	if n := e.notices(EventBreakGlassNameFailures); n != 1 {
		t.Fatalf("past the threshold there are %d name alerts, want 1", n)
	}
	if r := e.Do(an8Seeds.Known, an8Seeds.Password, "203.0.113.90"); r.Status != 204 {
		t.Fatalf("the owner answered %d: the name count must delay and disable nothing", r.Status)
	}
	sum, err := e.drain.Drain(context.Background(), e.ten)
	if err != nil || sum.Enqueued == 0 || sum.NoRecipient != 0 {
		t.Fatalf("drain = %+v, %v", sum, err)
	}
}

// The name count is a fixed 24-hour window: a failure after it starts again from one.
func TestNameFailureWindowResets(t *testing.T) {
	e := newAN8Env(t, own1)
	e.l.MaxKeys = 1000
	fail := func(i int) { e.Do(an8Seeds.Known, an8Wrong, fmt.Sprintf("198.51.100.%d", i)) }
	for i := 1; i <= NameFailureThreshold; i++ {
		fail(i)
	}
	e.mu.Lock()
	e.now = e.now.Add(NameFailureWindow)
	e.mu.Unlock()
	fail(NameFailureThreshold + 1)
	if n := e.notices(EventBreakGlassNameFailures); n != 0 {
		t.Fatalf("a failure in a new window raised %d name alerts", n)
	}
	if n := e.count(`SELECT failures FROM public.authn_an8_name_failures`); n != 1 {
		t.Fatalf("the new window holds %d failures, want 1", n)
	}
}
