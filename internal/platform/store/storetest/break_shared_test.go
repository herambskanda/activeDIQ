package storetest

import (
	"runtime"
	"strings"
	"testing"
)

// recordingTB records Fatalf and stops the calling goroutine like FailNow does, so a test can watch
// Break refuse without failing itself.
type recordingTB struct {
	testing.TB
	fatal string
}

func (r *recordingTB) Helper()        {}
func (r *recordingTB) Cleanup(func()) {}
func (r *recordingTB) Fatalf(format string, args ...any) {
	r.fatal = format
	runtime.Goexit()
}
func (r *recordingTB) Fatal(args ...any) {
	r.fatal = "fatal"
	runtime.Goexit()
}

// Break changes roles and grants of the whole cluster. On the gate's shared server that reaches every
// package running at the same time, so it must fail the test (the package belongs under MainIsolated)
// before it touches the server.
func TestBreakRefusesASharedServer(t *testing.T) {
	d := &Database{Name: "t_x", s: &Server{Version: "16", addr: "127.0.0.1:1", shared: true}}
	r := &recordingTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Break(r, Breach{Setup: []string{`CREATE ROLE adq_never`}, Teardown: []string{`DROP ROLE adq_never`}})
	}()
	<-done
	if !strings.Contains(r.fatal, "MainIsolated") {
		t.Fatalf("Break on a shared server must fail the test and name MainIsolated, got %q", r.fatal)
	}
}
