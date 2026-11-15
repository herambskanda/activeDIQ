package server

import (
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/helpdesk"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

type hdDest struct{ helpdesk.Destinations }
type hdAuth struct{ helpdesk.Authorizer }
type hdSend struct{ helpdesk.Sender }
type hdKey struct{ helpdesk.MACKey }
type hdSink struct{ audit.Sink }

func TestBuildHelpdeskFailsClosedOnAnyNilPort(t *testing.T) {
	full := helpdeskPorts{hdDest{}, hdAuth{}, hdSend{}, hdKey{}}
	db, sink := new(store.DB), hdSink{}
	if v, err := buildHelpdesk(db, sink, full); err != nil || v == nil {
		t.Fatalf("full: %v", err)
	}
	for name, mut := range map[string]func(*helpdeskPorts){
		"Destinations": func(p *helpdeskPorts) { p.Destinations = nil }, "Authorizer": func(p *helpdeskPorts) { p.Authorizer = nil },
		"Sender": func(p *helpdeskPorts) { p.Sender = nil }, "Keys": func(p *helpdeskPorts) { p.Keys = nil },
	} {
		p := full
		mut(&p)
		if v, err := buildHelpdesk(db, sink, p); v != nil || !errors.Is(err, helpdesk.ErrNotWired) {
			t.Errorf("%s: %v %v", name, v, err)
		}
	}
	if v, err := buildHelpdesk(nil, sink, full); v != nil || err == nil {
		t.Error("nil DB built")
	}
}

func TestHelpdeskMACKeyNeedsItsSources(t *testing.T) {
	if _, err := helpdeskMACKey(nil, nil); err == nil {
		t.Fatal("built without sources")
	}
}
