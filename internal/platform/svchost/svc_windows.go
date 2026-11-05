//go:build windows

package svchost

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// Event IDs written to the Application log by source EventSource (documented in the server runbook). They
// are within 1..1000 so a source registered with EventCreate.exe as its message file renders them.
const (
	EventSource  = "activeDIQ Server"
	ServiceName  = "activeDIQServer"
	EventStarted = 200 // the service reached Running
	EventStopped = 201 // a service stop was honoured
	EventFailed  = 202 // the role ended with an error (error text of the role; it carries no secrets by contract)
)

// stopGrace stays under the SCM's default 30 s service-control timeout so a stuck role is reported by us
// rather than killed by the SCM with no log line.
const stopGrace = 25 * time.Second

var (
	advapi             = windows.NewLazySystemDLL("advapi32.dll")
	procRegisterSource = advapi.NewProc("RegisterEventSourceW")
	procDeregisterSrc  = advapi.NewProc("DeregisterEventSource")
	procReportEvent    = advapi.NewProc("ReportEventW")
)

const (
	evError = 1
	evInfo  = 4
)

// eventLog writes to the Application log. Contract:
// https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reporteventw
type eventLog struct{ h uintptr }

func openEventLog(source string) *eventLog {
	p, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return nil
	}
	h, _, _ := procRegisterSource.Call(0, uintptr(unsafe.Pointer(p)))
	if h == 0 {
		return nil // best effort: a missing source must not stop the service
	}
	return &eventLog{h: h}
}

func (l *eventLog) close() {
	if l != nil {
		_, _, _ = procDeregisterSrc.Call(l.h)
	}
}

func (l *eventLog) report(kind uintptr, id uint32, msg string) {
	if l == nil {
		return
	}
	s, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return
	}
	_, _, _ = procReportEvent.Call(l.h, kind, 0, uintptr(id), 0, 1, 0, uintptr(unsafe.Pointer(&s)), 0)
}

// IsService reports whether the process was started by the SCM.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// Run hands the process to the SCM and runs role as the service. It returns the process exit code. A role
// failure ends the service with a non-zero service-specific exit code so SCM recovery actions see it.
func Run(role func(context.Context) error) int {
	log := openEventLog(EventSource)
	defer log.close()
	if err := svc.Run(ServiceName, &handler{role: role, log: log}); err != nil {
		return 1
	}
	return 0
}

type handler struct {
	role func(context.Context) error
	log  *eventLog
}

// Execute implements svc.Handler.
func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	res := make(chan error, 1)
	go func() { res <- Serve(h.role, stop, stopGrace) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	h.log.report(evInfo, EventStarted, "activeDIQ server started")
	stopping := false
	for {
		select {
		case err := <-res:
			if err != nil {
				h.log.report(evError, EventFailed, fmt.Sprintf("activeDIQ server stopped: %v", err))
				return true, 1
			}
			if stopping {
				h.log.report(evInfo, EventStopped, "activeDIQ server stopped on request")
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				if !stopping {
					stopping = true
					st <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopGrace / time.Millisecond)}
					close(stop)
				}
			}
		}
	}
}
