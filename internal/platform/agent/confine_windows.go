//go:build windows

package agent

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// x/sys/windows has no JOBOBJECT_CPU_RATE_CONTROL_INFORMATION; layout and values from
// https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_cpu_rate_control_information
type jobCPURate struct{ ControlFlags, CPURate uint32 }

const (
	cpuRateEnable                      = 0x1
	cpuRateHardCap                     = 0x4
	jobObjectCPURateControlInformation = 15
)

const (
	steadyCPURate = 500   // percent * 100 of all cores: 5 % (spec resource limits)
	burstCPURate  = 10000 // 100 %: effectively uncapped; used only for connection set-up
)

// Process I/O priority. NtSetInformationProcess(ProcessIoPriority) takes an IO_PRIORITY_HINT; very low
// and low need no privilege (only above-normal needs SeIncreaseBasePriorityPrivilege). The class is
// documented only through the ntdll/WDK headers, and the Win32 alternative (PROCESS_MODE_BACKGROUND_BEGIN)
// would also drop the CPU class to idle, so we use ProcessIoPriority and read it back.
// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_io_priority_hint
const ioPriorityLow = 1 // IoPriorityLow; 0 = very low, 2 = normal

// setIOPriority sets the calling process's I/O priority; new threads inherit it.
func setIOPriority(v uint32) error {
	return windows.NtSetInformationProcess(windows.CurrentProcess(), windows.ProcessIoPriority, unsafe.Pointer(&v), uint32(unsafe.Sizeof(v)))
}

// ioPriorityOf reads the calling process's I/O priority back (used by Confine and the tests).
func ioPriorityOf() (uint32, error) {
	var v, n uint32
	if err := windows.NtQueryInformationProcess(windows.CurrentProcess(), windows.ProcessIoPriority, unsafe.Pointer(&v), uint32(unsafe.Sizeof(v)), &n); err != nil {
		return 0, err
	}
	return v, nil
}

var (
	confMu  sync.Mutex
	confJob windows.Handle // 0 until Confine succeeded
	// capState drives Burst; its setter reads confJob without confMu because it only runs after Confine
	// set confJob and called arm() (capState.mu orders the two).
	capState = newCPUCap(steadyCPURate, burstCPURate, func(rate uint32) error { return setCPURate(confJob, rate) })
)

// cpuRateOf reads the CPU rate control back from a job (NULL = the calling process's job). Used by the
// tests to prove the cap is lifted and restored. Contract:
// https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-queryinformationjobobject
func cpuRateOf(job windows.Handle) (flags, rate uint32, err error) {
	var cpu jobCPURate
	var n uint32
	if err := windows.QueryInformationJobObject(job, jobObjectCPURateControlInformation, uintptr(unsafe.Pointer(&cpu)), uint32(unsafe.Sizeof(cpu)), &n); err != nil {
		return 0, 0, err
	}
	return cpu.ControlFlags, cpu.CPURate, nil
}

// SetCapReporter wires the report of a CPU cap that could not be restored (events 105/106).
func SetCapReporter(r CapReporter) { capState.setReporter(r) }

func setCPURate(job windows.Handle, rate uint32) error {
	cpu := jobCPURate{ControlFlags: cpuRateEnable | cpuRateHardCap, CPURate: rate}
	_, err := windows.SetInformationJobObject(job, jobObjectCPURateControlInformation, uintptr(unsafe.Pointer(&cpu)), uint32(unsafe.Sizeof(cpu)))
	return err
}

// Confine places the process in a job object with a hard CPU cap, a committed-memory ceiling, a
// below-normal CPU priority and low I/O priority, so a runaway collector cannot starve a domain controller (spec resource
// limits: <= 5 % of one core, 256 MiB). It is idempotent: the idle enrolment loop calls it on every
// pass and the process must be in exactly one job. Contract:
// https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-setinformationjobobject
func Confine() error {
	confMu.Lock()
	defer confMu.Unlock()
	if confJob != 0 {
		return nil
	}
	// Low I/O priority first (a process attribute, safe to repeat): a failure is returned like any other
	// unapplied resource bound, so the agent never runs unconfined; the read-back proves it took effect.
	if err := setIOPriority(ioPriorityLow); err != nil {
		return err
	}
	if got, err := ioPriorityOf(); err != nil || got != ioPriorityLow {
		if err == nil {
			err = windows.ERROR_INVALID_DATA
		}
		return err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	// The job handle is deliberately kept open for the life of the process: closing it would not lift
	// the limits (KILL_ON_JOB_CLOSE is not set) but Burst needs it to restore the cap.
	if err := setCPURate(job, steadyCPURate); err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	var lim windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	lim.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_PRIORITY_CLASS
	lim.ProcessMemoryLimit = 256 << 20
	lim.BasicLimitInformation.PriorityClass = windows.BELOW_NORMAL_PRIORITY_CLASS
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&lim)), uint32(unsafe.Sizeof(lim))); err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	confJob = job
	capState.arm()
	return nil
}

// Burst lifts the CPU cap until the returned function is called (the memory ceiling and the priority
// stay). It exists for connection set-up only: measured on a domain controller (T-1249), dial, TLS
// handshake and stream open take about 1.3 s uncapped and 25-34 s under the 5 % hard cap, which made
// a freshly enrolled agent wait half a minute to connect. Windows are reference-counted and
// hard-limited to maxLiftTime by a timer inside cpucap.go, whether or not the caller closes them. A
// failed restore is retried, reported to the event log and, past failClosedTime, ends the process so
// the SCM recovery action restarts it capped (cpucap.go). Before Confine (or if lifting
// fails) it is a no-op, never an error: the agent then simply connects slowly, still capped.
func Burst() func() { return capState.begin() }
