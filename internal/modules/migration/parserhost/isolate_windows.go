//go:build windows

package parserhost

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SandboxStage is the Linux launcher stage; Windows confines the child from outside, at its creation.
func SandboxStage([]string) {}

// The AppContainer the parser runs in. It is given no capability, so it has no network access and no
// write access to anything outside its own container folder.
const appContainerName = "activediq.migration-parser"

const (
	attrSecurityCapabilities = 0x00020009 // PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
	tokenIsAppContainer      = 29         // TOKEN_INFORMATION_CLASS TokenIsAppContainer
	cpuRateEnable            = 0x1
	cpuRateHardCap           = 0x4
	hresultAlreadyExists     = 0x800700B7
)

type securityCapabilities struct {
	appContainerSID *windows.SID
	capabilities    *windows.SIDAndAttributes
	capabilityCount uint32
	reserved        uint32
}

type cpuRate struct{ controlFlags, cpuRate uint32 }

var (
	userenv       = windows.NewLazySystemDLL("userenv.dll")
	createProfile = userenv.NewProc("CreateAppContainerProfile")
	deriveSID     = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
)

func appContainerSID() (*windows.SID, error) {
	if err := errors.Join(createProfile.Find(), deriveSID.Find()); err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(appContainerName)
	if err != nil {
		return nil, err
	}
	var sid *windows.SID
	hr, _, _ := createProfile.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)),
		0, 0, uintptr(unsafe.Pointer(&sid)))
	if uint32(hr) == hresultAlreadyExists {
		hr, _, _ = deriveSID.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid)))
	}
	if uint32(hr) != 0 {
		return nil, fmt.Errorf("AppContainer profile: HRESULT 0x%08x", uint32(hr))
	}
	return sid, nil
}

// newJob makes the Job Object of one child with every limit set.
func newJob(l Limits) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("create the job object: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
				windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
			ActiveProcessLimit: 1,
		},
		ProcessMemoryLimit: uintptr(l.MemoryBytes),
	}
	rate := cpuRate{cpuRateEnable | cpuRateHardCap, uint32(max(1, min(10_000, l.CPUs*10_000/runtime.NumCPU())))}
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err == nil {
		_, err = windows.SetInformationJobObject(job, windows.JobObjectCpuRateControlInformation,
			uintptr(unsafe.Pointer(&rate)), uint32(unsafe.Sizeof(rate)))
	}
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("set the job object limits: %w", err)
	}
	return job, nil
}

type windowsChild struct {
	mu            sync.Mutex // guards the handles against kill after finish
	job, process  windows.Handle
	in, out, errR *os.File
	diag          *diagnostics
	copied        chan struct{}
	limit         int64
	once          sync.Once
}

func (c *windowsChild) stdin() io.WriteCloser { return c.in }
func (c *windowsChild) stdout() io.Reader     { return c.out }

func (c *windowsChild) kill() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.job != 0 {
		_ = windows.TerminateJobObject(c.job, 1)
	}
}

func (c *windowsChild) finish() (clean bool, limit, diagnostic string, err error) {
	c.once.Do(func() {
		if ev, werr := windows.WaitForSingleObject(c.process, 2_000); werr != nil || ev != windows.WAIT_OBJECT_0 {
			c.kill()
			_, err = windows.WaitForSingleObject(c.process, windows.INFINITE)
		}
		var code uint32
		clean = windows.GetExitCodeProcess(c.process, &code) == nil && code == 0
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		if !clean && windows.QueryInformationJobObject(c.job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil) == nil &&
			int64(info.PeakProcessMemoryUsed) >= c.limit-c.limit/10 {
			limit = LimitMemory
		}
		c.mu.Lock()
		err = errors.Join(err, windows.CloseHandle(c.job), windows.CloseHandle(c.process))
		c.job = 0
		c.mu.Unlock()
		<-c.copied
		_ = c.in.Close()
		_ = c.out.Close()
		_ = c.errR.Close()
	})
	return clean, limit, c.diag.String(), err
}

// pipe returns a pipe of which only the child's end is inheritable.
func pipe(childReads bool) (parent *os.File, childEnd windows.Handle, err error) {
	var r, w windows.Handle
	if err := windows.CreatePipe(&r, &w, nil, 0); err != nil {
		return nil, 0, err
	}
	mine, theirs := r, w
	if childReads {
		mine, theirs = w, r
	}
	if err := windows.SetHandleInformation(theirs, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		_, _ = windows.CloseHandle(r), windows.CloseHandle(w)
		return nil, 0, err
	}
	return os.NewFile(uintptr(mine), "parser-pipe"), theirs, nil
}

func environment(vars []string) []uint16 {
	slices.Sort(vars)
	var block []uint16
	for _, v := range vars {
		block = append(append(block, utf16.Encode([]rune(v))...), 0)
	}
	return append(block, 0)
}

// launch creates the parser suspended in an AppContainer, puts it into its Job Object, verifies both and
// only then lets it run its first instruction.
func launch(binary string, l Limits) (child, error) {
	sid, err := appContainerSID()
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.FreeSid(sid) }()
	job, err := newJob(l)
	if err != nil {
		return nil, err
	}
	c := &windowsChild{job: job, diag: &diagnostics{}, copied: make(chan struct{}), limit: l.MemoryBytes}
	var childEnds []windows.Handle
	var parents []*os.File
	ok := false
	defer func() {
		for _, h := range childEnds {
			_ = windows.CloseHandle(h)
		}
		if !ok {
			for _, f := range parents {
				_ = f.Close()
			}
			_ = windows.CloseHandle(job)
		}
	}()
	for _, childReads := range []bool{true, false, false} {
		p, h, err := pipe(childReads)
		if err != nil {
			return nil, fmt.Errorf("create the parser pipes: %w", err)
		}
		parents, childEnds = append(parents, p), append(childEnds, h)
	}

	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	caps := securityCapabilities{appContainerSID: sid}
	if err := attrs.Update(attrSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
		return nil, fmt.Errorf("set the AppContainer attribute: %w", err)
	}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&childEnds[0]),
		uintptr(len(childEnds))*unsafe.Sizeof(childEnds[0])); err != nil {
		return nil, fmt.Errorf("set the handle list: %w", err)
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = childEnds[0], childEnds[1], childEnds[2]

	app, err := windows.UTF16PtrFromString(binary)
	if err != nil {
		return nil, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{binary}))
	if err != nil {
		return nil, err
	}
	env := environment([]string{"GOMAXPROCS=" + strconv.Itoa(l.CPUs), "GOMEMLIMIT=" + strconv.FormatInt(l.MemoryBytes/10*9, 10),
		"SystemRoot=" + os.Getenv("SystemRoot")})
	var pi windows.ProcessInformation
	const flags = windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT
	if err := windows.CreateProcess(app, line, nil, nil, true, flags, &env[0], nil, &si.StartupInfo, &pi); err != nil {
		return nil, fmt.Errorf("create the parser process: %w", err)
	}
	defer func() {
		_ = windows.CloseHandle(pi.Thread)
		if !ok {
			_ = windows.TerminateProcess(pi.Process, 1)
			_ = windows.CloseHandle(pi.Process)
		}
	}()
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		return nil, fmt.Errorf("assign the parser to its job object: %w", err)
	}
	var token windows.Token
	if err := windows.OpenProcessToken(pi.Process, windows.TOKEN_QUERY, &token); err != nil {
		return nil, fmt.Errorf("open the parser token: %w", err)
	}
	defer token.Close()
	var isContainer, n uint32
	if err := windows.GetTokenInformation(token, tokenIsAppContainer, (*byte)(unsafe.Pointer(&isContainer)),
		uint32(unsafe.Sizeof(isContainer)), &n); err != nil || isContainer == 0 {
		return nil, fmt.Errorf("the parser is not in an AppContainer: %w", err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		return nil, fmt.Errorf("resume the parser: %w", err)
	}
	ok = true
	c.process, c.in, c.out, c.errR = pi.Process, parents[0], parents[1], parents[2]
	go func() {
		defer close(c.copied)
		_, _ = io.Copy(c.diag, c.errR)
	}()
	return c, nil
}
