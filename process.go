//go:build windows

package winproc

import (
	"fmt"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

type Process struct {
	pid                int
	name               string
	path               string
	createdAt          time.Time
	breakpoints        []*Breakpoint
	debugging          uint32
	debugHandle        uint64
	debugDone          chan struct{}
	stopping           uint32
	stopped            uint32
	inCallback         uint32
	steppingBreakpoint *Breakpoint
	exitStatePtr       unsafe.Pointer
}

func (p Process) PID() int {
	return p.pid
}

func (p Process) Name() string {
	return p.name
}

// IsAlive informa se o processo ainda está em execução.
// Retorna false se o processo terminou ou se não foi possível abrir um handle.
func (p *Process) IsAlive() bool {
	handle, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, uint32(p.pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(handle)

	event, err := syscall.WaitForSingleObject(handle, 0)
	return err == nil && event == syscall.WAIT_TIMEOUT
}

var queryFullProcessImageNameWProc = kernel32DLL.NewProc("QueryFullProcessImageNameW")

func (p *Process) Path() (string, error) {
	if p.path != "" {
		return p.path, nil
	}
	const processQueryLimitedInformation = 0x1000
	handle, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(p.pid))
	if err != nil {
		return "", fmt.Errorf("abrir processo %d: %w", p.pid, err)
	}
	defer syscall.CloseHandle(handle)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, callErr := queryFullProcessImageNameWProc.Call(
		uintptr(handle), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return "", fmt.Errorf("QueryFullProcessImageNameW falhou para processo %d: %v", p.pid, callErr)
	}
	p.path = syscall.UTF16ToString(buf[:size])
	return p.path, nil
}

func (p Process) CreatedAt() (time.Time, error) {
	if !p.createdAt.IsZero() {
		return p.createdAt, nil
	}
	const processQueryLimitedInformation = 0x1000
	handle, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(p.pid))
	if err != nil {
		return time.Time{}, fmt.Errorf("abrir processo %d: %w", p.pid, err)
	}
	defer syscall.CloseHandle(handle)

	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}, fmt.Errorf("obter data de criação do processo %d: %w", p.pid, err)
	}
	p.createdAt = time.Unix(0, creation.Nanoseconds()).Local()
	return p.createdAt, nil
}

func FindProcessesByName(name string) []*Process {
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil || snapshot == syscall.InvalidHandle {
		return []*Process{}
	}
	defer syscall.CloseHandle(snapshot)

	processes := []*Process{}
	var processEntry syscall.ProcessEntry32
	processEntry.Size = uint32(unsafe.Sizeof(processEntry))
	err = syscall.Process32First(snapshot, &processEntry)
	for err == nil {
		processName := processNameFromEntry(processEntry)
		if strings.EqualFold(processName, name) {
			processes = append(processes, &Process{pid: int(processEntry.ProcessID), name: processName})
		}
		processEntry.Size = uint32(unsafe.Sizeof(processEntry))
		err = syscall.Process32Next(snapshot, &processEntry)
	}
	return processes
}

func (p *Process) EnableDebugMode() {
	if atomic.LoadUint32(&p.debugging) != 0 {
		return
	}
	handle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return
	}
	atomic.StoreUint64(&p.debugHandle, uint64(handle))
	atomic.StoreUint32(&p.debugging, 1)
	atomic.StoreUint32(&p.stopping, 0)
	atomic.StoreUint32(&p.stopped, 0)
	p.debugDone = make(chan struct{})
	go p.debugLoop()
}

func (p *Process) DisableDebugMode() {
	if atomic.LoadUint32(&p.debugging) == 0 {
		return
	}
	atomic.StoreUint32(&p.stopping, 1)
	inCallback := atomic.LoadUint32(&p.inCallback) != 0
	done := p.debugDone

	for _, bp := range p.breakpoints {
		p.removeBreakpoint(bp)
	}
	debugSetProcessKillOnExitProc.Call(uintptr(0))
	if inCallback {
		// The debug loop is the caller: detach after Resume, not here.
		return
	}
	debugActiveProcessStopProc.Call(uintptr(p.pid))
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	p.detachDebuggee()
}

func (p *Process) isStopping() bool {
	return atomic.LoadUint32(&p.stopping) != 0
}

func (p *Process) detachDebuggee() {
	handle := atomic.LoadUint64(&p.debugHandle)
	if atomic.LoadUint32(&p.stopped) != 0 || handle == 0 {
		return
	}
	atomic.StoreUint32(&p.stopped, 1)
	atomic.StoreUint64(&p.debugHandle, 0)
	atomic.StoreUint32(&p.debugging, 0)
	debugSetProcessKillOnExitProc.Call(uintptr(0))
	debugActiveProcessStopProc.Call(uintptr(p.pid))
	syscall.CloseHandle(syscall.Handle(handle))
}

func (p *Process) AddBreakpoint(address Address, callback BreakpointCallback) *Breakpoint {
	bp := &Breakpoint{
		address:  address,
		enabled:  true,
		Callback: callback,
		process:  p,
	}
	p.breakpoints = append(p.breakpoints, bp)
	if atomic.LoadUint32(&p.debugging) != 0 {
		p.applyBreakpoint(bp)
	}
	return bp
}
