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
	createdAt          time.Time
	breakpoints        []*Breakpoint
	debugging          uint32
	debugHandle        uint64
	debugDone          chan struct{}
	stopping           uint32
	stopped            uint32
	inCallback         uint32
	steppingBreakpoint *Breakpoint
	// ThreadAttachAddress/ThreadDetachAddress são os endereços em memória de
	// il2cpp_thread_attach/il2cpp_thread_detach (exportados do GameAssembly).
	// Quando defined, o trampoline de InvokeMethod registra a thread remota no
	// runtime IL2CPP antes de chamar o método, inicializando o TLS da thread.
	ThreadAttachAddress Address
	ThreadDetachAddress Address
}

func (p Process) PID() int {
	return p.pid
}

func (p Process) Name() string {
	return p.name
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
