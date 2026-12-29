//go:build windows

package winproc

import (
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Process representa um processo Windows e fornece acesso às views da API.
type Process struct {
	pid                int
	name               string
	path               string
	breakpoints        []*Breakpoint
	debugging          uint32
	debugHandle        uint64
	debugDone          chan struct{}
	debugReady         chan error
	stopping           uint32
	stopped            uint32
	inCallback         uint32
	steppingBreakpoint *Breakpoint
	exitStatePtr       unsafe.Pointer
}

// PID retorna o identificador do processo.
func (p *Process) PID() int {
	if p == nil {
		return 0
	}
	return p.pid
}

// Name retorna o nome executável do processo.
func (p *Process) Name() string {
	if p == nil {
		return ""
	}
	return p.name
}

// IsRunning verifica se o processo ainda está em execução.
func (p *Process) IsRunning() (bool, error) {
	if p == nil {
		return false, fmt.Errorf("winproc: processo nulo")
	}
	handle, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, uint32(p.pid))
	if err != nil {
		return false, fmt.Errorf("winproc: OpenProcess(%d): %w", p.pid, err)
	}
	defer syscall.CloseHandle(handle)

	event, err := syscall.WaitForSingleObject(handle, 0)
	if err != nil {
		return false, fmt.Errorf("winproc: WaitForSingleObject(%d): %w", p.pid, err)
	}
	return event == syscall.WAIT_TIMEOUT, nil
}

var queryFullProcessImageNameWProc = kernel32DLL.NewProc("QueryFullProcessImageNameW")

// Path retorna o caminho completo do executável do processo.
func (p *Process) Path() (string, error) {
	if p == nil {
		return "", fmt.Errorf("winproc: processo nulo")
	}
	if p.path != "" {
		return p.path, nil
	}

	const processQueryLimitedInformation = 0x1000
	handle, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(p.pid))
	if err != nil {
		return "", fmt.Errorf("winproc: OpenProcess(%d): %w", p.pid, err)
	}
	defer syscall.CloseHandle(handle)

	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	r, _, callErr := queryFullProcessImageNameWProc.Call(
		uintptr(handle), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return "", fmt.Errorf("winproc: QueryFullProcessImageNameW(%d): %w", p.pid, callErr)
	}
	p.path = syscall.UTF16ToString(buf[:size])
	return p.path, nil
}

// Memory retorna a view de memória do processo.
func (p *Process) Memory() *Memory {
	return &Memory{process: p}
}

// Debugger retorna a view de debug do processo.
func (p *Process) Debugger() *Debugger {
	return &Debugger{process: p}
}

// Functions retorna a view de funções remotas do processo.
func (p *Process) Functions() *Functions {
	return &Functions{process: p}
}

// Modules retorna a view de módulos do processo.
func (p *Process) Modules() *Modules {
	return &Modules{process: p}
}

func (p *Process) enableDebugMode() error {
	if atomic.LoadUint32(&p.debugging) != 0 {
		return nil
	}
	handle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return fmt.Errorf("winproc: abrir processo para debug %d: %w", p.pid, err)
	}
	atomic.StoreUint64(&p.debugHandle, uint64(handle))
	atomic.StoreUint32(&p.debugging, 1)
	atomic.StoreUint32(&p.stopping, 0)
	atomic.StoreUint32(&p.stopped, 0)
	p.debugDone = make(chan struct{})
	p.debugReady = make(chan error, 1)
	go p.debugLoop()
	select {
	case err := <-p.debugReady:
		return err
	case <-time.After(2 * time.Second):
		return fmt.Errorf("winproc: timeout ao anexar o debugger ao processo %d", p.pid)
	}
}

func (p *Process) disableDebugMode() error {
	if atomic.LoadUint32(&p.debugging) == 0 {
		return nil
	}
	atomic.StoreUint32(&p.stopping, 1)
	inCallback := atomic.LoadUint32(&p.inCallback) != 0
	done := p.debugDone

	for _, bp := range p.breakpoints {
		p.removeBreakpoint(bp)
	}
	debugSetProcessKillOnExitProc.Call(uintptr(0))
	if inCallback {
		return nil
	}
	result, _, callErr := debugActiveProcessStopProc.Call(uintptr(p.pid))
	if result == 0 {
		return fmt.Errorf("winproc: DebugActiveProcessStop(%d): %w", p.pid, callErr)
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	p.detachDebuggee()
	return nil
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

func (p *Process) addBreakpoint(address Address, callback BreakpointCallback) *Breakpoint {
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
