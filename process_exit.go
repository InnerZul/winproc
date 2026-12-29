//go:build windows

package winproc

import (
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// ProcessExitCallback é executado quando o processo encerra.
type ProcessExitCallback func()

type processExitState struct {
	mu        sync.Mutex
	callbacks []ProcessExitCallback
	watching  bool
	finished  bool
}

// OnExit registra um callback para ser executado quando o processo encerrar.
// O callback é executado em uma goroutine, inclusive se o processo já tiver
// terminado quando o registro for feito.
func (p *Process) OnExit(callback ProcessExitCallback) {
	if p == nil || callback == nil {
		return
	}

	state := p.getExitState()
	state.mu.Lock()
	if state.finished {
		state.mu.Unlock()
		go callback()
		return
	}

	state.callbacks = append(state.callbacks, callback)
	if state.watching {
		state.mu.Unlock()
		return
	}
	state.watching = true
	state.mu.Unlock()

	go p.monitorExit(state)
}

func (p *Process) getExitState() *processExitState {
	state := (*processExitState)(atomic.LoadPointer(&p.exitStatePtr))
	if state != nil {
		return state
	}

	newState := &processExitState{}
	if atomic.CompareAndSwapPointer(&p.exitStatePtr, nil, unsafe.Pointer(newState)) {
		return newState
	}
	return (*processExitState)(atomic.LoadPointer(&p.exitStatePtr))
}

func (p *Process) monitorExit(state *processExitState) {
	handle, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, uint32(p.pid))
	if err != nil {
		// Se o processo já não existe, OpenProcess falha e notificamos
		// os callbacks registrados.
		p.notifyExit(state)
		return
	}
	defer syscall.CloseHandle(handle)

	// O handle do processo é sinalizado quando o processo termina.
	_, _ = syscall.WaitForSingleObject(handle, syscall.INFINITE)
	p.notifyExit(state)
}

func (p *Process) notifyExit(state *processExitState) {
	state.mu.Lock()
	if state.finished {
		state.mu.Unlock()
		return
	}
	state.finished = true
	callbacks := state.callbacks
	state.callbacks = nil
	state.mu.Unlock()

	for _, callback := range callbacks {
		callback()
	}
}
