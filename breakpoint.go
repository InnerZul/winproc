//go:build windows

package winproc

import (
	"fmt"
	"sync/atomic"
)

// BreakpointCallback recebe o contexto de um breakpoint.
type BreakpointCallback func(bpContext BreakpointContext)

// Breakpoint representa um breakpoint em um processo.
type Breakpoint struct {
	address      Address
	enabled      bool
	Callback     BreakpointCallback
	originalByte byte
	applied      bool
	process      *Process
}

// BreakpointContext contém o estado da thread no momento do breakpoint.
type BreakpointContext struct {
	Breakpoint *Breakpoint
	RAX        uintptr
	RBX        uintptr
	RCX        uintptr
	RDX        uintptr
	RDI        uintptr
	R8         uintptr
	R9         uintptr
	RIP        uintptr
	Resume     func()
}

// Enabled informa se o breakpoint está habilitado.
func (bp *Breakpoint) Enabled() bool {
	return bp != nil && bp.enabled
}

// Address retorna o endereço do breakpoint.
func (bp *Breakpoint) Address() Address {
	if bp == nil {
		return Address{}
	}
	return bp.address
}

// Enable habilita o breakpoint.
func (bp *Breakpoint) Enable() error {
	return bp.setEnabled(true)
}

// Disable desabilita o breakpoint.
func (bp *Breakpoint) Disable() error {
	return bp.setEnabled(false)
}

// Remove remove o breakpoint do processo.
func (bp *Breakpoint) Remove() error {
	if bp == nil || bp.process == nil {
		return fmt.Errorf("winproc: breakpoint sem processo")
	}
	bp.process.removeBreakpoint(bp)
	if bp.applied {
		return fmt.Errorf("winproc: não foi possível remover o breakpoint em %s", bp.address)
	}
	process := bp.process
	for i, candidate := range process.breakpoints {
		if candidate == bp {
			process.breakpoints = append(process.breakpoints[:i], process.breakpoints[i+1:]...)
			break
		}
	}
	bp.enabled = false
	bp.process = nil
	return nil
}

func (bp *Breakpoint) setEnabled(enabled bool) error {
	if bp == nil || bp.process == nil {
		return fmt.Errorf("winproc: breakpoint sem processo")
	}
	bp.enabled = enabled
	if !enabled {
		bp.process.removeBreakpoint(bp)
		if bp.applied {
			bp.enabled = true
			return fmt.Errorf("winproc: não foi possível desabilitar o breakpoint em %s", bp.address)
		}
		return nil
	}
	if atomic.LoadUint32(&bp.process.debugging) != 0 && !bp.applied {
		bp.process.applyBreakpoint(bp)
		if !bp.applied {
			return fmt.Errorf("winproc: não foi possível aplicar o breakpoint em %s", bp.address)
		}
	}
	return nil
}
