//go:build windows

package winproc

import (
	"fmt"
	"sync/atomic"
)

// Debugger é a view de debug de um processo.
type Debugger struct {
	process *Process
}

// Attach anexa o debugger ao processo.
func (d *Debugger) Attach() error {
	if d == nil || d.process == nil {
		return fmt.Errorf("winproc: processo nulo")
	}
	if err := d.process.enableDebugMode(); err != nil {
		return err
	}
	if atomic.LoadUint32(&d.process.debugging) == 0 {
		return fmt.Errorf("winproc: não foi possível anexar o debugger ao processo %d", d.process.pid)
	}
	return nil
}

// Detach desanexa o debugger do processo.
func (d *Debugger) Detach() error {
	if d == nil || d.process == nil {
		return fmt.Errorf("winproc: processo nulo")
	}
	return d.process.disableDebugMode()
}

// AddBreakpoint registra um breakpoint no endereço informado.
func (d *Debugger) AddBreakpoint(address Address, callback BreakpointCallback) (*Breakpoint, error) {
	if d == nil || d.process == nil {
		return nil, fmt.Errorf("winproc: processo nulo")
	}
	if address.IsZero() {
		return nil, fmt.Errorf("winproc: endereço de breakpoint nulo")
	}
	bp := d.process.addBreakpoint(address, callback)
	if atomic.LoadUint32(&d.process.debugging) != 0 && !bp.applied {
		return bp, fmt.Errorf("winproc: não foi possível aplicar o breakpoint em %s", address)
	}
	return bp, nil
}
