package winproc

type BreakpointCallback func(bpContext BreakpointContext)

type Breakpoint struct {
	address      Address
	enabled      bool
	Callback     BreakpointCallback
	originalByte byte
	applied      bool
	process      *Process
}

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

func (bp *Breakpoint) Enabled() bool {
	return bp.enabled
}

func (bp *Breakpoint) SetEnabled(enabled bool) {
	bp.enabled = enabled
	if bp.process == nil {
		return
	}
	if enabled {
		bp.process.applyBreakpoint(bp)
	} else {
		bp.process.removeBreakpoint(bp)
	}
}

func (bp *Breakpoint) Address() Address {
	return bp.address
}
