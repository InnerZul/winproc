//go:build windows

package winproc

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	processVMRead                    = 0x0010
	processVMWrite                   = 0x0020
	processVMOperation               = 0x0008
	processAllAccess                 = 0x001F0FFF
	threadGetContext                 = 0x00000008
	threadSetContext                 = 0x00000010
	debugEventException              = 1
	debugEventCreateProcess          = 3
	debugEventExitProcess            = 5
	exceptionBreakpoint              = 0x80000003
	exceptionSingleStep              = 0x80000004
	debugContinue                    = 0x00010002
	debugContinueExceptionNotHandled = 0x80010001
	contextControl                   = 0x100001
	contextInteger                   = 0x100002
	trapFlag                         = 0x100
	infiniteWait                     = 0xFFFFFFFF
	breakpointByte                   = 0xCC
)

type debugEvent struct {
	Type                 uint32
	ProcessID            uint32
	ThreadID             uint32
	padding1             uint32
	ExceptionCode        uint32
	ExceptionFlags       uint32
	ExceptionRecord      uintptr
	ExceptionAddress     uintptr
	NumberParameters     uint32
	padding2             uint32
	ExceptionInformation [15]uint64
	FirstChance          uint32
	padding3             uint32
}

type threadContext struct {
	P1Home       uint64
	P2Home       uint64
	P3Home       uint64
	P4Home       uint64
	P5Home       uint64
	P6Home       uint64
	ContextFlags uint32
	MxCsr        uint32
	SegCs        uint16
	SegDs        uint16
	SegEs        uint16
	SegFs        uint16
	SegGs        uint16
	SegSs        uint16
	EFlags       uint32
	Dr0          uint64
	Dr1          uint64
	Dr2          uint64
	Dr3          uint64
	Dr6          uint64
	Dr7          uint64
	Rax          uint64
	Rcx          uint64
	Rdx          uint64
	Rbx          uint64
	Rsp          uint64
	Rbp          uint64
	Rsi          uint64
	Rdi          uint64
	R8           uint64
	R9           uint64
	R10          uint64
	R11          uint64
	R12          uint64
	R13          uint64
	R14          uint64
	R15          uint64
	Rip          uint64
	padding2     [1232 - 0x100]byte
}

var kernel32DLL = syscall.NewLazyDLL("kernel32.dll")
var virtualQueryExProc = kernel32DLL.NewProc("VirtualQueryEx")
var readProcessMemoryProc = kernel32DLL.NewProc("ReadProcessMemory")
var writeProcessMemoryProc = kernel32DLL.NewProc("WriteProcessMemory")
var virtualProtectExProc = kernel32DLL.NewProc("VirtualProtectEx")
var debugActiveProcessProc = kernel32DLL.NewProc("DebugActiveProcess")
var debugActiveProcessStopProc = kernel32DLL.NewProc("DebugActiveProcessStop")
var debugSetProcessKillOnExitProc = kernel32DLL.NewProc("DebugSetProcessKillOnExit")
var waitForDebugEventProc = kernel32DLL.NewProc("WaitForDebugEvent")
var continueDebugEventProc = kernel32DLL.NewProc("ContinueDebugEvent")
var openThreadProc = kernel32DLL.NewProc("OpenThread")
var getThreadContextProc = kernel32DLL.NewProc("GetThreadContext")
var setThreadContextProc = kernel32DLL.NewProc("SetThreadContext")

func processNameFromEntry(processEntry syscall.ProcessEntry32) string {
	return syscall.UTF16ToString(processEntry.ExeFile[:])
}

func openProcessHandle(processID int) (syscall.Handle, error) {
	return openProcessHandleWithAccess(processID, syscall.PROCESS_QUERY_INFORMATION|processVMRead)
}

func openProcessHandleWithAccess(processID int, access uint32) (syscall.Handle, error) {
	return syscall.OpenProcess(access, false, uint32(processID))
}

func (p *Process) debugLoop() {
	runtime.LockOSThread()
	defer func() {
		if p.debugDone != nil {
			close(p.debugDone)
			p.debugDone = nil
		}
	}()
	// Attach on this thread: WaitForDebugEvent and ContinueDebugEvent
	// must run on the same OS thread that called DebugActiveProcess.
	result, _, callErr := debugActiveProcessProc.Call(uintptr(p.pid))
	if result == 0 {
		atomic.StoreUint32(&p.debugging, 0)
		atomic.StoreUint32(&p.stopped, 1)
		if handle := atomic.SwapUint64(&p.debugHandle, 0); handle != 0 {
			syscall.CloseHandle(syscall.Handle(handle))
		}
		if p.debugReady != nil {
			p.debugReady <- fmt.Errorf("winproc: DebugActiveProcess(%d): %v", p.pid, callErr)
		}
		return
	}
	if p.debugReady != nil {
		p.debugReady <- nil
	}
	// Keep the debuggee alive when this process exits.
	debugSetProcessKillOnExitProc.Call(uintptr(0))
	for _, bp := range p.breakpoints {
		p.applyBreakpoint(bp)
	}
	for {
		if p.isStopping() {
			p.detachDebuggee()
			return
		}
		var debugEvent debugEvent
		result, _, _ := waitForDebugEventProc.Call(uintptr(unsafe.Pointer(&debugEvent)), uintptr(infiniteWait))
		if result == 0 {
			if p.isStopping() {
				p.detachDebuggee()
				return
			}
			continue
		}
		if debugEvent.Type == debugEventCreateProcess {
			// CREATE_PROCESS_DEBUG_EVENT: hFile is the first word of the union.
			hFile := *(*uintptr)(unsafe.Pointer(&debugEvent.ExceptionCode))
			if hFile != 0 {
				syscall.CloseHandle(syscall.Handle(hFile))
			}
		}
		if debugEvent.Type == debugEventExitProcess {
			p.detachDebuggee()
			return
		}
		switch debugEvent.Type {
		case debugEventException:
			switch debugEvent.ExceptionCode {
			case exceptionBreakpoint:
				p.handleBreakpointHit(debugEvent)
			case exceptionSingleStep:
				p.handleSingleStep(debugEvent)
			default:
				continueDebugEvent(debugEvent, debugContinueExceptionNotHandled)
			}
		default:
			continueDebugEvent(debugEvent, debugContinue)
		}
	}
}

func continueDebugEvent(debugEvent debugEvent, status uint32) {
	_, _, _ = continueDebugEventProc.Call(uintptr(debugEvent.ProcessID), uintptr(debugEvent.ThreadID), uintptr(status))
}

func (p *Process) findBreakpoint(address uintptr) *Breakpoint {
	for _, bp := range p.breakpoints {
		if bp.applied && bp.address.value == address {
			return bp
		}
	}
	return nil
}

func (p *Process) handleBreakpointHit(debugEvent debugEvent) {
	bp := p.findBreakpoint(debugEvent.ExceptionAddress)
	if bp == nil || !bp.enabled {
		continueDebugEvent(debugEvent, debugContinue)
		return
	}

	threadHandle, err := openThreadHandle(debugEvent.ThreadID)
	if err != nil {
		continueDebugEvent(debugEvent, debugContinue)
		return
	}
	defer syscall.CloseHandle(threadHandle)

	threadContext, ok := getThreadContext(threadHandle)
	if !ok {
		continueDebugEvent(debugEvent, debugContinue)
		return
	}

	resumed := false
	resume := func() {
		if resumed {
			return
		}
		resumed = true
		p.writeBreakpointByte(bp, bp.originalByte)
		threadContext.Rip = uint64(bp.address.value)
		threadContext.EFlags |= trapFlag
		setThreadContext(threadHandle, threadContext)
		p.steppingBreakpoint = bp
		continueDebugEvent(debugEvent, debugContinue)
	}

	if bp.Callback != nil {
		atomic.StoreUint32(&p.inCallback, 1)
		bp.Callback(BreakpointContext{
			Breakpoint: bp,
			RAX:        uintptr(threadContext.Rax),
			RBX:        uintptr(threadContext.Rbx),
			RCX:        uintptr(threadContext.Rcx),
			RDX:        uintptr(threadContext.Rdx),
			RDI:        uintptr(threadContext.Rdi),
			R8:         uintptr(threadContext.R8),
			R9:         uintptr(threadContext.R9),
			RIP:        bp.address.value,
			Resume:     resume,
		})
		atomic.StoreUint32(&p.inCallback, 0)
		return
	}

	resume()
}

func (p *Process) handleSingleStep(debugEvent debugEvent) {
	bp := p.steppingBreakpoint
	p.steppingBreakpoint = nil
	if bp == nil {
		continueDebugEvent(debugEvent, debugContinue)
		return
	}

	threadHandle, err := openThreadHandle(debugEvent.ThreadID)
	if err == nil {
		if threadContext, ok := getThreadContext(threadHandle); ok {
			threadContext.EFlags &^= trapFlag
			setThreadContext(threadHandle, threadContext)
		}
		syscall.CloseHandle(threadHandle)
	}
	if bp.enabled {
		p.writeBreakpointByte(bp, breakpointByte)
	}
	continueDebugEvent(debugEvent, debugContinue)
}

func (p *Process) applyBreakpoint(bp *Breakpoint) {
	if bp == nil || !bp.enabled || bp.applied {
		return
	}

	handle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(handle)

	buffer, bytesRead := readProcessMemory(handle, bp.address.value, 1)
	if bytesRead != 1 {
		return
	}
	bp.originalByte = buffer[0]
	if p.writeBreakpointByteWithHandle(handle, bp, breakpointByte) {
		bp.applied = true
	}
}

func (p *Process) removeBreakpoint(bp *Breakpoint) {
	if bp == nil || !bp.applied {
		return
	}
	if p.writeBreakpointByte(bp, bp.originalByte) {
		bp.applied = false
	}
}

func (p *Process) writeBreakpointByte(bp *Breakpoint, value byte) bool {
	handle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(handle)
	return p.writeBreakpointByteWithHandle(handle, bp, value)
}

func (p *Process) writeBreakpointByteWithHandle(handle syscall.Handle, bp *Breakpoint, value byte) bool {
	var oldProtect uint32
	result, _, _ := virtualProtectExProc.Call(uintptr(handle), bp.address.value, 1, uintptr(syscall.PAGE_EXECUTE_READWRITE), uintptr(unsafe.Pointer(&oldProtect)))
	if result == 0 {
		return false
	}

	var bytesWritten uintptr
	_, _, _ = writeProcessMemoryProc.Call(uintptr(handle), bp.address.value, uintptr(unsafe.Pointer(&value)), 1, uintptr(unsafe.Pointer(&bytesWritten)))
	_, _, _ = virtualProtectExProc.Call(uintptr(handle), bp.address.value, 1, uintptr(oldProtect), uintptr(unsafe.Pointer(&oldProtect)))
	return bytesWritten == 1
}

func openThreadHandle(threadID uint32) (syscall.Handle, error) {
	handle, _, lastErr := openThreadProc.Call(uintptr(threadGetContext|threadSetContext), 0, uintptr(threadID))
	if handle == 0 {
		return 0, lastErr
	}
	return syscall.Handle(handle), nil
}

func getThreadContext(threadHandle syscall.Handle) (threadContext, bool) {
	var context threadContext
	context.ContextFlags = contextControl | contextInteger
	result, _, _ := getThreadContextProc.Call(uintptr(threadHandle), uintptr(unsafe.Pointer(&context)))
	return context, result != 0
}

func setThreadContext(threadHandle syscall.Handle, context threadContext) bool {
	result, _, _ := setThreadContextProc.Call(uintptr(threadHandle), uintptr(unsafe.Pointer(&context)))
	return result != 0
}
