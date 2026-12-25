//go:build windows

package winproc

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	loadLibraryAProc      = kernel32DLL.NewProc("LoadLibraryA")
	getExitCodeThreadProc = kernel32DLL.NewProc("GetExitCodeThread")
)

// LoadLibraryInRemoteProcess loads a DLL into the target process and returns
// the low 32 bits of the remote HMODULE (the thread's exit code). If the DLL
// is already loaded, Windows only increments the reference count and returns
// the same handle — the call serves to ensure loading in an idempotent way.
// Generic: can be used to inject any DLL into the target process.
func (p Process) LoadLibraryInRemoteProcess(dllPath string) (uintptr, error) {
	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(processHandle)

	pathBuffer := allocateString(processHandle, dllPath)
	if pathBuffer == 0 {
		return 0, fmt.Errorf("failed to allocate DLL path in target process")
	}
	defer freeMemory(processHandle, pathBuffer)

	threadHandle, _, _ := createRemoteThreadProc.Call(
		uintptr(processHandle), 0, 0, loadLibraryAProc.Addr(), pathBuffer, 0, 0)
	if threadHandle == 0 {
		return 0, fmt.Errorf("CreateRemoteThread failed to load DLL")
	}
	defer syscall.CloseHandle(syscall.Handle(threadHandle))

	waitResult, _, _ := waitForSingleObjectProc.Call(threadHandle, invokeTimeoutMs)
	if waitResult != waitObject0 {
		return 0, fmt.Errorf("timeout loading DLL %s", dllPath)
	}

	var exitCode uint32
	ret, _, _ := getExitCodeThreadProc.Call(threadHandle, uintptr(unsafe.Pointer(&exitCode)))
	if ret == 0 {
		return 0, fmt.Errorf("GetExitCodeThread failed")
	}
	if exitCode == 0 {
		return 0, fmt.Errorf("LoadLibraryA failed for %s", dllPath)
	}
	return uintptr(exitCode), nil
}
