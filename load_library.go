//go:build windows

package winproc

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	loadLibraryWProc      = kernel32DLL.NewProc("LoadLibraryW")
	freeLibraryProc       = kernel32DLL.NewProc("FreeLibrary")
	getExitCodeThreadProc = kernel32DLL.NewProc("GetExitCodeThread")
)

func loadLibraryRemote(p *Process, dllPath string) error {
	if p == nil {
		return fmt.Errorf("winproc: processo nulo")
	}
	if dllPath == "" {
		return fmt.Errorf("winproc: caminho da DLL vazio")
	}
	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return fmt.Errorf("winproc: OpenProcess(%d): %w", p.pid, err)
	}
	buffer := allocateUTF16String(processHandle, dllPath)
	syscall.CloseHandle(processHandle)
	if buffer == 0 {
		return fmt.Errorf("winproc: não foi possível alocar o caminho da DLL no processo remoto")
	}
	defer func() {
		handle, openErr := openProcessHandleWithAccess(p.pid, processAllAccess)
		if openErr == nil {
			freeMemory(handle, buffer)
			syscall.CloseHandle(handle)
		}
	}()

	exitCode, err := p.callRemoteFunction(loadLibraryWProc.Addr(), buffer)
	if err != nil {
		return fmt.Errorf("winproc: LoadLibraryW: %w", err)
	}
	if exitCode == 0 {
		return fmt.Errorf("winproc: LoadLibraryW não carregou %s", dllPath)
	}
	return nil
}

func allocateUTF16String(processHandle syscall.Handle, value string) uintptr {
	data, err := syscall.UTF16FromString(value)
	if err != nil {
		return 0
	}
	bytes := make([]byte, len(data)*2)
	for i, char := range data {
		binary.LittleEndian.PutUint16(bytes[i*2:], char)
	}
	address := allocateMemory(processHandle, uintptr(len(bytes)))
	if address == 0 {
		return 0
	}
	var written uintptr
	result, _, _ := writeProcessMemoryProc.Call(
		uintptr(processHandle), address, uintptr(unsafe.Pointer(&bytes[0])), uintptr(len(bytes)), uintptr(unsafe.Pointer(&written)))
	if result == 0 || written != uintptr(len(bytes)) {
		freeMemory(processHandle, address)
		return 0
	}
	return address
}

func freeLibraryRemote(p *Process, baseAddress uintptr) error {
	if p == nil {
		return fmt.Errorf("winproc: processo nulo")
	}
	if baseAddress == 0 {
		return fmt.Errorf("winproc: módulo com base nula")
	}
	exitCode, err := p.callRemoteFunction(freeLibraryProc.Addr(), baseAddress)
	if err != nil {
		return fmt.Errorf("winproc: FreeLibrary: %w", err)
	}
	if exitCode == 0 {
		return fmt.Errorf("winproc: FreeLibrary não liberou o módulo")
	}
	return nil
}
