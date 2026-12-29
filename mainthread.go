//go:build windows

package winproc

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	mainThreadHookMessage = 0x8000 + 0x100
	gwOwner               = 4
	smtoBlock             = 0x0001
	mainThreadHookDllName = "MainThreadHook.dll"
)

var (
	user32DLL                    = syscall.NewLazyDLL("user32.dll")
	enumWindowsProc              = user32DLL.NewProc("EnumWindows")
	getWindowThreadProcessIdProc = user32DLL.NewProc("GetWindowThreadProcessId")
	getWindowProc                = user32DLL.NewProc("GetWindow")
	isWindowVisibleProc          = user32DLL.NewProc("IsWindowVisible")
	postMessageProc              = user32DLL.NewProc("PostMessageW")
	sendMessageTimeoutProc       = user32DLL.NewProc("SendMessageTimeoutW")
	psapiDLL                     = syscall.NewLazyDLL("psapi.dll")
	enumProcessModulesProc       = psapiDLL.NewProc("EnumProcessModules")
	getModuleBaseNameProc        = psapiDLL.NewProc("GetModuleBaseNameW")
)

// invokeMethodCustomOnMainThread executa uma chamada na thread principal.
func (p *Process) invokeMethodCustomOnMainThread(address Address, params []any, config CallOptions) RemoteValue {
	if p == nil {
		return RemoteValue{err: fmt.Errorf("winproc: processo nulo")}
	}
	if len(params) > maxInvokeParams {
		return remoteValueError(p, fmt.Errorf("winproc: máximo de %d parâmetros por chamada", maxInvokeParams))
	}

	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return remoteValueError(p, fmt.Errorf("winproc: OpenProcess(%d): %w", p.pid, err))
	}
	defer syscall.CloseHandle(processHandle)

	values, stringBuffers, ok := convertInvokeParams(processHandle, params)
	defer func() {
		for _, buffer := range stringBuffers {
			freeMemory(processHandle, buffer)
		}
	}()
	if !ok {
		return remoteValueError(p, fmt.Errorf("winproc: falha ao converter os parâmetros da chamada"))
	}

	trampoline := allocateMemory(processHandle, trampolineSize)
	if trampoline == 0 {
		return remoteValueError(p, fmt.Errorf("winproc: VirtualAllocEx falhou para o trampoline"))
	}
	defer freeMemory(processHandle, trampoline)

	argsBlock := trampoline + argsBlockOffset
	resultSlot := argsBlock + uintptr(len(values)*8)
	xmmSlot := resultSlot + 8
	savedRspSlot := xmmSlot + 8
	doneSlot := savedRspSlot + 8

	code := buildTrampoline(trampoline, address.value, argsBlock, resultSlot, xmmSlot, savedRspSlot, values, config)
	if !writeProcessMemory(processHandle, trampoline, code) {
		return remoteValueError(p, fmt.Errorf("winproc: WriteProcessMemory falhou para o trampoline"))
	}

	argsBytes := make([]byte, len(values)*8)
	for i, value := range values {
		bits := value.intVal
		if value.isFloat {
			bits = math.Float64bits(value.floatVal)
		}
		binary.LittleEndian.PutUint64(argsBytes[i*8:], bits)
	}
	if !writeProcessMemory(processHandle, argsBlock, argsBytes) {
		return remoteValueError(p, fmt.Errorf("winproc: WriteProcessMemory falhou para os parâmetros"))
	}

	dllPath := config.DllPath
	if dllPath == "" {
		dllPath = findMainThreadHookDll()
		if dllPath == "" {
			return remoteValueError(p, fmt.Errorf("winproc: MainThreadHook.dll não encontrado"))
		}
	}
	if _, err := p.Modules().Load(dllPath); err != nil {
		return remoteValueError(p, fmt.Errorf("winproc: carregar MainThreadHook.dll: %w", err))
	}

	module, err := p.Modules().FindByName(mainThreadHookDllName)
	if err != nil {
		return remoteValueError(p, fmt.Errorf("winproc: localizar MainThreadHook.dll: %w", err))
	}
	exportOffset, err := localExportOffset(dllPath, "InstallMainThreadHook")
	if err != nil {
		return remoteValueError(p, fmt.Errorf("winproc: export InstallMainThreadHook: %w", err))
	}
	hwnd, err := p.callRemoteFunction(module.BaseAddress().value+exportOffset, 0)
	if err != nil {
		return remoteValueError(p, err)
	}
	if hwnd == 0 {
		return remoteValueError(p, fmt.Errorf("winproc: InstallMainThreadHook retornou HWND nulo"))
	}

	var sendResult uintptr
	ret, _, callErr := sendMessageTimeoutProc.Call(
		hwnd, mainThreadHookMessage, trampoline, doneSlot,
		smtoBlock, uintptr(config.timeoutMilliseconds()), uintptr(unsafe.Pointer(&sendResult)))
	if ret == 0 {
		return remoteValueError(p, fmt.Errorf("winproc: SendMessageTimeout: %v", callErr))
	}

	resultBytes, err := p.Memory().ReadBytes(Address{value: resultSlot}, 8)
	if err != nil {
		return remoteValueError(p, err)
	}
	result := RemoteValue{process: p, value: uintptr(binary.LittleEndian.Uint64(resultBytes))}
	if xmmBytes, xmmErr := p.Memory().ReadBytes(Address{value: xmmSlot}, 8); xmmErr == nil {
		result.floatValue = math.Float64frombits(binary.LittleEndian.Uint64(xmmBytes))
	}
	return result
}

// findMainThreadHookDll localiza MainThreadHook.dll nos diretórios suportados.
func findMainThreadHookDll() string {
	candidates := []string{mainThreadHookDllName}
	if executable, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(executable)
		candidates = append(candidates,
			filepath.Join(exeDir, mainThreadHookDllName),
			filepath.Join(exeDir, "build", "release", mainThreadHookDllName),
			filepath.Join(exeDir, "native", "bin", mainThreadHookDllName),
		)
	}
	if workingDir, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(workingDir, "build", "release", mainThreadHookDllName),
			filepath.Join(workingDir, "native", "bin", mainThreadHookDllName),
		)
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		candidates = append(candidates, filepath.Join(dir, mainThreadHookDllName))
	}
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() {
			continue
		}
		if abs, err := filepath.Abs(candidate); err == nil {
			return abs
		}
		return candidate
	}
	return ""
}

func localExportOffset(dllPath, exportName string) (uintptr, error) {
	h, err := syscall.LoadLibrary(dllPath)
	if err != nil {
		return 0, err
	}
	defer syscall.FreeLibrary(h)
	procAddr, err := syscall.GetProcAddress(h, exportName)
	if err != nil {
		return 0, err
	}
	return procAddr - uintptr(h), nil
}

// callRemoteFunction chama uma função no processo alvo via CreateRemoteThread
// e retorna o código de saída da thread (32 bits).
func (p *Process) callRemoteFunction(functionAddress, param uintptr) (uintptr, error) {
	if p == nil {
		return 0, fmt.Errorf("winproc: processo nulo")
	}
	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(processHandle)

	threadHandle, _, callErr := createRemoteThreadProc.Call(
		uintptr(processHandle), 0, 0, functionAddress, param, 0, 0)
	if threadHandle == 0 {
		return 0, fmt.Errorf("winproc: CreateRemoteThread: %v", callErr)
	}
	defer syscall.CloseHandle(syscall.Handle(threadHandle))

	waitResult, _, _ := waitForSingleObjectProc.Call(threadHandle, invokeTimeoutMs)
	if waitResult != waitObject0 {
		return 0, fmt.Errorf("winproc: timeout na chamada remota")
	}
	var exitCode uint32
	ret, _, callErr := getExitCodeThreadProc.Call(threadHandle, uintptr(unsafe.Pointer(&exitCode)))
	if ret == 0 {
		return 0, fmt.Errorf("winproc: GetExitCodeThread: %v", callErr)
	}
	return uintptr(exitCode), nil
}
