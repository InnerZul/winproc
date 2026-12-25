//go:build windows

package winproc

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	// mainThreadHookMessage é a mensagem customizada interceptada pelo
	// WNDPROC da MainThreadHook.dll (WM_APP + 0x100).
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

// InvokeMethodOnMainThread executa o método na thread principal do processo
// alvo. Usa a DLL MainThreadHook.dll do diretório atual ou do PATH. É a forma
// simples: parâmetros variadic e nenhuma customização do trampoline. Para
// customizar, use InvokeMethodCustomOnMainThread.
func (p Process) InvokeMethodOnMainThread(address Address, params ...interface{}) RemoteValue {
	return p.InvokeMethodCustomOnMainThread(address, params, InvokeMethodConfig{})
}

// InvokeMethodCustomOnMainThread é a variante com configuração: os parâmetros
// são passados como slice e o trampoline pode ser customizado via
// InvokeMethodConfig (inclusive o caminho da DLL em config.DllPath).
//
// A execução acontece na thread principal do processo alvo: a DLL de main
// thread hook é carregada remotamente, instala um WNDPROC na janela principal
// e, ao receber a mensagem customizada, executa o trampoline na thread
// principal. Isso permite chamar métodos que dependem da thread principal da
// engine (ex.: Unity — graphics device, Netcode).
func (p Process) InvokeMethodCustomOnMainThread(address Address, params []interface{}, config InvokeMethodConfig) RemoteValue {
	if len(params) > maxInvokeParams {
		return RemoteValue{process: p}
	}

	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return RemoteValue{process: p}
	}
	defer syscall.CloseHandle(processHandle)

	values, stringBuffers, ok := convertInvokeParams(processHandle, params)
	if !ok {
		return RemoteValue{process: p}
	}
	defer func() {
		for _, buffer := range stringBuffers {
			freeMemory(processHandle, buffer)
		}
	}()

	trampoline := allocateMemory(processHandle, trampolineSize)
	if trampoline == 0 {
		return RemoteValue{process: p}
	}
	defer freeMemory(processHandle, trampoline)

	argsBlock := trampoline + argsBlockOffset
	resultSlot := argsBlock + uintptr(len(values)*8)
	xmmSlot := resultSlot + 8
	savedRspSlot := xmmSlot + 8
	doneSlot := savedRspSlot + 8

	code := buildTrampoline(trampoline, address.value, argsBlock, resultSlot, xmmSlot, savedRspSlot, values, config)
	if !writeProcessMemory(processHandle, trampoline, code) {
		return RemoteValue{process: p}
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
		return RemoteValue{process: p}
	}

	// Carrega a DLL de main thread hook no processo alvo.
	dllPath := config.DllPath
	if dllPath == "" {
		dllPath = findMainThreadHookDll()
		if dllPath == "" {
			return RemoteValue{process: p}
		}
	}
	if _, err := p.LoadLibraryInRemoteProcess(dllPath); err != nil {
		return RemoteValue{process: p}
	}

	// Obtém a base da DLL no processo remoto e chama InstallMainThreadHook
	// remotamente para instalar o WNDPROC na janela principal.
	remoteBase, err := p.GetRemoteModuleBase(mainThreadHookDllName)
	if err != nil {
		return RemoteValue{process: p}
	}
	exportOffset, err := LocalExportOffset(dllPath, "InstallMainThreadHook")
	if err != nil {
		return RemoteValue{process: p}
	}
	hwnd, err := p.callRemoteFunction(remoteBase+exportOffset, 0)
	if err != nil || hwnd == 0 {
		return RemoteValue{process: p}
	}

	// Envia a mensagem de forma síncrona para a thread principal. O WNDPROC
	// da DLL intercepta, executa o trampoline na thread principal e grava 1
	// no doneSlot ao terminar. SendMessageTimeout acorda a thread alvo para
	// processar a mensagem mesmo se ela estiver bloqueada.
	var sendResult uintptr
	ret, _, _ := sendMessageTimeoutProc.Call(
		hwnd, mainThreadHookMessage, trampoline, doneSlot,
		smtoBlock, invokeTimeoutMs, uintptr(unsafe.Pointer(&sendResult)))
	if ret == 0 {
		return RemoteValue{process: p}
	}

	// Lê o resultado (RAX e XMM0), igual a InvokeMethodCustom.
	resultBytes := p.ReadMemoryAsBytes(Address{value: resultSlot}, 8)
	if resultBytes == nil {
		return RemoteValue{process: p}
	}
	result := RemoteValue{process: p, value: uintptr(binary.LittleEndian.Uint64(resultBytes))}
	if xmmBytes := p.ReadMemoryAsBytes(Address{value: xmmSlot}, 8); xmmBytes != nil {
		result.floatValue = math.Float64frombits(binary.LittleEndian.Uint64(xmmBytes))
	}
	return result
}

// findMainThreadHookDll localiza MainThreadHook.dll no diretório atual e, em
// seguida, nos diretórios do PATH.
func findMainThreadHookDll() string {
	if _, err := os.Stat(mainThreadHookDllName); err == nil {
		if abs, err := filepath.Abs(mainThreadHookDllName); err == nil {
			return abs
		}
		return mainThreadHookDllName
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		candidate := filepath.Join(dir, mainThreadHookDllName)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ""
}

// LocalExportOffset retorna o offset de uma função exportada em relação à
// base da DLL no processo local (para calcular o endereço remoto).
func LocalExportOffset(dllPath, exportName string) (uintptr, error) {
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

// GetRemoteModuleBase retorna a base de um módulo carregado no processo alvo.
func (p Process) GetRemoteModuleBase(moduleName string) (uintptr, error) {
	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(processHandle)

	modules := make([]uintptr, 1024)
	var needed uint32
	ret, _, _ := enumProcessModulesProc.Call(
		uintptr(processHandle),
		uintptr(unsafe.Pointer(&modules[0])),
		uintptr(len(modules)*8),
		uintptr(unsafe.Pointer(&needed)))
	if ret == 0 {
		return 0, fmt.Errorf("EnumProcessModules failed")
	}
	count := int(needed / 8)
	if count > len(modules) {
		count = len(modules)
	}
	for i := 0; i < count; i++ {
		var nameBuf [256]uint16
		n, _, _ := getModuleBaseNameProc.Call(
			uintptr(processHandle), modules[i],
			uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(len(nameBuf)))
		if n == 0 {
			continue
		}
		if strings.EqualFold(syscall.UTF16ToString(nameBuf[:n]), moduleName) {
			return modules[i], nil
		}
	}
	return 0, fmt.Errorf("module %s not found in target process", moduleName)
}

// callRemoteFunction chama uma função no processo alvo via CreateRemoteThread
// e retorna o código de saída da thread (32 bits). Usado para chamar exports
// de DLLs injetadas.
func (p Process) callRemoteFunction(functionAddress, param uintptr) (uintptr, error) {
	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(processHandle)

	threadHandle, _, _ := createRemoteThreadProc.Call(
		uintptr(processHandle), 0, 0, functionAddress, param, 0, 0)
	if threadHandle == 0 {
		return 0, fmt.Errorf("CreateRemoteThread failed")
	}
	defer syscall.CloseHandle(syscall.Handle(threadHandle))

	waitResult, _, _ := waitForSingleObjectProc.Call(threadHandle, invokeTimeoutMs)
	if waitResult != waitObject0 {
		return 0, fmt.Errorf("timeout calling remote function")
	}

	var exitCode uint32
	ret, _, _ := getExitCodeThreadProc.Call(threadHandle, uintptr(unsafe.Pointer(&exitCode)))
	if ret == 0 {
		return 0, fmt.Errorf("GetExitCodeThread failed")
	}
	return uintptr(exitCode), nil
}
