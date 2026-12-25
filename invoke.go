//go:build windows

package winproc

import (
	"encoding/binary"
	"math"
	"syscall"
	"unsafe"
)

const (
	memCommitReserve     = 0x3000
	pageExecuteReadWrite = 0x40
	waitObject0          = 0
	invokeTimeoutMs      = 10000
	maxInvokeParams      = 32
	trampolineSize       = 0x1000
	argsBlockOffset      = 0x200
)

var (
	virtualAllocExProc      = kernel32DLL.NewProc("VirtualAllocEx")
	virtualFreeExProc       = kernel32DLL.NewProc("VirtualFreeEx")
	createRemoteThreadProc  = kernel32DLL.NewProc("CreateRemoteThread")
	waitForSingleObjectProc = kernel32DLL.NewProc("WaitForSingleObject")
)

type invokeParam struct {
	isFloat  bool
	intVal   uint64
	floatVal float64
}

// InvokeMethod chama um endereço (método) em outro processo via CreateRemoteThread.
// params[0] → RCX (o `this`), params[1] → RDX, params[2] → R8, params[3] → R9,
// demais → pilha. Floats usam XMM0–3. Suporta int*, uint*, uintptr, bool,
// float32/64, string (alocada no processo alvo) e Address.
// O retorno é o RAX (e XMM0) da chamada, para converter com os métodos de RemoteValue.
func (p Process) InvokeMethod(address Address, params ...interface{}) RemoteValue {
	if len(params) > maxInvokeParams {
		return RemoteValue{process: p}
	}

	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return RemoteValue{process: p}
	}
	defer syscall.CloseHandle(processHandle)

	// Converte os parâmetros; strings são alocadas no processo alvo.
	values := make([]invokeParam, len(params))
	stringBuffers := []uintptr{}
	defer func() {
		for _, buffer := range stringBuffers {
			freeMemory(processHandle, buffer)
		}
	}()
	for i, param := range params {
		switch v := param.(type) {
		case string:
			buffer := allocateString(processHandle, v)
			if buffer == 0 {
				return RemoteValue{process: p}
			}
			stringBuffers = append(stringBuffers, buffer)
			values[i] = invokeParam{intVal: uint64(buffer)}
		case Address:
			values[i] = invokeParam{intVal: uint64(v.value)}
		case float64:
			values[i] = invokeParam{isFloat: true, floatVal: v}
		case float32:
			values[i] = invokeParam{isFloat: true, floatVal: float64(v)}
		case bool:
			if v {
				values[i] = invokeParam{intVal: 1}
			}
		case int:
			values[i] = invokeParam{intVal: uint64(int64(v))}
		case int8:
			values[i] = invokeParam{intVal: uint64(int64(v))}
		case int16:
			values[i] = invokeParam{intVal: uint64(int64(v))}
		case int32:
			values[i] = invokeParam{intVal: uint64(int64(v))}
		case int64:
			values[i] = invokeParam{intVal: uint64(v)}
		case uint:
			values[i] = invokeParam{intVal: uint64(v)}
		case uint8:
			values[i] = invokeParam{intVal: uint64(v)}
		case uint16:
			values[i] = invokeParam{intVal: uint64(v)}
		case uint32:
			values[i] = invokeParam{intVal: uint64(v)}
		case uint64:
			values[i] = invokeParam{intVal: v}
		case uintptr:
			values[i] = invokeParam{intVal: uint64(v)}
		default:
			values[i] = invokeParam{}
		}
	}

	trampoline := allocateMemory(processHandle, trampolineSize)
	if trampoline == 0 {
		return RemoteValue{process: p}
	}
	defer freeMemory(processHandle, trampoline)

	argsBlock := trampoline + argsBlockOffset
	resultSlot := argsBlock + uintptr(len(values)*8)
	xmmSlot := resultSlot + 8
	savedRspSlot := xmmSlot + 8

	code := buildTrampoline(trampoline, address.value, argsBlock, resultSlot, xmmSlot, savedRspSlot, values, p.ThreadAttachAddress.value, p.ThreadDetachAddress.value)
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

	var threadID uint32
	threadHandle, _, _ := createRemoteThreadProc.Call(
		uintptr(processHandle), 0, 0, trampoline, 0, 0, uintptr(unsafe.Pointer(&threadID)))
	if threadHandle == 0 {
		return RemoteValue{process: p}
	}
	defer syscall.CloseHandle(syscall.Handle(threadHandle))

	waitResult, _, _ := waitForSingleObjectProc.Call(threadHandle, invokeTimeoutMs)
	if waitResult != waitObject0 {
		return RemoteValue{process: p}
	}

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

func allocateMemory(processHandle syscall.Handle, size uintptr) uintptr {
	result, _, _ := virtualAllocExProc.Call(uintptr(processHandle), 0, size, memCommitReserve, pageExecuteReadWrite)
	return result
}

func freeMemory(processHandle syscall.Handle, address uintptr) {
	if address == 0 {
		return
	}
	virtualFreeExProc.Call(uintptr(processHandle), address, 0, 0x8000) // MEM_RELEASE
}

func allocateString(processHandle syscall.Handle, value string) uintptr {
	data := append([]byte(value), 0)
	address := allocateMemory(processHandle, uintptr(len(data)))
	if address == 0 {
		return 0
	}
	if !writeProcessMemory(processHandle, address, data) {
		freeMemory(processHandle, address)
		return 0
	}
	return address
}

func writeProcessMemory(processHandle syscall.Handle, address uintptr, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	var bytesWritten uintptr
	result, _, _ := writeProcessMemoryProc.Call(
		uintptr(processHandle), address, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		uintptr(unsafe.Pointer(&bytesWritten)))
	return result != 0 && bytesWritten == uintptr(len(data))
}

// buildTrampoline gera o stub executado na nova thread:
//
//	mov [savedRspSlot], rsp     (salva rsp original)
//	and rsp, -16                (alinha a pilha para 16 bytes)
//	sub rsp, 0x20               (shadow space)
//	mov reg/xmm, [argsBlock + i*8]   (registradores x64)
//	mov [rsp+0x20+...], rax     (argumentos na pilha)
//	mov rax, methodAddress; call rax
//	mov [resultSlot], rax
//	movsd [xmmSlot], xmm0
//	mov rsp, [savedRspSlot]     (restaura rsp original)
//	ret
//
// O call usa rax imediato (não rel32) porque o trampoline pode ficar a
// mais de 2 GB do método. As cargas rip-relative apontam para slots na
// mesma alocação, então sempre cabem em rel32. O alinhamento explícito da
// pilha evita access violation em métodos que usam instruções SSE.
func buildTrampoline(base, methodAddress, argsBlock, resultSlot, xmmSlot, savedRspSlot uintptr, params []invokeParam, threadAttach, threadDetach uintptr) []byte {
	builder := &stubBuilder{}
	// mov [savedRspSlot], rsp
	builder.emit(0x48, 0x89, 0x25)
	builder.emitRel32(base, savedRspSlot)
	// and rsp, -16
	builder.emit(0x48, 0x83, 0xe4, 0xf0)
	// sub rsp, 0x20 (shadow space)
	builder.emit(0x48, 0x83, 0xec, 0x20)

	// Registra a thread no runtime IL2CPP (il2cpp_thread_attach(NULL)).
	// Sem isso, o TLS da thread não é inicializado e helpers que usam
	// TlsGetValue (ex.: generic sharing, delegates LINQ) causal access
	// violation em threads criadas por CreateRemoteThread.
	if threadAttach != 0 {
		builder.emit(0x33, 0xc9) // xor ecx, ecx (image = NULL)
		builder.emit(0x48, 0xb8) // mov rax, imm64
		builder.emitUint64(threadAttach)
		builder.emit(0xff, 0xd0) // call rax
	}

	intRegCount := 0
	xmmRegCount := 0
	stackIndex := 0
	for i, param := range params {
		argAddress := argsBlock + uintptr(i*8)
		if param.isFloat && xmmRegCount < 4 {
			builder.emit(0xf2, 0x0f, 0x10, 0x05+8*byte(xmmRegCount)) // movsd xmmN, [rip+rel32]
			builder.emitRel32(base, argAddress)
			xmmRegCount++
		} else if !param.isFloat && intRegCount < 4 {
			switch intRegCount {
			case 0:
				builder.emit(0x48, 0x8b, 0x0d) // mov rcx, [rip+rel32]
			case 1:
				builder.emit(0x48, 0x8b, 0x15) // mov rdx, [rip+rel32]
			case 2:
				builder.emit(0x4c, 0x8b, 0x05) // mov r8, [rip+rel32]
			case 3:
				builder.emit(0x4c, 0x8b, 0x0d) // mov r9, [rip+rel32]
			}
			builder.emitRel32(base, argAddress)
			intRegCount++
		} else {
			// Argumento na pilha: mov rax, [argsBlock + i*8]; mov [rsp+0x20+stackIndex*8], rax
			builder.emit(0x48, 0x8b, 0x05)
			builder.emitRel32(base, argAddress)
			builder.emit(0x48, 0x89, 0x84, 0x24)
			builder.emitInt32(int32(0x20 + stackIndex*8))
			stackIndex++
		}
	}

	// mov rax, methodAddress; call rax
	builder.emit(0x48, 0xb8)
	builder.emitUint64(methodAddress)
	builder.emit(0xff, 0xd0)

	// mov [resultSlot], rax
	builder.emit(0x48, 0xa3)
	builder.emitUint64(resultSlot)

	// movsd [xmmSlot], xmm0
	builder.emit(0xf2, 0x0f, 0x11, 0x05)
	builder.emitRel32(base, xmmSlot)

	// il2cpp_thread_detach()
	if threadDetach != 0 {
		builder.emit(0x48, 0xb8) // mov rax, imm64
		builder.emitUint64(threadDetach)
		builder.emit(0xff, 0xd0) // call rax
	}

	// mov rsp, [savedRspSlot]; ret
	builder.emit(0x48, 0x8b, 0x25)
	builder.emitRel32(base, savedRspSlot)
	builder.emit(0xc3)
	return builder.code
}

type stubBuilder struct {
	code []byte
}

func (b *stubBuilder) emit(bytes ...byte) {
	b.code = append(b.code, bytes...)
}

// emitRel32 emite um rel32 apontando para target, relativo à próxima instrução.
func (b *stubBuilder) emitRel32(base, target uintptr) {
	rel := int32(target - (base + uintptr(len(b.code)) + 4))
	var buffer [4]byte
	binary.LittleEndian.PutUint32(buffer[:], uint32(rel))
	b.code = append(b.code, buffer[:]...)
}

func (b *stubBuilder) emitInt32(value int32) {
	var buffer [4]byte
	binary.LittleEndian.PutUint32(buffer[:], uint32(value))
	b.code = append(b.code, buffer[:]...)
}

func (b *stubBuilder) emitUint64(value uintptr) {
	var buffer [8]byte
	binary.LittleEndian.PutUint64(buffer[:], uint64(value))
	b.code = append(b.code, buffer[:]...)
}
