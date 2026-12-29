//go:build windows

package winproc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	memCommit                      = 0x1000
	memRelease                     = 0x8000
	memoryIntSize                  = 4
	processMemoryChunkSize uintptr = 64 * 1024
	pageReadWrite                  = 0x04
)

// MemoryProtection é a proteção de uma região de memória do Windows.
type MemoryProtection uint32

const (
	ProtectNoAccess         MemoryProtection = 0x01
	ProtectReadOnly         MemoryProtection = 0x02
	ProtectReadWrite        MemoryProtection = 0x04
	ProtectWriteCopy        MemoryProtection = 0x08
	ProtectExecute          MemoryProtection = 0x10
	ProtectExecuteRead      MemoryProtection = 0x20
	ProtectExecuteReadWrite MemoryProtection = 0x40
	ProtectExecuteWriteCopy MemoryProtection = 0x80
)

// Memory é a view de memória de um processo.
type Memory struct {
	process *Process
}

type memoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	alignment1        uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
	alignment2        uint32
}

// ReadBytes lê size bytes do endereço informado.
func (m *Memory) ReadBytes(address Address, size int) ([]byte, error) {
	if m == nil || m.process == nil {
		return nil, fmt.Errorf("winproc: processo nulo")
	}
	if size < 0 {
		return nil, fmt.Errorf("winproc: tamanho inválido: %d", size)
	}
	if size == 0 {
		return []byte{}, nil
	}

	handle, err := openProcessHandleWithAccess(m.process.pid, syscall.PROCESS_QUERY_INFORMATION|processVMRead)
	if err != nil {
		return nil, fmt.Errorf("winproc: OpenProcess(%d): %w", m.process.pid, err)
	}
	defer syscall.CloseHandle(handle)

	buffer := make([]byte, size)
	var bytesRead uintptr
	result, _, callErr := readProcessMemoryProc.Call(
		uintptr(handle), address.value, uintptr(unsafe.Pointer(&buffer[0])), uintptr(size), uintptr(unsafe.Pointer(&bytesRead)))
	if result == 0 {
		return nil, memoryCallError("ReadProcessMemory", callErr)
	}
	if bytesRead != uintptr(size) {
		return nil, fmt.Errorf("winproc: ReadProcessMemory leu %d de %d bytes", bytesRead, size)
	}
	return buffer, nil
}

// WriteBytes escreve data no endereço informado.
func (m *Memory) WriteBytes(address Address, data []byte) error {
	if m == nil || m.process == nil {
		return fmt.Errorf("winproc: processo nulo")
	}
	if len(data) == 0 {
		return nil
	}
	handle, err := openProcessHandleWithAccess(m.process.pid, processVMWrite|processVMOperation)
	if err != nil {
		return fmt.Errorf("winproc: OpenProcess(%d): %w", m.process.pid, err)
	}
	defer syscall.CloseHandle(handle)

	var bytesWritten uintptr
	result, _, callErr := writeProcessMemoryProc.Call(
		uintptr(handle), address.value, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&bytesWritten)))
	if result == 0 {
		return memoryCallError("WriteProcessMemory", callErr)
	}
	if bytesWritten != uintptr(len(data)) {
		return fmt.Errorf("winproc: WriteProcessMemory escreveu %d de %d bytes", bytesWritten, len(data))
	}
	return nil
}

func (m *Memory) ReadInt8(address Address) (int8, error) {
	buffer, err := m.ReadBytes(address, 1)
	if err != nil {
		return 0, err
	}
	return int8(buffer[0]), nil
}

func (m *Memory) ReadInt16(address Address) (int16, error) {
	buffer, err := m.ReadBytes(address, 2)
	if err != nil {
		return 0, err
	}
	return int16(binary.LittleEndian.Uint16(buffer)), nil
}

func (m *Memory) ReadInt32(address Address) (int32, error) {
	buffer, err := m.ReadBytes(address, 4)
	if err != nil {
		return 0, err
	}
	return int32(binary.LittleEndian.Uint32(buffer)), nil
}

func (m *Memory) ReadInt64(address Address) (int64, error) {
	buffer, err := m.ReadBytes(address, 8)
	if err != nil {
		return 0, err
	}
	return int64(binary.LittleEndian.Uint64(buffer)), nil
}

func (m *Memory) ReadUint8(address Address) (uint8, error) {
	buffer, err := m.ReadBytes(address, 1)
	if err != nil {
		return 0, err
	}
	return buffer[0], nil
}

func (m *Memory) ReadUint16(address Address) (uint16, error) {
	buffer, err := m.ReadBytes(address, 2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(buffer), nil
}

func (m *Memory) ReadUint32(address Address) (uint32, error) {
	buffer, err := m.ReadBytes(address, 4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(buffer), nil
}

func (m *Memory) ReadUint64(address Address) (uint64, error) {
	buffer, err := m.ReadBytes(address, 8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(buffer), nil
}

func (m *Memory) ReadFloat32(address Address) (float32, error) {
	buffer, err := m.ReadBytes(address, 4)
	if err != nil {
		return 0, err
	}
	return math.Float32frombits(binary.LittleEndian.Uint32(buffer)), nil
}

func (m *Memory) ReadFloat64(address Address) (float64, error) {
	buffer, err := m.ReadBytes(address, 8)
	if err != nil {
		return 0, err
	}
	return math.Float64frombits(binary.LittleEndian.Uint64(buffer)), nil
}

func (m *Memory) ReadBool(address Address) (bool, error) {
	value, err := m.ReadUint8(address)
	return value != 0, err
}

// ReadAddress lê um endereço de 4 ou 8 bytes.
func (m *Memory) ReadAddress(address Address, byteSize int) (Address, error) {
	if byteSize != 4 && byteSize != 8 {
		return Address{}, fmt.Errorf("winproc: tamanho de endereço inválido: %d", byteSize)
	}
	buffer, err := m.ReadBytes(address, byteSize)
	if err != nil {
		return Address{}, err
	}
	if byteSize == 4 {
		return Address{value: uintptr(binary.LittleEndian.Uint32(buffer))}, nil
	}
	return Address{value: uintptr(binary.LittleEndian.Uint64(buffer))}, nil
}

// ReadIL2CPPString lê uma string IL2CPP UTF-16.
func (m *Memory) ReadIL2CPPString(address Address) (string, error) {
	lengthBuffer, err := m.ReadBytes(address.Inc(0x10), memoryIntSize)
	if err != nil {
		return "", err
	}
	length := int(int32(binary.LittleEndian.Uint32(lengthBuffer)))
	if length <= 0 || length > 4096 {
		return "", fmt.Errorf("winproc: tamanho de string IL2CPP inválido: %d", length)
	}
	buffer, err := m.ReadBytes(address.Inc(0x14), length*2)
	if err != nil {
		return "", err
	}
	runes := make([]uint16, length)
	for i := range runes {
		runes[i] = binary.LittleEndian.Uint16(buffer[i*2:])
	}
	return string(utf16.Decode(runes)), nil
}

// ReadRemoteValue lê os 8 bytes de um valor remoto.
func (m *Memory) ReadRemoteValue(address Address) (RemoteValue, error) {
	buffer, err := m.ReadBytes(address, 8)
	if err != nil {
		return RemoteValue{}, err
	}
	bits := binary.LittleEndian.Uint64(buffer)
	return RemoteValue{process: m.process, value: uintptr(bits), floatValue: math.Float64frombits(bits)}, nil
}

func (m *Memory) WriteInt8(address Address, value int8) error {
	return m.WriteBytes(address, []byte{byte(value)})
}

func (m *Memory) WriteInt16(address Address, value int16) error {
	var buffer [2]byte
	binary.LittleEndian.PutUint16(buffer[:], uint16(value))
	return m.WriteBytes(address, buffer[:])
}

func (m *Memory) WriteInt32(address Address, value int32) error {
	var buffer [4]byte
	binary.LittleEndian.PutUint32(buffer[:], uint32(value))
	return m.WriteBytes(address, buffer[:])
}

func (m *Memory) WriteInt64(address Address, value int64) error {
	var buffer [8]byte
	binary.LittleEndian.PutUint64(buffer[:], uint64(value))
	return m.WriteBytes(address, buffer[:])
}

func (m *Memory) WriteUint8(address Address, value uint8) error {
	return m.WriteBytes(address, []byte{value})
}

func (m *Memory) WriteUint16(address Address, value uint16) error {
	var buffer [2]byte
	binary.LittleEndian.PutUint16(buffer[:], value)
	return m.WriteBytes(address, buffer[:])
}

func (m *Memory) WriteUint32(address Address, value uint32) error {
	var buffer [4]byte
	binary.LittleEndian.PutUint32(buffer[:], value)
	return m.WriteBytes(address, buffer[:])
}

func (m *Memory) WriteUint64(address Address, value uint64) error {
	var buffer [8]byte
	binary.LittleEndian.PutUint64(buffer[:], value)
	return m.WriteBytes(address, buffer[:])
}

func (m *Memory) WriteFloat32(address Address, value float32) error {
	return m.WriteUint32(address, math.Float32bits(value))
}

func (m *Memory) WriteFloat64(address Address, value float64) error {
	return m.WriteUint64(address, math.Float64bits(value))
}

func (m *Memory) WriteBool(address Address, value bool) error {
	if value {
		return m.WriteUint8(address, 1)
	}
	return m.WriteUint8(address, 0)
}

// Allocate reserva e compromete size bytes no processo remoto.
func (m *Memory) Allocate(size uintptr) (Address, error) {
	if m == nil || m.process == nil {
		return Address{}, fmt.Errorf("winproc: processo nulo")
	}
	if size == 0 {
		return Address{}, fmt.Errorf("winproc: tamanho de alocacao inválido")
	}
	handle, err := openProcessHandleWithAccess(m.process.pid, processVMOperation|processVMRead|processVMWrite)
	if err != nil {
		return Address{}, fmt.Errorf("winproc: OpenProcess(%d): %w", m.process.pid, err)
	}
	defer syscall.CloseHandle(handle)

	result, _, callErr := virtualAllocExProc.Call(
		uintptr(handle), 0, size, memCommitReserve, pageReadWrite)
	if result == 0 {
		return Address{}, memoryCallError("VirtualAllocEx", callErr)
	}
	return Address{value: result}, nil
}

// Free libera uma região alocada com Allocate.
func (m *Memory) Free(address Address) error {
	if m == nil || m.process == nil {
		return fmt.Errorf("winproc: processo nulo")
	}
	if address.IsZero() {
		return fmt.Errorf("winproc: endereço nulo")
	}
	handle, err := openProcessHandleWithAccess(m.process.pid, processVMOperation)
	if err != nil {
		return fmt.Errorf("winproc: OpenProcess(%d): %w", m.process.pid, err)
	}
	defer syscall.CloseHandle(handle)

	result, _, callErr := virtualFreeExProc.Call(uintptr(handle), address.value, 0, memRelease)
	if result == 0 {
		return memoryCallError("VirtualFreeEx", callErr)
	}
	return nil
}

// Protect altera a proteção de uma região de memória remota.
func (m *Memory) Protect(address Address, size uintptr, protection MemoryProtection) error {
	_, err := m.protect(address, size, protection)
	return err
}

// WithProtection altera a proteção de uma região somente durante a execução de fn.
// A proteção original é restaurada mesmo quando fn retorna erro ou faz panic.
func (m *Memory) WithProtection(address Address, size uintptr, protection MemoryProtection, fn func() error) (err error) {
	if fn == nil {
		return fmt.Errorf("winproc: callback nulo")
	}
	oldProtection, err := m.protect(address, size, protection)
	if err != nil {
		return err
	}
	defer func() {
		_, restoreErr := m.protect(address, size, oldProtection)
		if restoreErr == nil {
			return
		}
		restoreErr = fmt.Errorf("winproc: restaurar proteção de %s: %w", address, restoreErr)
		if err == nil {
			err = restoreErr
		} else {
			err = errors.Join(err, restoreErr)
		}
	}()
	return fn()
}

// ForceWriteBytes escreve data alterando temporariamente a região para
// ProtectExecuteReadWrite e restaurando a proteção original. É útil para
// patches de código. O chamador deve invalidar o cache de instruções do
// processo remoto, se necessário.
func (m *Memory) ForceWriteBytes(address Address, data []byte) error {
	if len(data) == 0 {
		return m.WriteBytes(address, data)
	}
	return m.WithProtection(address, uintptr(len(data)), ProtectExecuteReadWrite, func() error {
		return m.WriteBytes(address, data)
	})
}

func (m *Memory) protect(address Address, size uintptr, protection MemoryProtection) (MemoryProtection, error) {
	if m == nil || m.process == nil {
		return 0, fmt.Errorf("winproc: processo nulo")
	}
	if address.IsZero() {
		return 0, fmt.Errorf("winproc: endereço nulo")
	}
	if size == 0 {
		return 0, fmt.Errorf("winproc: tamanho de proteção inválido")
	}
	handle, err := openProcessHandleWithAccess(m.process.pid, processVMOperation)
	if err != nil {
		return 0, fmt.Errorf("winproc: OpenProcess(%d): %w", m.process.pid, err)
	}
	defer syscall.CloseHandle(handle)

	var oldProtection uint32
	result, _, callErr := virtualProtectExProc.Call(
		uintptr(handle), address.value, size, uintptr(protection), uintptr(unsafe.Pointer(&oldProtection)))
	if result == 0 {
		return 0, memoryCallError("VirtualProtectEx", callErr)
	}
	return MemoryProtection(oldProtection), nil
}

// FindAll procura todas as ocorrências de pattern na memória legível do processo.
func (m *Memory) FindAll(pattern []byte) ([]Address, error) {
	if m == nil || m.process == nil {
		return nil, fmt.Errorf("winproc: processo nulo")
	}
	if len(pattern) == 0 {
		return []Address{}, nil
	}
	handle, err := openProcessHandle(m.process.pid)
	if err != nil {
		return nil, fmt.Errorf("winproc: OpenProcess(%d): %w", m.process.pid, err)
	}
	defer syscall.CloseHandle(handle)

	addresses := make([]Address, 0)
	var address uintptr
	for {
		memoryInfo, ok := virtualQueryEx(handle, address)
		if !ok {
			break
		}
		nextAddress := memoryInfo.BaseAddress + memoryInfo.RegionSize
		if nextAddress <= address {
			break
		}
		if memoryInfo.State == memCommit && isReadableProtection(memoryInfo.Protect) {
			var tail []byte
			for chunkAddress := memoryInfo.BaseAddress; chunkAddress < nextAddress; {
				chunkSize := nextAddress - chunkAddress
				if chunkSize > processMemoryChunkSize {
					chunkSize = processMemoryChunkSize
				}
				chunk, bytesRead := readProcessMemory(handle, chunkAddress, chunkSize)
				if bytesRead == 0 {
					break
				}
				searchBuffer := append(tail, chunk...)
				searchBase := chunkAddress - uintptr(len(tail))
				for _, found := range findPatternAddresses(searchBuffer, searchBase, pattern) {
					// Reporta cada ocorrência uma única vez, inclusive quando ela
					// atravessa o limite entre dois chunks.
					if found.value+uintptr(len(pattern)) > chunkAddress && found.value < chunkAddress+uintptr(bytesRead) {
						addresses = append(addresses, found)
					}
				}
				if len(pattern) > 1 && len(searchBuffer) > 0 {
					tailLength := len(pattern) - 1
					if tailLength > len(searchBuffer) {
						tailLength = len(searchBuffer)
					}
					tail = append([]byte(nil), searchBuffer[len(searchBuffer)-tailLength:]...)
				} else {
					tail = nil
				}
				chunkAddress += uintptr(bytesRead)
			}
		}
		address = nextAddress
	}
	return addresses, nil
}

func memoryCallError(operation string, err error) error {
	if err == nil {
		return fmt.Errorf("winproc: %s falhou", operation)
	}
	return fmt.Errorf("winproc: %s: %w", operation, err)
}

func virtualQueryEx(processHandle syscall.Handle, address uintptr) (memoryBasicInformation, bool) {
	var memoryInfo memoryBasicInformation
	result, _, _ := virtualQueryExProc.Call(uintptr(processHandle), address, uintptr(unsafe.Pointer(&memoryInfo)), unsafe.Sizeof(memoryInfo))
	if result == 0 {
		return memoryBasicInformation{}, false
	}
	return memoryInfo, true
}

func readProcessMemory(processHandle syscall.Handle, address uintptr, size uintptr) ([]byte, int) {
	if size == 0 {
		return nil, 0
	}
	buffer := make([]byte, size)
	var bytesRead uintptr
	_, _, _ = readProcessMemoryProc.Call(uintptr(processHandle), address, uintptr(unsafe.Pointer(&buffer[0])), size, uintptr(unsafe.Pointer(&bytesRead)))
	if bytesRead == 0 {
		return nil, 0
	}
	if bytesRead > size {
		bytesRead = size
	}
	return buffer[:bytesRead], int(bytesRead)
}

func isReadableProtection(protect uint32) bool {
	switch protect & 0xFF {
	case syscall.PAGE_READONLY, syscall.PAGE_READWRITE, syscall.PAGE_WRITECOPY, syscall.PAGE_EXECUTE_READ, syscall.PAGE_EXECUTE_READWRITE, syscall.PAGE_EXECUTE_WRITECOPY:
		return true
	default:
		return false
	}
}

func findPatternAddresses(buffer []byte, base uintptr, pattern []byte) []Address {
	addresses := make([]Address, 0)
	searchOffset := 0
	for searchOffset < len(buffer) {
		index := -1
		for i := searchOffset; i+len(pattern) <= len(buffer); i++ {
			matched := true
			for j := range pattern {
				if buffer[i+j] != pattern[j] {
					matched = false
					break
				}
			}
			if matched {
				index = i
				break
			}
		}
		if index == -1 {
			break
		}
		addresses = append(addresses, Address{value: base + uintptr(index)})
		searchOffset = index + 1
	}
	return addresses
}
