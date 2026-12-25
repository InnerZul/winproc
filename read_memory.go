//go:build windows

package winproc

import (
	"bytes"
	"encoding/binary"
	"math"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	memCommit                      = 0x1000
	memoryIntSize                  = 4
	processMemoryChunkSize uintptr = 64 * 1024
)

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

func (p Process) FindMemoryAddressesByBytes(pattern []byte) []Address {
	if len(pattern) == 0 {
		return []Address{}
	}

	processHandle, err := openProcessHandle(p.pid)
	if err != nil {
		return []Address{}
	}
	defer syscall.CloseHandle(processHandle)

	addresses := []Address{}
	var address uintptr
	for {
		memoryInfo, ok := virtualQueryEx(processHandle, address)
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

				chunk, bytesRead := readProcessMemory(processHandle, chunkAddress, chunkSize)
				if bytesRead == 0 {
					break
				}

				searchBuffer := append(tail, chunk...)
				searchBase := chunkAddress - uintptr(len(tail))
				addresses = append(addresses, findPatternAddresses(searchBuffer, searchBase, pattern)...)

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
	return addresses
}

func (p Process) ReadMemoryAsInt(address Address) int {
	buffer := p.ReadMemoryAsBytes(address, memoryIntSize)
	if buffer == nil {
		return 0
	}
	return int(binary.LittleEndian.Uint32(buffer))
}

func (p Process) ReadMemoryAsAddress(address Address, byteSize int) Address {
	buffer := p.ReadMemoryAsBytes(address, byteSize)
	if buffer == nil {
		return Address{value: 0}
	}
	return Address{value: uintptr(binary.LittleEndian.Uint64(buffer))}
}

func (p Process) ReadMemoryAsInt8(address Address) int8 {
	buffer := p.ReadMemoryAsBytes(address, 1)
	if len(buffer) < 1 {
		return 0
	}
	return int8(buffer[0])
}

func (p Process) ReadMemoryAsInt16(address Address) int16 {
	buffer := p.ReadMemoryAsBytes(address, 2)
	if len(buffer) < 2 {
		return 0
	}
	return int16(binary.LittleEndian.Uint16(buffer))
}

func (p Process) ReadMemoryAsInt32(address Address) int32 {
	buffer := p.ReadMemoryAsBytes(address, memoryIntSize)
	if len(buffer) < memoryIntSize {
		return 0
	}
	return int32(binary.LittleEndian.Uint32(buffer))
}

func (p Process) ReadMemoryAsInt64(address Address) int64 {
	buffer := p.ReadMemoryAsBytes(address, 8)
	if len(buffer) < 8 {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(buffer))
}

func (p Process) ReadMemoryAsUint8(address Address) uint8 {
	buffer := p.ReadMemoryAsBytes(address, 1)
	if len(buffer) < 1 {
		return 0
	}
	return buffer[0]
}

func (p Process) ReadMemoryAsUint16(address Address) uint16 {
	buffer := p.ReadMemoryAsBytes(address, 2)
	if len(buffer) < 2 {
		return 0
	}
	return binary.LittleEndian.Uint16(buffer)
}

func (p Process) ReadMemoryAsUint32(address Address) uint32 {
	buffer := p.ReadMemoryAsBytes(address, memoryIntSize)
	if len(buffer) < memoryIntSize {
		return 0
	}
	return binary.LittleEndian.Uint32(buffer)
}

func (p Process) ReadMemoryAsUint64(address Address) uint64 {
	buffer := p.ReadMemoryAsBytes(address, 8)
	if len(buffer) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(buffer)
}

func (p Process) ReadMemoryAsFloat32(address Address) float32 {
	buffer := p.ReadMemoryAsBytes(address, memoryIntSize)
	if len(buffer) < memoryIntSize {
		return 0
	}
	return math.Float32frombits(binary.LittleEndian.Uint32(buffer))
}

func (p Process) ReadMemoryAsFloat64(address Address) float64 {
	buffer := p.ReadMemoryAsBytes(address, 8)
	if len(buffer) < 8 {
		return 0
	}
	return math.Float64frombits(binary.LittleEndian.Uint64(buffer))
}

func (p Process) ReadMemoryAsBool(address Address) bool {
	buffer := p.ReadMemoryAsBytes(address, 1)
	return len(buffer) == 1 && buffer[0] != 0
}

// ReadMemoryAsIL2CPPString reads an IL2CPP System.String: the character
// count is a little-endian int32 at +0x10 and the UTF-16LE characters
// start at +0x14. It returns "" if the length or the characters cannot be read.
func (p Process) ReadMemoryAsIL2CPPString(address Address) string {
	lengthBuffer := p.ReadMemoryAsBytes(address.Inc(0x10), memoryIntSize)
	if len(lengthBuffer) < memoryIntSize {
		return ""
	}
	length := int(int32(binary.LittleEndian.Uint32(lengthBuffer)))
	if length <= 0 || length > 4096 {
		return ""
	}
	buffer := p.ReadMemoryAsBytes(address.Inc(0x14), length*2)
	if len(buffer) < length*2 {
		return ""
	}
	runes := make([]uint16, length)
	for i := range runes {
		runes[i] = binary.LittleEndian.Uint16(buffer[i*2:])
	}
	return string(utf16.Decode(runes))
}

// ReadMemoryAsRemoteValue reads the 8 bytes at address as a RemoteValue:
// the same bits are exposed as the integer/pointer value (AsInt, AsAddress, ...)
// and as a float64 (AsFloat64). On failure it returns a zero RemoteValue.
func (p Process) ReadMemoryAsRemoteValue(address Address) RemoteValue {
	buffer := p.ReadMemoryAsBytes(address, 8)
	if len(buffer) < 8 {
		return RemoteValue{process: p}
	}
	bits := binary.LittleEndian.Uint64(buffer)
	return RemoteValue{process: p, value: uintptr(bits), floatValue: math.Float64frombits(bits)}
}

func (p Process) ReadMemoryAsBytes(address Address, size int) []byte {
	processHandle, err := openProcessHandle(p.pid)
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(processHandle)

	buffer, bytesRead := readProcessMemory(processHandle, address.value, uintptr(size))
	if bytesRead < size {
		return nil
	}
	return buffer
}

// WriteMemoryAsBytes escreve data na memória do processo no endereço
// informado. Retorna false se a escrita falhar ou gravar menos bytes.
func (p Process) WriteMemoryAsBytes(address Address, data []byte) bool {
	processHandle, err := openProcessHandleWithAccess(p.pid, processAllAccess)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(processHandle)
	return writeProcessMemory(processHandle, address.value, data)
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
	addresses := []Address{}
	searchOffset := 0
	for searchOffset < len(buffer) {
		index := bytes.Index(buffer[searchOffset:], pattern)
		if index == -1 {
			break
		}

		offset := searchOffset + index
		addresses = append(addresses, Address{value: base + uintptr(offset)})
		searchOffset = offset + 1
	}
	return addresses
}
