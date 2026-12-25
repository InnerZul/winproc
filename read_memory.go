//go:build windows

package winproc

import (
	"bytes"
	"encoding/binary"
	"syscall"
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
