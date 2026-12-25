package winproc

import (
	"encoding/binary"
	"strconv"
)

type Address struct {
	value uintptr
}

func NewAddress(value uintptr) Address {
	return Address{value: value}
}

func (addr Address) Inc(offset int) Address {
	return Address{value: addr.value + uintptr(offset)}
}

func (addr Address) CalcDiff(other Address) uintptr {
	return addr.value - other.value
}

func (addr Address) IsZero() bool {
	return addr.value == 0
}

func (addr Address) AsUintptr() uintptr {
	return addr.value
}

// AsUint64 devolve o endereço como uint64, útil para ler valores de 8 bytes
// em memória (ex.: clientId (UInt64) de um Dictionary<UInt64, ...>).
func (addr Address) AsUint64() uint64 {
	return uint64(addr.value)
}

// AsLittleEndian64 devolve os 8 bytes little-endian do endereço, no formato
// imm64 usado nas instruções x86-64 (ex.: mov rax, imm64 no trampoline).
func (addr Address) AsLittleEndian64() []byte {
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, uint64(addr.value))
	return buf
}

func (addr Address) AsHex() string {
	return "0x" + strconv.FormatUint(uint64(addr.value), 16)
}

func (addr Address) String() string {
	return addr.AsHex()
}
