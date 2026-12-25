package winproc

import "strconv"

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

func (addr Address) AsHex() string {
	return "0x" + strconv.FormatUint(uint64(addr.value), 16)
}

func (addr Address) String() string {
	return addr.AsHex()
}
