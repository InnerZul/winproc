//go:build windows

package winproc

// RemoteValue é o retorno de InvokeMethod: o valor cru de RAX (e de XMM0).
// Converta com AsInt, AsInt8/16/32/64, AsUint8/16/32/64, AsUintptr,
// AsAddress, AsBool, AsFloat32/64, AsBytes, AsString ou AsIL2CPPString.
type RemoteValue struct {
	process    Process
	value      uintptr
	floatValue float64
}

func (r RemoteValue) AsInt() int {
	return int(r.value)
}

func (r RemoteValue) AsInt8() int8 {
	return int8(r.value)
}

func (r RemoteValue) AsInt16() int16 {
	return int16(r.value)
}

func (r RemoteValue) AsInt32() int32 {
	return int32(r.value)
}

func (r RemoteValue) AsInt64() int64 {
	return int64(r.value)
}

func (r RemoteValue) AsUint8() uint8 {
	return uint8(r.value)
}

func (r RemoteValue) AsUint16() uint16 {
	return uint16(r.value)
}

func (r RemoteValue) AsUint32() uint32 {
	return uint32(r.value)
}

func (r RemoteValue) AsUint64() uint64 {
	return uint64(r.value)
}

func (r RemoteValue) AsUintptr() uintptr {
	return r.value
}

func (r RemoteValue) AsAddress() Address {
	return Address{value: r.value}
}

func (r RemoteValue) AsBool() bool {
	return r.value != 0
}

func (r RemoteValue) AsFloat32() float32 {
	return float32(r.floatValue)
}

func (r RemoteValue) AsFloat64() float64 {
	return r.floatValue
}

// AsBytes lê size bytes a partir do ponteiro retornado.
func (r RemoteValue) AsBytes(size int) []byte {
	if r.value == 0 {
		return nil
	}
	return r.process.ReadMemoryAsBytes(Address{value: r.value}, size)
}

// AsString lê uma string C (terminada em NUL) a partir do ponteiro retornado.
func (r RemoteValue) AsString() string {
	if r.value == 0 {
		return ""
	}
	var result []byte
	address := r.value
	for {
		buffer := r.process.ReadMemoryAsBytes(Address{value: address}, 1024)
		if buffer == nil {
			break
		}
		for i, b := range buffer {
			if b == 0 {
				return string(append(result, buffer[:i]...))
			}
		}
		result = append(result, buffer...)
		address += uintptr(len(buffer))
	}
	return string(result)
}

// AsIL2CPPString lê uma string IL2CPP (UTF-16, length em +0x10) a partir do ponteiro retornado.
func (r RemoteValue) AsIL2CPPString() string {
	if r.value == 0 {
		return ""
	}
	return r.process.ReadMemoryAsIL2CPPString(Address{value: r.value})
}
