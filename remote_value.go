//go:build windows

package winproc

import (
	"errors"
)

// ErrNilPointer indica que um valor remoto nulo não pode ser lido.
var ErrNilPointer = errors.New("winproc: ponteiro remoto nulo")

// RemoteValue é o retorno de uma chamada remota: os bits de RAX e XMM0.
type RemoteValue struct {
	process    *Process
	value      uintptr
	floatValue float64
	err        error
}

// Err retorna o erro que impediu a conclusão da chamada, se houver.
func (r RemoteValue) Err() error { return r.err }

func (r RemoteValue) AsInt() int         { return int(r.value) }
func (r RemoteValue) AsInt8() int8       { return int8(r.value) }
func (r RemoteValue) AsInt16() int16     { return int16(r.value) }
func (r RemoteValue) AsInt32() int32     { return int32(r.value) }
func (r RemoteValue) AsInt64() int64     { return int64(r.value) }
func (r RemoteValue) AsUint8() uint8     { return uint8(r.value) }
func (r RemoteValue) AsUint16() uint16   { return uint16(r.value) }
func (r RemoteValue) AsUint32() uint32   { return uint32(r.value) }
func (r RemoteValue) AsUint64() uint64   { return uint64(r.value) }
func (r RemoteValue) AsUintptr() uintptr { return r.value }
func (r RemoteValue) AsAddress() Address { return Address{value: r.value} }
func (r RemoteValue) AsBool() bool       { return r.value != 0 }
func (r RemoteValue) AsFloat32() float32 { return float32(r.floatValue) }
func (r RemoteValue) AsFloat64() float64 { return r.floatValue }

// AsBytes lê size bytes a partir do ponteiro retornado.
func (r RemoteValue) AsBytes(size int) ([]byte, error) {
	if r.err != nil {
		return nil, r.err
	}
	if r.process == nil || r.value == 0 {
		return nil, ErrNilPointer
	}
	return r.process.Memory().ReadBytes(Address{value: r.value}, size)
}

// AsString lê uma string C terminada em NUL a partir do ponteiro retornado.
func (r RemoteValue) AsString() (string, error) {
	if r.err != nil {
		return "", r.err
	}
	if r.process == nil || r.value == 0 {
		return "", ErrNilPointer
	}
	var result []byte
	address := r.value
	for {
		buffer, err := r.process.Memory().ReadBytes(Address{value: address}, 1024)
		if err != nil {
			return string(result), err
		}
		for i, b := range buffer {
			if b == 0 {
				return string(append(result, buffer[:i]...)), nil
			}
		}
		result = append(result, buffer...)
		address += uintptr(len(buffer))
	}
}

// AsIL2CPPString lê uma string IL2CPP UTF-16 a partir do ponteiro retornado.
func (r RemoteValue) AsIL2CPPString() (string, error) {
	if r.err != nil {
		return "", r.err
	}
	if r.process == nil || r.value == 0 {
		return "", ErrNilPointer
	}
	return r.process.Memory().ReadIL2CPPString(Address{value: r.value})
}
