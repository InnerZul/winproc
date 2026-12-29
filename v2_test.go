//go:build windows

package winproc

import (
	"os"
	"runtime"
	"testing"
	"unsafe"
)

func currentProcessForTest(t *testing.T) *Process {
	t.Helper()
	process, err := Processes().FindByPID(os.Getpid())
	if err != nil {
		t.Fatalf("FindByPID(%d): %v", os.Getpid(), err)
	}
	return process
}

func TestV2ProcessDiscoveryAndIsRunning(t *testing.T) {
	process := currentProcessForTest(t)
	if process.PID() != os.Getpid() {
		t.Fatalf("PID = %d, esperado %d", process.PID(), os.Getpid())
	}
	running, err := process.IsRunning()
	if err != nil {
		t.Fatalf("IsRunning: %v", err)
	}
	if !running {
		t.Fatal("o processo de teste deveria estar em execução")
	}
}

func TestV2MemoryReadWriteAndAllocate(t *testing.T) {
	process := currentProcessForTest(t)
	memory := process.Memory()

	value := int32(100)
	address := NewAddress(uintptr(unsafe.Pointer(&value)))
	read, err := memory.ReadInt32(address)
	if err != nil {
		t.Fatalf("ReadInt32: %v", err)
	}
	if read != 100 {
		t.Fatalf("ReadInt32 = %d, esperado 100", read)
	}
	if err := memory.WriteInt32(address, 200); err != nil {
		t.Fatalf("WriteInt32: %v", err)
	}
	runtime.KeepAlive(&value)
	if value != 200 {
		t.Fatalf("valor após WriteInt32 = %d, esperado 200", value)
	}

	remote, err := memory.Allocate(4096)
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	defer func() {
		if err := memory.Free(remote); err != nil {
			t.Errorf("Free: %v", err)
		}
	}()
	payload := []byte{1, 2, 3, 4}
	if err := memory.WriteBytes(remote, payload); err != nil {
		t.Fatalf("WriteBytes: %v", err)
	}
	got, err := memory.ReadBytes(remote, len(payload))
	if err != nil {
		t.Fatalf("ReadBytes: %v", err)
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("byte %d = %d, esperado %d", i, got[i], payload[i])
		}
	}
	if err := memory.Protect(remote, 4096, ProtectReadOnly); err != nil {
		t.Fatalf("Protect(ReadOnly): %v", err)
	}
	if err := memory.Protect(remote, 4096, ProtectReadWrite); err != nil {
		t.Fatalf("Protect(ReadWrite): %v", err)
	}
}

func TestV2ModulesFindByName(t *testing.T) {
	process := currentProcessForTest(t)
	module, err := process.Modules().FindByName("kernel32.dll")
	if err != nil {
		t.Fatalf("FindByName(kernel32.dll): %v", err)
	}
	if module.BaseAddress().IsZero() {
		t.Fatal("kernel32.dll retornou base nula")
	}
	if module.SizeOfImage() == 0 {
		t.Fatal("kernel32.dll retornou tamanho zero")
	}
}

func TestV2Version(t *testing.T) {
	if Version != "2.0.0" {
		t.Fatalf("Version = %q, esperado 2.0.0", Version)
	}
}
