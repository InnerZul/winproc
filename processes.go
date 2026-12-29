//go:build windows

package winproc

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// ErrProcessNotFound indica que nenhum processo foi encontrado com o PID informado.
var ErrProcessNotFound = errors.New("winproc: processo não encontrado")

// ProcessManager organiza a découverte de processos.
type ProcessManager struct{}

var processManager = &ProcessManager{}

// Processes retorna o gerenciador de processos da biblioteca.
func Processes() *ProcessManager {
	return processManager
}

// FindByName retorna todos os processos com o nome informado.
// A comparação do nome não diferencia maiúsculas de minúsculas.
func (m *ProcessManager) FindByName(name string) ([]*Process, error) {
	return m.find(func(processName string, pid uint32) bool {
		return strings.EqualFold(processName, name)
	})
}

// FindByPID retorna o processo com o PID informado.
func (m *ProcessManager) FindByPID(pid int) (*Process, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("winproc: PID inválido: %d", pid)
	}

	processes, err := m.find(func(_ string, candidate uint32) bool {
		return int(candidate) == pid
	})
	if err != nil {
		return nil, err
	}
	if len(processes) == 0 {
		return nil, ErrProcessNotFound
	}
	return processes[0], nil
}

// FindAll retorna todos os processos visíveis no snapshot do Windows.
func (m *ProcessManager) FindAll() ([]*Process, error) {
	return m.find(func(_ string, _ uint32) bool { return true })
}

func (m *ProcessManager) find(match func(string, uint32) bool) ([]*Process, error) {
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("winproc: CreateToolhelp32Snapshot: %w", err)
	}
	if snapshot == syscall.InvalidHandle {
		return nil, fmt.Errorf("winproc: CreateToolhelp32Snapshot: handle inválido")
	}
	defer syscall.CloseHandle(snapshot)

	processes := make([]*Process, 0)
	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	err = syscall.Process32First(snapshot, &entry)
	for err == nil {
		name := processNameFromEntry(entry)
		if match(name, entry.ProcessID) {
			processes = append(processes, &Process{pid: int(entry.ProcessID), name: name})
		}
		entry.Size = uint32(unsafe.Sizeof(entry))
		err = syscall.Process32Next(snapshot, &entry)
	}
	if err != syscall.ERROR_NO_MORE_FILES {
		return nil, fmt.Errorf("winproc: Process32Next: %w", err)
	}
	return processes, nil
}
