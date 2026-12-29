//go:build windows

package winproc

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	// ErrModuleNotFound indica que um módulo não foi encontrado no processo.
	ErrModuleNotFound = errors.New("winproc: módulo não encontrado")
	// ErrExportNotFound indica que uma função exportada não foi encontrada.
	ErrExportNotFound        = errors.New("winproc: export não encontrado")
	getModuleInformationProc = psapiDLL.NewProc("GetModuleInformation")
	getModuleFileNameExWProc = psapiDLL.NewProc("GetModuleFileNameExW")
)

// Modules é a view de módulos de um processo.
type Modules struct {
	process *Process
}

// Module representa um módulo carregado no processo remoto.
type Module struct {
	process     *Process
	baseAddress Address
	size        uintptr
	name        string
	path        string
}

// Function representa uma função exportada de um módulo.
type Function struct {
	process *Process
	module  *Module
	address Address
	name    string
}

// FindAll enumera os módulos carregados no processo.
func (m *Modules) FindAll() ([]*Module, error) {
	if m == nil || m.process == nil {
		return nil, fmt.Errorf("winproc: processo nulo")
	}
	handle, err := openProcessHandleWithAccess(m.process.pid, syscall.PROCESS_QUERY_INFORMATION|processVMRead)
	if err != nil {
		return nil, fmt.Errorf("winproc: OpenProcess(%d): %w", m.process.pid, err)
	}
	defer syscall.CloseHandle(handle)

	pointerSize := unsafe.Sizeof(uintptr(0))
	buffer := make([]uintptr, 256)
	var needed uint32
	result, _, callErr := enumProcessModulesProc.Call(
		uintptr(handle), uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer))*pointerSize, uintptr(unsafe.Pointer(&needed)))
	if result == 0 {
		return nil, fmt.Errorf("winproc: EnumProcessModules: %v", callErr)
	}
	if needed > uint32(uintptr(len(buffer))*pointerSize) {
		buffer = make([]uintptr, int(needed)/int(pointerSize)+1)
		result, _, callErr = enumProcessModulesProc.Call(
			uintptr(handle), uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(buffer))*pointerSize, uintptr(unsafe.Pointer(&needed)))
		if result == 0 {
			return nil, fmt.Errorf("winproc: EnumProcessModules: %v", callErr)
		}
	}
	count := int(needed) / int(pointerSize)
	if count > len(buffer) {
		count = len(buffer)
	}
	modules := make([]*Module, 0, count)
	for i := 0; i < count; i++ {
		module, err := m.readModule(handle, buffer[i])
		if err != nil {
			return nil, err
		}
		modules = append(modules, module)
	}
	return modules, nil
}

// FindByName localiza um módulo pelo nome do arquivo, sem diferença de maiúsculas.
func (m *Modules) FindByName(name string) (*Module, error) {
	if name == "" {
		return nil, fmt.Errorf("winproc: nome de módulo vazio")
	}
	modules, err := m.FindAll()
	if err != nil {
		return nil, err
	}
	for _, module := range modules {
		if strings.EqualFold(module.name, name) || strings.EqualFold(filepath.Base(module.path), name) {
			return module, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrModuleNotFound, name)
}

// Load carrega uma DLL no processo remoto e retorna seu módulo.
func (m *Modules) Load(dllPath string) (*Module, error) {
	if m == nil || m.process == nil {
		return nil, fmt.Errorf("winproc: processo nulo")
	}
	if dllPath == "" {
		return nil, fmt.Errorf("winproc: caminho da DLL vazio")
	}
	if err := loadLibraryRemote(m.process, dllPath); err != nil {
		return nil, err
	}
	module, err := m.FindByName(filepath.Base(dllPath))
	if err != nil {
		return nil, fmt.Errorf("winproc: DLL carregada, mas módulo não encontrado: %w", err)
	}
	return module, nil
}

func (m *Modules) readModule(handle syscall.Handle, base uintptr) (*Module, error) {
	var info moduleInformation
	result, _, callErr := getModuleInformationProc.Call(
		uintptr(handle), base, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if result == 0 {
		return nil, fmt.Errorf("winproc: GetModuleInformation: %v", callErr)
	}
	name := readModuleName(handle, base)
	path, err := readModulePath(handle, base)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = filepath.Base(path)
	}
	return &Module{
		process:     m.process,
		baseAddress: Address{value: info.BaseOfDll},
		size:        uintptr(info.SizeOfImage),
		name:        name,
		path:        path,
	}, nil
}

type moduleInformation struct {
	BaseOfDll   uintptr
	SizeOfImage uint32
	EntryPoint  uintptr
}

func readModuleName(handle syscall.Handle, base uintptr) string {
	buffer := make([]uint16, 1024)
	length, _, _ := getModuleBaseNameProc.Call(
		uintptr(handle), base, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	if length == 0 {
		return ""
	}
	return syscall.UTF16ToString(buffer[:length])
}

func readModulePath(handle syscall.Handle, base uintptr) (string, error) {
	buffer := make([]uint16, 32768)
	length, _, callErr := getModuleFileNameExWProc.Call(
		uintptr(handle), base, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	if length == 0 {
		return "", fmt.Errorf("winproc: GetModuleFileNameExW: %v", callErr)
	}
	return syscall.UTF16ToString(buffer[:length]), nil
}

// BaseAddress retorna a base do módulo no processo remoto.
func (m *Module) BaseAddress() Address {
	if m == nil {
		return Address{}
	}
	return m.baseAddress
}

// SizeOfImage retorna o tamanho da imagem do módulo em bytes.
func (m *Module) SizeOfImage() uintptr {
	if m == nil {
		return 0
	}
	return m.size
}

// Name retorna o nome do módulo.
func (m *Module) Name() string {
	if m == nil {
		return ""
	}
	return m.name
}

// Path retorna o caminho completo do módulo.
func (m *Module) Path() string {
	if m == nil {
		return ""
	}
	return m.path
}

// FindExport localiza uma função exportada pelo nome.
func (m *Module) FindExport(name string) (*Function, error) {
	if m == nil || m.process == nil {
		return nil, fmt.Errorf("winproc: módulo sem processo")
	}
	if m.path == "" {
		return nil, fmt.Errorf("winproc: caminho do módulo vazio")
	}
	offset, err := localExportOffset(m.path, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrExportNotFound, name)
	}
	return &Function{
		process: m.process,
		module:  m,
		address: Address{value: m.baseAddress.value + offset},
		name:    name,
	}, nil
}

// Unload libera o módulo no processo remoto.
func (m *Module) Unload() error {
	if m == nil || m.process == nil {
		return fmt.Errorf("winproc: módulo sem processo")
	}
	return freeLibraryRemote(m.process, m.baseAddress.value)
}

// Address retorna o endereço remoto da função.
func (f *Function) Address() Address {
	if f == nil {
		return Address{}
	}
	return f.address
}

// Name retorna o nome da função exportada.
func (f *Function) Name() string {
	if f == nil {
		return ""
	}
	return f.name
}

// Module retorna o módulo ao qual a função pertence.
func (f *Function) Module() *Module {
	if f == nil {
		return nil
	}
	return f.module
}
