//go:build windows

package winproc

import (
	"fmt"
	"time"
)

// CallOptions configura uma chamada remota.
type CallOptions struct {
	// Trampoline substitui completamente a geração do trampoline padrão.
	Trampoline func(b *TrampolineBuilder, layout TrampolineLayout)
	// CustomizeTrampoline personaliza as fases de geração do trampoline.
	CustomizeTrampoline func(b *TrampolineBuilder, phase TrampolinePhase)
	// DllPath é o caminho da MainThreadHook.dll. Vazio usa a busca automática.
	DllPath string
	// Timeout é o tempo máximo de espera da chamada. Zero usa o padrão de 10s.
	Timeout time.Duration
}

func (o CallOptions) timeoutMilliseconds() uint32 {
	if o.Timeout <= 0 {
		return invokeTimeoutMs
	}
	milliseconds := o.Timeout / time.Millisecond
	if milliseconds <= 0 {
		return 1
	}
	maxMilliseconds := time.Duration(^uint32(0)) * time.Millisecond
	if milliseconds > maxMilliseconds {
		return ^uint32(0)
	}
	return uint32(milliseconds)
}

// Functions é a view de funções remotas de um processo.
type Functions struct {
	process *Process
}

// Call executa uma função remota com parâmetros variádicos.
func (f *Functions) Call(address Address, params ...any) (RemoteValue, error) {
	return f.CallWithOptions(address, params, CallOptions{})
}

// CallWithOptions executa uma função remota com opções de customização.
func (f *Functions) CallWithOptions(address Address, params []any, options CallOptions) (RemoteValue, error) {
	if f == nil || f.process == nil {
		return RemoteValue{}, fmt.Errorf("winproc: processo nulo")
	}
	result := f.process.invokeMethodCustom(address, params, options)
	return result, result.Err()
}

// OnMainThread retorna a view para chamadas na thread principal.
func (f *Functions) OnMainThread() *MainThreadFunctions {
	return &MainThreadFunctions{functions: f}
}

// MainThreadFunctions executa funções na thread principal do processo.
type MainThreadFunctions struct {
	functions *Functions
}

// Call executa uma função na thread principal com parâmetros variádicos.
func (f *MainThreadFunctions) Call(address Address, params ...any) (RemoteValue, error) {
	return f.CallWithOptions(address, params, CallOptions{})
}

// CallWithOptions executa uma função na thread principal com opções.
func (f *MainThreadFunctions) CallWithOptions(address Address, params []any, options CallOptions) (RemoteValue, error) {
	if f == nil || f.functions == nil || f.functions.process == nil {
		return RemoteValue{}, fmt.Errorf("winproc: processo nulo")
	}
	result := f.functions.process.invokeMethodCustomOnMainThread(address, params, options)
	return result, result.Err()
}
