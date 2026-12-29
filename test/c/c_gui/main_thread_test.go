package c_gui_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/InnerZul/winproc"
)

const (
	add5A = 1
	add5B = 2
	add5C = 3
	add5D = 4
	add5E = 5
)

func TestCGuiOnMainThreadCallWithFiveParams(t *testing.T) {
	if testing.Short() {
		t.Skip("teste de integração com processo Windows")
	}

	executable := guiExecutable(t)
	dllPath := mainThreadHookDll(t)
	t.Setenv("PATH", filepath.Dir(dllPath)+string(os.PathListSeparator)+os.Getenv("PATH"))

	readyPath := filepath.Join(t.TempDir(), "ready.txt")
	command := exec.Command(executable)
	command.Env = append(os.Environ(), "WINPROC_GUI_READY="+readyPath)
	if err := command.Start(); err != nil {
		t.Fatalf("iniciar c_gui.exe: %v", err)
	}
	defer func() {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		_ = command.Wait()
	}()

	waitForGuiReady(t, readyPath)

	process, err := winproc.Processes().FindByPID(command.Process.Pid)
	if err != nil {
		t.Fatalf("localizar processo %d: %v", command.Process.Pid, err)
	}
	address, err := findAdd5Address(process, executable)
	if err != nil {
		t.Fatalf("localizar add5: %v", err)
	}

	result, err := process.Functions().OnMainThread().Call(
		address, add5A, add5B, add5C, add5D, add5E,
	)
	if err != nil {
		t.Fatalf("chamar add5 na thread principal: %v", err)
	}
	expected := int32(add5A + add5B + add5C + add5D + add5E)
	if got := result.AsInt32(); got != expected {
		t.Fatalf("add5 na thread principal = %d, esperado %d", got, expected)
	}
	t.Logf("add5 na thread principal em %s com cinco parâmetros retornou %d", address, result.AsInt32())
}

func guiTestRoot(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("não foi possível localizar o arquivo do teste")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(filename), "..", "..", ".."))
}

func guiExecutable(t *testing.T) string {
	t.Helper()
	executable := filepath.Join(guiTestRoot(t), "bin", "test", "c_gui.exe")
	if _, err := os.Stat(executable); err != nil {
		t.Fatalf("executável não encontrado em %s; execute build_test.bat antes de rodar os testes: %v", executable, err)
	}
	return executable
}

func mainThreadHookDll(t *testing.T) string {
	t.Helper()
	dllPath := filepath.Join(guiTestRoot(t), "build", "release", "MainThreadHook.dll")
	if _, err := os.Stat(dllPath); err != nil {
		t.Fatalf("DLL não encontrada em %s; execute build.bat antes de rodar os testes: %v", dllPath, err)
	}
	return dllPath
}

func waitForGuiReady(t *testing.T, readyPath string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout aguardando a janela de c_gui.exe")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func findAdd5Address(process *winproc.Process, executable string) (winproc.Address, error) {
	module, err := process.Modules().FindByName(filepath.Base(executable))
	if err != nil {
		return winproc.Address{}, err
	}
	function, err := module.FindExport("add5")
	if err != nil {
		return winproc.Address{}, err
	}
	return function.Address(), nil
}
