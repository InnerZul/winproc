package c_sum_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/InnerZul/winproc"
)

const (
	sumA = 1.0
	sumB = 2.0
	sumC = 3.0
	sumD = 4.0
)

// Assinatura do sum no build GCC -O0 usado por build_test.bat.
var sumSignatures = [][]byte{
	{
		0x55, 0x48, 0x89, 0xe5, 0xf2, 0x0f, 0x11, 0x45, 0x10,
		0xf2, 0x0f, 0x11, 0x4d, 0x18, 0xf2, 0x0f, 0x11, 0x55, 0x20,
		0xf2, 0x0f, 0x11, 0x5d, 0x28, 0xf2, 0x0f, 0x10, 0x45, 0x10,
		0xf2, 0x0f, 0x58, 0x45, 0x18, 0xf2, 0x0f, 0x58, 0x45, 0x20,
		0xf2, 0x0f, 0x58, 0x45, 0x28, 0x5d, 0xc3,
	},
}

func TestCSumRemoteCall(t *testing.T) {
	if testing.Short() {
		t.Skip("teste de integração com processo Windows")
	}

	executable := sumExecutable(t)
	command := exec.Command(executable)
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := command.Start(); err != nil {
		t.Fatalf("iniciar c_sum.exe: %v", err)
	}
	defer func() {
		_ = stdin.Close()
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		_ = command.Wait()
	}()

	process, err := winproc.Processes().FindByPID(command.Process.Pid)
	if err != nil {
		t.Fatalf("localizar processo %d: %v", command.Process.Pid, err)
	}
	address, err := findSumAddress(process)
	if err != nil {
		t.Fatalf("localizar sum: %v", err)
	}

	result, err := process.Functions().Call(address, sumA, sumB, sumC, sumD)
	if err != nil {
		t.Fatalf("chamar sum remotamente: %v", err)
	}
	expected := sumA + sumB + sumC + sumD
	if got := result.AsFloat64(); got != expected {
		t.Fatalf("sum remoto = %g, esperado %g", got, expected)
	}
	t.Logf("sum remoto em %s com %g, %g, %g e %g retornou %g", address, sumA, sumB, sumC, sumD, result.AsFloat64())
}

func sumExecutable(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("não foi possível localizar o arquivo do teste")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(filename), "..", "..", ".."))
	executable := filepath.Join(root, "bin", "test", "c_sum.exe")
	if _, err := os.Stat(executable); err != nil {
		t.Fatalf("executável não encontrado em %s; execute build_test.bat antes de rodar os testes: %v", executable, err)
	}
	return executable
}

func findSumAddress(process *winproc.Process) (winproc.Address, error) {
	for _, signature := range sumSignatures {
		addresses, err := process.Memory().FindAll(signature)
		if err != nil {
			return winproc.Address{}, err
		}
		if len(addresses) > 0 {
			return addresses[0], nil
		}
	}
	return winproc.Address{}, fmt.Errorf("nenhuma assinatura de sum encontrada")
}
