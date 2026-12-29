package c_multiplier_test

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/InnerZul/winproc"
)

const (
	multiplierA = 6.0
	multiplierB = 7.0
)

// Assinaturas dos bytes de multiply nos builds GCC com e sem otimização.
var multiplySignatures = [][]byte{
	{0xf2, 0x0f, 0x59, 0xc1, 0xc3},
	{
		0x55, 0x48, 0x89, 0xe5, 0xf2, 0x0f, 0x11, 0x45, 0x10,
		0xf2, 0x0f, 0x11, 0x4d, 0x18, 0xf2, 0x0f, 0x10, 0x45,
		0x10, 0xf2, 0x0f, 0x59, 0x45, 0x18, 0x5d, 0xc3,
	},
}

func TestCMultiplierRemoteCallAndStdin(t *testing.T) {
	if testing.Short() {
		t.Skip("teste de integração com processo Windows")
	}

	executable := buildMultiplier(t)
	command := exec.Command(executable)
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatalf("iniciar c_multiplier.exe: %v", err)
	}

	waited := false
	defer func() {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		if !waited {
			_ = command.Wait()
		}
	}()

	process, err := winproc.Processes().FindByPID(command.Process.Pid)
	if err != nil {
		t.Fatalf("localizar processo %d: %v", command.Process.Pid, err)
	}
	address, err := findMultiplyAddress(process)
	if err != nil {
		t.Fatalf("localizar multiply: %v", err)
	}

	result, err := process.Functions().Call(address, multiplierA, multiplierB)
	if err != nil {
		t.Fatalf("chamar multiply remotamente: %v", err)
	}
	expected := multiplierA * multiplierB
	if got := result.AsFloat64(); got != expected {
		t.Fatalf("multiply remoto = %g, esperado %g", got, expected)
	}
	t.Logf("multiply remoto em %s retornou %g", address, result.AsFloat64())

	// O programa está aguardando a primeira entrada. Enviamos os mesmos
	// valores e uma linha extra para liberar o pause final do C.
	if _, err := io.WriteString(stdin, fmt.Sprintf("%g\n%g\n\n", multiplierA, multiplierB)); err != nil {
		t.Fatalf("enviar valores pelo stdin: %v", err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatalf("fechar stdin: %v", err)
	}

	waited = true
	waitChannel := make(chan error, 1)
	go func() { waitChannel <- command.Wait() }()
	select {
	case err := <-waitChannel:
		if err != nil {
			t.Fatalf("c_multiplier.exe: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
		}
	case <-time.After(15 * time.Second):
		_ = command.Process.Kill()
		select {
		case <-waitChannel:
		case <-time.After(2 * time.Second):
		}
		t.Fatalf("timeout aguardando c_multiplier.exe\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}

	output := stdout.String()
	expectedOutput := fmt.Sprintf("c=%g", expected)
	if !strings.Contains(output, expectedOutput) {
		t.Fatalf("saída não contém %q\nstdout:\n%s\nstderr:\n%s", expectedOutput, output, stderr.String())
	}
	t.Logf("saída validada do c_multiplier.exe:\n%s", output)
}

func buildMultiplier(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("não foi possível localizar o arquivo do teste")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(filename), "..", "..", ".."))
	command := exec.Command("cmd.exe", "/c", "build_test.bat")
	command.Dir = root
	if environment := compilerEnvironment(); environment != nil {
		command.Env = environment
	}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("build_test.bat: %v\n%s", err, output)
	}
	return filepath.Join(root, "bin", "test", "c_multiplier.exe")
}

// compilerEnvironment evita que o PATH do Git Bash escolha binários
// incompatíveis de as/ld para o GCC encontrado pelo build_test.bat.
func compilerEnvironment() []string {
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		return nil
	}
	environment := os.Environ()
	prefix := filepath.Dir(gcc)
	for i, entry := range environment {
		if strings.HasPrefix(strings.ToUpper(entry), "PATH=") {
			environment[i] = "PATH=" + prefix + ";" + strings.SplitN(entry, "=", 2)[1]
			return environment
		}
	}
	return append(environment, "PATH="+prefix)
}

func findMultiplyAddress(process *winproc.Process) (winproc.Address, error) {
	for _, signature := range multiplySignatures {
		addresses, err := process.Memory().FindAll(signature)
		if err != nil {
			return winproc.Address{}, err
		}
		if len(addresses) > 0 {
			return addresses[0], nil
		}
	}
	return winproc.Address{}, fmt.Errorf("nenhuma assinatura de multiply encontrada")
}
