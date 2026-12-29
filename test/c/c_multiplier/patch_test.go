package c_multiplier_test

import (
	"bytes"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/InnerZul/winproc"
)

// No build -O0, mulsd começa em multiply+0x13. divsd usa a mesma
// codificação, mudando somente o opcode 0x59 para 0x5e.
const (
	divisionA                 = 6.0
	divisionB                 = 3.0
	multiplyInstructionOffset = 0x13
)

var (
	multiplyInstruction = []byte{0xf2, 0x0f, 0x59, 0x45, 0x18}
	divisionInstruction = []byte{0xf2, 0x0f, 0x5e, 0x45, 0x18}
)

func TestCMultiplierPatchToDivision(t *testing.T) {
	if testing.Short() {
		t.Skip("teste de integração com processo Windows")
	}

	executable := multiplierExecutable(t)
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
	if err := patchMultiplyToDivision(process, address); err != nil {
		t.Fatalf("patch de multiply para divisão: %v", err)
	}

	result, err := process.Functions().Call(address, divisionA, divisionB)
	if err != nil {
		t.Fatalf("chamar multiply patchada remotamente: %v", err)
	}
	expected := divisionA / divisionB
	if got := result.AsFloat64(); got != expected {
		t.Fatalf("função patchada = %g, esperado %g", got, expected)
	}
	t.Logf("função patchada em %s retornou %g", address, result.AsFloat64())

	if _, err := io.WriteString(stdin, fmt.Sprintf("%g\n%g\n\n", divisionA, divisionB)); err != nil {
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
	t.Logf("saída validada após o patch:\n%s", output)
}

func patchMultiplyToDivision(process *winproc.Process, functionAddress winproc.Address) error {
	memory := process.Memory()
	patchAddress := functionAddress.Inc(multiplyInstructionOffset)

	current, err := memory.ReadBytes(patchAddress, len(multiplyInstruction))
	if err != nil {
		return fmt.Errorf("ler instrução em %s: %w", patchAddress, err)
	}
	if !bytes.Equal(current, multiplyInstruction) {
		return fmt.Errorf("instrucão inesperada em %s: % x", patchAddress, current)
	}

	// O .text do executável de teste é PAGE_EXECUTE_READ. Tornamos a
	// página gravável, escrevemos e restauramos a proteção depois.
	if err := memory.Protect(patchAddress, uintptr(len(divisionInstruction)), winproc.ProtectExecuteReadWrite); err != nil {
		return fmt.Errorf("tornar página gravável: %w", err)
	}
	writeErr := memory.WriteBytes(patchAddress, divisionInstruction)
	restoreErr := memory.Protect(patchAddress, uintptr(len(divisionInstruction)), winproc.ProtectExecuteRead)
	if writeErr != nil {
		return fmt.Errorf("escrever divsd: %w", writeErr)
	}
	if restoreErr != nil {
		return fmt.Errorf("restaurar proteção da página: %w", restoreErr)
	}

	patched, err := memory.ReadBytes(patchAddress, len(divisionInstruction))
	if err != nil {
		return fmt.Errorf("ler instrução patchada: %w", err)
	}
	if !bytes.Equal(patched, divisionInstruction) {
		return fmt.Errorf("bytes após patch = % x, esperado % x", patched, divisionInstruction)
	}
	return nil
}
