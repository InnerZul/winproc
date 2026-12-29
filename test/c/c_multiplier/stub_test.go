package c_multiplier_test

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	keystone "github.com/For-ACGN/go-keystone"
	"github.com/InnerZul/winproc"
)

const (
	stubA              = 6.0
	stubB              = 3.0
	stubAllocationSize = 0x1000
	stubFormatOffset   = 0x800
)

func TestCMultiplierStubPrint(t *testing.T) {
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
	engine := newStubEngine(t)

	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	msvcrt, err := process.Modules().Load(filepath.Join(systemRoot, "System32", "msvcrt.dll"))
	if err != nil {
		t.Fatalf("carregar msvcrt.dll: %v", err)
	}
	printfFunction, err := msvcrt.FindExport("printf")
	if err != nil {
		t.Fatalf("localizar printf: %v", err)
	}

	stubAddress := writePrintStub(t, process, engine, printfFunction.Address())
	patchMultiplyToStub(t, process, engine, address, stubAddress)

	result, err := process.Functions().Call(address, stubA, stubB)
	if err != nil {
		t.Fatalf("chamar multiply patchado: %v", err)
	}
	expected := stubA * stubB
	if got := result.AsFloat64(); got != expected {
		t.Fatalf("stub remoto = %g, esperado %g", got, expected)
	}
	t.Logf("stub remoto em %s retornou %g", address, result.AsFloat64())

	if _, err := io.WriteString(stdin, fmt.Sprintf("%g\n%g\n\n", stubA, stubB)); err != nil {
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
	expectedLine := fmt.Sprintf("%g * %g = %g", stubA, stubB, expected)
	// O stub é chamado uma vez pelo Functions.Call e outra pelo main.
	if count := strings.Count(output, expectedLine); count != 2 {
		t.Fatalf("saída contém %q %d vezes, esperado 2\nstdout:\n%s\nstderr:\n%s", expectedLine, count, output, stderr.String())
	}
	expectedOutput := fmt.Sprintf("c=%g", expected)
	if !strings.Contains(output, expectedOutput) {
		t.Fatalf("saída não contém %q\nstdout:\n%s\nstderr:\n%s", expectedOutput, output, stderr.String())
	}
	t.Logf("saída validada com o stub:\n%s", output)
}

func newStubEngine(t *testing.T) *keystone.Engine {
	t.Helper()
	engine, err := keystone.NewEngine(keystone.ARCH_X86, keystone.MODE_64)
	if err != nil {
		t.Fatalf("criar engine Keystone: %v", err)
	}
	if err := engine.Option(keystone.OPT_SYNTAX, keystone.OPT_SYNTAX_INTEL); err != nil {
		_ = engine.Close()
		t.Fatalf("configurar sintaxe Intel: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

func writePrintStub(t *testing.T, process *winproc.Process, engine *keystone.Engine, printfAddress winproc.Address) winproc.Address {
	t.Helper()
	memory := process.Memory()
	base, err := memory.Allocate(stubAllocationSize)
	if err != nil {
		t.Fatalf("alocar stub: %v", err)
	}
	if err := memory.Protect(base, stubAllocationSize, winproc.ProtectExecuteReadWrite); err != nil {
		t.Fatalf("tornar stub executável: %v", err)
	}

	formatAddress := base.Inc(stubFormatOffset)
	format := append([]byte("%g * %g = %g\n"), 0)
	if err := memory.WriteBytes(formatAddress, format); err != nil {
		t.Fatalf("escrever formato do stub: %v", err)
	}
	code := assemblePrintStub(t, engine, base, printfAddress, formatAddress)
	if len(code) >= stubFormatOffset {
		t.Fatalf("stub grande demais: %d bytes", len(code))
	}
	if err := memory.WriteBytes(base, code); err != nil {
		t.Fatalf("escrever stub: %v", err)
	}
	if err := memory.Protect(base, stubAllocationSize, winproc.ProtectExecuteRead); err != nil {
		t.Fatalf("restaurar proteção do stub: %v", err)
	}
	return base
}

func assemblePrintStub(t *testing.T, engine *keystone.Engine, stubAddress, printfAddress, formatAddress winproc.Address) []byte {
	t.Helper()
	source := fmt.Sprintf(`.code64
push rbp
mov rbp,rsp
sub rsp,0x60
movsd QWORD PTR [rbp-0x8],xmm0
movsd QWORD PTR [rbp-0x10],xmm1
movsd xmm0,QWORD PTR [rbp-0x8]
mulsd xmm0,QWORD PTR [rbp-0x10]
movsd QWORD PTR [rbp-0x18],xmm0
mov rdx,QWORD PTR [rbp-0x8]
mov r8,QWORD PTR [rbp-0x10]
mov r9,QWORD PTR [rbp-0x18]
movsd xmm0,QWORD PTR [rbp-0x8]
movsd xmm1,QWORD PTR [rbp-0x8]
movsd xmm2,QWORD PTR [rbp-0x10]
movsd xmm3,QWORD PTR [rbp-0x18]
mov rax,0x%x
mov rcx,rax
mov rax,0x%x
call rax
movsd xmm0,QWORD PTR [rbp-0x18]
add rsp,0x60
pop rbp
ret`, formatAddress.AsUint64(), printfAddress.AsUint64())
	code, err := engine.Assemble(source, stubAddress.AsUint64())
	if err != nil {
		t.Fatalf("montar stub com Keystone: %v", err)
	}
	return code
}

func patchMultiplyToStub(t *testing.T, process *winproc.Process, engine *keystone.Engine, functionAddress, stubAddress winproc.Address) {
	t.Helper()
	memory := process.Memory()
	originalSize := len(multiplySignatures[1])
	original, err := memory.ReadBytes(functionAddress, originalSize)
	if err != nil {
		t.Fatalf("ler multiply original: %v", err)
	}
	if !bytes.Equal(original, multiplySignatures[1]) {
		t.Fatalf("multiply não corresponde ao build -O0; execute build_test.bat")
	}

	source := fmt.Sprintf(".code64\nmov rax,0x%x\njmp rax", stubAddress.AsUint64())
	jump, err := engine.Assemble(source, functionAddress.AsUint64())
	if err != nil {
		t.Fatalf("montar jump para o stub: %v", err)
	}
	if len(jump) > len(original) {
		t.Fatalf("jump grande demais: %d bytes", len(jump))
	}
	patch := make([]byte, len(original))
	copy(patch, jump)
	for i := len(jump); i < len(patch); i++ {
		patch[i] = 0x90
	}

	if err := memory.Protect(functionAddress, uintptr(len(patch)), winproc.ProtectExecuteReadWrite); err != nil {
		t.Fatalf("tornar multiply gravável: %v", err)
	}
	writeErr := memory.WriteBytes(functionAddress, patch)
	restoreErr := memory.Protect(functionAddress, uintptr(len(patch)), winproc.ProtectExecuteRead)
	if writeErr != nil {
		t.Fatalf("escrever jump em multiply: %v", writeErr)
	}
	if restoreErr != nil {
		t.Fatalf("restaurar proteção de multiply: %v", restoreErr)
	}
	patched, err := memory.ReadBytes(functionAddress, len(patch))
	if err != nil {
		t.Fatalf("ler multiply patchado: %v", err)
	}
	if !bytes.Equal(patched, patch) {
		t.Fatalf("bytes após patch = % x, esperado % x", patched, patch)
	}
}
