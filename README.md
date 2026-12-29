# winproc

Biblioteca Go para inspecionar e depurar processos Windows. A versão **2.0.0** apresenta uma API fluente organizada em views, com erros explícitos e sem wrappers deprecated da API antiga.

O caminho do módulo permanece:

```text
github.com/InnerZul/winproc
```

Não é necessário acrescentar `/v2` ao import. A versão do pacote é exposta por `winproc.Version`.

## Estrutura

```text
winproc/
├── go.mod
├── go.sum
├── .gitignore
├── README.md
├── build.bat
├── build_test.bat
├── *.go
├── test/
│   ├── c/
│   │   ├── c_multiplier/
│   │   │   └── c_multiplier.c
│   │   ├── c_sum/
│   │   │   └── c_sum.c
│   │   ├── c_gui/
│   │   │   └── c_gui.c
│   │   └── c_incrementer/
│   │       └── c_incrementer.c
│   └── v2_test.go
└── native/
    └── MainThreadHook/
        ├── main.c
        ├── hook.c
        ├── hook.h
        └── CMakeLists.txt
```

Os arquivos Go do pacote permanecem na raiz do módulo. O código-fonte nativo fica em `native/`; os artefatos gerados ficam em `build/` e `bin/`.

## Build da DLL

No Windows, execute na raiz do projeto:

```bat
build.bat
```

O script usa CMake quando disponível e, como alternativa, procura os compiladores GCC (`gcc`) ou MSVC (`cl`). A DLL é gerada em `bin/release/MainThreadHook.dll`.

Também é possível compilar manualmente com CMake 3.16 ou superior:

```bat
cmake -S native/MainThreadHook -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

## Build do teste C

Para compilar os programas de teste, execute:

```bat
build_test.bat
```

Os executáveis serão gerados em `bin/test/c_multiplier.exe`, `bin/test/c_sum.exe`, `bin/test/c_gui.exe` e `bin/test/c_incrementer.exe`. O primeiro imprime `a * b = c`, solicita os valores de `a` e `b` e imprime `c=<resultado>`. O segundo implementa `a + b + c + d = e`, solicita quatro valores e imprime `e=<resultado>`. O terceiro é uma aplicação Win32 simples que cria uma janela e exporta `add5`, usada para testar `OnMainThread().Call` com cinco parâmetros. Esse teste também requer `bin/release/MainThreadHook.dll`, gerado por `build.bat`. O quarto imprime `1000` ao iniciar e aumenta o contador a cada tecla pressionada, sem ecoar a tecla no console.

## Depuração no VS Code

Os arquivos `.vscode/launch.json` e `.vscode/tasks.json` estão configurados para compilar e depurar o arquivo C aberto com GCC/GDB.

1. Abra um arquivo `.c` no VS Code.
2. Selecione a configuração **Depurar arquivo C atual (GCC)**.
3. Pressione **F5**. O build é executado antes da depuração e o console externo permite usar `scanf`.

O executável é gerado em `bin/test/<nome-do-arquivo>.exe`.

## Uso da API v2

As views compartilham o estado interno do mesmo `Process`; não há cópias independentes de breakpoints, debugger ou caches.

### Processes

```go
process, err := winproc.Processes().FindByPID(1234)
if err != nil {
    // trate o erro
}

running, err := process.IsRunning()
if err != nil {
    // trate o erro
}

processes, err := winproc.Processes().FindByName("notepad.exe")
if err != nil {
    // trate o erro
}
_ = processes
```

`FindAll` também está disponível em `Processes()`.

### Memory

```go
memory := process.Memory()

address, err := memory.Allocate(1024)
if err != nil {
    // trate o erro
}
defer memory.Free(address)

if err := memory.WriteInt32(address, 100); err != nil {
    // trate o erro
}
if err := memory.Protect(address, 1024, winproc.ProtectReadWrite); err != nil {
    // trate o erro
}
value, err := memory.ReadInt32(address)
if err != nil {
    // trate o erro
}
_, _ = value, err
```

A view oferece leitura e escrita tipadas (`ReadInt8`/`WriteInt8` até `ReadInt64`/`WriteInt64`, unsigned, floats e bool), `ReadBytes`/`WriteBytes`, `ReadAddress`, `ReadIL2CPPString`, `ReadRemoteValue`, `Protect`, `WithProtection`, `ForceWriteBytes`, `FindAll`, `Allocate` e `Free`. As constantes `ProtectReadOnly`, `ProtectReadWrite`, `ProtectExecuteRead` e outras proteções do Windows estão disponíveis para `Protect`. `WithProtection` executa um callback com proteção temporária e restaura a proteção original ao final; `ForceWriteBytes` é um atalho para escrita em código com restauração automática.

### Debugger e breakpoints

```go
debugger := process.Debugger()
if err := debugger.Attach(); err != nil {
    // trate o erro
}
defer debugger.Detach()

breakpoint, err := debugger.AddBreakpoint(address, func(context winproc.BreakpointContext) {
    // inspecione o contexto e chame context.Resume quando necessário
})
if err != nil {
    // trate o erro
}

_ = breakpoint.Enable()
_ = breakpoint.Disable()
_ = breakpoint.Remove()
```

### Functions

```go
functions := process.Functions()
result, err := functions.Call(address, param1, param2)
if err != nil {
    // trate o erro
}

result, err = functions.CallWithOptions(address, []any{param1, param2}, winproc.CallOptions{
    Timeout: 5 * time.Second,
})
_, _ = result, err
```

Para executar na thread principal do processo:

```go
result, err := process.Functions().OnMainThread().Call(address, param1, param2)
_, _ = result, err
```

`CallOptions` mantém `Trampoline`, `CustomizeTrampoline`, `DllPath` e `Timeout`. Para localizar automaticamente a DLL, o pacote procura `MainThreadHook.dll` no diretório atual, junto ao executável, em `bin/release`, no caminho legado `native/bin` e no `PATH`.

### Modules

```go
modules := process.Modules()

module, err := modules.FindByName("MainThreadHook.dll")
if err != nil {
    // trate o erro
}
loaded, err := modules.Load(`C:\caminho\para\biblioteca.dll`)
if err != nil {
    // trate o erro
}
export, err := loaded.FindExport("MinhaFuncao")
if err != nil {
    // trate o erro
}

_ = module.BaseAddress()
_ = module.SizeOfImage()
_ = module.Name()
_ = module.Path()
_ = export.Address()
_ = loaded.Unload()
```

`FindAll` retorna todos os módulos visíveis no processo.

### OnExit

`OnExit` continua no nível do processo, pois não depende do debugger estar anexado:

```go
process.OnExit(func() {
    // processo encerrado
})
```

## Migração da API antiga

A v2 é uma quebra de API: os métodos antigos foram removidos, não mantidos como wrappers deprecated.

| API antiga | API v2 |
| --- | --- |
| `FindProcessesByName` | `Processes().FindByName` |
| `IsAlive` | `IsRunning() (bool, error)` |
| `ReadMemoryAs...` / `WriteMemoryAsBytes` | `process.Memory().Read...` / `WriteBytes` |
| `InvokeMethod` | `process.Functions().Call` |
| `InvokeMethodCustom` | `process.Functions().CallWithOptions` |
| `InvokeMethodOnMainThread` | `process.Functions().OnMainThread().Call` |
| `LoadLibrary` / `GetModuleBase` | `process.Modules().Load` / `FindByName` |
| `Breakpoint.SetEnabled` | `Breakpoint.Enable` / `Disable` |

## Validação

Antes de rodar os testes de integração, execute uma vez os builds da DLL e dos executáveis C:

```bat
build.bat
build_test.bat
```

Os testes não compilam os executáveis automaticamente. Eles usam os arquivos em `bin/test` e `bin/release` e informam se for necessário executar os builds.

Depois disso:

```bat
gofmt -w *.go
go test ./...
go test -race ./...
go vet ./...
```

O módulo requer Go 1.25 ou superior.
