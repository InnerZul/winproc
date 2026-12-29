// MainThreadHook.dll — hook genérico de thread principal para winproc.
//
// Carrega no processo alvo (injeção via LoadLibrary remoto) e expõe:
//   InstallMainThreadHook() → instala um WNDPROC na janela principal do
//       processo e retorna o HWND hookado (NULL em falha).
//   GetMainThreadHookHwnd() → retorna o HWND hookado atual.
//
// Quando a thread principal processa a mensagem customizada MH_MESSAGE,
// nosso WNDPROC executa o trampoline (ponteiro em wParam) na thread principal
// e sinaliza conclusão gravando 1 no done flag (lParam).
#include "hook.h"

static WNDPROC g_OriginalProc = NULL;
static HWND g_Hwnd = NULL;
static DWORD g_LastError = 0; // 0=ok, 1=janela não encontrada, 2=SetWindowLongPtr falhou
static DWORD g_DebugPid = 0;
static HWND g_DebugHwnd = NULL;

// Encontra a janela principal do processo atual: top-level, visível, sem
// owner. Para a enumeração na primeira encontrada.
static BOOL CALLBACK EnumProc(HWND hwnd, LPARAM lParam) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) return TRUE;
    if (GetWindow(hwnd, GW_OWNER) != NULL) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;
    *(HWND*)lParam = hwnd;
    return FALSE;
}

static LRESULT CALLBACK MainThreadHookProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == MH_MESSAGE) {
        void (*proc)(void) = (void (*)(void))wParam;
        volatile unsigned long long* done = (volatile unsigned long long*)lParam;
        if (proc) proc();
        if (done) *done = 1;
        return 0;
    }
    return CallWindowProc(g_OriginalProc, hwnd, msg, wParam, lParam);
}

MH_API HWND InstallMainThreadHook(void) {
    g_LastError = 0;
    HWND hwnd = NULL;
    EnumWindows(EnumProc, (LPARAM)&hwnd);
    g_DebugPid = GetCurrentProcessId();
    g_DebugHwnd = hwnd;
    if (hwnd == NULL) { g_LastError = 1; return NULL; }

    // Se o hook já está instalado nesta janela, não reinstalar: o
    // SetWindowLongPtr retornaria o próprio MainThreadHookProc como
    // g_OriginalProc, e CallWindowProc causaria recursão infinita para
    // qualquer mensagem (o jogo fecharia por estouro de pilha).
    LONG_PTR current = GetWindowLongPtr(hwnd, GWLP_WNDPROC);
    if ((WNDPROC)current == MainThreadHookProc) {
        g_Hwnd = hwnd;
        return hwnd;
    }

    SetLastError(0);
    g_OriginalProc = (WNDPROC)SetWindowLongPtr(hwnd, GWLP_WNDPROC, (LONG_PTR)MainThreadHookProc);
    DWORD err = GetLastError();
    if (g_OriginalProc == NULL && err != 0) { g_LastError = err; return NULL; }
    g_Hwnd = hwnd;
    return hwnd;
}

MH_API DWORD GetMainThreadHookLastError(void) {
    return g_LastError;
}

MH_API DWORD GetMainThreadHookDebugPid(void) {
    return g_DebugPid;
}

MH_API HWND GetMainThreadHookDebugHwnd(void) {
    return g_DebugHwnd;
}

MH_API HWND GetMainThreadHookHwnd(void) {
    return g_Hwnd;
}
