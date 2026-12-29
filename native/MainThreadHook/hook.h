#ifndef WINPROC_MAINTHOOK_HOOK_H
#define WINPROC_MAINTHOOK_HOOK_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MH_MESSAGE (WM_APP + 0x100)

#if defined(_WIN32)
#define MH_API __declspec(dllexport)
#else
#define MH_API
#endif

MH_API HWND InstallMainThreadHook(void);
MH_API DWORD GetMainThreadHookLastError(void);
MH_API DWORD GetMainThreadHookDebugPid(void);
MH_API HWND GetMainThreadHookDebugHwnd(void);
MH_API HWND GetMainThreadHookHwnd(void);

#ifdef __cplusplus
}
#endif

#endif
