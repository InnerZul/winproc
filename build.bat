@echo off
setlocal
cd /d "%~dp0"

set "SOURCE_DIR=%~dp0native\MainThreadHook"
set "BUILD_DIR=%~dp0native\build"
set "BIN_DIR=%~dp0native\bin"

if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"

where cmake >nul 2>nul
if not errorlevel 1 goto cmake

where gcc >nul 2>nul
if not errorlevel 1 goto gcc

where cl >nul 2>nul
if not errorlevel 1 goto msvc

echo ERRO: CMake, GCC (gcc) ou MSVC (cl) nao encontrado no PATH.
exit /b 1

:cmake
cmake -S "%SOURCE_DIR%" -B "%BUILD_DIR%" -DCMAKE_BUILD_TYPE=Release
if errorlevel 1 exit /b 1
cmake --build "%BUILD_DIR%" --config Release
if errorlevel 1 exit /b 1
if not exist "%BIN_DIR%\MainThreadHook.dll" exit /b 1
echo DLL gerada em "%BIN_DIR%\MainThreadHook.dll"
exit /b 0

:gcc
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
gcc -std=c99 -shared -O2 -Wall -Wextra -I"%SOURCE_DIR%" -o "%BIN_DIR%\MainThreadHook.dll" "%SOURCE_DIR%\main.c" "%SOURCE_DIR%\hook.c" -luser32
if errorlevel 1 exit /b 1
if not exist "%BIN_DIR%\MainThreadHook.dll" exit /b 1
echo DLL gerada em "%BIN_DIR%\MainThreadHook.dll"
exit /b 0

:msvc
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
cl /nologo /W4 /I"%SOURCE_DIR%" /c "%SOURCE_DIR%\main.c" /Fo"%BUILD_DIR%\main.obj"
if errorlevel 1 exit /b 1
cl /nologo /W4 /I"%SOURCE_DIR%" /c "%SOURCE_DIR%\hook.c" /Fo"%BUILD_DIR%\hook.obj"
if errorlevel 1 exit /b 1
cl /nologo /LD "%BUILD_DIR%\main.obj" "%BUILD_DIR%\hook.obj" user32.lib /Fe"%BIN_DIR%\MainThreadHook.dll"
if errorlevel 1 exit /b 1
if not exist "%BIN_DIR%\MainThreadHook.dll" exit /b 1
echo DLL gerada em "%BIN_DIR%\MainThreadHook.dll"
exit /b 0
