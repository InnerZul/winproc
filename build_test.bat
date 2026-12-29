@echo off
setlocal
cd /d "%~dp0"

set "SOURCE_DIR=%~dp0test\c\c_multiplier"
set "SUM_SOURCE_DIR=%~dp0test\c\c_sum"
set "GUI_SOURCE_DIR=%~dp0test\c\c_gui"
set "INCREMENTER_SOURCE_DIR=%~dp0test\c\c_incrementer"
set "BIN_DIR=%~dp0bin\test"
set "BUILD_DIR=%~dp0build\test"

if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"
if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"

where gcc >nul 2>nul
if not errorlevel 1 goto gcc

where cl >nul 2>nul
if not errorlevel 1 goto msvc

echo ERRO: GCC (gcc) ou MSVC (cl) nao encontrado no PATH.
exit /b 1

:gcc
gcc -std=c99 -O0 -Wall -Wextra -o "%BIN_DIR%\c_multiplier.exe" "%SOURCE_DIR%\c_multiplier.c"
if errorlevel 1 exit /b 1
gcc -std=c99 -O0 -Wall -Wextra -o "%BIN_DIR%\c_sum.exe" "%SUM_SOURCE_DIR%\c_sum.c"
if errorlevel 1 exit /b 1
gcc -std=c99 -O0 -Wall -Wextra -mwindows -o "%BIN_DIR%\c_gui.exe" "%GUI_SOURCE_DIR%\c_gui.c" -luser32 -lgdi32
if errorlevel 1 exit /b 1
gcc -std=c99 -O0 -Wall -Wextra -o "%BIN_DIR%\c_incrementer.exe" "%INCREMENTER_SOURCE_DIR%\c_incrementer.c"
if errorlevel 1 exit /b 1
echo Executaveis gerados em "%BIN_DIR%"
exit /b 0

:msvc
cl /nologo /W4 /TC /Fo"%BUILD_DIR%\c_multiplier.obj" /Fe"%BIN_DIR%\c_multiplier.exe" "%SOURCE_DIR%\c_multiplier.c"
if errorlevel 1 exit /b 1
cl /nologo /W4 /TC /Fo"%BUILD_DIR%\c_sum.obj" /Fe"%BIN_DIR%\c_sum.exe" "%SUM_SOURCE_DIR%\c_sum.c"
if errorlevel 1 exit /b 1
cl /nologo /W4 /TC /O0 /Fo"%BUILD_DIR%\c_gui.obj" /Fe"%BIN_DIR%\c_gui.exe" "%GUI_SOURCE_DIR%\c_gui.c" /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib
if errorlevel 1 exit /b 1
cl /nologo /W4 /TC /Fo"%BUILD_DIR%\c_incrementer.obj" /Fe"%BIN_DIR%\c_incrementer.exe" "%INCREMENTER_SOURCE_DIR%\c_incrementer.c"
if errorlevel 1 exit /b 1
echo Executaveis gerados em "%BIN_DIR%"
exit /b 0
