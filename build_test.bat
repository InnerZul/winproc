@echo off
setlocal
cd /d "%~dp0"

set "SOURCE_DIR=%~dp0test\c\c_multiplier"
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
echo Executavel gerado em "%BIN_DIR%\c_multiplier.exe"
exit /b 0

:msvc
cl /nologo /W4 /TC /Fo"%BUILD_DIR%\c_multiplier.obj" /Fe"%BIN_DIR%\c_multiplier.exe" "%SOURCE_DIR%\c_multiplier.c"
if errorlevel 1 exit /b 1
echo Executavel gerado em "%BIN_DIR%\c_multiplier.exe"
exit /b 0
