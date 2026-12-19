@echo off
setlocal enabledelayedexpansion
rem Build overlay.exe (VS2022 BuildTools, cl /O2). ASCII only on purpose: cmd.exe + UTF-8 comments break.

set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
  for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set "VS=%%i"
  if defined VS set "VCVARS=!VS!\VC\Auxiliary\Build\vcvars64.bat"
)
if not exist "%VCVARS%" (
  echo [build] vcvars64.bat not found. Install VS2022 BuildTools with Desktop C++ workload.
  exit /b 1
)

call "%VCVARS%" >nul
pushd "%~dp0"

cl /nologo /O2 /EHsc /std:c++17 /W3 /MT /utf-8 /DUNICODE /D_UNICODE /Fe:overlay.exe /Fo:overlay.obj overlay.cpp user32.lib gdi32.lib /link /SUBSYSTEM:CONSOLE
set "RC=%ERRORLEVEL%"
popd

if not "%RC%"=="0" (
  echo [build] FAILED
  exit /b %RC%
)
echo [build] OK -- %~dp0overlay.exe
exit /b 0
