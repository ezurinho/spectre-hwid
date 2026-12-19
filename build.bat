@echo off
setlocal
pushd "%~dp0"
set "VS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VS%" set "VS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VS%" (
  echo [build] vcvars64.bat not found - run from a Developer Command Prompt instead
  popd
  exit /b 1
)
call "%VS%" >nul
if errorlevel 1 popd & exit /b 1

if not exist build mkdir build
cl /nologo /std:c++20 /EHsc /W4 /permissive- /utf-8 /O2 /MD ^
  /I src /I third_party/json ^
  src\main.cpp src\gui.cpp src\util.cpp src\smbios.cpp src\backup.cpp src\spoofer.cpp src\audit.cpp src\config.cpp src\selfupdate.cpp ^
  /Fe:build\spectre.exe /Fo:build\ ^
  /link /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup advapi32.lib bcrypt.lib shell32.lib winhttp.lib comctl32.lib user32.lib gdi32.lib dwmapi.lib
if errorlevel 1 popd & exit /b 1
echo [build] build\spectre.exe ready
popd
endlocal
