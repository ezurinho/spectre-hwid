@echo off
setlocal
pushd "%~dp0"
set "VS="
call :find_vc
if not defined VS (
  echo [build] vcvars64.bat not found - install the MSVC x64 build tools or run from a Developer Command Prompt instead
  popd
  exit /b 1
)
call "%VS%" >nul
if errorlevel 1 popd & exit /b 1

if not exist build mkdir build
cl /nologo /std:c++20 /EHsc /W4 /permissive- /utf-8 /O2 /MD ^
  /I src /I third_party/json ^
  src\main.cpp src\gui.cpp src\util.cpp src\smbios.cpp src\edid.cpp src\volume.cpp src\quarantine.cpp src\backup.cpp src\spoofer.cpp src\audit.cpp src\config.cpp src\selfupdate.cpp src\consistency.cpp src\agent.cpp ^
  /Fe:build\spectre.exe /Fo:build\ ^
  /link /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup advapi32.lib bcrypt.lib shell32.lib winhttp.lib comctl32.lib user32.lib gdi32.lib dwmapi.lib msimg32.lib iphlpapi.lib cfgmgr32.lib wevtapi.lib
if errorlevel 1 popd & exit /b 1
echo [build] build\spectre.exe ready
popd
endlocal
exit /b 0

:find_vc
if exist "%ProgramFiles%\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" (
  set "VS=%ProgramFiles%\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
  exit /b 0
)
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" (
  set "VS=%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  exit /b 0
)
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" exit /b 0
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VS=%%I\VC\Auxiliary\Build\vcvars64.bat"
exit /b 0
