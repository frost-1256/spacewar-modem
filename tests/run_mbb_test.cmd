@echo off
rem Builds and runs tests\mbim_qmi_map_test.cxx on host x64 (/W4 /WX /fsanitize=address /std:c++17).
setlocal
if not defined EWDK set "EWDK=H:"
call "%EWDK%\BuildEnv\SetupBuildEnv.cmd" amd64 >nul 2>&1
@echo off
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER="
for /d %%V in ("%KIT%\Include\10.*") do set "VER=%%~nxV"
if not defined VER (
  echo ERROR: Windows Kit headers not found under "%KIT%\Include"
  exit /b 1
)
set "INCLUDE=%INCLUDE%;%KIT%\Include\%VER%\ucrt;%KIT%\Include\%VER%\um;%KIT%\Include\%VER%\shared"
set "LIB=%LIB%;%KIT%\Lib\%VER%\ucrt\x64;%KIT%\Lib\%VER%\um\x64"

for %%D in ("%~dp0..") do set "ROOT=%%~fD"
set "OUT=%ROOT%\build\test\mbim_qmi_map_test"
if not exist "%OUT%" mkdir "%OUT%"

echo === mbim_qmi_map_test ===
cl /nologo /EHsc /W4 /WX /O2 /Zi /std:c++17 /permissive- /utf-8 /MT /fsanitize=address ^
 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\mbim_qmi_map_test.exe" ^
 "%ROOT%\tests\mbim_qmi_map_test.cxx" /link /INCREMENTAL:NO || exit /b 1
"%OUT%\mbim_qmi_map_test.exe" || exit /b 1
echo MBB_HOST_TEST_OK
exit /b 0
