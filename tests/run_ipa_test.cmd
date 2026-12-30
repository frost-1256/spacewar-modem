@echo off
rem Compiles and runs tests\ipa_test.cxx (host x64, /W4 /WX /fsanitize=address /std:c++17).
rem Automatically passes stock yupik_ipa_fws.elf/mdt from ..\..\stock-rom if present.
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
set "OUT=%ROOT%\build\test\ipa_test"
if not exist "%OUT%" mkdir "%OUT%"

set "REAL_ELF=%ROOT%\..\stock-rom\vx\firmware\yupik_ipa_fws.elf"
set "REAL_MDT=%ROOT%\..\stock-rom\vx\firmware\yupik_ipa_fws.mdt"
set "REAL_RES=%ROOT%\..\silicium\woa-kodiak\Drivers\Cellular\IPA\ipa_resources.bin"

echo === ipa_test (ASan, /W4 /WX) ===
cl /nologo /EHsc /W4 /WX /O2 /Zi /std:c++17 /permissive- /utf-8 /MT /fsanitize=address ^
 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\ipa_test.exe" "%ROOT%\tests\ipa_test.cxx" /link /INCREMENTAL:NO || exit /b 1

if exist "%REAL_ELF%" (
  "%OUT%\ipa_test.exe" "%REAL_ELF%" "%REAL_MDT%" "%REAL_RES%" || exit /b 1
) else (
  "%OUT%\ipa_test.exe" "" "" "%REAL_RES%" || exit /b 1
)
echo IPA_HOST_TEST_PASSED
exit /b 0
