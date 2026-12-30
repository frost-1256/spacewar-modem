@echo off
rem Compiles and runs tests\qmi_ipa_test.cxx (host x64, /W4 /WX /fsanitize=address /std:c++17)
rem plus epiipaqmi x64 CLI dry-run smoke checks.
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
set "OUT=%ROOT%\build\test\qmi_ipa_test"
if not exist "%OUT%" mkdir "%OUT%"

echo === qmi_ipa_test (ASan, /W4 /WX) ===
cl /nologo /EHsc /W4 /WX /O2 /Zi /std:c++17 /permissive- /utf-8 /MT /fsanitize=address ^
 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\qmi_ipa_test.exe" "%ROOT%\tests\qmi_ipa_test.cxx" /link /INCREMENTAL:NO || exit /b 1
"%OUT%\qmi_ipa_test.exe" || exit /b 1

echo === epiipaqmi x64 CLI smoke ===
cl /nologo /EHsc /W4 /WX /O2 /std:c++17 /permissive- /utf-8 /MT /D_WIN32_WINNT=0x0A00 ^
 /Fo"%OUT%\\" /Fe"%OUT%\epiipaqmi_x64.exe" ^
 "%ROOT%\src\probe\epiipaqmi.cpp" "%ROOT%\src\transport\ipcr_win.cpp" kernel32.lib || exit /b 1

"%OUT%\epiipaqmi_x64.exe" --help >"%OUT%\cli_help.txt" 2>&1 || exit /b 1
"%OUT%\epiipaqmi_x64.exe" --dry-run --verbose >"%OUT%\cli_dryrun.txt" 2>&1 || exit /b 1
"%OUT%\epiipaqmi_x64.exe" --bogus >"%OUT%\cli_bogus.txt" 2>&1
if not %errorlevel%==2 (
  echo FAILED: expected exit 2 for --bogus, got %errorlevel%
  exit /b 1
)
type "%OUT%\cli_dryrun.txt"
echo QMI_IPA_HOST_TEST_PASSED
exit /b 0
