@echo off
rem Builds and runs the host x64 unit test suite (/W4 /WX + ASan) and CLI smoke tests.
rem Never opens or modifies any device of the phone.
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
set "TESTS=%~1"
if not defined TESTS set "TESTS=soc_profile_test qmi_wire_test qmi_ims_test phone_ipc_test sms_pdu_test rmtfs_cow_test rmtfs_mem_test qmap_wire_test mbim_wire_test ipa_pm_state_test cli_smoke"

for %%T in (%TESTS%) do call :run %%T || exit /b 1
echo ALL_HOST_TESTS_PASSED: %TESTS%
exit /b 0

:run
set "OUT=%ROOT%\build\test\%1"
if not exist "%OUT%" mkdir "%OUT%"
echo === %1 ===
if "%1"=="cli_smoke" goto :cli
cl /nologo /EHsc /W4 /WX /O2 /Zi /std:c++17 /permissive- /utf-8 /MT /fsanitize=address ^
 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\%1.exe" "%ROOT%\tests\%1.cxx" /link /INCREMENTAL:NO || exit /b 1
"%OUT%\%1.exe" || exit /b 1
exit /b 0

:cli
cl /nologo /EHsc /W4 /WX /O2 /std:c++17 /permissive- /utf-8 /MT /D_WIN32_WINNT=0x0A00 ^
 /Fo"%OUT%\\" /Fe"%OUT%\epimodemprobe_x64.exe" ^
 "%ROOT%\src\probe\epimodemprobe.cpp" "%ROOT%\src\transport\ipcr_win.cpp" kernel32.lib || exit /b 1
cl /nologo /EHsc /W4 /WX /O2 /std:c++17 /permissive- /utf-8 /MT /D_WIN32_WINNT=0x0A00 ^
 /Fo"%OUT%\\" /Fe"%OUT%\epirmtfs_x64.exe" ^
 "%ROOT%\src\rmtfs\epirmtfs.cpp" "%ROOT%\src\transport\ipcr_win.cpp" kernel32.lib || exit /b 1
cl /nologo /EHsc /W4 /WX /O2 /std:c++17 /permissive- /utf-8 /MT /D_WIN32_WINNT=0x0A00 ^
 /Fo"%OUT%\\" /Fe"%OUT%\epiimsd_x64.exe" ^
 "%ROOT%\src\ims\epiimsd.cpp" "%ROOT%\src\transport\ipcr_win.cpp" kernel32.lib advapi32.lib || exit /b 1

call :expect_probe 2 || exit /b 1
call :expect_probe 2 bogus || exit /b 1
call :expect_probe 2 check --timeout 0 || exit /b 1
call :expect_probe 0 --help || exit /b 1
call :expect_probe 3 check || exit /b 1
call :expect_probe 3 all || exit /b 1

call :expect_rmtfs 0 --help || exit /b 1
call :expect_rmtfs 2 --unknown-flag || exit /b 1
call :expect_rmtfs 2 --shared-pa nothex || exit /b 1
call :expect_rmtfs 1 --dry-run --efs-dir "%OUT%\nonexistent_efs" || exit /b 1
call :expect_rmtfs 4 --reclaim-hlos || exit /b 1
call :expect_rmtfs 2 --shared-pa 0xA0800000 --assign-mss --efs-dir "%OUT%\nonexistent_efs" || exit /b 1

call :expect_imsd 0 --help || exit /b 1
call :expect_imsd 0 --dry-run || exit /b 1
call :expect_imsd 2 --bogus || exit /b 1
echo cli_smoke: 15 checks passed, 0 failures
exit /b 0

:expect_probe
"%OUT%\epimodemprobe_x64.exe" %2 %3 %4 %5 >"%OUT%\probe_out.txt" 2>&1
if %errorlevel%==%1 exit /b 0
echo FAILED: epimodemprobe %2 %3 %4 %5 -> exit %errorlevel%, expected %1
type "%OUT%\probe_out.txt"
exit /b 1

:expect_rmtfs
"%OUT%\epirmtfs_x64.exe" %2 %3 %4 %5 >"%OUT%\rmtfs_out.txt" 2>&1
if %errorlevel%==%1 exit /b 0
echo FAILED: epirmtfs %2 %3 %4 %5 -> exit %errorlevel%, expected %1
type "%OUT%\rmtfs_out.txt"
exit /b 1

:expect_imsd
"%OUT%\epiimsd_x64.exe" %2 %3 %4 %5 >"%OUT%\imsd_out.txt" 2>&1
if %errorlevel%==%1 exit /b 0
echo FAILED: epiimsd %2 %3 %4 %5 -> exit %errorlevel%, expected %1
type "%OUT%\imsd_out.txt"
exit /b 1
