@echo off
rem Builds ARM64 Release build\arm64\epiipaqmi.exe via EWDK and verifies inbox-only DLL imports.
rem Set EWDK if not mounted at H:, and optionally set CERT=<SHA1> to test-sign the binary.
setlocal
if not defined EWDK set "EWDK=H:"
call "%EWDK%\BuildEnv\SetupBuildEnv.cmd" amd64 >nul 2>&1
@echo off

set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER="
for /d %%V in ("%KIT%\Include\10.*") do set "VER=%%~nxV"
if not defined VER (
  echo ERROR: Windows Kit not found under "%KIT%\Include"
  exit /b 1
)
set "VC="
for /d %%S in ("%EWDK%\Program Files\Microsoft Visual Studio\*") do (
  for /d %%D in ("%%S\BuildTools\VC\Tools\MSVC\*") do set "VC=%%D"
)
if not defined VC (
  echo ERROR: MSVC toolset not found on %EWDK%
  exit /b 1
)

set "CL=" & set "_CL_=" & set "LINK=" & set "_LINK_=" & set "INCLUDE=" & set "LIB="
set "BIN=%VC%\bin\Hostx64\arm64"
set "HOSTBIN=%VC%\bin\Hostx64\x64"
set "PATH=%HOSTBIN%;%PATH%"

for %%D in ("%~dp0..\..") do set "ROOT=%%~fD"
set "OUT=%ROOT%\build\arm64"
set "OBJ=%OUT%\obj\ipaqmi"
if not exist "%OBJ%" mkdir "%OBJ%"

set "CFLAGS=/nologo /c /MP /W4 /WX /O2 /GS /guard:cf /Gy /Zi /utf-8 /std:c++17 /permissive- /external:W0 /EHsc /MT /D_WIN32_WINNT=0x0A00"
set "INCS=/external:I "%VC%\include" /external:I "%KIT%\Include\%VER%\ucrt" /external:I "%KIT%\Include\%VER%\shared" /external:I "%KIT%\Include\%VER%\um""
set "LFLAGS=/NOLOGO /WX /MACHINE:ARM64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /OPT:REF /OPT:ICF /GUARD:CF /DYNAMICBASE /NXCOMPAT /DEBUG"
set "LIBS=/LIBPATH:"%VC%\lib\arm64" /LIBPATH:"%KIT%\Lib\%VER%\ucrt\arm64" /LIBPATH:"%KIT%\Lib\%VER%\um\arm64""

echo [1/3] Compile ARM64 Release objects (epiipaqmi.exe)
"%BIN%\cl.exe" %CFLAGS% %INCS% /Fo"%OBJ%\\" /Fd"%OBJ%\cl.pdb" ^
 "%ROOT%\src\transport\ipcr_win.cpp" ^
 "%ROOT%\src\probe\epiipaqmi.cpp" || exit /b 1

echo [2/3] Link epiipaqmi.exe (ARM64)
"%BIN%\link.exe" %LFLAGS% %LIBS% /PDB:"%OUT%\epiipaqmi.pdb" /OUT:"%OUT%\epiipaqmi.exe" ^
 "%OBJ%\epiipaqmi.obj" "%OBJ%\ipcr_win.obj" kernel32.lib || exit /b 1

if defined CERT (
  echo [Sign] Signing with thumbprint %CERT%
  "%KIT%\bin\%VER%\x64\signtool.exe" sign /fd SHA256 /s My /sha1 %CERT% "%OUT%\epiipaqmi.exe" || exit /b 1
)

echo [3/3] Verify ARM64 imports (inbox DLLs only)
"%HOSTBIN%\dumpbin.exe" /nologo /imports "%OUT%\epiipaqmi.exe" > "%OBJ%\epiipaqmi_imports.txt" || exit /b 1
powershell -NoProfile -Command "$imps = @(Select-String -Path '%OBJ%\epiipaqmi_imports.txt' -Pattern '^\s+[A-Za-z0-9_.-]+\.(dll|DLL)$' | ForEach-Object { $_.Line.Trim().ToUpperInvariant() }); Write-Host ('epiipaqmi imports: ' + ($imps -join ', ')); if ($imps.Count -ne 1 -or $imps[0] -ne 'KERNEL32.DLL') { throw ('Unexpected imports: ' + ($imps -join ', ')) }" || exit /b 1

echo IPAQMI_ARM64_BUILD_OK
exit /b 0
