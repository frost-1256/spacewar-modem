@echo off
rem Builds ARM64 Release epirmtfs.exe, epimodemprobe.exe, epimodemd.exe, and epiimsd.exe via EWDK.
rem Set EWDK if not mounted at H:, and optionally set CERT=<SHA1> to test-sign the binaries.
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

for %%D in ("%~dp0.") do set "ROOT=%%~fD"
set "OUT=%ROOT%\build\arm64"
set "OBJ=%OUT%\obj"
if not exist "%OBJ%" mkdir "%OBJ%"

set "CFLAGS=/nologo /c /MP /W4 /WX /O2 /GS /guard:cf /Gy /Zi /utf-8 /std:c++17 /permissive- /external:W0 /EHsc /MT /D_WIN32_WINNT=0x0A00"
set "INCS=/external:I "%VC%\include" /external:I "%KIT%\Include\%VER%\ucrt" /external:I "%KIT%\Include\%VER%\shared" /external:I "%KIT%\Include\%VER%\um""
set "LFLAGS=/NOLOGO /WX /MACHINE:ARM64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /OPT:REF /OPT:ICF /GUARD:CF /DYNAMICBASE /NXCOMPAT /DEBUG"
set "LIBS=/LIBPATH:"%VC%\lib\arm64" /LIBPATH:"%KIT%\Lib\%VER%\ucrt\arm64" /LIBPATH:"%KIT%\Lib\%VER%\um\arm64""

echo [1/6] Compile ARM64 Release objects
"%BIN%\cl.exe" %CFLAGS% %INCS% /Fo"%OBJ%\\" /Fd"%OBJ%\cl.pdb" ^
 "%ROOT%\src\transport\ipcr_win.cpp" ^
 "%ROOT%\src\rmtfs\epirmtfs.cpp" ^
 "%ROOT%\src\probe\epimodemprobe.cpp" ^
 "%ROOT%\src\service\epimodemd.cpp" ^
 "%ROOT%\src\ims\epiimsd.cpp" || exit /b 1

echo [2/6] Link epirmtfs.exe (ARM64)
"%BIN%\link.exe" %LFLAGS% %LIBS% /PDB:"%OUT%\epirmtfs.pdb" /OUT:"%OUT%\epirmtfs.exe" ^
 "%OBJ%\epirmtfs.obj" "%OBJ%\ipcr_win.obj" kernel32.lib || exit /b 1

echo [3/6] Link epimodemprobe.exe (ARM64)
"%BIN%\link.exe" %LFLAGS% %LIBS% /PDB:"%OUT%\epimodemprobe.pdb" /OUT:"%OUT%\epimodemprobe.exe" ^
 "%OBJ%\epimodemprobe.obj" "%OBJ%\ipcr_win.obj" kernel32.lib || exit /b 1

echo [4/6] Link epimodemd.exe (ARM64 native Windows Service)
"%BIN%\link.exe" %LFLAGS% %LIBS% /PDB:"%OUT%\epimodemd.pdb" /OUT:"%OUT%\epimodemd.exe" ^
 "%OBJ%\epimodemd.obj" kernel32.lib advapi32.lib cfgmgr32.lib || exit /b 1

echo [5/6] Link epiimsd.exe (ARM64 IMSDCM CSI server + IMSA/VOICE monitor)
"%BIN%\link.exe" %LFLAGS% %LIBS% /PDB:"%OUT%\epiimsd.pdb" /OUT:"%OUT%\epiimsd.exe" ^
 "%OBJ%\epiimsd.obj" "%OBJ%\ipcr_win.obj" kernel32.lib advapi32.lib || exit /b 1

if defined CERT (
  echo [Sign] Signing with thumbprint %CERT%
  "%KIT%\bin\%VER%\x64\signtool.exe" sign /fd SHA256 /s My /sha1 %CERT% "%OUT%\epirmtfs.exe" "%OUT%\epimodemprobe.exe" "%OUT%\epimodemd.exe" "%OUT%\epiimsd.exe" || exit /b 1
)

echo [6/6] Verify ARM64 imports (inbox DLLs only)
echo --- epirmtfs.exe imports ---
"%HOSTBIN%\dumpbin.exe" /nologo /imports "%OUT%\epirmtfs.exe" | findstr /i "\.dll"
echo --- epimodemprobe.exe imports ---
"%HOSTBIN%\dumpbin.exe" /nologo /imports "%OUT%\epimodemprobe.exe" | findstr /i "\.dll"
echo --- epimodemd.exe imports ---
"%HOSTBIN%\dumpbin.exe" /nologo /imports "%OUT%\epimodemd.exe" | findstr /i "\.dll"
echo --- epiimsd.exe imports ---
"%HOSTBIN%\dumpbin.exe" /nologo /imports "%OUT%\epiimsd.exe" | findstr /i "\.dll"

echo ARM64_BUILD_OK
exit /b 0
