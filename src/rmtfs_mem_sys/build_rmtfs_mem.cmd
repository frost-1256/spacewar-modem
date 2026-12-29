@echo off
rem Builds, verifies (0 FP, InfVerif, Inf2Cat), and test-signs EpiRmtfsMem.sys (ARM64 Release).
rem Output: build\driver\EpiRmtfsMem.sys, EpiRmtfsMem.inf, epirmtfsmem.cat, EpiRmtfsMem.pdb.
rem Set EWDK if not mounted at H:, and optionally set CERT=<SHA1> (defaults to CN=spacewar test).
setlocal
if not defined EWDK set "EWDK=H:"
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER="
for /d %%V in ("%KIT%\Include\10.*") do set "VER=%%~nxV"
if not defined VER (
  echo ERROR: Windows Kit not found under "%KIT%\Include"
  exit /b 1
)
set "WDF=1.31"

if not defined CERT (
  for /f "usebackq delims=" %%C in (`powershell -NoProfile -Command "$s=New-Object System.Security.Cryptography.X509Certificates.X509Store('My','CurrentUser');$s.Open('ReadOnly');$c=$s.Certificates|Where-Object{$_.HasPrivateKey -and $_.Subject -like '*spacewar test*'}|Select-Object -First 1;if(-not $c){$c=$s.Certificates|Where-Object{$_.HasPrivateKey -and $_.Subject -notlike '*localhost*'}|Select-Object -First 1};if($c){$c.Thumbprint};$s.Close()"`) do set "CERT=%%C"
)
if not defined CERT (
  echo ERROR: No test-signing certificate with private key found in CurrentUser\My ^(or set CERT^).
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
set "SIGNTOOL=%KIT%\bin\%VER%\x64\signtool.exe"
set "INF2CAT=%KIT%\bin\%VER%\x86\inf2cat.exe"
set "INFVERIF=%KIT%\Tools\%VER%\x64\infverif.exe"
set "SRC=%~dp0"
for %%D in ("%~dp0..\..") do set "ROOT=%%~fD"
set "OUT=%ROOT%\build\driver"
set "OBJ=%ROOT%\build\obj\rmtfs_mem_sys"
set "PKG=%OBJ%\package"
if not defined FP_CHECK set "FP_CHECK=%ROOT%\..\spacewar-sensors\tests\check_no_fp.py"

if not exist "%OUT%" mkdir "%OUT%"
if not exist "%PKG%" mkdir "%PKG%"
del /q "%PKG%\*" "%OUT%\EpiRmtfsMem.sys" "%OUT%\EpiRmtfsMem.inf" "%OUT%\epirmtfsmem.cat" >nul 2>&1

set "FLAGS=/nologo /c /MP /W4 /WX /O2 /GS /Gy /Zi /utf-8 /std:c++17 /permissive- /external:W0 /D_ARM64_ /DARM64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C"
if /i "%~1"=="analyze" set "FLAGS=%FLAGS% /analyze /analyze:WX- /analyze:external-"

echo [1/5] Compile and link EpiRmtfsMem.sys (ARM64 Release, KMDF %WDF%)
"%BIN%\cl.exe" %FLAGS% /kernel /Zc:threadSafeInit- /forceInterlockedFunctions- ^
 /DKMDF_VERSION_MAJOR=1 /DKMDF_VERSION_MINOR=31 /DPOOL_ZERO_DOWN_LEVEL_SUPPORT=0 /DDEPRECATE_DDK_FUNCTIONS=1 ^
 /external:I "%KIT%\Include\%VER%\km" /external:I "%KIT%\Include\%VER%\km\crt" /external:I "%KIT%\Include\%VER%\shared" ^
 /external:I "%KIT%\Include\wdf\kmdf\%WDF%" /external:I "%VC%\include" ^
 /Fo"%OBJ%\\" /Fd"%OBJ%\cl.pdb" "%SRC%driver.cxx" || exit /b 1

"%BIN%\link.exe" /NOLOGO /WX /MACHINE:ARM64 /DRIVER /SUBSYSTEM:NATIVE,10.00 /VERSION:10.0 /OSVERSION:10.0 /ENTRY:FxDriverEntry ^
 /INTEGRITYCHECK /NODEFAULTLIB /INCREMENTAL:NO /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /RELEASE /DEBUG ^
 /PDB:"%OUT%\EpiRmtfsMem.pdb" /OUT:"%PKG%\EpiRmtfsMem.sys" "%OBJ%\driver.obj" /LIBPATH:"%KIT%\Lib\%VER%\km\arm64" ^
 "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfLdr.lib" "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfDriverEntry.lib" ^
 wdmsec.lib ntoskrnl.lib hal.lib "%KIT%\Lib\%VER%\um\arm64\arm64rt.lib" BufferOverflowFastFailK.lib || exit /b 1

echo [2/5] Verify zero floating-point instructions
"%BIN%\dumpbin.exe" /nologo /disasm:nobytes "%PKG%\EpiRmtfsMem.sys" > "%OBJ%\EpiRmtfsMem.asm" || exit /b 1
python "%FP_CHECK%" "%OBJ%\EpiRmtfsMem.asm" || exit /b 1

echo [3/5] Sign EpiRmtfsMem.sys (cert %CERT%) and verify INF
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\EpiRmtfsMem.sys" || exit /b 1
copy /y "%SRC%EpiRmtfsMem.inf" "%PKG%\EpiRmtfsMem.inf" >nul || exit /b 1
"%INFVERIF%" /w /v "%PKG%\EpiRmtfsMem.inf" || exit /b 1

echo [4/5] Generate and sign epirmtfsmem.cat
"%INF2CAT%" /driver:"%PKG%" /os:10_CO_ARM64,10_NI_ARM64,10_GE_ARM64 /uselocaltime || exit /b 1
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\epirmtfsmem.cat" || exit /b 1

echo [5/5] Copy signed package to build\driver
copy /y "%PKG%\*" "%OUT%\" >nul || exit /b 1
echo RMTFS_MEM_BUILD_OK
exit /b 0
