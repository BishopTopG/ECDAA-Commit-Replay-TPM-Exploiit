@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "C:\Users\coldie\AppData\Local\Temp\claude\s\773096281320\scratchpad\t\build\ecdaa"
set CF=/nologo /c /MP /Od /Zi /W3 /MTd /FS
if "%1"=="wolf" goto wolf
if "%1"=="tpm" goto tpm
if "%1"=="plat" goto plat
if "%1"=="test" goto test
if "%1"=="link" goto link
:wolf
cl %CF% @wolfdef.rsp /Foobj\wolf\ /Fdobj\wolf.pdb @wolf_src.rsp > wolf.log 2>&1
echo wolf exit %ERRORLEVEL%
if not "%1"=="" goto end
:tpm
cl %CF% @inc.rsp @tpmdef.rsp /Foobj\tpm\ /Fdobj\tpm.pdb @tpm_src.rsp > tpm.log 2>&1
echo tpm exit %ERRORLEVEL%
if not "%1"=="" goto end
:plat
cl %CF% @inc.rsp @tpmdef.rsp /Foobj\plat\ /Fdobj\plat.pdb @plat_src.rsp > plat.log 2>&1
echo plat exit %ERRORLEVEL%
if not "%1"=="" goto end
:test
cl %CF% @inc.rsp @tpmdef.rsp /Foobj\test\ /Fdobj\test.pdb ecdaa_replay_test.c > test.log 2>&1
echo test exit %ERRORLEVEL%
if not "%1"=="" goto end
:link
link /nologo /DEBUG /OUT:ecdaa_replay_test.exe obj\tpm\*.obj obj\plat\*.obj obj\wolf\*.obj obj\test\*.obj advapi32.lib > link.log 2>&1
echo link exit %ERRORLEVEL%
:end
