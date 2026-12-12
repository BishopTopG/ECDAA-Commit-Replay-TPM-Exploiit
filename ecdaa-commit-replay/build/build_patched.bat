@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "C:\Users\coldie\AppData\Local\Temp\claude\s\773096281320\scratchpad\t\build\ecdaa"
cl /nologo /c /MP /Od /Zi /W3 /MTd /FS @inc.rsp @tpmdef.rsp /Foobj\patched\ /Fdobj\patched.pdb @patched_src.rsp > patched.log 2>&1
echo patched compile exit %ERRORLEVEL%
link /nologo /DEBUG /OUT:ecdaa_replay_test_patched.exe @patched_objs.rsp obj\patched\*.obj obj\plat\*.obj obj\wolf\*.obj obj\test\*.obj advapi32.lib > link_patched.log 2>&1
echo patched link exit %ERRORLEVEL%
