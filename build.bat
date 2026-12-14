@echo off
setlocal

set "HERE=%~dp0"
set "OUTDIR=%HERE%x64\Release"
set "LOG=%HERE%build.log"

echo ===== KRY Identity Shield 1.0 Build %DATE% %TIME% ===== > "%LOG%"

set "EWDK="
set "VCROOT="
for %%R in ("D:\EWDK" "E:" "F:") do (
    if not defined VCROOT (
        for /d %%B in ("%%~R\Program Files\Microsoft Visual Studio\2022\*") do (
            for /d %%D in ("%%~B\VC\Tools\MSVC\*") do (
                if exist "%%~D\bin\Hostx64\x64\cl.exe" (
                    set "EWDK=%%~R"
                    set "VCROOT=%%~D"
                )
            )
        )
    )
)
if not defined VCROOT (
    echo [x] no usable EWDK root >> "%LOG%"
    type "%LOG%"
    exit /b 1
)

set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "KITVER="
for /d %%V in ("%KIT%\Include\10.0.*") do set "KITVER=%%~nxV"
if not defined KITVER (
    echo [x] WDK Include version not found >> "%LOG%"
    type "%LOG%"
    exit /b 1
)

set "PATH=%VCROOT%\bin\Hostx64\x64;%KIT%\bin\%KITVER%\x64;%PATH%"
set "INCLUDE=%VCROOT%\include;%KIT%\Include\%KITVER%\um;%KIT%\Include\%KITVER%\shared;%KIT%\Include\%KITVER%\ucrt"
set "LIB=%VCROOT%\lib\x64;%KIT%\Lib\%KITVER%\um\x64;%KIT%\Lib\%KITVER%\ucrt\x64"

if not exist "%OUTDIR%" mkdir "%OUTDIR%"
cd /d "%HERE%"

echo --- assemble x64 Instrumentation Callback stub --- >> "%LOG%"
ml64 /nologo /c /Fo"%OUTDIR%\ic_stub.obj" core\ic_stub.asm >> "%LOG%" 2>&1
if errorlevel 1 ( type "%LOG%" & exit /b 1 )

echo --- compile KRY Identity Shield 1.0 (Core + DLL SDK + CLI + IdentityServer + DemoApp) --- >> "%LOG%"
cl /nologo /O2 /W3 /std:c++20 /permissive- /EHsc /DNOMINMAX /DNDEBUG /DUNICODE /D_UNICODE ^
   /I"%HERE%." /I"%HERE%include" /I"%HERE%core" /I"%HERE%sdk\include" ^
   /c /Fo"%OUTDIR%\\" ^
   core\hw_attestation.cpp core\hv_detector.cpp core\env_sensor.cpp core\env_network_audit.cpp core\exe_analyzer.cpp ^
   core\usermode_shield.cpp core\usermode_xray.cpp core\deep_identity.cpp core\forensics_v5.cpp core\deep_earth_v6.cpp core\vm_and_os_persistence.cpp core\apex_predator_v7.cpp core\quantum_bus_net_v75.cpp core\human_passport_v8.cpp core\raw_kinematics_v9.cpp core\joint_fabric_v9.cpp core\entangled_v10.cpp core\silicon_abyss_v11.cpp core\silicon_abyss_os_v11.cpp core\atlas_v12.cpp core\tpm_raw_quote.cpp ^
   core\anti_spoofer_collectors.cpp core\anti_spoofer.cpp core\silicon_anchors_puf.cpp core\silicon_anchors.cpp core\kry_vm.cpp core\live_session_telemetry.cpp core\live_session.cpp ^
   core\ban_tracers.cpp core\trust_engine.cpp core\kernel_bridge.cpp ^
   sdk\kry_antispoof_dll.cpp cli\main.cpp ^
   server\server_storage.cpp server\server_telemetry_stage1.cpp server\server_telemetry_stage2.cpp server\kry_identity_server.cpp ^
   examples\demo_app.cpp sdk\examples\cpp_anticheat_companion.cpp >> "%LOG%" 2>&1
if errorlevel 1 ( type "%LOG%" & exit /b 1 )

set "CORE_OBJS="%OUTDIR%\hw_attestation.obj" "%OUTDIR%\hv_detector.obj" "%OUTDIR%\env_sensor.obj" "%OUTDIR%\env_network_audit.obj" "%OUTDIR%\exe_analyzer.obj" "%OUTDIR%\usermode_shield.obj" "%OUTDIR%\usermode_xray.obj" "%OUTDIR%\deep_identity.obj" "%OUTDIR%\forensics_v5.obj" "%OUTDIR%\deep_earth_v6.obj" "%OUTDIR%\vm_and_os_persistence.obj" "%OUTDIR%\apex_predator_v7.obj" "%OUTDIR%\quantum_bus_net_v75.obj" "%OUTDIR%\human_passport_v8.obj" "%OUTDIR%\raw_kinematics_v9.obj" "%OUTDIR%\joint_fabric_v9.obj" "%OUTDIR%\entangled_v10.obj" "%OUTDIR%\silicon_abyss_v11.obj" "%OUTDIR%\silicon_abyss_os_v11.obj" "%OUTDIR%\atlas_v12.obj" "%OUTDIR%\tpm_raw_quote.obj" "%OUTDIR%\anti_spoofer_collectors.obj" "%OUTDIR%\anti_spoofer.obj" "%OUTDIR%\silicon_anchors_puf.obj" "%OUTDIR%\silicon_anchors.obj" "%OUTDIR%\kry_vm.obj" "%OUTDIR%\live_session_telemetry.obj" "%OUTDIR%\live_session.obj" "%OUTDIR%\ban_tracers.obj" "%OUTDIR%\trust_engine.obj" "%OUTDIR%\kernel_bridge.obj" "%OUTDIR%\ic_stub.obj""
set "WIN_LIBS=tbs.lib setupapi.lib cfgmgr32.lib wintrust.lib bcrypt.lib crypt32.lib ncrypt.lib psapi.lib ole32.lib oleaut32.lib wbemuuid.lib iphlpapi.lib ws2_32.lib dxgi.lib powrprof.lib version.lib advapi32.lib gdi32.lib user32.lib kernel32.lib"

echo --- link KRY_AntiSpoof.dll --- >> "%LOG%"
link /nologo /DLL /MACHINE:X64 /OPT:REF /OPT:ICF /OUT:"%OUTDIR%\KRY_AntiSpoof.dll" /IMPLIB:"%OUTDIR%\KRY_AntiSpoof.lib" ^
     "%OUTDIR%\kry_antispoof_dll.obj" %CORE_OBJS% %WIN_LIBS% >> "%LOG%" 2>&1
if errorlevel 1 ( type "%LOG%" & exit /b 1 )

echo --- link KRY_AntiSpoof_CLI.exe --- >> "%LOG%"
link /nologo /SUBSYSTEM:CONSOLE /MACHINE:X64 /OPT:REF /OPT:ICF /OUT:"%OUTDIR%\KRY_AntiSpoof_CLI.exe" ^
     "%OUTDIR%\main.obj" %CORE_OBJS% %WIN_LIBS% >> "%LOG%" 2>&1
if errorlevel 1 ( type "%LOG%" & exit /b 1 )

echo --- link KRY_IdentityServer.exe --- >> "%LOG%"
link /nologo /SUBSYSTEM:CONSOLE /MACHINE:X64 /OPT:REF /OPT:ICF /OUT:"%OUTDIR%\KRY_IdentityServer.exe" ^
     "%OUTDIR%\kry_identity_server.obj" "%OUTDIR%\server_storage.obj" "%OUTDIR%\server_telemetry_stage1.obj" "%OUTDIR%\server_telemetry_stage2.obj" "%OUTDIR%\joint_fabric_v9.obj" "%OUTDIR%\entangled_v10.obj" "%OUTDIR%\tpm_raw_quote.obj" "%OUTDIR%\trust_engine.obj" "%OUTDIR%\kernel_bridge.obj" tbs.lib ws2_32.lib bcrypt.lib ncrypt.lib kernel32.lib >> "%LOG%" 2>&1
if errorlevel 1 ( type "%LOG%" & exit /b 1 )

echo --- link KRY_DemoApp.exe (Drop-In C SDK Example) --- >> "%LOG%"
link /nologo /SUBSYSTEM:CONSOLE /MACHINE:X64 /OPT:REF /OPT:ICF /OUT:"%OUTDIR%\KRY_DemoApp.exe" ^
     "%OUTDIR%\demo_app.obj" "%OUTDIR%\KRY_AntiSpoof.lib" kernel32.lib >> "%LOG%" 2>&1
if errorlevel 1 ( type "%LOG%" & exit /b 1 )

echo --- link KRY_CompanionExample.exe (Drop-In C++20 B2B / Anti-Cheat SDK Example) --- >> "%LOG%"
link /nologo /SUBSYSTEM:CONSOLE /MACHINE:X64 /OPT:REF /OPT:ICF /OUT:"%OUTDIR%\KRY_CompanionExample.exe" ^
     "%OUTDIR%\cpp_anticheat_companion.obj" "%OUTDIR%\KRY_AntiSpoof.lib" kernel32.lib >> "%LOG%" 2>&1
if errorlevel 1 ( type "%LOG%" & exit /b 1 )

echo [ok] built KRY_AntiSpoof.dll, KRY_AntiSpoof_CLI.exe, KRY_IdentityServer.exe, KRY_DemoApp.exe, KRY_CompanionExample.exe >> "%LOG%"
type "%LOG%"
exit /b 0
