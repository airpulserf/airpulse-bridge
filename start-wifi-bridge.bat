@echo off
setlocal
chcp 65001 >nul
title AirPulse Native Protocol Bridge (v2.3 - Local Loopback 127.0.0.1)

echo ============================================================================
echo   AirPulse SiteSurvey - Native Protocol Bridge (v2.3)
echo ============================================================================
echo.

echo [TIP 1] Copy the 6-digit PAIRING CODE printed below into AirPulse /app
echo         (NIC Bridge Panel) to authorize local telemetry ^& probes.
echo         Optional flags: --token 482915 ^| --persist-token
echo.
echo [TIP 2] On Windows 11 24H2+, if SSID or BSSID reads empty, please enable:
echo         Settings ^> Privacy ^& security ^> Location ^> Location services
echo         and allow Desktop apps to access location.
echo.
echo [TIP 3] Default single-PC mode binds ONLY to 127.0.0.1 (HTTP 19283 / UDP 19284).
echo         For a dual-PC wired LAN target, use start-lan-target.bat (explicit --lan-target)
echo         and run setup-firewall.bat as Admin first to allow TCP 19283 + UDP 19284.
echo.

set "BRIDGE_EXE="
for %%F in ("%~dp0AirPulse-Bridge*.exe") do set "BRIDGE_EXE=%%~fF"
if not defined BRIDGE_EXE goto :run_node

:run_exe
echo [EXE MODE] Found standalone executable: "%BRIDGE_EXE%"
echo            No Node.js installation required.
echo Starting HTTP Bridge (127.0.0.1:19283) + UDP G.711 Echo Server (127.0.0.1:19284)...
echo.
"%BRIDGE_EXE%" %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" pause
exit /b %EXIT_CODE%

:run_node
where node >nul 2>nul
if errorlevel 1 goto :no_runtime

echo [NODE MODE] Running plain-text wifi-bridge.mjs via Node.js.
echo Starting HTTP Bridge (127.0.0.1:19283) + UDP G.711 Echo Server (127.0.0.1:19284)...
echo.
node "%~dp0wifi-bridge.mjs" %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" pause
exit /b %EXIT_CODE%

:no_runtime
echo [ERROR] Neither AirPulse-Bridge*.exe (in this folder) nor Node.js (in PATH) was found.
echo Place AirPulse-Bridge.exe in this folder OR install Node.js 18+ from https://nodejs.org/ and re-run.
pause
exit /b 1
