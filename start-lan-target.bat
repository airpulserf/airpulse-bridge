@echo off
setlocal
chcp 65001 >nul
title AirPulse Native Protocol Bridge + LAN Target (v2.3 - Explicit LAN Mode)

echo ============================================================================
echo   AirPulse SiteSurvey - Native Protocol Bridge + LAN Target (v2.3)
echo ============================================================================
echo.

echo [LAN TARGET MODE] Binding HTTP 19283 + UDP 19284 to 0.0.0.0 for dual-PC tests.
echo.
echo [IMPORTANT] Before accepting connections from another PC, run setup-firewall.bat
echo             as Administrator to allow TCP 19283 + UDP 19284 on Private/Domain networks:
echo             right-click setup-firewall.bat and choose "Run as administrator".
echo.
echo [TIP 1] Copy the 6-digit PAIRING CODE printed below into AirPulse /app
echo         (NIC Bridge Panel). Optional flags: --token 482915 ^| --persist-token
echo.
echo [TIP 2] Enter this target PC's wired LAN IPv4 address in AirPulse's
echo         "LAN Wired Target IP" field. Stateless probe endpoints need no token sync.
echo.

set "BRIDGE_EXE="
for %%F in ("%~dp0AirPulse-Bridge*.exe") do set "BRIDGE_EXE=%%~fF"
if not defined BRIDGE_EXE goto :run_node

:run_exe
echo [EXE MODE] Found standalone executable: "%BRIDGE_EXE%"
echo            Launching with --lan-target (no Node.js installation required).
echo.
"%BRIDGE_EXE%" --lan-target %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" pause
exit /b %EXIT_CODE%

:run_node
where node >nul 2>nul
if errorlevel 1 goto :no_runtime

echo [NODE MODE] Running plain-text wifi-bridge.mjs --lan-target via Node.js.
echo.
node "%~dp0wifi-bridge.mjs" --lan-target %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" pause
exit /b %EXIT_CODE%

:no_runtime
echo [ERROR] Neither AirPulse-Bridge*.exe (in this folder) nor Node.js (in PATH) was found.
echo Place AirPulse-Bridge.exe in this folder OR install Node.js 18+ from https://nodejs.org/ and re-run.
pause
exit /b 1
