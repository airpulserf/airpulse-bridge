@echo off
chcp 65001 >nul
setlocal EnableExtensions

title AirPulse Wi-Fi Bridge - Windows Firewall Setup

:: Check for Administrator privileges
net session >nul 2>&1
if not errorlevel 1 goto :configure
echo ============================================================================
echo   AirPulse Wi-Fi Bridge - Windows Firewall Configuration
echo   AirPulse 本地代理 - Windows 防火墙一键配置脚本
echo ============================================================================
echo.
echo [INFO] Requesting Administrator privileges via UAC...
echo [提示] 正在请求管理员权限以配置 Windows 防火墙入站/出站规则...
echo.
set "AIRPULSE_FIREWALL_SCRIPT=%~f0"
powershell -NoProfile -Command "Start-Process -FilePath $env:AIRPULSE_FIREWALL_SCRIPT -Verb RunAs -ErrorAction Stop"
if not errorlevel 1 exit /b 0
echo [WARN] Elevation was cancelled or failed. Please right-click and "Run as administrator".
echo [警告] 未能获取管理员权限，请右键选择“以管理员身份运行”。
pause
exit /b 1

:configure

echo ============================================================================
echo   AirPulse Wi-Fi Bridge - Windows Firewall Configuration (v2.3)
echo   AirPulse 本地代理 - Windows 防火墙入站/出站放行规则配置
echo ============================================================================
echo.
echo [1/3] Cleaning up legacy AirPulse firewall rules (if any)...
echo       正在清理旧版 AirPulse 防火墙规则（如存在）...

netsh advfirewall firewall delete rule name="AirPulse Wi-Fi Bridge TCP 19283 (In)" >nul 2>&1
netsh advfirewall firewall delete rule name="AirPulse Wi-Fi Bridge TCP 19283 (Out)" >nul 2>&1
netsh advfirewall firewall delete rule name="AirPulse Wi-Fi Bridge UDP 19284 (In)" >nul 2>&1
netsh advfirewall firewall delete rule name="AirPulse Wi-Fi Bridge UDP 19284 (Out)" >nul 2>&1

echo [2/3] Adding Inbound ^& Outbound rules for TCP 19283 and UDP 19284 (Private/Domain)...
echo       正在添加 TCP 19283 与 UDP 19284 入站/出站放行规则（专用/域网络）...

set "FAIL=0"

netsh advfirewall firewall add rule name="AirPulse Wi-Fi Bridge TCP 19283 (In)" dir=in action=allow protocol=TCP localport=19283 profile=private,domain enable=yes >nul
if %ERRORLEVEL% NEQ 0 set "FAIL=1"

netsh advfirewall firewall add rule name="AirPulse Wi-Fi Bridge TCP 19283 (Out)" dir=out action=allow protocol=TCP remoteport=19283 profile=private,domain enable=yes >nul
if %ERRORLEVEL% NEQ 0 set "FAIL=1"

netsh advfirewall firewall add rule name="AirPulse Wi-Fi Bridge UDP 19284 (In)" dir=in action=allow protocol=UDP localport=19284 profile=private,domain enable=yes >nul
if %ERRORLEVEL% NEQ 0 set "FAIL=1"

netsh advfirewall firewall add rule name="AirPulse Wi-Fi Bridge UDP 19284 (Out)" dir=out action=allow protocol=UDP remoteport=19284 profile=private,domain enable=yes >nul
if %ERRORLEVEL% NEQ 0 set "FAIL=1"

echo.
echo [3/3] Verification / 结果校验:
if "%FAIL%"=="1" goto :failed
echo [PASS] Windows Firewall rules configured successfully!
echo        TCP 19283 (HTTP Bridge / Speedtest) : ALLOWED (In/Out, Private & Domain)
echo        UDP 19284 (G.711 VoIP Echo)         : ALLOWED (In/Out, Private & Domain)
echo.
echo [成功] Windows 防火墙放行规则已生效！局域网端到端无线性能验证与 VoIP 探测可正常通信。
echo        若仍无法连通，请排查企业 Wi-Fi 是否开启了“客户端隔离 (Client Isolation)”或 VLAN ACL。
pause
exit /b 0

:failed
echo [FAIL] One or more firewall rules failed to apply.
echo [失败] 部分防火墙规则添加失败，请确认 Windows Defender Firewall 服务已启用。

echo.
pause
exit /b 1
