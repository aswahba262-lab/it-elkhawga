@echo off
net session >nul 2>&1
if %errorLevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo Configuring Dual-WAN Split Routing:
echo   [1] Ethernet Cable (WE)  -> Primary Server & Branch Cameras Download (Metric 10)
echo   [2] USB Wi-Fi (Orange)   -> Dedicated Mobile Streaming Upload Only   (Metric 400)
powershell -NoProfile -Command "Set-NetIPInterface -InterfaceAlias 'Ethernet' -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 10; Set-NetIPInterface -InterfaceAlias 'Wi-Fi' -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 400; Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object InterfaceAlias, NextHop, RouteMetric, InterfaceMetric | Format-Table -AutoSize"
echo.
echo Done! Ethernet is now primary and Wi-Fi is reserved exclusively for Mobile Upload.
timeout /t 5
