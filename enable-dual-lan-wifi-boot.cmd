@echo off
chcp 65001 >nul
:: Auto-elevate to Administrator if needed
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo [1/4] السماح باتصال الـ Wi-Fi والـ Ethernet معاً عند إقلاع السيرفر (تعطيل fMinimizeConnections)...
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy" /v fMinimizeConnections /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy" /v fBlockNonDomain /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config" /v AutoConnectAllowedOEM /t REG_DWORD /d 1 /f

echo [2/4] منع ويندوز من إيقاف كارت الـ USB Wi-Fi لتوفير الطاقة (Power Saving)...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-CimInstance MSPower_DeviceEnable -Namespace root\wmi -ErrorAction SilentlyContinue | Where-Object { $_.InstanceName -match 'VID_0BDA|ROOT_HUB' } | ForEach-Object { $_ | Set-CimInstance -Property @{ Enable = $false } -ErrorAction SilentlyContinue }; " ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object { $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; if ($p.DriverDesc -match 'RTL8188|Wireless|Wi-Fi') { Set-ItemProperty -Path $_.PSPath -Name 'PnPCapabilities' -Type DWord -Value 24 -Force -ErrorAction SilentlyContinue; Set-ItemProperty -Path $_.PSPath -Name 'PowerSaveMode' -Value '0' -Force -ErrorAction SilentlyContinue } }"

echo [3/4] ضبط أولوية المسارات ومنع IPv6 الوهمي من راوتر Orange من تعطيل الـ DNS...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Set-NetIPInterface -InterfaceAlias 'Ethernet' -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 10 -ErrorAction SilentlyContinue; " ^
  "Set-NetIPInterface -InterfaceAlias 'Wi-Fi' -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 400 -ErrorAction SilentlyContinue; " ^
  "Set-NetIPInterface -InterfaceAlias 'Wi-Fi' -AddressFamily IPv6 -AutomaticMetric Disabled -InterfaceMetric 5000 -ErrorAction SilentlyContinue; " ^
  "Disable-NetAdapterBinding -Name 'Wi-Fi' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue"

echo [4/4] تفعيل الاتصال التلقائي لشبكة Orange_968E وتحديث الاتصال...
netsh wlan set profileparameter name="Orange_968E" connectionmode=auto connectiontype=ESS
netsh wlan connect name="Orange_968E" ssid="Orange_968E" interface="Wi-Fi"

echo.
echo ✅ تم تثبيت إعدادات بقاء الـ Wi-Fi متصلاً مع كابل الـ LAN للأبد حتى بعد إعادة تشغيل السيرفر!
timeout /t 4
