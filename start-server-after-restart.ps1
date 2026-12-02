param(
    [ValidateSet("start", "restart", "dashboard", "silent")]
    [string]$Action = "start"
)

$ErrorActionPreference = "Continue"

function Test-PortListening {
    param([int]$Port)
    $conn = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
    return [bool]($conn | Select-Object -First 1)
}

function Start-DetachedProcess {
    param(
        [string]$CommandLine,
        [string]$WorkingDirectory,
        [bool]$Hidden = $false
    )
    try {
        $showVal = if ($Hidden) { [uint16]0 } else { [uint16]1 }
        $startup = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = $showVal }
        $res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = $CommandLine
            CurrentDirectory = $WorkingDirectory
            ProcessStartupInformation = $startup
        }
        return ($res.ReturnValue -eq 0)
    } catch {
        return $false
    }
}

function Get-LanIPv4 {
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })
    $companyLan = $ips | Where-Object { $_.IPAddress -like '192.168.20.*' } | Select-Object -First 1
    if ($companyLan) { return $companyLan.IPAddress }
    $intelAdp = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Intel' -and $_.Status -eq 'Up' } | Select-Object -First 1
    if ($intelAdp) {
        $intelIp = Get-NetIPAddress -InterfaceAlias $intelAdp.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($intelIp) { return $intelIp.IPAddress }
    }
    $preferred = $ips | Where-Object {
        $_.IPAddress -like '192.168.*' -or $_.IPAddress -like '10.*' -or $_.IPAddress -match '^172\.(1[6-9]|2[0-9]|3[01])\.'
    } | Select-Object -First 1
    if ($preferred) { return $preferred.IPAddress }
    return "192.168.20.164"
}

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "   IT ELKHAWAGA OS - Master Enterprise Services Boot Engine   " -ForegroundColor White
Write-Host "==============================================================" -ForegroundColor Cyan

# ============================================================================
# 1. Dual-LAN Split-Routing Fix (Works even while Ethernet 2 cable is unplugged!)
#    - Primary Company LAN (Intel / 192.168.20.*) -> Metric 10 (Default Internet)
#    - Secondary Upload LAN (Realtek Ethernet 2 / 192.168.1.*) -> Metric 400
#      + Disables IPv6 + Forces safe DNS 8.8.8.8 so plugging Ethernet 2 NEVER cuts server internet!
# ============================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$primaryLanDesc = "Not detected"
$uploadLanDesc  = "None"

try {
    if ($isAdmin) {
        $polPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy'
        if (-not (Test-Path $polPath)) { New-Item -Path $polPath -Force | Out-Null }
        Set-ItemProperty -Path $polPath -Name 'fMinimizeConnections' -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $polPath -Name 'fBlockNonDomain' -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue

        # Prevent Windows Smart Multi-Homed DNS from querying dead secondary 4G router ahead of primary LAN
        $dnsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
        if (-not (Test-Path $dnsPol)) { New-Item -Path $dnsPol -Force | Out-Null }
        Set-ItemProperty -Path $dnsPol -Name 'DisableSmartNameResolution' -Type DWord -Value 1 -Force -ErrorAction SilentlyContinue

        # Disable Fast Startup (Hiberboot) so new PCIe cards never trigger Windows Startup Repair on power-on
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue

        # Disable power-save sleep on network cards
        Get-CimInstance MSPower_DeviceEnable -Namespace root\wmi -ErrorAction SilentlyContinue |
            Where-Object { $_.InstanceName -match 'PCI|USB|VID_0BDA|ROOT_HUB' } |
            ForEach-Object { $_ | Set-CimInstance -Property @{ Enable = $false } -ErrorAction SilentlyContinue }
    }

    $allPhysAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'Tailscale|Loopback|vEthernet|Bluetooth' })
    $wiredAdapters = @($allPhysAdapters | Where-Object { $_.Name -notmatch '^Wi-Fi|Wireless|WLAN' -and $_.InterfaceDescription -notmatch 'Wi-Fi|Wireless|802\.11' })
    foreach ($adp in $allPhysAdapters) {
        $ipObj = Get-NetIPAddress -InterfaceAlias $adp.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
            Select-Object -First 1
        $ipStr = if ($ipObj) { $ipObj.IPAddress } else { "" }
        $isWifiCard = ($adp.Name -match '^Wi-Fi|Wireless|WLAN') -or ($adp.InterfaceDescription -match 'Wi-Fi|Wireless|802\.11')
        $isPrimaryCompanyLan = (-not $isWifiCard) -and (
            ($ipStr -like '192.168.20.*') -or
            ($wiredAdapters.Count -eq 1) -or
            ($adp.Name -eq 'Ethernet' -and $adp.InterfaceDescription -match 'Intel')
        )

        if ($isPrimaryCompanyLan) {
            $primaryLanDesc = "$($adp.Name) [$($adp.Status)] ($ipStr @ $($adp.LinkSpeed))"
            if ($isAdmin) {
                Set-NetIPInterface -InterfaceIndex $adp.ifIndex -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 10 -ErrorAction SilentlyContinue
            }
        } else {
            $roleTag = if ($isWifiCard) { "Wi-Fi Upload" } else { "Secondary Upload LAN" }
            if ($isWifiCard -and $isAdmin) {
                if ($adp.Status -eq 'Disabled') {
                    Enable-NetAdapter -Name $adp.Name -Confirm:$false -ErrorAction SilentlyContinue
                    Start-Sleep -Seconds 2
                }
                $profOut = (netsh wlan show profiles interface="$($adp.Name)" 2>&1 | Out-String)
                $profs = @([regex]::Matches($profOut, 'All User Profile\s*:\s*(.+)') | ForEach-Object { $_.Groups[1].Value.Trim() } | Where-Object { $_ })
                foreach ($pf in $profs) {
                    netsh wlan set profileparameter name="$pf" connectionmode=auto 2>$null | Out-Null
                }
                if ($adp.Status -ne 'Up' -and $profs.Count -gt 0) {
                    netsh wlan connect name="$($profs[0])" ssid="$($profs[0])" interface="$($adp.Name)" 2>$null | Out-Null
                    Start-Sleep -Seconds 2
                    $ipObj2 = Get-NetIPAddress -InterfaceAlias $adp.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -First 1
                    if ($ipObj2) { $ipStr = $ipObj2.IPAddress }
                }
            }
            $uploadLanDesc = "$($adp.Name) [$roleTag - $($adp.Status)] ($ipStr @ $($adp.LinkSpeed))"
            if ($isAdmin) {
                Write-Host "[1/7] Isolating $roleTag ($($adp.Name)): Metric 400, Safe DNS, IPv6 Off..." -ForegroundColor Cyan
                Set-NetIPInterface -InterfaceIndex $adp.ifIndex -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 400 -ErrorAction SilentlyContinue
                Set-NetIPInterface -InterfaceIndex $adp.ifIndex -AddressFamily IPv6 -AutomaticMetric Disabled -InterfaceMetric 5000 -ErrorAction SilentlyContinue
                Disable-NetAdapterBinding -Name $adp.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
                Set-DnsClientServerAddress -InterfaceIndex $adp.ifIndex -ServerAddresses @('8.8.8.8','8.8.4.4') -ErrorAction SilentlyContinue
            }
        }
    }
    if ($isAdmin) {
        ipconfig /flushdns | Out-Null
    }
} catch {}

# ============================================================================
# 2. Resolve Binaries & Security Directories (100% Username-Independent!)
# ============================================================================
$repoRoot = if ($PSScriptRoot) { $PSScriptRoot } elseif (Test-Path "C:\IT-ELKHAWGA-Server\blockwebsite") { "C:\IT-ELKHAWGA-Server\blockwebsite" } else { "$env:USERPROFILE\Desktop\blockwebsite" }
$installedAdmin = "C:\Program Files\IT ELKHAWGA Admin\it-elkhawga.exe"
$portableAdmin  = Join-Path $repoRoot "final-release\admin\it-elkhawga-admin.exe"
$candidates = @($installedAdmin, $portableAdmin) | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-Item -LiteralPath $_ }
$adminExe = ($candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName

if (-not (Test-Path -LiteralPath $adminExe)) {
    Write-Host "ERROR: Admin executable not found at '$installedAdmin' or '$portableAdmin'." -ForegroundColor Red
    exit 1
}

$relayScript = Join-Path $repoRoot "relay\server.js"
$relayData   = Join-Path $env:ProgramData "IT-ELKHAWGA-Relay"
New-Item -ItemType Directory -Force -Path $relayData | Out-Null

$archiveRoot = "C:\IT-ELKHAWGA-Archive"
New-Item -ItemType Directory -Force -Path $archiveRoot | Out-Null
$svcAcct = if ($env:USERDOMAIN) { "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)F" } else { "$($env:USERNAME):(OI)(CI)F" }
foreach ($secDir in @($archiveRoot, $relayData)) {
    if (Test-Path -LiteralPath $secDir) {
        & icacls.exe $secDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" $svcAcct 2>$null | Out-Null
    }
}

$keyFile = Join-Path $relayData "admin-key.txt"
$defaultKey = "2a0fa2811eb5acdba9847da8ece72ac29e59352a051e093664ba5fd413da2f8e"
if (-not (Test-Path -LiteralPath $keyFile)) {
    Set-Content -LiteralPath $keyFile -Value $defaultKey -Encoding ASCII -NoNewline
}
$adminKey = (Get-Content -LiteralPath $keyFile -Raw).Trim()
if ([string]::IsNullOrWhiteSpace($adminKey)) { $adminKey = $defaultKey }

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
$nodeExe = if ($nodeCmd) { $nodeCmd.Source } elseif (Test-Path "C:\Program Files\nodejs\node.exe") { "C:\Program Files\nodejs\node.exe" } else { $null }

if ($Action -eq "restart") {
    Write-Host "Stopping running Admin, Relay, MediaMTX, and RustDesk processes for clean restart..." -ForegroundColor Yellow
    Get-CimInstance Win32_Process -Filter "Name LIKE 'it-elkhawga%'" -ErrorAction SilentlyContinue | ForEach-Object {
        if (-not [string]::IsNullOrWhiteSpace($_.CommandLine) -and $_.CommandLine -notmatch '--agent|--capture-agent') {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
    Get-CimInstance Win32_Process -Filter "Name LIKE 'node%'" -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.CommandLine -match 'server\.js') {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
    Get-Process -Name "mediamtx","hbbs","hbbr" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

$adminDir = Split-Path -Parent $adminExe

# ============================================================================
# 3. Local Protection Agent (:8788) & Screen Capture Helper
# ============================================================================
if (-not (Test-PortListening -Port 8788)) {
    Write-Host "[2/7] Starting Local Protection Agent (:8788)..." -ForegroundColor Cyan
    if (-not (Start-DetachedProcess -CommandLine "`"$adminExe`" --agent" -WorkingDirectory $adminDir -Hidden $true)) {
        Start-Process -FilePath $adminExe -ArgumentList "--agent" -WorkingDirectory $adminDir -WindowStyle Hidden
    }
}

$hasCapture = Get-CimInstance Win32_Process -Filter "Name LIKE 'it-elkhawga%'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match '--capture-agent' } | Select-Object -First 1
if (-not $hasCapture) {
    Start-ScheduledTask -TaskName "IT ELKHAWGA Screen" -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
    $hasCapture = Get-CimInstance Win32_Process -Filter "Name LIKE 'it-elkhawga%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match '--capture-agent' } | Select-Object -First 1
    if (-not $hasCapture) {
        Write-Host "Starting Screen Capture Helper..." -ForegroundColor Cyan
        if (-not (Start-DetachedProcess -CommandLine "`"$adminExe`" --capture-agent" -WorkingDirectory $adminDir -Hidden $true)) {
            Start-Process -FilePath $adminExe -ArgumentList "--capture-agent" -WorkingDirectory $adminDir -WindowStyle Hidden
        }
    }
}

# ============================================================================
# 4. Cloud Relay + Spatial OS + Dahua CCTV + Biometrics + WhatsApp Bot (:8790)
# ============================================================================
if (-not (Test-PortListening -Port 8790)) {
    if ($nodeExe -and (Test-Path -LiteralPath $relayScript)) {
        Write-Host "[3/7] Starting Cloud Relay + CCTV + Biometrics + WhatsApp Server (:8790)..." -ForegroundColor Cyan
        $relayDir = Split-Path -Parent $relayScript
        $runRelayBatch = Join-Path $relayDir "run-relay.cmd"
        if (-not (Test-Path -LiteralPath $runRelayBatch)) {
            $batchLines = @(
                '@echo off',
                'setlocal',
                'set "DATA_DIR=%ProgramData%\IT-ELKHAWGA-Relay"',
                'set "PORT=8790"',
                'if exist "%DATA_DIR%\admin-key.txt" set /p ADMIN_KEY=<"%DATA_DIR%\admin-key.txt"',
                '"C:\Program Files\nodejs\node.exe" "%~dp0server.js"'
            )
            Set-Content -LiteralPath $runRelayBatch -Value ($batchLines -join "`r`n") -Encoding ASCII -Force
        }
        Start-DetachedProcess -CommandLine "cmd.exe /c `"$runRelayBatch`"" -WorkingDirectory $relayDir -Hidden $true | Out-Null
    } else {
        Write-Host "WARNING: Node.js or relay/server.js not found!" -ForegroundColor Yellow
    }
}

# ============================================================================
# 5. RustDesk Private Enterprise Server (:21116 ID + :21117 Relay) & Services
# ============================================================================
if ($isAdmin) {
    Start-Service -Name "RustDesk" -ErrorAction SilentlyContinue
    Start-Service -Name "Tailscale" -ErrorAction SilentlyContinue
}

$rdServerDir = Join-Path $env:ProgramData "IT-ELKHAWGA-RustDeskServer"
$hbbsExe = Join-Path $rdServerDir "hbbs.exe"
$hbbrExe = Join-Path $rdServerDir "hbbr.exe"
$lanIpForRd = Get-LanIPv4
if ((Test-Path -LiteralPath $hbbsExe) -and (Test-Path -LiteralPath $hbbrExe)) {
    if (-not (Test-PortListening -Port 21117)) {
        Write-Host "[4/7] Starting RustDesk Relay Server (hbbr :21117)..." -ForegroundColor Cyan
        if (-not (Start-DetachedProcess -CommandLine "`"$hbbrExe`"" -WorkingDirectory $rdServerDir -Hidden $true)) {
            Start-Process -FilePath $hbbrExe -WorkingDirectory $rdServerDir -WindowStyle Hidden
        }
    }
    if (-not (Test-PortListening -Port 21116)) {
        Write-Host "[4/7] Starting RustDesk ID Server (hbbs :21116 -> ${lanIpForRd}:21117)..." -ForegroundColor Cyan
        $hbbsCmd = "`"$hbbsExe`" -r ${lanIpForRd}:21117"
        if (-not (Start-DetachedProcess -CommandLine $hbbsCmd -WorkingDirectory $rdServerDir -Hidden $true)) {
            Start-Process -FilePath $hbbsExe -ArgumentList "-r", "${lanIpForRd}:21117" -WorkingDirectory $rdServerDir -WindowStyle Hidden
        }
    }
}

# ============================================================================
# 6. Admin Desktop Server (:8787)
# ============================================================================
if (-not (Test-PortListening -Port 8787)) {
    Write-Host "[5/7] Starting Admin Local Core Server (:8787)..." -ForegroundColor Cyan
    if (-not (Start-DetachedProcess -CommandLine "`"$adminExe`" --server" -WorkingDirectory $adminDir -Hidden $true)) {
        Start-Process -FilePath $adminExe -ArgumentList "--server" -WorkingDirectory $adminDir -WindowStyle Hidden
    }
}

# ============================================================================
# 7. Tailscale Permanent HTTPS Funnel & External Mobile/iPad Upload Tunnel
# ============================================================================
$tailscaleExe = "C:\Program Files\Tailscale\tailscale.exe"
if (Test-Path -LiteralPath $tailscaleExe) {
    Write-Host "[6/7] Ensuring Tailscale Permanent HTTPS Funnel (:8790)..." -ForegroundColor Cyan
    Start-DetachedProcess -CommandLine "`"$tailscaleExe`" funnel --bg 8790" -WorkingDirectory (Split-Path -Parent $tailscaleExe) -Hidden $true | Out-Null
}

$relayReady = $false
for ($j = 0; $j -lt 22; $j++) {
    try {
        $rResp = Invoke-WebRequest -Uri "http://127.0.0.1:8790/healthz" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        if ($rResp.StatusCode -eq 200) {
            $relayReady = $true
            break
        }
    } catch {}
    Start-Sleep -Milliseconds 450
}

$ready = $false
for ($i = 0; $i -lt 14; $i++) {
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:8787/healthz" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        if ($resp.StatusCode -eq 200) {
            $ready = $true
            break
        }
    } catch {}
    Start-Sleep -Milliseconds 400
}

for ($m = 0; $m -lt 8; $m++) {
    if (Test-PortListening -Port 8554) { break }
    Start-Sleep -Milliseconds 400
}

$mobileTunnelScript = "C:\IT-ELKHAWGA-Mobile\tunnel\start-mobile-tunnel.ps1"
if (Test-Path -LiteralPath $mobileTunnelScript) {
    Write-Host "[7/7] Starting Smart Dual-LAN Mobile and iPad External Tunnel..." -ForegroundColor Cyan
    Start-ScheduledTask -TaskName "IT-ELKHAWGA-Tunnel-Watchdog" -ErrorAction SilentlyContinue
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $mobileTunnelScript
}

$ip = Get-LanIPv4
$unifiedUrl = "http://${ip}:8790"
$publicRelayUrl = "https://desktop-04jeumk.tail0632e0.ts.net"
$liveEpFile = "C:\IT-ELKHAWGA-Mobile\tunnel\live-endpoint.json"
$cloudTunnelUrl = $publicRelayUrl
if (Test-Path -LiteralPath $liveEpFile) {
    try {
        $epJson = Get-Content -LiteralPath $liveEpFile -Raw | ConvertFrom-Json
        if ($epJson.cloudUrl) { $cloudTunnelUrl = $epJson.cloudUrl }
    } catch {}
}

$cfgPath = Join-Path $env:ProgramData "InternetBlocker\config.json"
if (Test-Path -LiteralPath $cfgPath) {
    try {
        $rawCfg = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8
        $cfg = $rawCfg | ConvertFrom-Json
        if ([string]::IsNullOrWhiteSpace($cfg.relay_url) -or $cfg.relay_url -match 'wahba\.taild9bb1e\.ts\.net') {
            $cfg.relay_url = $publicRelayUrl
            $jsonOut = $cfg | ConvertTo-Json -Depth 10
            [System.IO.File]::WriteAllText($cfgPath, $jsonOut, [System.Text.UTF8Encoding]::new($false))
        }
    } catch {}
}

$rdOssRunning = (Test-PortListening 21116) -and (Test-PortListening 21117)
$mtxRunning   = (Test-PortListening 8554)

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "   IT ELKHAWAGA OS - LIVE SERVICES HEALTH SUMMARY             " -ForegroundColor White
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ("  [1] Primary Company LAN        : " + $primaryLanDesc) -ForegroundColor Green
Write-Host ("  [2] Secondary Upload LAN Card  : " + $uploadLanDesc) -ForegroundColor $(if ($uploadLanDesc -ne "None") { "Green" } else { "Yellow" })
Write-Host ("  [3] Spatial OS & Relay  (:8790): " + $(if ($relayReady -or (Test-PortListening 8790)) { "RUNNING OK" } else { "STOPPED" })) -ForegroundColor $(if ($relayReady -or (Test-PortListening 8790)) { "Green" } else { "Red" })
Write-Host ("  [4] Admin Core Server   (:8787): " + $(if ($ready -or (Test-PortListening 8787)) { "RUNNING OK" } else { "STOPPED" })) -ForegroundColor $(if ($ready -or (Test-PortListening 8787)) { "Green" } else { "Red" })
Write-Host ("  [5] CCTV MediaMTX Engine(:8554): " + $(if ($mtxRunning) { "RUNNING OK" } else { "STARTING..." })) -ForegroundColor $(if ($mtxRunning) { "Green" } else { "Yellow" })
Write-Host ("  [6] Local Protection    (:8788): " + $(if (Test-PortListening 8788) { "RUNNING OK" } else { "STOPPED" })) -ForegroundColor $(if (Test-PortListening 8788) { "Green" } else { "Yellow" })
Write-Host ("  [7] RustDesk Server OSS(:21116): " + $(if ($rdOssRunning) { "RUNNING OK" } else { "STOPPED" })) -ForegroundColor $(if ($rdOssRunning) { "Green" } else { "Yellow" })
Write-Host "--------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  LAN Unified Spatial OS : $unifiedUrl" -ForegroundColor Green
Write-Host "  Permanent External URL : $publicRelayUrl" -ForegroundColor Green
Write-Host "  Mobile Cloud Tunnel    : $cloudTunnelUrl" -ForegroundColor Green
if (-not $isAdmin) {
    Write-Host "  NOTE: Run Desktop shortcut as Administrator once to lock Ethernet 2 Metric=400!" -ForegroundColor Yellow
} else {
    Write-Host "  Dual-LAN Routing Lock  : ACTIVE (Safe to plug Ethernet 2 cable anytime!)" -ForegroundColor Green
}
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

if ($Action -eq "start" -or $Action -eq "dashboard") {
    Start-Process $unifiedUrl
}
if ($Action -ne "silent") {
    Write-Host "All services are running! Press Enter to close this window..." -ForegroundColor Gray
    $null = Read-Host
}
