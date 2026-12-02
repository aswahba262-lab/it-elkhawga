# ============================================
# Block Internet (machine-wide)
# ============================================
# Runs elevated, either by a logged-in admin (UAC) or as SYSTEM from the client agent.
# Settings are machine-wide (HKLM + all loaded HKU hives + WinINet binary connections + GP refresh)
# so even browsers that were already open before installation switch to 127.0.0.1:8080 immediately.

param(
    [string]$DataDir = (Join-Path $env:ProgramData "InternetBlocker")
)

$ErrorActionPreference = "Stop"

# Seed the data directory from the bundled defaults on first run
if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
foreach ($f in @("config.json", "allowed-sites.txt", "blocked-sites.txt")) {
    $target = Join-Path $DataDir $f
    if (-not (Test-Path $target)) {
        foreach ($src in @((Join-Path $PSScriptRoot $f), (Join-Path $PSScriptRoot "defaults\$f"))) {
            if (Test-Path $src) { Copy-Item $src $target; break }
        }
    }
}

$configFile = Join-Path $DataDir "config.json"
$config = $null
if (Test-Path $configFile) { $config = Get-Content $configFile -Raw -Encoding UTF8 | ConvertFrom-Json }
$mode = if ($config -and $config.mode) { $config.mode } else { "whitelist" }

Write-Host "BLOCKING INTERNET (mode: $mode)" -ForegroundColor Yellow

$inetKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
$inetPolicyKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"

# Always route traffic through our local proxy on 127.0.0.1:8080 when blocking is active
# (in both whitelist and blacklist modes) while bypassing local LAN & company ERP (elkhawaga.uk)
# so company ERP requests run at 100% direct wire speed with zero proxy latency.
$proxyAddr = "127.0.0.1:8080"
$overrideList = "<local>;localhost;127.0.0.1;10.*;192.168.*;26.32.24.229;elkhawaga.uk;*.elkhawaga.uk;*.ts.net"

function Build-WinInetConnectionBlob([bool]$EnableProxy, [string]$Proxy, [string]$Bypass) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]0x46)
    $bw.Write([uint32]([Environment]::TickCount -band 0x7FFFFFFF))
    # Flags: 0x03 = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY (disables 0x08 WPAD AutoDetect & 0x04 PAC)
    $flags = if ($EnableProxy) { [uint32]0x03 } else { [uint32]0x01 }
    $bw.Write($flags)
    $pBytes = if ($EnableProxy -and $Proxy) { [System.Text.Encoding]::ASCII.GetBytes($Proxy) } else { [byte[]]@() }
    $bw.Write([uint32]$pBytes.Length)
    if ($pBytes.Length -gt 0) { $bw.Write($pBytes) }
    $bBytes = if ($EnableProxy -and $Bypass) { [System.Text.Encoding]::ASCII.GetBytes($Bypass) } else { [byte[]]@() }
    $bw.Write([uint32]$bBytes.Length)
    if ($bBytes.Length -gt 0) { $bw.Write($bBytes) }
    # Remaining 36 bytes (PAC URL len=0 + 32 reserved bytes)
    for ($i = 0; $i -lt 9; $i++) { $bw.Write([uint32]0) }
    $bw.Flush()
    return ,$ms.ToArray()
}

$connBlob = Build-WinInetConnectionBlob -EnableProxy $true -Proxy $proxyAddr -Bypass $overrideList

# 1. Windows proxy (machine-wide + all loaded user hives including AD domain & AzureAD SIDs)
$userInetKeys = @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings")
try {
    Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | Where-Object {
        $_.PSChildName -match "^S-1-(5-21|12-1)-\d+" -and $_.PSChildName -notmatch "_Classes$"
    } | ForEach-Object {
        $uk = "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        if (Test-Path $uk) { $userInetKeys += $uk }
    }
} catch { }
$userInetKeys = $userInetKeys | Select-Object -Unique

try {
    if (-not (Test-Path $inetPolicyKey)) { New-Item -Path $inetPolicyKey -Force | Out-Null }
    Set-ItemProperty -Path $inetPolicyKey -Name "ProxySettingsPerUser" -Value 0 -Type DWord
} catch { }

foreach ($k in (@($inetKey) + $userInetKeys)) {
    if (Test-Path $k) {
        try { Set-ItemProperty -Path $k -Name "ProxyEnable" -Value 1 -Type DWord } catch { }
        try { Set-ItemProperty -Path $k -Name "ProxyServer" -Value $proxyAddr -Type String } catch { }
        try { Set-ItemProperty -Path $k -Name "ProxyOverride" -Value $overrideList -Type String } catch { }
        try { Set-ItemProperty -Path $k -Name "AutoDetect" -Value 0 -Type DWord } catch { }
        try { Remove-ItemProperty -Path $k -Name "AutoConfigURL" -ErrorAction SilentlyContinue } catch { }
        try {
            $connKey = Join-Path $k "Connections"
            if (-not (Test-Path $connKey)) { New-Item -Path $connKey -Force | Out-Null }
            Set-ItemProperty -Path $connKey -Name "DefaultConnectionSettings" -Value $connBlob -Type Binary
            Set-ItemProperty -Path $connKey -Name "SavedLegacySettings" -Value $connBlob -Type Binary
        } catch { }
    }
}
Write-Host "OK: proxy set (mode: $mode)" -ForegroundColor Green

# 2. Chromium-family policies (Chrome, Edge, Brave, Chromium, Vivaldi) across HKLM
$chromiumPolicyKeys = @(
    "HKLM:\SOFTWARE\Policies\Google\Chrome",
    "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
    "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave",
    "HKLM:\SOFTWARE\Policies\Chromium",
    "HKLM:\SOFTWARE\Policies\Vivaldi"
)
foreach ($key in $chromiumPolicyKeys) {
    try {
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
        Set-ItemProperty -Path $key -Name "DnsOverHttpsMode" -Value "off" -Type String
        Set-ItemProperty -Path $key -Name "QuicAllowed" -Value 0 -Type DWord
        Set-ItemProperty -Path $key -Name "SearchSuggestEnabled" -Value 0 -Type DWord
        if ($key -like "*Microsoft\Edge") {
            Set-ItemProperty -Path $key -Name "NewTabPageContentEnabled" -Value 0 -Type DWord
            Set-ItemProperty -Path $key -Name "NewTabPageFeedsEnabled" -Value 0 -Type DWord
        }
        Set-ItemProperty -Path $key -Name "ProxyMode" -Value "fixed_servers" -Type String
        Set-ItemProperty -Path $key -Name "ProxyServer" -Value $proxyAddr -Type String
        Set-ItemProperty -Path $key -Name "ProxyBypassList" -Value $overrideList -Type String
    } catch { }
}

# 2b. Mozilla Firefox Enterprise Proxy & DoH Lockdown
try {
    $ffRoot = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
    $ffProxy = Join-Path $ffRoot "Proxy"
    $ffDoh = Join-Path $ffRoot "DNSOverHTTPS"
    foreach ($fk in @($ffRoot, $ffProxy, $ffDoh)) {
        if (-not (Test-Path $fk)) { New-Item -Path $fk -Force | Out-Null }
    }
    Set-ItemProperty -Path $ffRoot -Name "EnterprisePoliciesEnabled" -Value 1 -Type DWord
    Set-ItemProperty -Path $ffProxy -Name "Mode" -Value "manual" -Type String
    Set-ItemProperty -Path $ffProxy -Name "Locked" -Value 1 -Type DWord
    Set-ItemProperty -Path $ffProxy -Name "HTTPProxy" -Value $proxyAddr -Type String
    Set-ItemProperty -Path $ffProxy -Name "SSLProxy" -Value $proxyAddr -Type String
    Set-ItemProperty -Path $ffProxy -Name "UseHTTPProxyForAllProtocols" -Value 1 -Type DWord
    Set-ItemProperty -Path $ffProxy -Name "Passthrough" -Value "localhost, 127.0.0.1, 10.0.0.0/8, 192.168.0.0/16, 26.32.24.229, elkhawaga.uk, .elkhawaga.uk, .ts.net" -Type String
    Set-ItemProperty -Path $ffDoh -Name "Enabled" -Value 0 -Type DWord
    Set-ItemProperty -Path $ffDoh -Name "Locked" -Value 1 -Type DWord
} catch { }
Write-Host "OK: browser policies applied" -ForegroundColor Green

# 2c. Block outbound QUIC (UDP 443) so HTTP/3 cannot bypass 127.0.0.1:8080 (TCP 443 stays untouched for ERP direct speed)
try {
    & netsh.exe advfirewall firewall delete rule name="IT ELKHAWGA Block QUIC" 2>&1 | Out-Null
    & netsh.exe advfirewall firewall add rule name="IT ELKHAWGA Block QUIC" dir=out action=block protocol=UDP remoteport=443 profile=any 2>&1 | Out-Null
} catch { }

# 3. Clean any legacy hosts block markers so blocked domains go through 127.0.0.1:8080
$hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$startMarker = "# === BLOCKED SITES START ==="
$endMarker = "# === BLOCKED SITES END ==="

$newHosts = @()
$inBlock = $false
$hadBlock = $false
foreach ($line in (Get-Content $hostsFile -ErrorAction SilentlyContinue)) {
    if ($line -eq $startMarker) { $inBlock = $true; $hadBlock = $true; continue }
    if ($line -eq $endMarker) { $inBlock = $false; continue }
    if (-not $inBlock) { $newHosts += $line }
}
if ($hadBlock) {
    try {
        $newHosts | Out-File $hostsFile -Encoding ASCII -Force
        Write-Host "OK: legacy hosts block cleaned" -ForegroundColor Green
    } catch { Write-Host "WARN: hosts file not writable (need admin)" -ForegroundColor Yellow }
}

# 4. Notify WinINet + broadcast WM_SETTINGCHANGE + pulse Group Policy refresh so ALREADY-OPEN browsers reload policies immediately
try {
    Add-Type -Namespace ITKWin32 -Name NativeNotify -ErrorAction SilentlyContinue -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("wininet.dll", SetLastError=true)]
public static extern bool InternetSetOption(System.IntPtr hInternet, int dwOption, System.IntPtr lpBuffer, int dwBufferLength);
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError=true, CharSet=System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);
"@
    [void][ITKWin32.NativeNotify]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
    [void][ITKWin32.NativeNotify]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
    $res = [UIntPtr]::Zero
    [void][ITKWin32.NativeNotify]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Internet Settings", 2, 500, [ref]$res)
    [void][ITKWin32.NativeNotify]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]([uint32]1), "Policy", 2, 500, [ref]$res)
} catch { }

try {
    Start-Process -FilePath "gpupdate.exe" -ArgumentList "/target:computer /force" -WindowStyle Hidden -ErrorAction SilentlyContinue | Out-Null
} catch { }

# 5. Flush DNS
ipconfig /flushdns | Out-Null

Write-Host "INTERNET BLOCKED" -ForegroundColor Green
exit 0
