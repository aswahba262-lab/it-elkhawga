# ============================================
# Unblock Internet (machine-wide)
# ============================================
# -Force skips the password check. It is used by the client agent for unblock
# commands that the admin sent remotely (the admin is already authorized).
# Exit codes: 0 = ok, 2 = password missing, 3 = wrong password.

param(
    [string]$DataDir = (Join-Path $env:ProgramData "InternetBlocker"),
    [string]$Password,
    [string]$PasswordFile,
    [switch]$Force,
    [switch]$NoPrompt
)

$ErrorActionPreference = "Stop"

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

# Password passed through a one-time file so it never appears on a command line
if ($PasswordFile -and (Test-Path $PasswordFile)) {
    $Password = (Get-Content $PasswordFile -Raw -Encoding UTF8)
    if ($Password) { $Password = $Password.TrimEnd("`r", "`n") }
}

if (-not $Force -and $config -and $config.password_hash) {
    if (-not $Password) {
        if ($NoPrompt) { exit 2 }
        $cred = Read-Host "Enter password" -AsSecureString
        $Password = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($cred))
    }

    $bytes = [System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Password))
    $hashString = -join ($bytes | ForEach-Object { $_.ToString("x2") })

    if ($hashString -ne $config.password_hash) {
        Write-Host "Incorrect password!" -ForegroundColor Red
        exit 3
    }
}

Write-Host "UNBLOCKING INTERNET" -ForegroundColor Yellow

function Build-DirectWinInetBlob {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]0x46)
    $bw.Write([uint32]([Environment]::TickCount -band 0x7FFFFFFF))
    $bw.Write([uint32]0x01) # PROXY_TYPE_DIRECT
    for ($i = 0; $i -lt 11; $i++) { $bw.Write([uint32]0) }
    $bw.Flush()
    return ,$ms.ToArray()
}

$directBlob = Build-DirectWinInetBlob

# 1. Windows proxy (machine-wide + all loaded user hives)
$inetKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
$inetPolicyKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"

if (Test-Path $inetKey) {
    try { Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 0 -Type DWord } catch { }
    Remove-ItemProperty -Path $inetKey -Name "ProxyServer" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $inetKey -Name "ProxyOverride" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $inetKey -Name "AutoConfigURL" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $inetKey -Name "AutoDetect" -ErrorAction SilentlyContinue
    try {
        $connKey = Join-Path $inetKey "Connections"
        if (Test-Path $connKey) {
            Set-ItemProperty -Path $connKey -Name "DefaultConnectionSettings" -Value $directBlob -Type Binary -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $connKey -Name "SavedLegacySettings" -Value $directBlob -Type Binary -ErrorAction SilentlyContinue
        }
    } catch { }
}
foreach ($n in @("ProxySettingsPerUser", "ProxyServer", "ProxyOverride", "AutoConfigURL")) {
    Remove-ItemProperty -Path $inetPolicyKey -Name $n -ErrorAction SilentlyContinue
}

$userInetKeys = @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings")
try {
    Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | Where-Object {
        $_.PSChildName -match "^S-1-(5-21|12-1)-\d+" -and $_.PSChildName -notmatch "_Classes$"
    } | ForEach-Object {
        $uk = "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        if (Test-Path $uk) { $userInetKeys += $uk }
    }
} catch { }
foreach ($uk in ($userInetKeys | Select-Object -Unique)) {
    if (Test-Path $uk) {
        Set-ItemProperty -Path $uk -Name "ProxyEnable" -Value 0 -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $uk -Name "ProxyServer" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $uk -Name "ProxyOverride" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $uk -Name "AutoConfigURL" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $uk -Name "AutoDetect" -ErrorAction SilentlyContinue
        try {
            $connKey = Join-Path $uk "Connections"
            if (Test-Path $connKey) {
                Set-ItemProperty -Path $connKey -Name "DefaultConnectionSettings" -Value $directBlob -Type Binary -ErrorAction SilentlyContinue
                Set-ItemProperty -Path $connKey -Name "SavedLegacySettings" -Value $directBlob -Type Binary -ErrorAction SilentlyContinue
            }
        } catch { }
    }
}
Write-Host "OK: proxy disabled" -ForegroundColor Green

# 2. Browser policies set by block-internet.ps1
$chromiumPolicyKeys = @(
    "HKLM:\SOFTWARE\Policies\Google\Chrome",
    "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
    "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave",
    "HKLM:\SOFTWARE\Policies\Chromium",
    "HKLM:\SOFTWARE\Policies\Vivaldi"
)
foreach ($key in $chromiumPolicyKeys) {
    foreach ($n in @("DnsOverHttpsMode", "QuicAllowed", "ProxyMode", "ProxyServer", "ProxyBypassList", "SearchSuggestEnabled", "NewTabPageContentEnabled", "NewTabPageFeedsEnabled")) {
        Remove-ItemProperty -Path $key -Name $n -ErrorAction SilentlyContinue
    }
}
try {
    $ffRoot = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
    Remove-Item -Path (Join-Path $ffRoot "Proxy") -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $ffRoot "DNSOverHTTPS") -Recurse -Force -ErrorAction SilentlyContinue
} catch { }
Write-Host "OK: browser policies removed" -ForegroundColor Green

# 2c. Remove QUIC block rule when unblocked
try {
    & netsh.exe advfirewall firewall delete rule name="IT ELKHAWGA Block QUIC" 2>&1 | Out-Null
} catch { }

# 3. hosts file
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
        Write-Host "OK: hosts cleaned" -ForegroundColor Green
    } catch { Write-Host "WARN: hosts file not writable (need admin)" -ForegroundColor Yellow }
}

# 4. Notify WinINet + broadcast WM_SETTINGCHANGE + pulse GP refresh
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

Write-Host "INTERNET UNBLOCKED" -ForegroundColor Green
exit 0
