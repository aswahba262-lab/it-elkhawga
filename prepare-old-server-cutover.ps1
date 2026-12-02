# ============================================================================
# Run on OLD Server right before moving the LAN cable (192.168.20.164) to Laptop!
# 1. Syncs final latest SQLite DB & WhatsApp session changes to E:\IT-ELKHAWGA-Server-Migration
# 2. Releases Tailscale hostname 'desktop-04jeumk' so Laptop claims the exact branch URL
# 3. Stops old services cleanly to prevent IP 192.168.20.164 or WhatsApp Bot conflict
# ============================================================================
$ErrorActionPreference = "Continue"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit 0
}

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Yellow
Write-Host "  Preparing Old Server for Clean Cable & Tailscale Handover   " -ForegroundColor White
Write-Host "==============================================================" -ForegroundColor Yellow

$migRoot = "E:\IT-ELKHAWGA-Server-Migration"

# 1. Stop Relay & WhatsApp Bot first so SQLite WAL flushes cleanly before final sync
Write-Host "[1/4] Stopping Relay, Admin, Tunnel, and RustDesk services cleanly..." -ForegroundColor Cyan
Disable-ScheduledTask -TaskName "IT-ELKHAWGA-Tunnel-Watchdog" -ErrorAction SilentlyContinue | Out-Null
Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'server\.js' } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
Get-CimInstance Win32_Process -Filter "Name LIKE 'it-elkhawga%'" -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
Get-Process -Name "mediamtx","hbbs","hbbr","cloudflared" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

# 2. Final fast delta sync to E:\ if drive E: is still plugged in
if (Test-Path -LiteralPath $migRoot) {
    Write-Host "[2/4] Syncing latest Relay Database & WhatsApp session to E:\..." -ForegroundColor Cyan
    $null = robocopy "C:\ProgramData\IT-ELKHAWGA-Relay" "$migRoot\ProgramData\IT-ELKHAWGA-Relay" /MIR /R:1 /W:1 /NFL /NDL /NJH /NJS
    $null = robocopy "C:\ProgramData\InternetBlocker" "$migRoot\ProgramData\InternetBlocker" /MIR /R:1 /W:1 /NFL /NDL /NJH /NJS
    Write-Host "      Final database sync complete!" -ForegroundColor Green
}

# 3. Release Tailscale hostname 'desktop-04jeumk' so the Workstation Laptop claims it seamlessly!
$tsExe = "C:\Program Files\Tailscale\tailscale.exe"
if (Test-Path -LiteralPath $tsExe) {
    Write-Host "[3/4] Releasing Tailscale hostname 'desktop-04jeumk' for the new Workstation..." -ForegroundColor Cyan
    & $tsExe funnel --https=443 off 2>$null | Out-Null
    & $tsExe set --hostname=itk-old-server-retired 2>$null | Out-Null
    Stop-Service -Name "Tailscale" -Force -ErrorAction SilentlyContinue
    Set-Service -Name "Tailscale" -StartupType Manual -ErrorAction SilentlyContinue
}

Write-Host "[4/4] Old Server services stopped and ready!" -ForegroundColor Green
Write-Host ""
Write-Host "YOU CAN NOW SAFELY:" -ForegroundColor Cyan
Write-Host "  1. Eject/unplug the External Drive (E:) and plug it into the Workstation Laptop." -ForegroundColor White
Write-Host "  2. Move the Company LAN cable (192.168.20.164) to the Workstation Laptop's LAN port." -ForegroundColor White
Write-Host "  3. Connect the Workstation Laptop's Wi-Fi to the 4G Upload Router." -ForegroundColor White
Write-Host "  4. Open E:\IT-ELKHAWGA-Server-Migration and run: 1-INSTALL-SERVER-ON-LAPTOP.cmd" -ForegroundColor Green
Write-Host ""
Read-Host "Press Enter to close"
