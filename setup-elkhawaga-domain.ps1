$ErrorActionPreference = "Continue"

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "   IT ELKHAWAGA OS - Permanent Domain Linker (elkhawaga.uk)   " -ForegroundColor White
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Step 1: Enter the subdomain configured in Cloudflare (Press Enter for default: it.elkhawaga.uk)" -ForegroundColor Yellow
$rawHost = Read-Host "Domain (e.g. it.elkhawaga.uk)"
if ([string]::IsNullOrWhiteSpace($rawHost)) {
    $rawHost = "it.elkhawaga.uk"
}
$cleanHost = $rawHost.Trim() -replace '^https?://', '' -replace '/.*$', ''
$publicUrl = "https://$cleanHost"

Write-Host ""
Write-Host "Step 2: Paste the Cloudflare Tunnel Token (starts with eyJh...) or full 'cloudflared service install eyJh...' command:" -ForegroundColor Yellow
$rawToken = Read-Host "Tunnel Token"
if ([string]::IsNullOrWhiteSpace($rawToken)) {
    Write-Host "ERROR: No token entered. Exiting without changes." -ForegroundColor Red
    Read-Host "Press Enter to close"
    exit 1
}

$tokenMatch = [regex]::Match($rawToken, '(eyJ[A-Za-z0-9_\-=]+)')
$cleanToken = if ($tokenMatch.Success) { $tokenMatch.Groups[1].Value } else { $rawToken.Trim() }

$tunnelDir = "C:\IT-ELKHAWGA-Mobile\tunnel"
New-Item -ItemType Directory -Force -Path $tunnelDir | Out-Null
$namedFile = Join-Path $tunnelDir "named-tunnel.json"

$cfgObj = [ordered]@{
    publicUrl = $publicUrl
    token     = $cleanToken
    savedAt   = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
} | ConvertTo-Json
[System.IO.File]::WriteAllText($namedFile, $cfgObj, [System.Text.UTF8Encoding]::new($false))

Write-Host ""
Write-Host "Saved permanent tunnel config for $publicUrl !" -ForegroundColor Green
Write-Host "Launching permanent QUIC/HTTP2 tunnel on Dedicated Upload LAN Card..." -ForegroundColor Cyan

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\IT-ELKHAWGA-Mobile\tunnel\start-mobile-tunnel.ps1" -ForceRestart

# Update local InternetBlocker Admin config.json relay_url as well
$ibCfgPath = Join-Path $env:ProgramData "InternetBlocker\config.json"
if (Test-Path -LiteralPath $ibCfgPath) {
    try {
        $ibCfg = Get-Content -LiteralPath $ibCfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $ibCfg.relay_url = $publicUrl
        [System.IO.File]::WriteAllText($ibCfgPath, ($ibCfg | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
    } catch {}
}

Write-Host ""
try {
    $v = Invoke-WebRequest -Uri "$publicUrl/healthz" -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop
    Write-Host "SUCCESS! $publicUrl is LIVE (HTTP $($v.StatusCode)) and pushed to Mobile/iPad!" -ForegroundColor Green
} catch {
    Write-Host "Tunnel started! Verify in Cloudflare Zero Trust that Public Hostname '$cleanHost' points to http://127.0.0.1:8790" -ForegroundColor Yellow
}
Write-Host ""
Read-Host "Press Enter to close"
