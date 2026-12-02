param(
    [string]$BackupRoot = "E:\IT-ELKHAWGA-Storage\Daily-Backups",
    [int]$KeepDays = 30
)

$ErrorActionPreference = "Continue"
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $repoRoot "relay\server.js"))) {
    if (Test-Path "C:\IT-ELKHAWGA-Server\blockwebsite\relay\server.js") { $repoRoot = "C:\IT-ELKHAWGA-Server\blockwebsite" }
    elseif (Test-Path "$env:USERPROFILE\Desktop\blockwebsite\relay\server.js") { $repoRoot = "$env:USERPROFILE\Desktop\blockwebsite" }
}

if (-not (Test-Path -LiteralPath (Split-Path -Qualifier $BackupRoot))) {
    $foundDrv = @('E:','D:','F:','G:') | Where-Object { Test-Path "$_\IT-ELKHAWGA-Storage" } | Select-Object -First 1
    if ($foundDrv) {
        $BackupRoot = "$foundDrv\IT-ELKHAWGA-Storage\Daily-Backups"
    } else {
        Write-Output "SKIP: External backup drive is not attached."
        exit 0
    }
}

$stamp = (Get-Date).ToString("yyyy-MM-dd")
$dest  = Join-Path $BackupRoot $stamp
New-Item -ItemType Directory -Force -Path "$dest\InternetBlocker", "$dest\Relay-ProgramData", "$dest\Relay-Data", "$dest\Source-Core", "$dest\Mobile" | Out-Null

# 1. Core InternetBlocker JSON/TXT databases & policies
Get-ChildItem "C:\ProgramData\InternetBlocker" -File -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination "$dest\InternetBlocker" -Force -ErrorAction SilentlyContinue
}

# 2. Relay ProgramData configs, SQLite DB & WhatsApp Bot session
if (Test-Path "C:\ProgramData\IT-ELKHAWGA-Relay") {
    Get-ChildItem "C:\ProgramData\IT-ELKHAWGA-Relay" -File -Include "*.json","*.txt","*.db" -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination "$dest\Relay-ProgramData" -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path "C:\ProgramData\IT-ELKHAWGA-Relay\wa-bot-auth") {
        $null = robocopy "C:\ProgramData\IT-ELKHAWGA-Relay\wa-bot-auth" "$dest\Relay-ProgramData\wa-bot-auth" /E /R:1 /W:1 /NFL /NDL /NJH /NJS
    }
}

# 3. CCTV DVRs, Biometrics DB, and Server Source Code
$relayDataLocal = Join-Path $repoRoot "relay\data"
if (Test-Path -LiteralPath $relayDataLocal) {
    $null = robocopy $relayDataLocal "$dest\Relay-Data" /E /R:1 /W:1 /NFL /NDL /NJH /NJS
}
$null = robocopy (Join-Path $repoRoot "relay") "$dest\Source-Core\relay" *.js *.json /R:1 /W:1 /NFL /NDL /NJH /NJS
$null = robocopy (Join-Path $repoRoot "web") "$dest\Source-Core\web" /E /R:1 /W:1 /NFL /NDL /NJH /NJS

# 4. Mobile APK & Tunnel Endpoint
if (Test-Path "C:\IT-ELKHAWGA-Mobile\release\IT-ELKHAWGA-Mobile.apk") {
    Copy-Item -LiteralPath "C:\IT-ELKHAWGA-Mobile\release\IT-ELKHAWGA-Mobile.apk" -Destination "$dest\Mobile" -Force -ErrorAction SilentlyContinue
}
if (Test-Path "C:\IT-ELKHAWGA-Mobile\tunnel\live-endpoint.json") {
    Copy-Item -LiteralPath "C:\IT-ELKHAWGA-Mobile\tunnel\live-endpoint.json" -Destination "$dest\Mobile" -Force -ErrorAction SilentlyContinue
}

# 5. Retain last $KeepDays daily snapshots
$cutoff = (Get-Date).AddDays(-$KeepDays)
Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction SilentlyContinue | Where-Object {
    $_.LastWriteTime -lt $cutoff
} | ForEach-Object {
    Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "BACKUP_OK: $dest"
