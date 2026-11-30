param(
    [string]$BackupRoot = "E:\IT-ELKHAWGA-Storage\Daily-Backups",
    [int]$KeepDays = 30
)

$ErrorActionPreference = "Continue"
if (-not (Test-Path "E:\")) {
    Write-Output "SKIP: Drive E: is not attached."
    exit 0
}

$stamp = (Get-Date).ToString("yyyy-MM-dd")
$dest  = Join-Path $BackupRoot $stamp
New-Item -ItemType Directory -Force -Path "$dest\InternetBlocker", "$dest\Relay-ProgramData", "$dest\Relay-Data", "$dest\Source-Core", "$dest\Mobile" | Out-Null

# 1. Core InternetBlocker JSON/TXT databases & policies
Get-ChildItem "C:\ProgramData\InternetBlocker" -File -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination "$dest\InternetBlocker" -Force -ErrorAction SilentlyContinue
}

# 2. Relay ProgramData configs & WhatsApp Bot session
if (Test-Path "C:\ProgramData\IT-ELKHAWGA-Relay") {
    Get-ChildItem "C:\ProgramData\IT-ELKHAWGA-Relay" -File -Filter "*.json" -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination "$dest\Relay-ProgramData" -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path "C:\ProgramData\IT-ELKHAWGA-Relay\wa-bot-auth") {
        $null = robocopy "C:\ProgramData\IT-ELKHAWGA-Relay\wa-bot-auth" "$dest\Relay-ProgramData\wa-bot-auth" /E /R:1 /W:1 /NFL /NDL /NJH /NJS
    }
}

# 3. CCTV DVRs, Biometrics DB, and Server Source Code
if (Test-Path "c:\Users\IT APP\Desktop\blockwebsite\relay\data") {
    $null = robocopy "c:\Users\IT APP\Desktop\blockwebsite\relay\data" "$dest\Relay-Data" /E /R:1 /W:1 /NFL /NDL /NJH /NJS
}
$null = robocopy "c:\Users\IT APP\Desktop\blockwebsite\relay" "$dest\Source-Core\relay" *.js *.json /R:1 /W:1 /NFL /NDL /NJH /NJS
$null = robocopy "c:\Users\IT APP\Desktop\blockwebsite\web" "$dest\Source-Core\web" /E /R:1 /W:1 /NFL /NDL /NJH /NJS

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
