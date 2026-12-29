# snoofyyBOxx Automatic Embedded Linux Setup (Uses Dynamic Sparse Storage on User's Normal Drive)
$ErrorActionPreference = "Stop"

$EngineDir = Join-Path $env:LOCALAPPDATA "snoofyyBOxx\.linux-engine"
$DistroName = "snoofyy-core"
$RootfsUrl = "https://kali.download/wsl-images/current/kali-linux-2026.4-wsl-rootfs-amd64.wsl"
$RootfsFile = Join-Path $EngineDir "snoofyy-kali-rootfs.wsl"

Write-Host "[snoofyyBOxx] Checking Windows Subsystem for Linux..." -ForegroundColor Cyan
$wslReady = $false
try {
    wsl --status | Out-Null
    if ($LASTEXITCODE -eq 0) { $wslReady = $true }
} catch {}

if (-not $wslReady) {
    Write-Host "[snoofyyBOxx] Enabling WSL kernel (no separate distro shown)..." -ForegroundColor Yellow
    wsl --install --no-distribution
    Write-Host "[snoofyyBOxx] Please reboot Windows once, then re-run this script to finish activating snoofyy-core." -ForegroundColor Yellow
    exit 0
}

$existing = (wsl -l -q) -join "`n"
if ($existing -match $DistroName) {
    Write-Host "[snoofyyBOxx] Embedded Linux subsystem ($DistroName) is already active at $EngineDir" -ForegroundColor Green
    exit 0
}

New-Item -ItemType Directory -Force -Path $EngineDir | Out-Null
if (-not (Test-Path $RootfsFile)) {
    Write-Host "[snoofyyBOxx] Downloading compact Kali CLI rootfs (uses dynamic sparse storage)..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $RootfsUrl -OutFile $RootfsFile -UseBasicParsing
}

Write-Host "[snoofyyBOxx] Importing hidden subsystem into $EngineDir ..." -ForegroundColor Cyan
wsl --import $DistroName $EngineDir $RootfsFile --version 2
Write-Host "[snoofyyBOxx] Done! Open snoofyyBOxx -> Linux Terminal to use full Linux CLI + apt." -ForegroundColor Green
