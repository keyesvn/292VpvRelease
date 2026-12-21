# Build the Slint front end and run it against a daemon in a scratch directory.
#
# The service only answers clients whose image path is `<its own dir>\292vpn-ui.exe`
# (see `vpn_winsys::paths::trusted_clients`), so the UI cannot be launched from
# this crate's `target/` against an installed service. This script builds both
# binaries, copies them — plus `sing-box.exe` and `wintun.dll`, which the engine
# needs once a tunnel starts, and `update_sources.json`, without which the
# updater fails closed on a missing trusted thumbprint — into one directory, and
# starts them there with `292VPN_DATA_DIR` pointing at a throwaway state directory.
#
#   powershell -ExecutionPolicy Bypass -File tools/run-slint-ui.ps1
#   powershell -ExecutionPolicy Bypass -File tools/run-slint-ui.ps1 -Dir C:\tmp\292vpn -Release
param(
    [string]$Dir = (Join-Path $env:TEMP "292vpn-slint-run"),
    [switch]$Release,
    [switch]$NoBuild,
    [switch]$KeepData,
    [switch]$NoUi
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$profileName = if ($Release) { "release" } else { "debug" }
$profileArg = if ($Release) { "--release" } else { @() }

if (-not $NoBuild) {
    Write-Host "==> build workspace bins ($profileName)"
    & cargo build -p vpn-svc -p vpn-ctl -p vpn-ui --bins @profileArg --manifest-path (Join-Path $root "Cargo.toml")
    if ($LASTEXITCODE -ne 0) { throw "cargo build thất bại" }
}

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$dataDir = Join-Path $Dir "data"
if (-not $KeepData) {
    Remove-Item -Recurse -Force $dataDir -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

Write-Host "==> stage vào $Dir"
$pairs = @(
    @{ Src = (Join-Path $root "target\$profileName\292vpn-svc.exe"); Dst = "292vpn-svc.exe" },
    @{ Src = (Join-Path $root "target\$profileName\292vpn-ui.exe"); Dst = "292vpn-ui.exe" },
    @{ Src = (Join-Path $root "target\$profileName\292vpnctl.exe"); Dst = "292vpnctl.exe" }
)
foreach ($opt in @("sing-box.exe", "wintun.dll", "update_sources.json")) {
    $src = Join-Path $root "dist\$opt"
    if (-not (Test-Path $src)) { $src = Join-Path $root $opt }
    if (Test-Path $src) { $pairs += @{ Src = $src; Dst = $opt } }
}
foreach ($p in $pairs) {
    if (-not (Test-Path $p.Src)) { throw "thiếu $($p.Src)" }
    Copy-Item $p.Src (Join-Path $Dir $p.Dst) -Force
}

$env:292VPN_DATA_DIR = $dataDir
Write-Host "==> daemon (--console), dữ liệu ở $dataDir"
$svc = Start-Process -FilePath (Join-Path $Dir "292vpn-svc.exe") -ArgumentList "--console" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2
if ($svc.HasExited) { throw "daemon thoát ngay (mã $($svc.ExitCode))" }

Write-Host "service pid $($svc.Id), dữ liệu $dataDir"

if ($NoUi) {
    Write-Host "==> không chạy UI (-NoUi)"
    Write-Output "SVC_PID=$($svc.Id)"
    exit 0
}

Write-Host "==> UI"
$ui = Start-Process -FilePath (Join-Path $Dir "292vpn-ui.exe") -PassThru
Write-Host "UI pid $($ui.Id). Ctrl-C hoặc đóng cửa sổ để dừng."

try {
    Wait-Process -Id $ui.Id
} finally {
    Stop-Process -Id $svc.Id -Force -ErrorAction SilentlyContinue
}
