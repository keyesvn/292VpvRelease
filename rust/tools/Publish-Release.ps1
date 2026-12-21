<#
.Publish bản 292VPN đã ký lên máy chủ cập nhật (repo keyesvn/292VpvRelease).
.Chạy SAU khi `cargo xtask sign` + `cargo xtask release-manifest` đã xong.
.Cần: gh đã login (gh auth login) hoặc env GH_TOKEN có quyền repo keyesvn/292VpvRelease.

Dùng:
  pwsh -File tools\Publish-Release.ps1                 # đẩy installer + update/stable.json
  pwsh -File tools\Publish-Release.ps1 -DryRun         # chỉ in kế hoạch, không ghi gì
#>
[CmdletBinding()]
param(
    [string]$Repo = "keyesvn/292VpvRelease",
    [string]$SourceRepo = "E:\Python\292VPN-X",
    [switch]$DryRun
)
$ErrorActionPreference = "Stop"

# Đọc version + tên file từ manifest vừa sinh (đừng hardcode để khỏi lệch).
$stable = Get-Content (Join-Path $SourceRepo "update\stable.json") -Raw | ConvertFrom-Json
$version = $stable.version
$tag = "292vpn-v$version"
$asset = $stable.installer.urls[0].Split("/")[-1]          # 292VPN-2.1.0-windows-amd64-setup.exe
$setupFile = Join-Path $SourceRepo "release\$asset"
if (-not (Test-Path $setupFile)) { throw "thiếu $setupFile — chạy cargo xtask release-manifest trước" }

Write-Host "Repo   : $Repo"
Write-Host "Tag    : $tag"
Write-Host "Asset  : $asset  ($((Get-Item $setupFile).Length) byte)"
Write-Host "SHA256 : $($stable.installer.sha256)"
Write-Host "Signer : $($stable.installer.signer_thumbprint)"
if ($DryRun) { Write-Host "[DryRun] dừng ở đây, không đẩy gì."; return }

# 1. Bấm tag + upload installer làm GitHub Release asset (khớp URL trong stable.json).
# `2>$null` hay `*> $null` đều không đủ: với ErrorActionPreference=Stop, stderr của
# lệnh native cũng thành lỗi dừng, mà gh luôn in "release not found" ra stderr.
$ErrorActionPreference = 'Continue'
gh release view $tag -R $Repo *> $null
$exists = $LASTEXITCODE -eq 0
$ErrorActionPreference = 'Stop'
if ($exists) {
    Write-Host ">> release $tag đã tồn tại -> cập nhật asset"
    gh release upload $tag $setupFile -R $Repo --clobber
} else {
    Write-Host ">> tạo release $tag"
    # Notes lấy từ file nếu có, đừng hardcode mô tả của một bản cụ thể vào script.
    $notes = Join-Path $SourceRepo "release\RELEASE-NOTES-$version.md"
    if (Test-Path $notes) {
        gh release create $tag $setupFile -R $Repo --title "292VPN $version" --notes-file $notes
    } else {
        gh release create $tag $setupFile -R $Repo --title "292VPN $version" --notes "Bản $version."
    }
}
if ($LASTEXITCODE -ne 0) { throw "gh release thất bại" }

# 2. Đẩy update/stable.json (+ bản release/) vào nhánh main của repo release, serve qua raw.githubusercontent.
$work = Join-Path $env:TEMP ("rel-" + [Guid]::NewGuid().ToString("N"))
git clone --depth 1 "https://github.com/$Repo.git" $work
try {
    New-Item -ItemType Directory -Force -Path (Join-Path $work "update") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $work "release") | Out-Null
    Copy-Item (Join-Path $SourceRepo "update\stable.json") (Join-Path $work "update\stable.json") -Force
    Copy-Item (Join-Path $SourceRepo "release\SHA256SUMS.txt") (Join-Path $work "release\SHA256SUMS.txt") -Force
    Copy-Item (Join-Path $SourceRepo "release\292VPN-update-$version.json") (Join-Path $work "release\292VPN-update-$version.json") -Force
    Push-Location $work
    git add update/stable.json release/SHA256SUMS.txt "release/292VPN-update-$version.json"
    if (git status --porcelain) {
        git commit -m "publish $version (sha256 $($stable.installer.sha256.Substring(0,12)))"
        git push origin HEAD:main
        Write-Host "[OK] đã push update/stable.json -> main"
    } else {
        Write-Host "update/stable.json không đổi, bỏ qua commit."
    }
    Pop-Location
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

# 3. Kiểm tra kênh cập nhật đã nhận bản mới.
Start-Sleep -Seconds 3
$live = Invoke-RestMethod "https://raw.githubusercontent.com/$Repo/main/update/stable.json"
Write-Host "Live version = $($live.version)  sha256 = $($live.installer.sha256.Substring(0,12))…"
if ($live.installer.sha256 -ne $stable.installer.sha256) { Write-Warning "Kênh live CHƯA khớp bản vừa publish (cache jsdelivr có thể trễ vài phút)." }
else { Write-Host "[OK] kênh auto-update đã trỏ đúng bản $version." }
