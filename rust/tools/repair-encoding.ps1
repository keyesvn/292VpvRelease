# Repairs UTF-8 files that were double-encoded by PowerShell's Get-Content/Set-Content
# round-trip (text read as cp1252, written back as UTF-8).
$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..'
$strict = New-Object System.Text.UTF8Encoding($false, $true)
$loose = New-Object System.Text.UTF8Encoding($false, $false)
$cp1252 = [System.Text.Encoding]::GetEncoding(1252)

$files = Get-ChildItem -Path $root -Recurse -Include *.rs, *.toml, *.md -File |
    Where-Object { $_.FullName -notmatch '\\target\\' }

$repaired = 0
foreach ($f in $files) {
    $text = [System.IO.File]::ReadAllText($f.FullName, $loose)
    # Mojibake always shows up as these cp1252 punctuation/letter pairs.
    if ($text -notmatch '[\u00C2\u00C3\u00E1\u00BA\u00BB\u00A1\u00A3\u00A7\u00A9\u00AB\u00AD\u00AE\u00B0\u00B1\u00B4\u00B6\u00B7\u00BC\u00BD\u2013\u2014\u2018\u2019\u201A\u201C\u201D\u201E\u2020\u2021\u2022\u2026\u2030\u2039\u203A\u20AC\u2122\u0192\u02C6\u02DC\u0160\u0161\u0178\u017D\u017E]') {
        continue
    }
    $bytes = $cp1252.GetBytes($text)
    try {
        $fixed = $strict.GetString($bytes)
    } catch {
        Write-Host "SKIP (khong phai mojibake): $($f.FullName)"
        continue
    }
    if ($fixed -ne $text) {
        [System.IO.File]::WriteAllText($f.FullName, $fixed, $loose)
        $repaired++
        Write-Host "FIXED $($f.FullName)"
    }
}
Write-Host "repaired=$repaired"
